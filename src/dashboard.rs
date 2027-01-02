//! Embedded web dashboard (single HTML page, zero external assets) plus a
//! CSRF-protected loopback JSON API (v0.5.0).
//!
//! Security controls:
//!   - Strict `Host` validation (loopback + expected port).
//!   - Every `POST` requires:
//!       * Valid `Origin` (if sent by browser) matching loopback + port.
//!       * `Content-Type: application/json` (blocks simple form CSRF).
//!       * Matching per-launch `X-AgentHop-Token` header (constant-time compare).
//!   - `GET /api/vpn` uses `vpn_status_cached` to avoid subprocess spam.

use crate::config::LaneKind;
use crate::proxy::{dial_exact, Buffered};
use crate::state::{constant_time_eq, json_escape, AppState, VpnState};
use crate::warp;
use std::io;
use std::net::TcpListener;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

const HTML: &str = include_str!("dashboard.html");

fn respond(conn: &mut Buffered, code: u16, ctype: &str, body: &str) {
    let reason = match code {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        415 => "Unsupported Media Type",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Content-Type: {ctype}; charset=utf-8\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Cache-Control: no-store\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    let _ = conn.write_all(head.as_bytes());
    let _ = conn.write_all(body.as_bytes());
}

fn header_value<'a>(text: &'a str, name_lower: &str) -> Option<&'a str> {
    text.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        if k.trim().eq_ignore_ascii_case(name_lower) {
            Some(v.trim())
        } else {
            None
        }
    })
}

fn expected_port(dashboard_listen: &str) -> &str {
    dashboard_listen
        .rsplit_once(':')
        .map(|(_, p)| p)
        .unwrap_or("18082")
}

/// Verify Host header refers strictly to loopback (protects against DNS rebinding).
pub fn is_valid_host(host: &str, listen: &str) -> bool {
    let port = expected_port(listen);
    let h = host.trim().to_ascii_lowercase();
    let allowed = [
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        format!("[::1]:{port}"),
        "127.0.0.1".to_string(),
        "localhost".to_string(),
        "[::1]".to_string(),
    ];
    allowed.iter().any(|a| a == &h)
}

/// Verify browser Origin header (when present) matches this dashboard origin.
pub fn is_valid_origin(origin: &str, listen: &str) -> bool {
    let port = expected_port(listen);
    let o = origin.trim().trim_end_matches('/').to_ascii_lowercase();
    o == format!("http://127.0.0.1:{port}")
        || o == format!("http://localhost:{port}")
        || o == format!("http://[::1]:{port}")
}

/// Authorize a state-changing POST request. Returns `Ok(())` or `(http_code, reason)`.
pub fn authorize_post(
    headers_text: &str,
    listen: &str,
    expected_token: &str,
) -> Result<(), (u16, &'static str)> {
    if let Some(origin) = header_value(headers_text, "origin") {
        if !is_valid_origin(origin, listen) {
            return Err((403, "forbidden origin"));
        }
    }
    let ctype = header_value(headers_text, "content-type")
        .unwrap_or("")
        .to_ascii_lowercase();
    if !ctype.starts_with("application/json") {
        return Err((415, "content-type must be application/json"));
    }
    let token = header_value(headers_text, "x-agenthop-token").unwrap_or("");
    if !constant_time_eq(token, expected_token) {
        return Err((403, "missing or invalid X-AgentHop-Token"));
    }
    Ok(())
}

fn status_json(state: &AppState) -> String {
    let cfg = &state.cfg;
    let lanes: Vec<String> = cfg
        .lanes
        .iter()
        .map(|l| {
            let kind = match l.kind {
                LaneKind::Direct => "direct",
                LaneKind::Socks5 => "socks5",
                LaneKind::Http => "http",
            };
            format!(
                "{{\"name\":\"{}\",\"kind\":\"{}\",\"addr\":\"{}\",\"username\":\"{}\"}}",
                json_escape(&l.name),
                kind,
                json_escape(&l.addr),
                json_escape(&l.username)
            )
        })
        .collect();
    let routes: Vec<String> = cfg
        .routes
        .iter()
        .map(|r| {
            format!(
                "{{\"pattern\":\"{}\",\"lane\":\"{}\",\"policy\":\"{}\"}}",
                json_escape(&r.pattern),
                json_escape(&r.lane),
                r.policy.as_str()
            )
        })
        .collect();
    format!(
        "{{\"version\":\"{}\",\"listen\":\"{}\",\"socks_listen\":\"{}\",\"dashboard_listen\":\"{}\",\
         \"default_lane\":\"{}\",\"probe\":\"{}\",\"guard_on\":{},\"guard_configured\":{},\"auto_continue\":{},\
         \"allow_direct_fallback\":{},\"clear_drafts_locks\":{},\"active_connections\":{},\
         \"max_connections\":{},\"vpn_state\":\"{}\",\
         \"hop_cooldown_secs\":{},\"max_hops_per_hour\":{},\"lanes\":[{}],\"routes\":[{}]}}",
        crate::VERSION,
        json_escape(&cfg.listen),
        json_escape(&cfg.socks_listen),
        json_escape(&cfg.dashboard_listen),
        json_escape(&cfg.default_lane),
        json_escape(&cfg.probe),
        state.guard_is_on(),
        cfg.guard,
        cfg.auto_continue,
        cfg.allow_direct_fallback,
        cfg.clear_drafts_locks,
        state.active_connections.load(Ordering::Acquire),
        cfg.max_connections,
        state.vpn_state().as_str(),
        cfg.hop_cooldown_secs,
        cfg.max_hops_per_hour,
        lanes.join(","),
        routes.join(",")
    )
}

fn probe_json(state: &AppState) -> String {
    let cfg = &state.cfg;
    let (host, port) = match cfg.probe.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(443)),
        None => (cfg.probe.clone(), 443),
    };
    let items: Vec<String> = cfg
        .lanes
        .iter()
        .map(|l| {
            let start = Instant::now();
            match dial_exact(cfg, &l.name, &host, port) {
                Ok(_) => format!(
                    "{{\"name\":\"{}\",\"ok\":true,\"ms\":{},\"error\":\"\"}}",
                    json_escape(&l.name),
                    start.elapsed().as_millis()
                ),
                Err(e) => format!(
                    "{{\"name\":\"{}\",\"ok\":false,\"ms\":{},\"error\":\"{}\"}}",
                    json_escape(&l.name),
                    start.elapsed().as_millis(),
                    json_escape(&e.to_string())
                ),
            }
        })
        .collect();
    format!("[{}]", items.join(","))
}

fn vpn_json(state: &AppState, max_age_secs: u64) -> String {
    let vs = warp::vpn_status_cached(&state.cfg, max_age_secs);
    let derived = warp::derive_vpn_state(
        &vs,
        state.cfg.uses_lane("warp"),
        state.hop_in_progress.load(Ordering::Acquire),
    );
    state.set_vpn_state(derived);
    format!(
        "{{\"cli_found\":{},\"service_running\":{},\"connected\":{},\"socks_open\":{},\"ok\":{},\"state\":\"{}\",\"socks_addr\":\"{}\",\"detail\":\"{}\"}}",
        vs.cli_found,
        vs.service_running,
        vs.connected,
        vs.socks_open,
        vs.ok(),
        derived.as_str(),
        json_escape(&vs.socks_addr),
        json_escape(&vs.detail)
    )
}

fn handle(stream: std::net::TcpStream, state: Arc<AppState>) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut conn = Buffered::new(stream);
    let header_bytes = match conn.read_headers() {
        Ok(h) => h,
        Err(_) => return,
    };
    let text = String::from_utf8_lossy(&header_bytes).to_string();
    let mut lines = text.lines();
    let Some(req_line) = lines.next() else {
        return;
    };
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0].to_ascii_uppercase();
    let path = parts[1].split('?').next().unwrap_or(parts[1]).to_string();

    // Host is mandatory: browsers always send it, and accepting host-less
    // requests would weaken the DNS-rebinding protection on raw sockets.
    let host_ok =
        header_value(&text, "host").is_some_and(|h| is_valid_host(h, &state.cfg.dashboard_listen));
    if !host_ok {
        respond(
            &mut conn,
            403,
            "application/json",
            "{\"error\":\"invalid host header\"}",
        );
        return;
    }

    let content_len: usize = header_value(&text, "content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
        .min(64 * 1024);
    let mut body = String::new();
    if content_len > 0 {
        if let Ok(b) = conn.read_exact_buf(content_len) {
            body = String::from_utf8_lossy(&b).to_string();
        }
    }

    if method == "POST" {
        if let Err((code, reason)) =
            authorize_post(&text, &state.cfg.dashboard_listen, &state.auth_token)
        {
            respond(
                &mut conn,
                code,
                "application/json",
                &format!("{{\"error\":\"{}\"}}", json_escape(reason)),
            );
            return;
        }
    }

    match (method.as_str(), path.as_str()) {
        ("GET", "/" | "/index.html") => {
            let page = HTML.replace("__AGENTHOP_TOKEN__", &state.auth_token);
            respond(&mut conn, 200, "text/html", &page);
        }
        ("GET", "/api/status") => respond(&mut conn, 200, "application/json", &status_json(&state)),
        ("GET", "/api/probe") => respond(&mut conn, 200, "application/json", &probe_json(&state)),
        ("GET", "/api/events") => respond(&mut conn, 200, "application/json", &state.events_json()),
        ("GET", "/api/connections") => respond(
            &mut conn,
            200,
            "application/json",
            &crate::state::connections_json(),
        ),
        ("GET", "/api/vpn") => respond(
            &mut conn,
            200,
            "application/json",
            &vpn_json(&state, state.cfg.vpn_health_cache_secs),
        ),
        ("POST", "/api/vpn") => match warp::ensure_warp_ready(&state.cfg) {
            Ok(()) => {
                state.set_vpn_state(VpnState::VpnConnected);
                state.push_event(
                    "vpn",
                    "VPN (WARP) checked — connected and SOCKS lane reachable",
                );
                respond(
                    &mut conn,
                    200,
                    "application/json",
                    &format!(
                        "{{\"ok\":true,\"message\":\"VPN ready\",\"status\":{}}}",
                        vpn_json(&state, 0)
                    ),
                );
            }
            Err(e) => {
                state.set_vpn_state(VpnState::VpnUnavailable);
                state.push_event("error", &format!("VPN ensure failed: {e}"));
                let msg = json_escape(&e);
                respond(
                    &mut conn,
                    200,
                    "application/json",
                    &format!(
                        "{{\"ok\":false,\"message\":\"{msg}\",\"status\":{}}}",
                        vpn_json(&state, 0)
                    ),
                );
            }
        },
        ("GET", "/api/hop") => {
            let in_progress = state.hop_in_progress.load(Ordering::SeqCst);
            let body = format!(
                "{{\"in_progress\":{},\"status\":\"{}\"}}",
                in_progress,
                json_escape(&state.hop_status())
            );
            respond(&mut conn, 200, "application/json", &body);
        }
        ("POST", "/api/hop") => {
            if state.hop_in_progress.swap(true, Ordering::SeqCst) {
                respond(
                    &mut conn,
                    200,
                    "application/json",
                    "{\"started\":false,\"reason\":\"already running\"}",
                );
                return;
            }
            state.set_vpn_state(VpnState::VpnConnecting);
            state.set_hop_status("hop running…");
            state.push_event("hop", "manual hop requested from dashboard");
            let st = state.clone();
            std::thread::spawn(move || {
                let result = warp::hop(&st.cfg, true);
                st.hop_in_progress.store(false, Ordering::SeqCst);
                match result {
                    Ok(msg) => {
                        st.set_vpn_state(VpnState::VpnConnected);
                        st.set_hop_status(&msg);
                        st.push_event("hop", &msg);
                        if st.cfg.clear_drafts_locks {
                            for note in crate::db::clear_free_limit_locks() {
                                st.push_event("unlock", &note);
                            }
                        }
                    }
                    Err(e) => {
                        st.set_vpn_state(VpnState::VpnUnavailable);
                        st.set_hop_status(&format!("hop failed: {e}"));
                        st.push_event("error", &format!("hop failed: {e}"));
                    }
                }
            });
            respond(&mut conn, 202, "application/json", "{\"started\":true}");
        }
        ("POST", "/api/guard") => {
            let on = body.contains("\"enabled\":true") || body.contains("\"enabled\": true");
            state.set_guard(on);
            state.push_event(
                "guard",
                if on {
                    "guard enabled from dashboard"
                } else {
                    "guard disabled from dashboard"
                },
            );
            let resp = format!("{{\"guard_on\":{}}}", on);
            respond(&mut conn, 200, "application/json", &resp);
        }
        ("GET", "/favicon.ico") => respond(&mut conn, 404, "text/plain", ""),
        _ => respond(
            &mut conn,
            404,
            "application/json",
            "{\"error\":\"not found\"}",
        ),
    }
}

pub fn serve(state: Arc<AppState>, addr: String) -> io::Result<()> {
    let listener = TcpListener::bind(&addr)?;
    eprintln!("[agenthop] dashboard listening on http://{addr}");
    for stream in listener.incoming() {
        if state.shutdown_requested.load(Ordering::Acquire) {
            break;
        }
        match stream {
            Ok(s) => {
                let st = state.clone();
                std::thread::spawn(move || handle(s, st));
            }
            Err(e) => eprintln!("[agenthop] dashboard accept error: {e}"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_validation_blocks_dns_rebinding() {
        assert!(is_valid_host("127.0.0.1:18082", "127.0.0.1:18082"));
        assert!(is_valid_host("localhost:18082", "127.0.0.1:18082"));
        assert!(is_valid_host("[::1]:18082", "127.0.0.1:18082"));
        assert!(!is_valid_host("evil.com", "127.0.0.1:18082"));
        assert!(!is_valid_host("127.0.0.1:9999", "127.0.0.1:18082"));
    }

    #[test]
    fn origin_validation_blocks_foreign_sites() {
        assert!(is_valid_origin("http://127.0.0.1:18082", "127.0.0.1:18082"));
        assert!(is_valid_origin("http://localhost:18082", "127.0.0.1:18082"));
        assert!(!is_valid_origin("https://evil.example", "127.0.0.1:18082"));
        assert!(!is_valid_origin("null", "127.0.0.1:18082"));
    }

    #[test]
    fn csrf_rejects_missing_token_wrong_origin_and_non_json() {
        let tok = "deadbeef0123456789abcdef01234567";
        let listen = "127.0.0.1:18082";

        let no_tok = "POST /api/hop HTTP/1.1\r\nHost: 127.0.0.1:18082\r\nContent-Type: application/json\r\n\r\n";
        assert_eq!(authorize_post(no_tok, listen, tok).unwrap_err().0, 403);

        let bad_origin = format!(
            "POST /api/hop HTTP/1.1\r\nHost: 127.0.0.1:18082\r\nOrigin: https://evil.com\r\nContent-Type: application/json\r\nX-AgentHop-Token: {tok}\r\n\r\n"
        );
        assert_eq!(authorize_post(&bad_origin, listen, tok).unwrap_err().0, 403);

        let bad_ctype = format!(
            "POST /api/hop HTTP/1.1\r\nHost: 127.0.0.1:18082\r\nContent-Type: text/plain\r\nX-AgentHop-Token: {tok}\r\n\r\n"
        );
        assert_eq!(authorize_post(&bad_ctype, listen, tok).unwrap_err().0, 415);

        let valid = format!(
            "POST /api/hop HTTP/1.1\r\nHost: 127.0.0.1:18082\r\nOrigin: http://127.0.0.1:18082\r\nContent-Type: application/json\r\nX-AgentHop-Token: {tok}\r\n\r\n"
        );
        assert!(authorize_post(&valid, listen, tok).is_ok());
    }
}
