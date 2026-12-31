//! Embedded web dashboard (single HTML page, zero external assets) plus a
//! small JSON API: status, lane probes, hop trigger/status, guard toggle and
//! the activity event feed. Loopback-only like everything else.

use crate::config::LaneKind;
use crate::proxy::{dial_exact, Buffered};
use crate::state::{json_escape, AppState};
use crate::warp;
use std::io;
use std::net::TcpListener;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

const HTML: &str = include_str!("dashboard.html");

fn respond(conn: &mut Buffered, code: u16, ctype: &str, body: &str) {
    let reason = match code {
        200 => "OK",
        202 => "Accepted",
        404 => "Not Found",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {ctype}; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = conn.write_all(head.as_bytes());
    let _ = conn.write_all(body.as_bytes());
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
        .map(|r| format!("{{\"pattern\":\"{}\",\"lane\":\"{}\"}}", json_escape(&r.pattern), json_escape(&r.lane)))
        .collect();
    format!(
        "{{\"version\":\"{}\",\"listen\":\"{}\",\"socks_listen\":\"{}\",\"dashboard_listen\":\"{}\",\
         \"default_lane\":\"{}\",\"probe\":\"{}\",\"guard_on\":{},\"guard_configured\":{},\"auto_continue\":{},\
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

fn vpn_json(state: &AppState) -> String {
    let vs = warp::vpn_status(&state.cfg);
    format!(
        "{{\"cli_found\":{},\"service_running\":{},\"connected\":{},\"socks_open\":{},\"ok\":{},\"socks_addr\":\"{}\",\"detail\":\"{}\"}}",
        vs.cli_found,
        vs.service_running,
        vs.connected,
        vs.socks_open,
        vs.ok(),
        json_escape(&vs.socks_addr),
        json_escape(&vs.detail)
    )
}

fn handle(stream: std::net::TcpStream, state: Arc<AppState>) {
    let _ = stream.set_nodelay(true);
    let mut conn = Buffered::new(stream);
    let header_bytes = match conn.read_headers() {
        Ok(h) => h,
        Err(_) => return,
    };
    let text = String::from_utf8_lossy(&header_bytes).to_string();
    let mut lines = text.lines();
    let Some(req_line) = lines.next() else { return };
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0].to_ascii_uppercase();
    let path = parts[1].split('?').next().unwrap_or(parts[1]).to_string();

    let content_len: usize = text
        .lines()
        .find_map(|l| {
            let lower = l.to_ascii_lowercase();
            lower
                .strip_prefix("content-length:")
                .and_then(|v| v.trim().parse().ok())
        })
        .unwrap_or(0);
    let mut body = String::new();
    if content_len > 0 {
        if let Ok(b) = conn.read_exact_buf(content_len) {
            body = String::from_utf8_lossy(&b).to_string();
        }
    }

    match (method.as_str(), path.as_str()) {
        ("GET", "/" | "/index.html") => respond(&mut conn, 200, "text/html", HTML),
        ("GET", "/api/status") => respond(&mut conn, 200, "application/json", &status_json(&state)),
        ("GET", "/api/probe") => respond(&mut conn, 200, "application/json", &probe_json(&state)),
        ("GET", "/api/events") => respond(&mut conn, 200, "application/json", &state.events_json()),
        ("GET", "/api/connections") => respond(&mut conn, 200, "application/json", &crate::state::connections_json()),
        ("GET", "/api/vpn") => respond(&mut conn, 200, "application/json", &vpn_json(&state)),
        ("POST", "/api/vpn") => {
            // Repair/connect the VPN (WARP), then report the new status.
            match warp::ensure_warp_ready(&state.cfg) {
                Ok(()) => {
                    state.push_event("vpn", "VPN (WARP) checked — connected and SOCKS lane reachable");
                    respond(&mut conn, 200, "application/json", &format!("{{\"ok\":true,\"message\":\"VPN ready\",\"status\":{}}}", vpn_json(&state)));
                }
                Err(e) => {
                    state.push_event("error", &format!("VPN ensure failed: {e}"));
                    let msg = json_escape(&e);
                    respond(&mut conn, 200, "application/json", &format!("{{\"ok\":false,\"message\":\"{msg}\",\"status\":{}}}", vpn_json(&state)));
                }
            }
        }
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
                respond(&mut conn, 200, "application/json", "{\"started\":false,\"reason\":\"already running\"}");
                return;
            }
            state.set_hop_status("hop running…");
            state.push_event("hop", "manual hop requested from dashboard");
            let st = state.clone();
            std::thread::spawn(move || {
                let result = warp::hop(&st.cfg, true);
                st.hop_in_progress.store(false, Ordering::SeqCst);
                match result {
                    Ok(msg) => {
                        st.set_hop_status(&msg);
                        st.push_event("hop", &msg);
                        for note in crate::db::clear_free_limit_locks() {
                            st.push_event("unlock", &note);
                        }
                    }
                    Err(e) => {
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
            state.push_event("guard", if on { "guard enabled from dashboard" } else { "guard disabled from dashboard" });
            let resp = format!("{{\"guard_on\":{}}}", on);
            respond(&mut conn, 200, "application/json", &resp);
        }
        ("GET", "/favicon.ico") => respond(&mut conn, 404, "text/plain", ""),
        _ => respond(&mut conn, 404, "application/json", "{\"error\":\"not found\"}"),
    }
}

pub fn serve(state: Arc<AppState>, addr: String) -> io::Result<()> {
    let listener = TcpListener::bind(&addr)?;
    eprintln!("[agenthop] dashboard listening on http://{addr}");
    for stream in listener.incoming() {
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
