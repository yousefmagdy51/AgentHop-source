//! Local proxy servers (HTTP CONNECT + plain HTTP, and inbound SOCKS5) and
//! outbound lane dialing (direct / socks5 upstream / http CONNECT upstream)
//! with **fail-closed** per-route security policy (v0.5.0).
//!
//! - Routes marked `VpnRequired` (default for every non-direct lane) NEVER
//!   silently fall back to `direct`. If the VPN lane is unavailable, the proxy
//!   returns `502 Bad Gateway` (HTTP) or general failure (SOCKS5).
//! - Concurrent inbound connections are capped by `cfg.max_connections`.
//! - Header reads and active tunnel sockets enforce configured timeouts.

use crate::config::{Config, LaneKind, RoutePolicy};
use crate::socks;
use crate::state::{AppState, VpnState};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

const HEADER_CAP: usize = 64 * 1024;
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------
// Connection concurrency guard (RAII)
// ---------------------------------------------------------------------------

struct ConnSlot {
    state: Arc<AppState>,
}

impl ConnSlot {
    fn try_acquire(state: &Arc<AppState>) -> Option<Self> {
        let cap = state.cfg.max_connections;
        loop {
            let cur = state.active_connections.load(Ordering::Acquire);
            if cur >= cap {
                return None;
            }
            if state
                .active_connections
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(ConnSlot {
                    state: state.clone(),
                });
            }
        }
    }
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        self.state.active_connections.fetch_sub(1, Ordering::AcqRel);
    }
}

// ---------------------------------------------------------------------------
// Outbound dialing
// ---------------------------------------------------------------------------

fn connect_timeout(addr: &str, timeout: Duration) -> io::Result<TcpStream> {
    let mut last_err: Option<io::Error> = None;
    for sa in addr.to_socket_addrs()? {
        match TcpStream::connect_timeout(&sa, timeout) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no address")))
}

/// "host:port" for dialing; IPv6 literals need brackets.
fn host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn is_http_200_status_line(line: &str) -> bool {
    let mut parts = line.split_whitespace();
    let Some(proto) = parts.next() else {
        return false;
    };
    let Some(code) = parts.next() else {
        return false;
    };
    proto.starts_with("HTTP/1.") && code == "200"
}

fn dial_lane_once(lane_name: &str, cfg: &Config, host: &str, port: u16) -> io::Result<TcpStream> {
    let lane = cfg
        .lane(lane_name)
        .ok_or_else(|| socks::io_err(&format!("unknown lane '{lane_name}'")))?;
    let idle = Duration::from_secs(cfg.idle_timeout_secs.max(5));
    match lane.kind {
        LaneKind::Direct => {
            let s = connect_timeout(&host_port(host, port), DIAL_TIMEOUT)?;
            let _ = s.set_read_timeout(Some(idle));
            let _ = s.set_write_timeout(Some(idle));
            Ok(s)
        }
        LaneKind::Socks5 => {
            let mut s = connect_timeout(&lane.addr, DIAL_TIMEOUT)?;
            s.set_read_timeout(Some(Duration::from_secs(15)))?;
            socks::socks5_connect(&mut s, host, port, &lane.username, &lane.password)?;
            let _ = s.set_read_timeout(Some(idle));
            let _ = s.set_write_timeout(Some(idle));
            Ok(s)
        }
        LaneKind::Http => {
            let mut s = connect_timeout(&lane.addr, DIAL_TIMEOUT)?;
            s.set_read_timeout(Some(Duration::from_secs(15)))?;
            let hp = host_port(host, port);
            let mut req = format!("CONNECT {hp} HTTP/1.1\r\nHost: {hp}\r\n");
            if !lane.username.is_empty() {
                let creds =
                    socks::base64_encode(format!("{}:{}", lane.username, lane.password).as_bytes());
                req.push_str(&format!("Proxy-Authorization: Basic {creds}\r\n"));
            }
            req.push_str("\r\n");
            s.write_all(req.as_bytes())?;
            let mut buf = Vec::new();
            let mut byte = [0u8; 1];
            while !buf.ends_with(b"\r\n\r\n") && !buf.ends_with(b"\n\n") {
                if s.read(&mut byte)? == 0 {
                    break;
                }
                buf.push(byte[0]);
                if buf.len() > HEADER_CAP {
                    return Err(socks::io_err("upstream headers too large"));
                }
            }
            let text = String::from_utf8_lossy(&buf);
            let ok = text.lines().next().is_some_and(is_http_200_status_line);
            if !ok {
                return Err(socks::io_err("http upstream CONNECT refused"));
            }
            let _ = s.set_read_timeout(Some(idle));
            let _ = s.set_write_timeout(Some(idle));
            Ok(s)
        }
    }
}

/// Dial through exactly one lane (no fallback) — used by status probes so a
/// dead lane reports FAIL instead of silently passing through direct.
pub fn dial_exact(cfg: &Config, lane_name: &str, host: &str, port: u16) -> io::Result<TcpStream> {
    dial_lane_once(lane_name, cfg, host, port)
}

/// Compute the ordered list of lanes to attempt for `(primary, policy)`.
/// Separated as a pure helper for unit testing fail-closed behavior.
pub fn candidate_lanes(cfg: &Config, primary: &str, policy: RoutePolicy) -> Vec<String> {
    if policy == RoutePolicy::VpnRequired {
        // FAIL-CLOSED: never append default_lane or "direct".
        return vec![primary.to_string()];
    }
    let mut out = vec![primary.to_string()];
    if cfg.allow_direct_fallback || policy == RoutePolicy::DirectAllowed {
        if !out.contains(&cfg.default_lane) {
            out.push(cfg.default_lane.clone());
        }
        if !out.iter().any(|l| l == "direct") && cfg.lane("direct").is_some() {
            out.push("direct".to_string());
        }
    }
    out
}

/// Dial according to the route's explicit security policy.
pub fn dial(
    cfg: &Config,
    state: Option<&AppState>,
    host: &str,
    port: u16,
) -> io::Result<TcpStream> {
    let (primary, policy) = cfg.route_for_host(host);
    let candidates = candidate_lanes(cfg, &primary, policy);
    let mut last_err: Option<io::Error> = None;

    for candidate in &candidates {
        if cfg.lane(candidate).is_none() {
            last_err = Some(socks::io_err(&format!(
                "configured lane '{candidate}' does not exist"
            )));
            continue;
        }
        // Skip slow retries when the warp lane has no WARP client installed.
        let max_attempts = if candidate == &primary
            && !(candidate == "warp" && !crate::warp::warp_cli_present())
        {
            3
        } else {
            1
        };
        let mut last: Option<io::Error> = None;
        for attempt in 0..max_attempts {
            match dial_lane_once(candidate, cfg, host, port) {
                Ok(s) => {
                    if candidate != &primary {
                        eprintln!(
                            "[agenthop] {host}:{port} via explicit fallback lane '{candidate}' (primary '{primary}' failed)"
                        );
                    }
                    if let Some(st) = state {
                        if candidate == "warp" {
                            st.set_vpn_state(VpnState::VpnConnected);
                        }
                    }
                    crate::state::record_connection(host, port, candidate);
                    return Ok(s);
                }
                Err(e) => {
                    if attempt + 1 < max_attempts {
                        let backoff = if attempt == 0 { 350 } else { 900 };
                        std::thread::sleep(Duration::from_millis(backoff));
                    }
                    last = Some(e);
                }
            }
        }
        if let Some(e) = last {
            eprintln!("[agenthop] lane '{candidate}' failed for {host}:{port}: {e}");
            if let Some(st) = state {
                if candidate == "warp" && policy == RoutePolicy::VpnRequired {
                    if crate::warp::warp_cli_present() {
                        st.set_vpn_state(VpnState::VpnDegraded);
                    } else {
                        st.set_vpn_state(VpnState::VpnUnavailable);
                    }
                }
            }
            last_err = Some(e);
        }
    }

    if policy == RoutePolicy::VpnRequired {
        let base = last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "lane unreachable".to_string());
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("fail-closed: VPN route '{primary}' unavailable ({base})"),
        ));
    }
    Err(last_err.unwrap_or_else(|| socks::io_err("all permitted lanes failed")))
}

// ---------------------------------------------------------------------------
// Buffered connection helpers
// ---------------------------------------------------------------------------

pub struct Buffered {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl Buffered {
    pub fn new(stream: TcpStream) -> Self {
        Buffered {
            stream,
            buf: Vec::new(),
        }
    }

    pub fn read_exact_buf(&mut self, n: usize) -> io::Result<Vec<u8>> {
        while self.buf.len() < n {
            let mut chunk = [0u8; 4096];
            let read = self.stream.read(&mut chunk)?;
            if read == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
            }
            self.buf.extend_from_slice(&chunk[..read]);
        }
        Ok(self.buf.drain(..n).collect())
    }

    /// Read until end of HTTP headers; leftover body stays buffered.
    pub fn read_headers(&mut self) -> io::Result<Vec<u8>> {
        loop {
            if let Some(pos) = find_headers_end(&self.buf) {
                return Ok(self.buf.drain(..pos).collect());
            }
            if self.buf.len() > HEADER_CAP {
                return Err(socks::io_err("headers too large"));
            }
            let mut chunk = [0u8; 4096];
            let read = self.stream.read(&mut chunk)?;
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "eof in headers",
                ));
            }
            self.buf.extend_from_slice(&chunk[..read]);
        }
    }

    pub fn take_leftover(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buf)
    }

    pub fn stream(&self) -> &TcpStream {
        &self.stream
    }

    pub fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.stream.write_all(data)
    }
}

fn find_headers_end(buf: &[u8]) -> Option<usize> {
    for i in 0..buf.len() {
        if buf[i..].starts_with(b"\r\n\r\n") {
            return Some(i + 4);
        }
        if buf[i..].starts_with(b"\n\n") {
            return Some(i + 2);
        }
    }
    None
}

/// Bidirectional tunnel with idle timeout already applied to both sockets.
fn tunnel(mut a: Buffered, mut b: TcpStream) {
    let leftover = a.take_leftover();
    let a_raw = match a.stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let b_clone = match b.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let writer_thread = std::thread::spawn(move || {
        let mut chained = io::Cursor::new(leftover).chain(&a_raw);
        let mut dest = &b_clone;
        let _ = io::copy(&mut chained, &mut dest);
        let _ = b_clone.shutdown(std::net::Shutdown::Write);
    });
    let mut a_writer = match a.stream().try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let _ = io::copy(&mut b, &mut a_writer);
    let _ = a_writer.shutdown(std::net::Shutdown::Write);
    let _ = writer_thread.join();
}

// ---------------------------------------------------------------------------
// HTTP proxy server
// ---------------------------------------------------------------------------

fn handle_http_client(stream: TcpStream, state: Arc<AppState>, _slot: ConnSlot) {
    let cfg = &state.cfg;
    let _ = stream.set_nodelay(true);
    let hdr_timeout = Duration::from_secs(cfg.header_timeout_secs.max(3));
    let idle = Duration::from_secs(cfg.idle_timeout_secs.max(5));
    let _ = stream.set_read_timeout(Some(hdr_timeout));
    let _ = stream.set_write_timeout(Some(idle));

    let mut conn = Buffered::new(stream);
    let header_bytes = match conn.read_headers() {
        Ok(h) => h,
        Err(_) => return,
    };
    let _ = conn.stream().set_read_timeout(Some(idle));

    let header_text = String::from_utf8_lossy(&header_bytes);
    let mut lines = header_text.lines();
    let Some(request_line) = lines.next() else {
        return;
    };
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0].to_ascii_uppercase();
    let target = parts[1];

    if method == "CONNECT" {
        let Some((host, port)) = split_host_port(target, 443) else {
            let _ = conn.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
            return;
        };
        match dial(cfg, Some(&state), &host, port) {
            Ok(up) => {
                if conn
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .is_err()
                {
                    return;
                }
                tunnel(conn, up);
            }
            Err(e) => {
                eprintln!("[agenthop] CONNECT {host}:{port} failed: {e}");
                let body = format!("{e}\n");
                let resp = format!(
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = conn.write_all(resp.as_bytes());
            }
        }
        return;
    }

    // Plain HTTP (absolute-form). Rewritten to origin-form, Connection: close.
    let Some((host, port, path)) = parse_absolute_http(target) else {
        let _ = conn.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
        return;
    };
    let mut up = match dial(cfg, Some(&state), &host, port) {
        Ok(s) => s,
        Err(e) => {
            let body = format!("{e}\n");
            let resp = format!(
                "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = conn.write_all(resp.as_bytes());
            return;
        }
    };
    let mut out = format!("{method} {path} HTTP/1.1\r\n");
    let mut saw_connection = false;
    for line in lines {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("proxy-connection:")
            || lower.starts_with("proxy-authorization:")
            || lower.starts_with("keep-alive:")
        {
            continue;
        }
        if lower.starts_with("connection:") {
            saw_connection = true;
            out.push_str("Connection: close\r\n");
        } else {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    if !saw_connection {
        out.push_str("Connection: close\r\n");
    }
    out.push_str("\r\n");
    let mut up_writer = match up.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    if up_writer.write_all(out.as_bytes()).is_err() {
        return;
    }
    let leftover = conn.take_leftover();
    let client_raw = match conn.stream().try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let t = std::thread::spawn(move || {
        let mut chained = io::Cursor::new(leftover).chain(&client_raw);
        let _ = io::copy(&mut chained, &mut up_writer);
        let _ = up_writer.shutdown(std::net::Shutdown::Write);
    });
    let mut client_writer = match conn.stream().try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let _ = io::copy(&mut up, &mut client_writer);
    let _ = client_writer.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
}

fn split_host_port(s: &str, default_port: u16) -> Option<(String, u16)> {
    let s = s.trim();
    if let Some(stripped) = s.strip_prefix('[') {
        let end = stripped.find(']')?;
        let host = &stripped[..end];
        let rest = &stripped[end + 1..];
        let port = rest
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(default_port);
        return Some((host.to_string(), port));
    }
    match s.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !h.is_empty() => {
            Some((h.to_string(), p.parse().ok()?))
        }
        _ => Some((s.to_string(), default_port)),
    }
}

fn parse_absolute_http(target: &str) -> Option<(String, u16, String)> {
    let lower = target.to_ascii_lowercase();
    let prefix_len = if lower.starts_with("http://") {
        7
    } else {
        return None;
    };
    let rest = &target[prefix_len..];
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = split_host_port(authority, 80)?;
    Some((host, port, path.to_string()))
}

// ---------------------------------------------------------------------------
// Inbound SOCKS5 server
// ---------------------------------------------------------------------------

fn handle_socks_client(stream: TcpStream, state: Arc<AppState>, _slot: ConnSlot) {
    let cfg = &state.cfg;
    let _ = stream.set_nodelay(true);
    let hdr_timeout = Duration::from_secs(cfg.header_timeout_secs.max(3));
    let idle = Duration::from_secs(cfg.idle_timeout_secs.max(5));
    let _ = stream.set_read_timeout(Some(hdr_timeout));
    let _ = stream.set_write_timeout(Some(idle));

    let mut conn = Buffered::new(stream);
    let greeting = match conn.read_exact_buf(2) {
        Ok(g) => g,
        Err(_) => return,
    };
    if greeting[0] != 0x05 {
        return;
    }
    let nmethods = greeting[1] as usize;
    let methods = match conn.read_exact_buf(nmethods) {
        Ok(m) => m,
        Err(_) => return,
    };
    if methods.contains(&0x00) {
        if conn.write_all(&[0x05, 0x00]).is_err() {
            return;
        }
    } else {
        let _ = conn.write_all(&[0x05, 0xFF]);
        return;
    }
    let head = match conn.read_exact_buf(4) {
        Ok(h) => h,
        Err(_) => return,
    };
    if head[0] != 0x05 || head[1] != 0x01 {
        let _ = conn.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        return;
    }
    let host: String = match head[3] {
        0x01 => {
            let b = match conn.read_exact_buf(4) {
                Ok(x) => x,
                Err(_) => return,
            };
            format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
        }
        0x03 => {
            let len = match conn.read_exact_buf(1) {
                Ok(x) => x[0] as usize,
                Err(_) => return,
            };
            let b = match conn.read_exact_buf(len) {
                Ok(x) => x,
                Err(_) => return,
            };
            String::from_utf8_lossy(&b).to_string()
        }
        0x04 => {
            let b = match conn.read_exact_buf(16) {
                Ok(x) => x,
                Err(_) => return,
            };
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&b);
            std::net::Ipv6Addr::from(octets).to_string()
        }
        _ => {
            let _ = conn.write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
            return;
        }
    };
    let portb = match conn.read_exact_buf(2) {
        Ok(p) => p,
        Err(_) => return,
    };
    let port = u16::from_be_bytes([portb[0], portb[1]]);
    let _ = conn.stream().set_read_timeout(Some(idle));

    match dial(cfg, Some(&state), &host, port) {
        Ok(up) => {
            if conn
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .is_err()
            {
                return;
            }
            tunnel(conn, up);
        }
        Err(_) => {
            let _ = conn.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        }
    }
}

// ---------------------------------------------------------------------------
// Listeners
// ---------------------------------------------------------------------------

pub fn serve_http(state: Arc<AppState>, addr: String) -> io::Result<()> {
    let listener = TcpListener::bind(&addr)?;
    eprintln!("[agenthop] HTTP proxy listening on {addr}");
    for stream in listener.incoming() {
        if state.shutdown_requested.load(Ordering::Acquire) {
            break;
        }
        match stream {
            Ok(mut s) => {
                let Some(slot) = ConnSlot::try_acquire(&state) else {
                    let _ = s.write_all(
                        b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\nmax connections reached\n",
                    );
                    continue;
                };
                let st = state.clone();
                std::thread::spawn(move || handle_http_client(s, st, slot));
            }
            Err(e) => eprintln!("[agenthop] accept error: {e}"),
        }
    }
    Ok(())
}

pub fn serve_socks(state: Arc<AppState>, addr: String) -> io::Result<()> {
    let listener = TcpListener::bind(&addr)?;
    eprintln!("[agenthop] SOCKS5 proxy listening on {addr}");
    for stream in listener.incoming() {
        if state.shutdown_requested.load(Ordering::Acquire) {
            break;
        }
        match stream {
            Ok(mut s) => {
                let Some(slot) = ConnSlot::try_acquire(&state) else {
                    let _ = s.write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
                    continue;
                };
                let st = state.clone();
                std::thread::spawn(move || handle_socks_client(s, st, slot));
            }
            Err(e) => eprintln!("[agenthop] accept error: {e}"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_host_port() {
        assert_eq!(
            split_host_port("example.com:8443", 443),
            Some(("example.com".into(), 8443))
        );
        assert_eq!(
            split_host_port("example.com", 443),
            Some(("example.com".into(), 443))
        );
        assert_eq!(
            split_host_port("[::1]:1080", 443),
            Some(("::1".into(), 1080))
        );
    }

    #[test]
    fn parses_absolute_http() {
        let (h, p, path) = parse_absolute_http("http://example.com:8080/a/b?x=1").unwrap();
        assert_eq!(
            (h.as_str(), p, path.as_str()),
            ("example.com", 8080, "/a/b?x=1")
        );
    }

    #[test]
    fn finds_header_end() {
        assert_eq!(find_headers_end(b"GET / HTTP/1.1\r\n\r\nrest"), Some(18));
    }

    #[test]
    fn brackets_ipv6_literals_for_direct_dial() {
        assert_eq!(host_port("example.com", 443), "example.com:443");
        assert_eq!(
            host_port("2606:4700:4700::1111", 443),
            "[2606:4700:4700::1111]:443"
        );
        assert_eq!(host_port("[::1]", 80), "[::1]:80");
    }

    #[test]
    fn fail_closed_never_includes_direct_fallback() {
        let cfg = Config::default();
        assert_eq!(
            candidate_lanes(&cfg, "warp", RoutePolicy::VpnRequired),
            vec!["warp".to_string()]
        );
    }

    #[test]
    fn direct_allowed_permits_fallback_to_direct() {
        let cfg = Config::default();
        let list = candidate_lanes(&cfg, "warp", RoutePolicy::DirectAllowed);
        assert_eq!(list, vec!["warp".to_string(), "direct".to_string()]);
    }

    #[test]
    fn http_200_status_check_is_strict() {
        assert!(is_http_200_status_line(
            "HTTP/1.1 200 Connection Established"
        ));
        assert!(is_http_200_status_line("HTTP/1.0 200 OK"));
        assert!(!is_http_200_status_line(
            "HTTP/1.1 403 Forbidden (code 200)"
        ));
        assert!(!is_http_200_status_line("HTTP/1.1 502 Bad Gateway"));
    }

    #[test]
    fn fail_closed_dial_returns_error_when_vpn_down() {
        // Bind and immediately drop a port so we get an unused loopback port.
        let tmp = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr = tmp.local_addr().unwrap().to_string();
        drop(tmp);

        let text = format!(
            "default_lane=direct\nroute=*.opencode.ai>warp\n[lane.direct]\ntype=direct\n[lane.warp]\ntype=socks5\naddr={dead_addr}\n"
        );
        let cfg = Config::parse(&text).unwrap();
        let err = dial(&cfg, None, "models.opencode.ai", 443).unwrap_err();
        assert!(
            err.to_string().contains("fail-closed"),
            "expected fail-closed error, got: {err}"
        );
    }

    #[test]
    fn conn_slot_enforces_limit_and_releases_on_drop() {
        let mut cfg = Config::default();
        cfg.max_connections = 2;
        let st = Arc::new(AppState::new(cfg));
        let s1 = ConnSlot::try_acquire(&st);
        let s2 = ConnSlot::try_acquire(&st);
        let s3 = ConnSlot::try_acquire(&st);
        assert!(s1.is_some());
        assert!(s2.is_some());
        assert!(s3.is_none());
        drop(s1);
        assert!(ConnSlot::try_acquire(&st).is_some());
    }
}
