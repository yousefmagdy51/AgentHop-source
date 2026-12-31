//! Local proxy servers (HTTP CONNECT + plain HTTP, and inbound SOCKS5) and
//! outbound lane dialing (direct / socks5 upstream / http CONNECT upstream)
//! with routed lane -> default lane -> direct fallback chain.

use crate::config::{Config, LaneKind};
use crate::socks;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::time::Duration;

const HEADER_CAP: usize = 64 * 1024;
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);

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

fn dial_lane_once(lane_name: &str, cfg: &Config, host: &str, port: u16) -> io::Result<TcpStream> {
    let lane = cfg
        .lane(lane_name)
        .ok_or_else(|| socks::io_err(&format!("unknown lane '{lane_name}'")))?;
    match lane.kind {
        LaneKind::Direct => connect_timeout(&host_port(host, port), DIAL_TIMEOUT),
        LaneKind::Socks5 => {
            let mut s = connect_timeout(&lane.addr, DIAL_TIMEOUT)?;
            s.set_read_timeout(Some(Duration::from_secs(15)))?;
            socks::socks5_connect(&mut s, host, port, &lane.username, &lane.password)?;
            s.set_read_timeout(None)?;
            Ok(s)
        }
        LaneKind::Http => {
            let mut s = connect_timeout(&lane.addr, DIAL_TIMEOUT)?;
            s.set_read_timeout(Some(Duration::from_secs(15)))?;
            let mut req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n");
            if !lane.username.is_empty() {
                let creds = socks::base64_encode(format!("{}:{}", lane.username, lane.password).as_bytes());
                req.push_str(&format!("Proxy-Authorization: Basic {creds}\r\n"));
            }
            req.push_str("\r\n");
            s.write_all(req.as_bytes())?;
            // Read response headers (byte at a time keeps it simple & correct here).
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
            let ok = text.lines().next().is_some_and(|l| l.contains(" 200"));
            if !ok {
                return Err(socks::io_err("http upstream CONNECT refused"));
            }
            s.set_read_timeout(None)?;
            Ok(s)
        }
    }
}

/// Dial through exactly one lane (no fallback) — used by status probes so a
/// dead lane reports FAIL instead of silently passing through direct.
pub fn dial_exact(cfg: &Config, lane_name: &str, host: &str, port: u16) -> io::Result<TcpStream> {
    dial_lane_once(lane_name, cfg, host, port)
}

/// Dial with fallback: routed lane, then default lane, then direct.
pub fn dial(cfg: &Config, host: &str, port: u16) -> io::Result<TcpStream> {
    let primary = cfg.lane_for_host(host);
    let mut tried: Vec<String> = Vec::new();
    let mut last_err: Option<io::Error> = None;
    for candidate in [primary.clone(), cfg.default_lane.clone(), "direct".to_string()] {
        if tried.contains(&candidate) {
            continue;
        }
        tried.push(candidate.clone());
        if cfg.lane(&candidate).is_none() {
            continue;
        }
        // A routed lane that is mid-reconnect (e.g. WARP during a hop) can
        // refuse or drop the first dial: retry it a few times with growing
        // backoff before falling back to direct (direct has the old address,
        // which would immediately hit the free limit again).
        let max_attempts = if candidate == primary { 3 } else { 1 };
        let mut last: Option<io::Error> = None;
        for attempt in 0..max_attempts {
            match dial_lane_once(&candidate, cfg, host, port) {
                Ok(s) => {
                    if candidate != primary {
                        eprintln!("[agenthop] {host}:{port} via fallback lane '{candidate}' (tried {tried:?})");
                    }
                    crate::state::record_connection(host, port, &candidate);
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
            last_err = Some(e);
        }
    }
    Err(last_err.unwrap_or_else(|| socks::io_err("all lanes failed")))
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
        Buffered { stream, buf: Vec::new() }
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

    /// Read until end of HTTP headers; returns header bytes (leftover body /
    /// pipelined bytes stay buffered).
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
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof in headers"));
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

/// Bidirectional tunnel. `a_leftover` (already-read bytes belonging to `a`)
/// is flushed to `b` first.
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

fn handle_http_client(stream: TcpStream, cfg: Config) {
    let _ = stream.set_nodelay(true);
    let mut conn = Buffered::new(stream);
    let header_bytes = match conn.read_headers() {
        Ok(h) => h,
        Err(_) => return,
    };
    let header_text = String::from_utf8_lossy(&header_bytes);
    let mut lines = header_text.lines();
    let Some(request_line) = lines.next() else { return };
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0].to_ascii_uppercase();
    let target = parts[1];

    if method == "CONNECT" {
        let Some((host, port)) = split_host_port(target, 443) else {
            let _ = conn.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
            return;
        };
        match dial(&cfg, &host, port) {
            Ok(up) => {
                if conn.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").is_err() {
                    return;
                }
                tunnel(conn, up);
            }
            Err(e) => {
                eprintln!("[agenthop] CONNECT {host}:{port} failed: {e}");
                let _ = conn.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            }
        }
        return;
    }

    // Plain HTTP (absolute-form). Rewritten to origin-form, Connection: close.
    let Some((host, port, path)) = parse_absolute_http(target) else {
        let _ = conn.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        return;
    };
    let mut up = match dial(&cfg, &host, port) {
        Ok(s) => s,
        Err(_) => {
            let _ = conn.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return;
        }
    };
    let mut out = format!("{method} {path} HTTP/1.1\r\n");
    let mut saw_connection = false;
    for line in lines {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("proxy-connection:") || lower.starts_with("proxy-authorization:") {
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
    // Forward leftover + rest of client body in a side thread, response here.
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
        let port = rest.strip_prefix(':').and_then(|p| p.parse().ok()).unwrap_or(default_port);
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
    let prefix_len = if lower.starts_with("http://") { 7 } else { return None };
    let rest = &target[prefix_len..];
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    // Strip possible userinfo.
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = split_host_port(authority, 80)?;
    Some((host, port, path.to_string()))
}

// ---------------------------------------------------------------------------
// Inbound SOCKS5 server
// ---------------------------------------------------------------------------

fn handle_socks_client(stream: TcpStream, cfg: Config) {
    let _ = stream.set_nodelay(true);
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

    match dial(&cfg, &host, port) {
        Ok(up) => {
            if conn.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).is_err() {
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

pub fn serve_http(cfg: Config, addr: String) -> io::Result<()> {
    let listener = TcpListener::bind(&addr)?;
    eprintln!("[agenthop] HTTP proxy listening on {addr}");
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let cfg = cfg.clone();
                std::thread::spawn(move || handle_http_client(s, cfg));
            }
            Err(e) => eprintln!("[agenthop] accept error: {e}"),
        }
    }
    Ok(())
}

pub fn serve_socks(cfg: Config, addr: String) -> io::Result<()> {
    let listener = TcpListener::bind(&addr)?;
    eprintln!("[agenthop] SOCKS5 proxy listening on {addr}");
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let cfg = cfg.clone();
                std::thread::spawn(move || handle_socks_client(s, cfg));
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
        assert_eq!(split_host_port("example.com:8443", 443), Some(("example.com".into(), 8443)));
        assert_eq!(split_host_port("example.com", 443), Some(("example.com".into(), 443)));
        assert_eq!(split_host_port("[::1]:1080", 443), Some(("::1".into(), 1080)));
    }

    #[test]
    fn parses_absolute_http() {
        let (h, p, path) = parse_absolute_http("http://example.com:8080/a/b?x=1").unwrap();
        assert_eq!((h.as_str(), p, path.as_str()), ("example.com", 8080, "/a/b?x=1"));
    }

    #[test]
    fn finds_header_end() {
        assert_eq!(find_headers_end(b"GET / HTTP/1.1\r\n\r\nrest"), Some(18));
    }

    #[test]
    fn brackets_ipv6_literals_for_direct_dial() {
        assert_eq!(host_port("example.com", 443), "example.com:443");
        assert_eq!(host_port("2606:4700:4700::1111", 443), "[2606:4700:4700::1111]:443");
        assert_eq!(host_port("[::1]", 80), "[::1]:80");
    }
}
