//! Cloudflare WARP rotation ("hop"): rotate keys, reset endpoint,
//! disconnect/connect, then verify the egress IPv6 /64 block changed.
//! Uses the system `warp-cli`; the egress check prefers `curl.exe` (shipped
//! with Windows 10 1803+ / Windows 11) and falls back to a built-in
//! HTTP-over-SOCKS5 request, so no external tools are required.

use crate::config::Config;
use crate::state::epoch_now;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

pub fn find_warp_cli() -> Option<String> {
    let mut candidates: Vec<PathBuf> = vec![
        PathBuf::from(r"C:\Program Files\Cloudflare\Cloudflare WARP\warp-cli.exe"),
        PathBuf::from(r"C:\Program Files (x86)\Cloudflare\Cloudflare WARP\warp-cli.exe"),
    ];
    // A 32-bit process sees ProgramFiles as "Program Files (x86)"; these give
    // the native folders on every Windows architecture.
    for key in ["ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"] {
        if let Ok(root) = std::env::var(key) {
            candidates.push(
                PathBuf::from(root)
                    .join("Cloudflare")
                    .join("Cloudflare WARP")
                    .join("warp-cli.exe"),
            );
        }
    }
    for c in candidates {
        if c.is_file() {
            return Some(c.display().to_string());
        }
    }
    if let Ok(path) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path) {
            for name in ["warp-cli.exe", "warp-cli"] {
                let p = dir.join(name);
                if p.is_file() {
                    return Some(p.display().to_string());
                }
            }
        }
    }
    None
}

/// The local SOCKS5 address that the WARP lane points at (proxy mode).
pub fn warp_socks_addr(cfg: &Config) -> String {
    cfg.lane("warp")
        .map(|l| l.addr.clone())
        .filter(|a| !a.is_empty())
        .unwrap_or_else(|| "127.0.0.1:40000".to_string())
}

pub fn socks_port_open(addr: &str) -> bool {
    use std::net::ToSocketAddrs;
    let Ok(addrs) = addr.to_socket_addrs() else {
        return false;
    };
    addrs
        .into_iter()
        .any(|sa| TcpStream::connect_timeout(&sa, Duration::from_millis(800)).is_ok())
}

#[cfg(windows)]
fn service_running() -> Option<bool> {
    let out = Command::new("sc")
        .args(["query", "CloudflareWARP"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).to_uppercase();
    if !out.status.success() {
        return Some(false);
    }
    Some(text.contains("RUNNING"))
}

#[cfg(not(windows))]
fn service_running() -> Option<bool> {
    None
}

/// Start the WARP service if it is stopped (best effort; may need admin).
fn ensure_service_running() -> Result<(), String> {
    #[cfg(windows)]
    {
        if service_running() == Some(true) {
            return Ok(());
        }
        let _ = Command::new("sc")
            .args(["start", "CloudflareWARP"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        for _ in 0..10 {
            std::thread::sleep(Duration::from_millis(800));
            if service_running() == Some(true) {
                return Ok(());
            }
        }
        let _ = Command::new("net")
            .args(["start", "CloudflareWARP"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        std::thread::sleep(Duration::from_secs(2));
        if service_running() == Some(true) {
            return Ok(());
        }
        return Err(
            "Cloudflare WARP service (CloudflareWARP) is not running and could not be started (run as administrator once)"
                .to_string(),
        );
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

pub struct VpnStatus {
    pub cli_found: bool,
    pub service_running: bool,
    pub connected: bool,
    pub socks_open: bool,
    pub socks_addr: String,
    pub detail: String,
}

impl VpnStatus {
    pub fn ok(&self) -> bool {
        self.cli_found && self.service_running && self.connected && self.socks_open
    }
}

/// Live status of the VPN (Cloudflare WARP) used for hopping.
pub fn vpn_status(cfg: &Config) -> VpnStatus {
    let socks_addr = warp_socks_addr(cfg);
    let cli = find_warp_cli();
    let cli_found = cli.is_some();
    let mut connected = false;
    let mut detail = String::new();
    let mut service = true;
    if let Some(ref bin) = cli {
        let raw = run_warp(bin, &["status"]);
        detail = raw
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty())
            .take(2)
            .collect::<Vec<_>>()
            .join(" | ");
        connected = warp_connected(bin);
    }
    if let Some(s) = service_running() {
        service = s;
    }
    let socks_open = socks_port_open(&socks_addr);
    VpnStatus {
        cli_found,
        service_running: service,
        connected,
        socks_open,
        socks_addr,
        detail,
    }
}

/// Make sure the VPN (Cloudflare WARP) is installed, running, registered in
/// proxy mode and actually reachable on its SOCKS port. Self-heals common
/// failures: stopped service, missing registration, disconnected tunnel.
pub fn ensure_warp_ready(cfg: &Config) -> Result<(), String> {
    let bin = find_warp_cli()
        .ok_or_else(|| "warp-cli not found — install Cloudflare WARP (the VPN used for hopping)".to_string())?;
    let socks = warp_socks_addr(cfg);
    ensure_service_running()?;

    let status = run_warp(&bin, &["status"]).to_lowercase();
    if status.contains("registration missing") || status.contains("not registered") {
        if !ensure_registration(&bin) {
            return Err("WARP registration missing and could not be recreated".to_string());
        }
    }
    // Proxy mode is what exposes the SOCKS5 lane on 127.0.0.1:40000.
    let _ = run_warp(&bin, &["mode", "proxy"]);
    if !warp_connected(&bin) {
        let _ = run_warp(&bin, &["connect"]);
        for _ in 0..30 {
            std::thread::sleep(Duration::from_millis(700));
            if warp_connected(&bin) {
                break;
            }
        }
    }
    if warp_connected(&bin) && socks_port_open(&socks) {
        return Ok(());
    }
    // Connected but SOCKS port still closed (or connect timed out): try one
    // full disconnect/connect cycle.
    let _ = run_warp(&bin, &["mode", "proxy"]);
    if reconnect_cycle(&bin, &socks) {
        return Ok(());
    }
    Err(format!(
        "WARP VPN is not reachable on {socks} (status: {})",
        run_warp(&bin, &["status"]).trim().replace('\n', " | ")
    ))
}

fn run_warp(bin: &str, args: &[&str]) -> String {
    let out = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(std::process::Stdio::null())
        .output();
    match out {
        Ok(o) => String::from_utf8_lossy(&o.stdout).to_string(),
        Err(_) => String::new(),
    }
}

pub fn warp_connected(bin: &str) -> bool {
    let s = run_warp(bin, &["status"]);
    s.lines().any(|l| l.contains(": Connected") && !l.contains("Disconnected"))
}

/// Locate curl.exe. Returns None when the system has no curl at all (Windows
/// 10 builds before 1803), so the caller can use the built-in fallback.
pub fn find_curl() -> Option<String> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(sys) = std::env::var("SystemRoot") {
        let sys = PathBuf::from(sys);
        // Sysnative is the real System32 for a 32-bit process on 64-bit Windows.
        candidates.push(sys.join("Sysnative").join("curl.exe"));
        candidates.push(sys.join("System32").join("curl.exe"));
        candidates.push(sys.join("SysWOW64").join("curl.exe"));
    }
    for c in candidates {
        if c.is_file() {
            return Some(c.display().to_string());
        }
    }
    if let Ok(path) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path) {
            for name in ["curl.exe", "curl"] {
                let p = dir.join(name);
                if p.is_file() {
                    return Some(p.display().to_string());
                }
            }
        }
    }
    None
}

/// Extract the egress address from a Cloudflare trace body (`ip=...` line)
/// or from a plain-IP echo service. Returns the address as text.
fn parse_egress_ip(body: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    for line in text.lines() {
        if let Some(ip) = line.trim().strip_prefix("ip=") {
            let ip = ip.trim();
            if !ip.is_empty() {
                return Some(ip.to_string());
            }
        }
    }
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Ok(parsed) = line.parse::<std::net::IpAddr>() {
            return Some(parsed.to_string());
        }
    }
    None
}

fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn decode_chunked(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let Some(pos) = find_sub(rest, b"\r\n") else { break };
        let size_line = String::from_utf8_lossy(&rest[..pos]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_hex, 16) else { break };
        if size == 0 {
            break;
        }
        let data = &rest[pos + 2..];
        if data.len() < size {
            out.extend_from_slice(data);
            break;
        }
        out.extend_from_slice(&data[..size]);
        let after = &data[size..];
        rest = if after.starts_with(b"\r\n") { &after[2..] } else { after };
    }
    out
}

/// Return the body of an HTTP/1.x 200 response (de-chunked when needed).
fn http_body(buf: &[u8]) -> Option<Vec<u8>> {
    let (head, body) = match find_sub(buf, b"\r\n\r\n") {
        Some(i) => (&buf[..i], &buf[i + 4..]),
        None => match find_sub(buf, b"\n\n") {
            Some(i) => (&buf[..i], &buf[i + 2..]),
            None => return None,
        },
    };
    let head_text = String::from_utf8_lossy(head);
    let status_ok = head_text.lines().next().map(|l| l.contains(" 200")).unwrap_or(false);
    if !status_ok {
        return None;
    }
    let chunked = head_text
        .to_ascii_lowercase()
        .lines()
        .any(|l| l.starts_with("transfer-encoding:") && l.contains("chunked"));
    if chunked {
        Some(decode_chunked(body))
    } else {
        Some(body.to_vec())
    }
}

/// Minimal plain-HTTP GET through a SOCKS5 proxy (stdlib only, no TLS).
fn http_get_via_socks(socks_addr: &str, host: &str, path: &str, timeout: Duration) -> Option<Vec<u8>> {
    let addrs: Vec<_> = socks_addr.to_socket_addrs().ok()?.collect();
    let mut stream: Option<TcpStream> = None;
    for sa in addrs {
        if let Ok(s) = TcpStream::connect_timeout(&sa, timeout) {
            stream = Some(s);
            break;
        }
    }
    let mut stream = stream?;
    stream.set_read_timeout(Some(timeout)).ok()?;
    stream.set_write_timeout(Some(timeout)).ok()?;
    crate::socks::socks5_connect(&mut stream, host, 80, "", "").ok()?;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: agenthop/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        crate::VERSION
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() >= 64 * 1024 {
                    break;
                }
            }
            // Timeout / reset after partial data: parse what we have.
            Err(_) => break,
        }
    }
    http_body(&buf)
}

/// Built-in egress check (used when curl.exe is missing or failed): a plain
/// HTTP request through the WARP SOCKS lane.
fn egress_ip_http(socks_addr: &str) -> Option<String> {
    let timeout = Duration::from_secs(12);
    for (host, path) in [
        ("www.cloudflare.com", "/cdn-cgi/trace"),
        ("ipv6.icanhazip.com", "/"),
        ("api.ipify.org", "/"),
    ] {
        if let Some(body) = http_get_via_socks(socks_addr, host, path, timeout) {
            if let Some(ip) = parse_egress_ip(&body) {
                return Some(ip);
            }
        }
    }
    None
}

fn egress_ip_curl(curl: &str, socks_addr: &str) -> Option<String> {
    let out = Command::new(curl)
        .args([
            "-s",
            "--max-time",
            "12",
            "--socks5-hostname",
            socks_addr,
            "https://www.cloudflare.com/cdn-cgi/trace",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_egress_ip(&out.stdout)
}

/// Egress IPv6 via the WARP SOCKS lane (curl when available, otherwise the
/// built-in HTTP-over-SOCKS check), so we measure the address OpenCode would
/// actually exit from. Returns compressed form.
fn egress_ip(socks_addr: &str) -> Option<String> {
    if let Some(curl) = find_curl() {
        if let Some(ip) = egress_ip_curl(&curl, socks_addr) {
            return Some(ip);
        }
    }
    egress_ip_http(socks_addr)
}

/// First four hextets of an IPv6 address, normalised (the /64 prefix).
pub fn normalize_v6_64(ip: &str) -> String {
    let ip = ip.trim().to_ascii_lowercase();
    if !ip.contains(':') {
        return String::new();
    }
    let groups: Vec<String> = if ip.contains("::") {
        let (head, tail) = ip.split_once("::").unwrap_or(("", ""));
        let head_parts: Vec<&str> = if head.is_empty() { vec![] } else { head.split(':').collect() };
        let tail_parts: Vec<&str> = if tail.is_empty() { vec![] } else { tail.split(':').collect() };
        let missing = 8usize.saturating_sub(head_parts.len() + tail_parts.len());
        let mut all: Vec<String> = head_parts.iter().map(|s| s.to_string()).collect();
        for _ in 0..missing {
            all.push("0".to_string());
        }
        all.extend(tail_parts.iter().map(|s| s.to_string()));
        all
    } else {
        ip.split(':').map(|s| s.to_string()).collect()
    };
    if groups.len() < 4 {
        return String::new();
    }
    groups[..4]
        .iter()
        .map(|g| {
            u16::from_str_radix(if g.is_empty() { "0" } else { g }, 16)
                .unwrap_or(0)
        })
        .map(|v| format!("{v:x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn last_hop_file() -> PathBuf {
    crate::agenthop_home().join("last_hop.txt")
}

fn read_last_hop() -> u64 {
    std::fs::read_to_string(last_hop_file())
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

fn write_last_hop() {
    let _ = std::fs::write(last_hop_file(), epoch_now().to_string());
}

fn ensure_registration(bin: &str) -> bool {
    let text = run_warp(bin, &["status"]).to_lowercase();
    if !(text.contains("registration missing") || text.contains("not registered")) {
        return true;
    }
    for _ in 0..3 {
        let _ = run_warp(bin, &["registration", "new"]);
        std::thread::sleep(Duration::from_secs(2));
        let again = run_warp(bin, &["status"]).to_lowercase();
        if !again.contains("registration missing") && !again.contains("not registered") {
            return true;
        }
    }
    false
}

fn reconnect_cycle(bin: &str, socks_addr: &str) -> bool {
    reconnect_cycle_gap(bin, socks_addr, Duration::from_millis(900))
}

fn reconnect_cycle_gap(bin: &str, socks_addr: &str, gap: Duration) -> bool {
    let _ = run_warp(bin, &["disconnect"]);
    std::thread::sleep(gap);
    let _ = run_warp(bin, &["connect"]);
    for _ in 0..30 {
        std::thread::sleep(Duration::from_millis(1500));
        // "Connected" in WARP status is not enough: the SOCKS lane must be
        // accepting connections again before traffic can flow.
        if warp_connected(bin) && socks_port_open(socks_addr) {
            return true;
        }
    }
    false
}

fn egress_prefix(socks_addr: &str) -> String {
    egress_ip(socks_addr).map(|ip| normalize_v6_64(&ip)).unwrap_or_default()
}

/// True when a hop attempt is not usable yet: the egress check is
/// unavailable, or Cloudflare handed back the very same /64 block.
fn hop_needs_retry(old_prefix: &str, new_prefix: &str) -> bool {
    new_prefix.is_empty() || (!old_prefix.is_empty() && new_prefix == old_prefix)
}

/// Rotate the WARP egress identity. Returns a human-readable summary.
pub fn hop(cfg: &Config, force: bool) -> Result<String, String> {
    if !force {
        let last = read_last_hop();
        let now = epoch_now();
        if last > 0 && now.saturating_sub(last) < cfg.hop_cooldown_secs {
            let wait = cfg.hop_cooldown_secs - (now - last);
            return Err(format!("hop cooldown: wait {wait}s (or use --force)"));
        }
    }

    // VPN health gate: make sure the WARP service is running, registered,
    // connected in proxy mode and its SOCKS port answers before rotating.
    ensure_warp_ready(cfg)?;
    let bin = find_warp_cli().ok_or_else(|| "warp-cli not found".to_string())?;
    let socks_addr = warp_socks_addr(cfg);

    let old_prefix = egress_ip(&socks_addr).map(|ip| normalize_v6_64(&ip)).unwrap_or_default();

    // Ensure proxy mode so the socks lane (used by the proxy) is the exit path.
    let _ = run_warp(&bin, &["mode", "proxy"]);
    // Gentle rotation first: new keys + fresh endpoint negotiation.
    let _ = run_warp(&bin, &["tunnel", "rotate-keys"]);
    let _ = run_warp(&bin, &["tunnel", "endpoint", "reset"]);

    if !reconnect_cycle(&bin, &socks_addr) {
        // Registration may have been deleted (status: "Registration Missing"):
        // create a fresh one, restore proxy mode and connect again.
        if ensure_registration(&bin) {
            let _ = run_warp(&bin, &["mode", "proxy"]);
            if !reconnect_cycle(&bin, &socks_addr) {
                return Err("WARP did not reconnect after re-registration".to_string());
            }
        } else {
            return Err("WARP registration missing and could not be recreated".to_string());
        }
    }
    let mut new_prefix = egress_prefix(&socks_addr);

    if hop_needs_retry(&old_prefix, &new_prefix) {
        // Egress check failed or the same block came back: the tunnel may
        // just be warming up — give it a moment and look again before
        // spending another reconnect cycle.
        std::thread::sleep(Duration::from_secs(2));
        new_prefix = egress_prefix(&socks_addr);
    }

    if hop_needs_retry(&old_prefix, &new_prefix) {
        // Stronger second attempt: rotate the keys and reset the endpoint
        // again, then reconnect after a longer gap so a genuinely fresh
        // endpoint is negotiated instead of the previous one being reused.
        std::thread::sleep(Duration::from_secs(3));
        let _ = run_warp(&bin, &["tunnel", "rotate-keys"]);
        let _ = run_warp(&bin, &["tunnel", "endpoint", "reset"]);
        if reconnect_cycle_gap(&bin, &socks_addr, Duration::from_secs(3)) {
            new_prefix = egress_prefix(&socks_addr);
        }
    }

    if !old_prefix.is_empty() && new_prefix == old_prefix {
        // Last resort, only when Cloudflare keeps handing back the exact
        // same block: a brand-new registration is a new device identity and
        // lands in a fresh address pool. A hop that already changed the
        // block never reaches this.
        let _ = run_warp(&bin, &["registration", "new"]);
        let _ = run_warp(&bin, &["mode", "proxy"]);
        if reconnect_cycle_gap(&bin, &socks_addr, Duration::from_secs(2)) {
            new_prefix = egress_prefix(&socks_addr);
        }
    }

    write_last_hop();
    let old_disp = if old_prefix.is_empty() { "?".to_string() } else { old_prefix.clone() };
    let new_disp = if new_prefix.is_empty() {
        "(connected; egress check unavailable)".to_string()
    } else {
        new_prefix.clone()
    };
    let mut msg = format!("WARP hop complete: {old_disp} -> {new_disp}");
    if !old_prefix.is_empty() && !new_prefix.is_empty() && old_prefix == new_prefix {
        msg.push_str(" [WARNING: same /64 returned — try hopping again]");
    }
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_plain() {
        assert_eq!(normalize_v6_64("2001:0db8:85a3:0000:8a2e:0370:7334:1234"), "2001:db8:85a3:0");
    }

    #[test]
    fn normalize_compressed() {
        assert_eq!(normalize_v6_64("2606:4700:4700::1111"), "2606:4700:4700:0");
        assert_eq!(normalize_v6_64("::1"), "0:0:0:0");
    }

    #[test]
    fn normalize_rejects_ipv4() {
        assert_eq!(normalize_v6_64("127.0.0.1"), "");
    }

    #[test]
    fn hop_retry_only_when_unusable() {
        // Fresh block -> done, no extra cycles.
        assert!(!hop_needs_retry("2a09:bac5:30dc:2c5a", "2a09:bac5:1111:2222"));
        // Same block handed back -> retry.
        assert!(hop_needs_retry("2a09:bac5:30dc:2c5a", "2a09:bac5:30dc:2c5a"));
        // Egress check unavailable -> retry.
        assert!(hop_needs_retry("2a09:bac5:30dc:2c5a", ""));
        assert!(hop_needs_retry("", ""));
        // Before-prefix unknown but after known -> accept the new block.
        assert!(!hop_needs_retry("", "2a09:bac5:30dc:2c5a"));
    }

    #[test]
    fn parses_egress_trace_and_plain_ip() {
        let trace = b"fl=abc\nh=www.cloudflare.com\nip=2a09:bac5:30c4:1eb::31:180\nts=1\n";
        assert_eq!(parse_egress_ip(trace).as_deref(), Some("2a09:bac5:30c4:1eb::31:180"));
        assert_eq!(parse_egress_ip(b"2a09:bac5::1\n").as_deref(), Some("2a09:bac5::1"));
        assert_eq!(parse_egress_ip(b"104.28.203.125").as_deref(), Some("104.28.203.125"));
        assert_eq!(parse_egress_ip(b"<html>error</html>"), None);
    }

    #[test]
    fn parses_http_bodies() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nip=2001:db8::1\r\nwarp=on";
        let body = http_body(plain).unwrap();
        assert_eq!(parse_egress_ip(&body).as_deref(), Some("2001:db8::1"));

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nip=20\r\n4\r\n09:x\r\n0\r\n\r\n";
        let body = http_body(chunked).unwrap();
        assert_eq!(String::from_utf8(body).unwrap(), "ip=2009:x");

        let moved = b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://x/\r\n\r\n";
        assert!(http_body(moved).is_none());
    }

    #[test]
    fn http_over_socks_fallback_reads_egress_ip() {
        use std::net::TcpListener;
        use std::thread;

        // Origin web server: answers one plain HTTP request with a chunked body.
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let origin_thread = thread::spawn(move || {
            let (mut s, _) = origin.accept().unwrap();
            let mut req = Vec::new();
            let mut b = [0u8; 512];
            loop {
                let n = s.read(&mut b).unwrap_or(0);
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&b[..n]);
                if find_sub(&req, b"\r\n\r\n").is_some() {
                    break;
                }
            }
            let req_text = String::from_utf8_lossy(&req).to_string();
            assert!(req_text.starts_with("GET /cdn-cgi/trace HTTP/1.1\r\n"), "{req_text}");
            assert!(req_text.contains("Host: www.cloudflare.com\r\n"), "{req_text}");
            let resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nc\r\nip=2a09::42\n\r\n0\r\n\r\n";
            s.write_all(resp).unwrap();
        });

        // Minimal SOCKS5 proxy: no-auth greeting + CONNECT to the origin above.
        let socks = TcpListener::bind("127.0.0.1:0").unwrap();
        let socks_addr = socks.local_addr().unwrap().to_string();
        let socks_thread = thread::spawn(move || {
            let (mut c, _) = socks.accept().unwrap();
            let mut greet = [0u8; 3];
            c.read_exact(&mut greet).unwrap();
            assert_eq!(greet, [0x05, 0x01, 0x00]);
            c.write_all(&[0x05, 0x00]).unwrap();
            let mut head = [0u8; 4];
            c.read_exact(&mut head).unwrap();
            assert_eq!(&head[..3], &[0x05, 0x01, 0x00]);
            let host = match head[3] {
                0x03 => {
                    let mut len = [0u8; 1];
                    c.read_exact(&mut len).unwrap();
                    let mut h = vec![0u8; len[0] as usize];
                    c.read_exact(&mut h).unwrap();
                    String::from_utf8(h).unwrap()
                }
                other => panic!("expected domain address, got atyp {other}"),
            };
            let mut port = [0u8; 2];
            c.read_exact(&mut port).unwrap();
            assert_eq!(host, "www.cloudflare.com");
            assert_eq!(u16::from_be_bytes(port), 80);

            let mut up = std::net::TcpStream::connect(origin_addr).unwrap();
            c.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]).unwrap();
            let mut buf = [0u8; 1024];
            let n = c.read(&mut buf).unwrap();
            up.write_all(&buf[..n]).unwrap();
            let mut resp = Vec::new();
            up.read_to_end(&mut resp).unwrap();
            c.write_all(&resp).unwrap();
        });

        let body = http_get_via_socks(&socks_addr, "www.cloudflare.com", "/cdn-cgi/trace", Duration::from_secs(5)).unwrap();
        assert_eq!(parse_egress_ip(&body).as_deref(), Some("2a09::42"));
        origin_thread.join().unwrap();
        socks_thread.join().unwrap();
    }
}
