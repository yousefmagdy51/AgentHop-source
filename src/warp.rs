//! Cloudflare WARP rotation ("hop"): rotate keys, reset endpoint,
//! disconnect/connect, then verify the egress IPv6 /64 block changed.
//! Uses the system `warp-cli` and `curl.exe` (both shipped with Windows /
//! WARP) — no downloads.

use crate::config::Config;
use crate::state::epoch_now;
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

pub fn find_warp_cli() -> Option<String> {
    let candidates = [
        r"C:\Program Files\Cloudflare\Cloudflare WARP\warp-cli.exe",
        r"C:\Program Files (x86)\Cloudflare\Cloudflare WARP\warp-cli.exe",
    ];
    for c in candidates {
        if PathBuf::from(c).exists() {
            return Some(c.to_string());
        }
    }
    if let Ok(path) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path) {
            for name in ["warp-cli.exe", "warp-cli"] {
                let p = dir.join(name);
                if p.exists() {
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
            .join(" · ");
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
        run_warp(&bin, &["status"]).trim().replace('\n', " · ")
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

fn find_curl() -> Option<String> {
    let sys = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    let p = format!(r"{sys}\System32\curl.exe");
    if PathBuf::from(&p).exists() {
        return Some(p);
    }
    Some("curl.exe".to_string())
}

/// Egress IPv6 via the WARP SOCKS lane (curl through the proxy, so we measure
/// the address OpenCode would actually exit from). Returns compressed form.
fn egress_ip(socks_addr: &str) -> Option<String> {
    let curl = find_curl()?;
    let out = Command::new(&curl)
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
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some(ip) = line.strip_prefix("ip=") {
            return Some(ip.trim().to_string());
        }
    }
    None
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
    let _ = run_warp(bin, &["disconnect"]);
    std::thread::sleep(Duration::from_millis(900));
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
    let mut new_prefix = egress_ip(&socks_addr)
        .map(|ip| normalize_v6_64(&ip))
        .unwrap_or_default();

    if new_prefix.is_empty() {
        // Connected but the egress check failed (slow tunnel after reconnect):
        // give it one more reconnect + retry before declaring success.
        if reconnect_cycle(&bin, &socks_addr) {
            new_prefix = egress_ip(&socks_addr)
                .map(|ip| normalize_v6_64(&ip))
                .unwrap_or_default();
        }
    }

    if !old_prefix.is_empty() && new_prefix == old_prefix {
        // Cloudflare handed back the same block — one more cycle.
        if reconnect_cycle(&bin, &socks_addr) {
            new_prefix = egress_ip(&socks_addr)
                .map(|ip| normalize_v6_64(&ip))
                .unwrap_or_default();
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
}
