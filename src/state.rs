//! Shared runtime state between the proxy listeners, the guard thread and
//! the dashboard HTTP server.

use crate::config::Config;
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Explicit VPN / routing state machine for AgentHop v0.5.0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VpnState {
    DirectAllowed,
    VpnRequired,
    VpnConnecting,
    VpnConnected,
    VpnDegraded,
    VpnUnavailable,
    RecoveryPending,
}

impl VpnState {
    pub fn as_str(self) -> &'static str {
        match self {
            VpnState::DirectAllowed => "DIRECT_ALLOWED",
            VpnState::VpnRequired => "VPN_REQUIRED",
            VpnState::VpnConnecting => "VPN_CONNECTING",
            VpnState::VpnConnected => "VPN_CONNECTED",
            VpnState::VpnDegraded => "VPN_DEGRADED",
            VpnState::VpnUnavailable => "VPN_UNAVAILABLE",
            VpnState::RecoveryPending => "RECOVERY_PENDING",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Event {
    pub time: String,
    pub kind: String,
    pub message: String,
}

pub struct AppState {
    pub cfg: Config,
    pub guard_on: AtomicBool,
    pub hop_in_progress: AtomicBool,
    pub active_connections: AtomicUsize,
    pub shutdown_requested: AtomicBool,
    pub auth_token: String,
    vpn_state: Mutex<VpnState>,
    events: Mutex<VecDeque<Event>>,
    hop_status: Mutex<String>,
}

impl AppState {
    pub fn new(cfg: Config) -> Self {
        let guard_on = AtomicBool::new(cfg.guard);
        let initial_vpn = if cfg.uses_lane("warp") {
            VpnState::VpnRequired
        } else {
            VpnState::DirectAllowed
        };
        AppState {
            cfg,
            guard_on,
            hop_in_progress: AtomicBool::new(false),
            active_connections: AtomicUsize::new(0),
            shutdown_requested: AtomicBool::new(false),
            auth_token: generate_auth_token(),
            vpn_state: Mutex::new(initial_vpn),
            events: Mutex::new(VecDeque::with_capacity(200)),
            hop_status: Mutex::new("idle".to_string()),
        }
    }

    pub fn set_vpn_state(&self, next: VpnState) {
        let prev = {
            let Ok(mut g) = self.vpn_state.lock() else {
                return;
            };
            let old = *g;
            if old == next {
                return;
            }
            *g = next;
            old
        };
        self.push_event(
            "vpn",
            &format!("VPN state: {} -> {}", prev.as_str(), next.as_str()),
        );
    }

    pub fn vpn_state(&self) -> VpnState {
        self.vpn_state
            .lock()
            .map(|g| *g)
            .unwrap_or(VpnState::VpnUnavailable)
    }

    pub fn push_event(&self, kind: &str, message: &str) {
        let ev = Event {
            time: now_hms(),
            kind: kind.to_string(),
            message: message.to_string(),
        };
        eprintln!("[agenthop:{kind}] {message}");
        // Best-effort periodic log rotation so a long-running daemon does not
        // grow the log without bound. On Windows the rename silently fails
        // while the log handle is open (startup rotation still applies then);
        // on Unix it takes effect immediately. Checked at most once a minute.
        {
            use std::sync::atomic::AtomicU64;
            static LAST_ROTATE_CHECK: AtomicU64 = AtomicU64::new(0);
            let now = epoch_now();
            if now.saturating_sub(LAST_ROTATE_CHECK.load(Ordering::Relaxed)) >= 60
                && LAST_ROTATE_CHECK
                    .compare_exchange(
                        LAST_ROTATE_CHECK.load(Ordering::Relaxed),
                        now,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    )
                    .is_ok()
            {
                rotate_log_if_needed(&crate::log_file(), self.cfg.log_max_bytes);
            }
        }
        if let Ok(mut q) = self.events.lock() {
            q.push_front(ev);
            while q.len() > 200 {
                q.pop_back();
            }
        }
    }

    pub fn events_json(&self) -> String {
        let q = match self.events.lock() {
            Ok(g) => g,
            Err(_) => return "[]".to_string(),
        };
        let items: Vec<String> = q
            .iter()
            .map(|e| {
                format!(
                    "{{\"time\":\"{}\",\"kind\":\"{}\",\"message\":\"{}\"}}",
                    json_escape(&e.time),
                    json_escape(&e.kind),
                    json_escape(&e.message)
                )
            })
            .collect();
        format!("[{}]", items.join(","))
    }

    pub fn set_hop_status(&self, s: &str) {
        if let Ok(mut g) = self.hop_status.lock() {
            *g = s.to_string();
        }
    }

    pub fn hop_status(&self) -> String {
        self.hop_status
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "unknown".into())
    }

    pub fn set_guard(&self, on: bool) {
        self.guard_on.store(on, Ordering::SeqCst);
    }

    pub fn guard_is_on(&self) -> bool {
        self.guard_on.load(Ordering::SeqCst)
    }
}

/// Constant-time string comparison for CSRF/auth tokens.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(windows)]
fn os_random_bytes(out: &mut [u8]) -> bool {
    use std::ffi::{c_char, c_void, CString};
    // LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
    extern "system" {
        fn LoadLibraryExW(name: *const u16, hfile: *mut c_void, flags: u32) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, proc_name: *const c_char) -> *mut c_void;
    }
    let root = match std::env::var("SystemRoot") {
        Ok(r) => r,
        Err(_) => return false,
    };
    let dll = format!(r"{root}\System32\advapi32.dll");
    let wide: Vec<u16> = dll.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let module = LoadLibraryExW(
            wide.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if module.is_null() {
            return false;
        }
        let cname = match CString::new("SystemFunction036") {
            Ok(c) => c,
            Err(_) => return false,
        };
        let proc_ptr = GetProcAddress(module, cname.as_ptr());
        if proc_ptr.is_null() {
            return false;
        }
        let rtl_gen_random: unsafe extern "system" fn(*mut u8, u32) -> u8 =
            std::mem::transmute_copy(&proc_ptr);
        rtl_gen_random(out.as_mut_ptr(), out.len() as u32) != 0
    }
}

#[cfg(not(windows))]
fn os_random_bytes(out: &mut [u8]) -> bool {
    use std::io::Read;
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        return f.read_exact(out).is_ok();
    }
    false
}

/// Generate a 32-hex-character (128-bit) per-launch dashboard auth token.
pub fn generate_auth_token() -> String {
    let mut buf = [0u8; 16];
    if !os_random_bytes(&mut buf) {
        // Fallback entropy mixer (non-cryptographic, only if OS CSPRNG unavailable).
        use std::collections::hash_map::RandomState;
        use std::hash::{BuildHasher, Hasher};
        let mut h = RandomState::new().build_hasher();
        h.write_u32(std::process::id());
        h.write_u128(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
        );
        let a = h.finish().to_le_bytes();
        let b = RandomState::new().hash_one(a).to_le_bytes();
        buf[..8].copy_from_slice(&a);
        buf[8..].copy_from_slice(&b);
    }
    let mut hex = String::with_capacity(32);
    for b in buf {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

/// Simple log rotation: if `path` exceeds `max_bytes`, move it to `<path>.1`.
pub fn rotate_log_if_needed(path: &Path, max_bytes: u64) {
    if max_bytes == 0 {
        return;
    }
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    if meta.len() < max_bytes {
        return;
    }
    let backup = Path::new(&format!("{}.1", path.display())).to_path_buf();
    let _ = std::fs::remove_file(&backup);
    let _ = std::fs::rename(path, &backup);
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Local time as HH:MM:SS (dashboard/events display only). On Windows this
/// uses `GetLocalTime` so the displayed clock matches the user's timezone
/// instead of UTC; elsewhere it falls back to UTC.
pub fn now_hms() -> String {
    #[cfg(windows)]
    {
        #[repr(C)]
        struct SystemTime {
            year: u16,
            month: u16,
            day_of_week: u16,
            day: u16,
            hour: u16,
            minute: u16,
            second: u16,
            milliseconds: u16,
        }
        extern "system" {
            fn GetLocalTime(st: *mut SystemTime);
        }
        let mut st = SystemTime {
            year: 0,
            month: 0,
            day_of_week: 0,
            day: 0,
            hour: 0,
            minute: 0,
            second: 0,
            milliseconds: 0,
        };
        unsafe { GetLocalTime(&mut st) };
        return format!("{:02}:{:02}:{:02}", st.hour, st.minute, st.second);
    }
    #[allow(unreachable_code)]
    {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let day = secs % 86400;
        format!("{:02}:{:02}:{:02}", day / 3600, (day / 60) % 60, day % 60)
    }
}

/// Aggregated per-host connection log (fed by the proxy dialer).
struct ConnInfo {
    lane: String,
    count: u64,
    last_hms: String,
    last_epoch: u64,
}

fn conn_log() -> &'static Mutex<HashMap<String, ConnInfo>> {
    static LOG: OnceLock<Mutex<HashMap<String, ConnInfo>>> = OnceLock::new();
    LOG.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn record_connection(host: &str, port: u16, lane: &str) {
    let key = format!("{host}:{port}");
    if let Ok(mut m) = conn_log().lock() {
        let now = epoch_now();
        let e = m.entry(key).or_insert_with(|| ConnInfo {
            lane: lane.to_string(),
            count: 0,
            last_hms: String::new(),
            last_epoch: 0,
        });
        e.lane = lane.to_string();
        e.count += 1;
        e.last_hms = now_hms();
        e.last_epoch = now;
        if m.len() > 300 {
            let oldest = m
                .iter()
                .min_by_key(|(_, v)| v.last_epoch)
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest {
                m.remove(&k);
            }
        }
    }
}

pub fn connections_json() -> String {
    let Ok(m) = conn_log().lock() else {
        return "[]".to_string();
    };
    let mut rows: Vec<(&String, &ConnInfo)> = m.iter().collect();
    rows.sort_by_key(|a| std::cmp::Reverse(a.1.last_epoch));
    let items: Vec<String> = rows
        .iter()
        .map(|(k, v)| {
            format!(
                "{{\"host\":\"{}\",\"lane\":\"{}\",\"count\":{},\"last\":\"{}\"}}",
                json_escape(k),
                json_escape(&v.lane),
                v.count,
                json_escape(&v.last_hms)
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

pub fn epoch_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_json() {
        assert_eq!(json_escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }

    #[test]
    fn constant_time_eq_works() {
        assert!(constant_time_eq("abc123", "abc123"));
        assert!(!constant_time_eq("abc123", "abc124"));
        assert!(!constant_time_eq("abc", "abcd"));
    }

    #[test]
    fn generates_unique_32_hex_tokens() {
        let a = generate_auth_token();
        let b = generate_auth_token();
        assert_eq!(a.len(), 32);
        assert_eq!(b.len(), 32);
        assert_ne!(a, b);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn rotates_oversized_log() {
        let p = std::env::temp_dir().join(format!("agenthop-rot-{}.log", std::process::id()));
        let b = std::path::PathBuf::from(format!("{}.1", p.display()));
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(&b);
        std::fs::write(&p, vec![b'x'; 200]).unwrap();
        rotate_log_if_needed(&p, 100);
        assert!(!p.exists());
        assert!(b.exists());
        let _ = std::fs::remove_file(&b);
    }

    #[test]
    fn vpn_state_transitions() {
        let st = AppState::new(Config::default());
        assert_eq!(st.vpn_state(), VpnState::DirectAllowed);
        st.set_vpn_state(VpnState::VpnRequired);
        assert_eq!(st.vpn_state(), VpnState::VpnRequired);
        st.set_vpn_state(VpnState::VpnConnecting);
        st.set_vpn_state(VpnState::VpnConnected);
        assert_eq!(st.vpn_state().as_str(), "VPN_CONNECTED");
    }
}
