//! Shared runtime state between the proxy listeners, the guard thread and
//! the dashboard HTTP server.

use crate::config::Config;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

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
    events: Mutex<VecDeque<Event>>,
    hop_status: Mutex<String>,
}

impl AppState {
    pub fn new(cfg: Config) -> Self {
        let guard_on = AtomicBool::new(cfg.guard);
        AppState {
            cfg,
            guard_on,
            hop_in_progress: AtomicBool::new(false),
            events: Mutex::new(VecDeque::with_capacity(200)),
            hop_status: Mutex::new("idle".to_string()),
        }
    }

    pub fn push_event(&self, kind: &str, message: &str) {
        let ev = Event {
            time: now_hms(),
            kind: kind.to_string(),
            message: message.to_string(),
        };
        eprintln!("[agenthop:{kind}] {message}");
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
        self.hop_status.lock().map(|g| g.clone()).unwrap_or_else(|_| "unknown".into())
    }

    pub fn set_guard(&self, on: bool) {
        self.guard_on.store(on, Ordering::SeqCst);
    }

    pub fn guard_is_on(&self) -> bool {
        self.guard_on.load(Ordering::SeqCst)
    }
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

/// Current UTC time as HH:MM:SS (dashboard display only).
pub fn now_hms() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let day = secs % 86400;
    format!("{:02}:{:02}:{:02}", day / 3600, (day / 60) % 60, day % 60)
}

/// Aggregated per-host connection log (fed by the proxy dialer): lets the
/// dashboard show exactly which programs' traffic passes through us, via
/// which lane, and how often.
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
            // Evict the least-recently-seen host.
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
    let Ok(m) = conn_log().lock() else { return "[]".to_string() };
    let mut rows: Vec<(&String, &ConnInfo)> = m.iter().collect();
    rows.sort_by(|a, b| b.1.last_epoch.cmp(&a.1.last_epoch));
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
}
