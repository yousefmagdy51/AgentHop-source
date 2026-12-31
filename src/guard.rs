//! Guard thread: watches OpenCode's database for chats stuck on the
//! provider free-limit error, rotates the WARP egress (hop), clears the
//! client-side lock rows, sends "continue" to the stuck chat via OpenCode's
//! own CLI, and verifies the chat actually resumed. All actions are logged
//! to the dashboard activity feed and the daemon log.

use crate::db;
use crate::state::{epoch_now, AppState};
use crate::warp;
use std::collections::{HashMap, VecDeque};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

const POLL_SECS: u64 = 2;
const LOOKBACK_SECS: u64 = 30 * 60;
const MAX_ATTEMPTS_PER_CHAT: u32 = 3;
const RETRY_BACKOFF_SECS: u64 = 45;
/// After this long a chat that gave up earlier gets a fresh set of attempts.
const ATTEMPT_RESET_SECS: u64 = 10 * 60;

fn short_id(sid: &str) -> String {
    sid.chars().take(12).collect()
}

fn send_continue(state: &AppState, sid: &str) {
    let Some(exe) = db::find_opencode_exe() else {
        state.push_event("error", &format!("chat {} stuck but opencode CLI not found; send 'continue' manually", short_id(sid)));
        return;
    };
    let http = format!("http://{}", state.cfg.listen);
    let mut cmd = Command::new(&exe);
    cmd.args(["run", "--session", sid, "continue"])
        .env("HTTPS_PROXY", &http)
        .env("HTTP_PROXY", &http)
        .env("ALL_PROXY", format!("socks5://{}", state.cfg.socks_listen))
        .env("NO_PROXY", "localhost,127.0.0.1,::1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    match cmd.spawn() {
        Ok(mut child) => {
            // `opencode run` can linger after delivering the message; cap it.
            let deadline = std::time::Instant::now() + Duration::from_secs(45);
            loop {
                match child.try_wait() {
                    Ok(Some(_status)) => break,
                    Ok(None) => {
                        if std::time::Instant::now() >= deadline {
                            let _ = child.kill();
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(500));
                    }
                    Err(_) => break,
                }
            }
            state.push_event("resume", &format!("sent 'continue' to chat {}", short_id(sid)));
        }
        Err(e) => {
            state.push_event("error", &format!("failed to launch opencode run for {}: {e}", short_id(sid)));
        }
    }
}

pub fn run_guard(state: Arc<AppState>) {
    state.push_event("guard", "guard thread started");
    let mut attempts: HashMap<String, (u32, u64)> = HashMap::new(); // sid -> (count,last_epoch)
    let mut hop_times: VecDeque<u64> = VecDeque::new();
    let mut throttled_notice_at: u64 = 0;

    loop {
        std::thread::sleep(Duration::from_secs(POLL_SECS));
        if !state.guard_is_on() {
            continue;
        }
        let now = epoch_now();
        while hop_times.front().map_or(false, |t| now.saturating_sub(*t) > 3600) {
            hop_times.pop_front();
        }

        let stuck = db::stuck_sessions(LOOKBACK_SECS);
        if stuck.is_empty() {
            continue;
        }

        // Collect every chat that is due for a resume. All of them can share
        // one fresh egress address, so we hop once per cycle (never one hop
        // per chat — that used to collide with our own hop cooldown).
        let mut due: Vec<(String, u32)> = Vec::new();
        for sid in stuck {
            let (count, last) = attempts.get(&sid).copied().unwrap_or((0, 0));
            if count >= MAX_ATTEMPTS_PER_CHAT {
                if now.saturating_sub(last) >= ATTEMPT_RESET_SECS {
                    attempts.remove(&sid); // give it a fresh set of attempts
                } else {
                    continue;
                }
            }
            if last > 0 && now.saturating_sub(last) < RETRY_BACKOFF_SECS {
                continue;
            }
            let count = attempts.get(&sid).map(|e| e.0).unwrap_or(0);
            due.push((sid, count));
        }
        if due.is_empty() {
            continue;
        }
        if hop_times.len() as u32 >= state.cfg.max_hops_per_hour {
            if now.saturating_sub(throttled_notice_at) > 300 {
                throttled_notice_at = now;
                state.push_event(
                    "guard",
                    &format!("hop cap reached ({} per hour); waiting before retrying", state.cfg.max_hops_per_hour),
                );
            }
            continue;
        }
        if state.hop_in_progress.swap(true, Ordering::SeqCst) {
            continue; // a hop (manual or guard) is already running
        }

        let names: Vec<String> = due.iter().map(|(s, _)| short_id(s)).collect();
        state.push_event(
            "limit",
            &format!(
                "chat{} {} hit the free limit — hopping to a fresh address",
                if due.len() > 1 { "s" } else { "" },
                names.join(", ")
            ),
        );

        let hop_result = warp::hop(&state.cfg, false);
        state.hop_in_progress.store(false, Ordering::SeqCst);
        match hop_result {
            Ok(msg) => {
                hop_times.push_back(now);
                state.set_hop_status(&msg);
                state.push_event("hop", &msg);
            }
            Err(e) if e.contains("cooldown") => {
                // A very recent hop (manual or guard) already gave us a fresh
                // address — resume on it instead of failing with an error.
                state.push_event(
                    "guard",
                    "address was refreshed moments ago — resuming on the fresh address without another hop",
                );
            }
            Err(e) => {
                state.set_hop_status(&format!("hop failed: {e}"));
                state.push_event("error", &format!("hop failed: {e}"));
                // Don't burn an attempt; back off instead of spamming logs.
                for (sid, _) in &due {
                    attempts.insert(sid.clone(), (0, now));
                }
                std::thread::sleep(Duration::from_secs(5));
                continue;
            }
        }

        for note in db::clear_free_limit_locks() {
            state.push_event("unlock", &note);
        }
        for (sid, count) in &due {
            attempts.insert(sid.clone(), (count + 1, now));
        }
        if state.cfg.auto_continue {
            for (sid, _) in &due {
                send_continue(&state, sid);
            }
        }

        std::thread::sleep(Duration::from_secs(5));
        let still = db::stuck_sessions(LOOKBACK_SECS);
        for (sid, count) in &due {
            if still.iter().any(|s| s == sid) {
                state.push_event(
                    "guard",
                    &format!(
                        "chat {} still reports the limit after resume (attempt {}); will retry with backoff",
                        short_id(sid),
                        count + 1
                    ),
                );
            } else {
                state.push_event("ok", &format!("chat {} resumed successfully", short_id(sid)));
                attempts.remove(sid);
            }
        }
    }
}
