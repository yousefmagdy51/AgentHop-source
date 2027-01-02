//! Guard thread: watches OpenCode's database (read-only) for chats stuck on
//! the provider free-limit error, rotates the WARP egress (hop), optionally
//! clears legacy client-side lock rows (OFF by default in v0.5.0), sends
//! "continue" to the stuck chat via OpenCode's own CLI, and verifies the chat
//! actually resumed.

use crate::db;
use crate::state::{epoch_now, AppState, VpnState};
use crate::warp;
use std::collections::{HashMap, VecDeque};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

const POLL_SECS: u64 = 2;
const LOOKBACK_SECS: u64 = 10 * 60;
const MAX_ATTEMPTS_PER_CHAT: u32 = 3;
const RETRY_BACKOFF_SECS: u64 = 30;
const MAX_HOP_FAIL_BACKOFF_SECS: u64 = 300;
const ATTEMPT_RESET_SECS: u64 = 30 * 60;
/// `opencode run` processes a full model turn, which routinely takes far
/// longer than a few seconds; killing it early would abort the resumed reply.
/// 300s is a generous ceiling that still bounds a truly hung process.
const CONTINUE_TIMEOUT_SECS: u64 = 300;

fn short_id(sid: &str) -> String {
    sid.chars().take(12).collect()
}

/// Exponential backoff capped at `MAX_HOP_FAIL_BACKOFF_SECS`.
fn failure_backoff_secs(failures: u32) -> u64 {
    let exp = failures.min(4);
    (RETRY_BACKOFF_SECS.saturating_mul(1u64 << exp)).min(MAX_HOP_FAIL_BACKOFF_SECS)
}

fn launch_continue(state: &AppState, sid: &str) -> Option<std::process::Child> {
    let Some(exe) = db::find_opencode_exe() else {
        state.push_event(
            "error",
            &format!(
                "chat {} stuck but opencode CLI not found; send 'continue' manually",
                short_id(sid)
            ),
        );
        return None;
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
        Ok(child) => Some(child),
        Err(e) => {
            state.push_event(
                "error",
                &format!("failed to launch opencode run for {}: {e}", short_id(sid)),
            );
            None
        }
    }
}

fn finish_continue(state: &AppState, sid: &str, mut child: std::process::Child) {
    let deadline = std::time::Instant::now() + Duration::from_secs(CONTINUE_TIMEOUT_SECS);
    loop {
        match child.try_wait() {
            Ok(Some(_status)) => break,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    break;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            Err(_) => break,
        }
    }
    state.push_event(
        "resume",
        &format!("sent 'continue' to chat {}", short_id(sid)),
    );
}

fn hop_returned_same_block(hop_summary: &str) -> bool {
    hop_summary.contains("[WARNING: same /64 returned")
}

fn hop_error_is_missing_warp(err: &str) -> bool {
    err.contains("warp-cli not found")
}

pub fn run_guard(state: Arc<AppState>) {
    state.push_event("guard", "guard thread started (read-only DB monitoring)");
    let mut attempts: HashMap<String, (u32, u64)> = HashMap::new();
    let mut hop_times: VecDeque<u64> = VecDeque::new();
    let mut throttled_notice_at: u64 = 0;
    let mut consecutive_hop_failures: u32 = 0;
    let mut next_hop_allowed_at: u64 = 0;

    loop {
        if state.shutdown_requested.load(Ordering::Acquire) {
            break;
        }
        std::thread::sleep(Duration::from_secs(POLL_SECS));
        if !state.guard_is_on() {
            continue;
        }
        let now = epoch_now();
        if now < next_hop_allowed_at {
            continue;
        }
        while hop_times
            .front()
            .is_some_and(|t| now.saturating_sub(*t) > 3600)
        {
            hop_times.pop_front();
        }

        let stuck = db::stuck_sessions(LOOKBACK_SECS);
        if stuck.is_empty() {
            continue;
        }

        let mut due: Vec<(String, u32)> = Vec::new();
        for sid in stuck {
            let (count, last) = attempts.get(&sid).copied().unwrap_or((0, 0));
            if count >= MAX_ATTEMPTS_PER_CHAT {
                if now.saturating_sub(last) >= ATTEMPT_RESET_SECS {
                    attempts.remove(&sid);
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
                    &format!(
                        "hop cap reached ({} per hour); waiting before retrying",
                        state.cfg.max_hops_per_hour
                    ),
                );
            }
            continue;
        }
        if state.hop_in_progress.swap(true, Ordering::SeqCst) {
            continue;
        }

        let names: Vec<String> = due.iter().map(|(s, _)| short_id(s)).collect();
        state.set_vpn_state(VpnState::VpnConnecting);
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
            Ok(msg) if hop_returned_same_block(&msg) => {
                consecutive_hop_failures = 0;
                hop_times.push_back(now);
                state.set_vpn_state(VpnState::VpnDegraded);
                state.set_hop_status(&msg);
                state.push_event("hop", &msg);
                state.push_event(
                    "error",
                    &format!(
                        "hop returned the same address — not resuming chat{} {}; hop again manually from the dashboard",
                        if due.len() > 1 { "s" } else { "" },
                        names.join(", ")
                    ),
                );
                for (sid, _) in &due {
                    attempts.insert(sid.clone(), (MAX_ATTEMPTS_PER_CHAT, now));
                }
                continue;
            }
            Ok(msg) => {
                consecutive_hop_failures = 0;
                next_hop_allowed_at = 0;
                hop_times.push_back(now);
                state.set_vpn_state(VpnState::VpnConnected);
                state.set_hop_status(&msg);
                state.push_event("hop", &msg);
                if msg.contains("egress check unavailable") {
                    state.push_event(
                        "error",
                        "egress unverified: the /64 change could not be confirmed — resuming, but watch for the limit to persist",
                    );
                }
            }
            Err(e) if e.contains("cooldown") => {
                state.push_event(
                    "guard",
                    "address was refreshed moments ago — resuming on the fresh address without another hop",
                );
            }
            Err(e) if hop_error_is_missing_warp(&e) => {
                consecutive_hop_failures = consecutive_hop_failures.saturating_add(1);
                next_hop_allowed_at = now.saturating_add(ATTEMPT_RESET_SECS);
                state.set_vpn_state(VpnState::VpnUnavailable);
                state.set_hop_status(&format!("hop unavailable: {e}"));
                state.push_event(
                    "error",
                    "Cloudflare WARP is not installed — auto-hop paused until WARP is available",
                );
                for (sid, _) in &due {
                    attempts.insert(sid.clone(), (MAX_ATTEMPTS_PER_CHAT, now));
                }
                continue;
            }
            Err(e) => {
                let wait = failure_backoff_secs(consecutive_hop_failures);
                consecutive_hop_failures = consecutive_hop_failures.saturating_add(1);
                next_hop_allowed_at = now.saturating_add(wait);
                state.set_vpn_state(VpnState::RecoveryPending);
                state.set_hop_status(&format!("hop failed (retry in {wait}s): {e}"));
                state.push_event("error", &format!("hop failed (backoff {wait}s): {e}"));
                continue;
            }
        }

        // Legacy drafts.sqlite cleanup is OFF by default in v0.5.0.
        if state.cfg.clear_drafts_locks {
            for note in db::clear_free_limit_locks() {
                state.push_event("unlock", &note);
            }
        }
        for (sid, count) in &due {
            attempts.insert(sid.clone(), (count + 1, now));
        }
        if state.cfg.auto_continue {
            let mut launched: Vec<(String, std::process::Child)> = Vec::new();
            for (sid, _) in &due {
                if let Some(child) = launch_continue(&state, sid) {
                    launched.push((sid.clone(), child));
                }
            }
            for (sid, child) in launched {
                finish_continue(&state, &sid, child);
            }
        }

        std::thread::sleep(Duration::from_secs(5));
        let mut still = db::stuck_sessions(LOOKBACK_SECS);
        if still.iter().all(|s| !due.iter().any(|(sid, _)| sid == s)) {
            std::thread::sleep(Duration::from_secs(5));
            still = db::stuck_sessions(LOOKBACK_SECS);
        }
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
                state.push_event(
                    "ok",
                    &format!("chat {} resumed successfully", short_id(sid)),
                );
                attempts.remove(sid);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_block_warning_blocks_resume() {
        let same = "WARP hop complete: 2a09:bac5:1:: -> 2a09:bac5:1:: [WARNING: same /64 returned — try hopping again]";
        let changed = "WARP hop complete: 2a09:bac5:1:: -> 2a09:bac5:2::";
        let unverified =
            "WARP hop complete: 2a09:bac5:1:: -> (connected; egress check unavailable)";
        assert!(hop_returned_same_block(same));
        assert!(!hop_returned_same_block(changed));
        assert!(!hop_returned_same_block(unverified));
    }

    #[test]
    fn detects_missing_warp_error() {
        assert!(hop_error_is_missing_warp(
            "warp-cli not found — install Cloudflare WARP"
        ));
        assert!(!hop_error_is_missing_warp("hop cooldown: wait 10s"));
    }

    #[test]
    fn exponential_backoff_caps_at_300s() {
        assert_eq!(failure_backoff_secs(0), 30);
        assert_eq!(failure_backoff_secs(1), 60);
        assert_eq!(failure_backoff_secs(2), 120);
        assert_eq!(failure_backoff_secs(3), 240);
        assert_eq!(failure_backoff_secs(4), 300);
        assert_eq!(failure_backoff_secs(10), 300);
    }
}
