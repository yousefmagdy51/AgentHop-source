//! OpenCode database access.
//!
//! Reads (stuck-session detection) and the small drafts lock cleanup are done
//! through the system `sqlite3` CLI when present, falling back to Python's
//! stdlib `sqlite3` module. Both ship with typical dev machines; neither
//! requires a download. Chat history tables are never written to — the only
//! write is deleting the free-limit lock rows from drafts.sqlite `state`,
//! exactly like the original openhop.

use crate::state::epoch_now;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const PY_QUERY: &str = r#"import sqlite3,sys
con=sqlite3.connect('file:'+sys.argv[1].replace('\\','/')+'?mode=ro',uri=True,timeout=5)
for row in con.execute(sys.argv[2]):
    print('|'.join('' if v is None else str(v) for v in row))
"#;
const PY_EXEC: &str = r#"import sqlite3,sys
con=sqlite3.connect(sys.argv[1],timeout=5)
con.executescript(sys.argv[2])
con.commit()
print('ok')
"#;

pub fn opencode_data_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(h) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        dirs.push(PathBuf::from(&h).join(".local").join("share").join("opencode"));
        dirs.push(PathBuf::from(&h).join(".config").join("opencode"));
    }
    if let Ok(a) = std::env::var("APPDATA") {
        dirs.push(PathBuf::from(a).join("opencode"));
    }
    dirs
}

/// Most recently written `opencode*.db` in the OpenCode data dir.
pub fn opencode_db_path() -> Option<PathBuf> {
    let mut best: Option<(u64, PathBuf)> = None;
    for dir in opencode_data_dirs() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with("opencode") || !name.ends_with(".db") {
                continue;
            }
            let path = entry.path();
            let mut t = path
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let wal = PathBuf::from(format!("{}-wal", path.display()));
            if let Ok(m) = wal.metadata() {
                if let Ok(mt) = m.modified() {
                    if let Ok(d) = mt.duration_since(std::time::UNIX_EPOCH) {
                        t = t.max(d.as_secs());
                    }
                }
            }
            if best.as_ref().map_or(true, |(bt, _)| t > *bt) {
                best = Some((t, path));
            }
        }
    }
    best.map(|(_, p)| p)
}

fn run_cli(db: &PathBuf, sql: &str, readonly: bool) -> Result<String, String> {
    let target = if readonly {
        format!("file:{}?mode=ro", db.display().to_string().replace('\\', "/"))
    } else {
        db.display().to_string()
    };
    let out = Command::new("sqlite3")
        .arg(&target)
        .arg(sql)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

fn run_python(db: &PathBuf, sql: &str, readonly: bool) -> Result<String, String> {
    let script = if readonly { PY_QUERY } else { PY_EXEC };
    let out = Command::new("python")
        .args(["-c", script, &db.display().to_string(), sql])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

fn query(db: &PathBuf, sql: &str) -> Result<String, String> {
    match run_cli(db, sql, true) {
        Ok(s) => Ok(s),
        Err(cli_err) => run_python(db, sql, true)
            .map_err(|py_err| format!("sqlite3: {cli_err}; python: {py_err}")),
    }
}

fn exec_sql(db: &PathBuf, sql: &str) -> Result<String, String> {
    match run_cli(db, sql, false) {
        Ok(s) => Ok(s),
        Err(cli_err) => run_python(db, sql, false)
            .map_err(|py_err| format!("sqlite3: {cli_err}; python: {py_err}")),
    }
}

/// Sessions whose very latest message is an idle row carrying the
/// provider.free-limit error, within the look-back window. Adapted from
/// openhop's stuck-session detection.
pub fn stuck_sessions(lookback_secs: u64) -> Vec<String> {
    let Some(db) = opencode_db_path() else { return Vec::new() };
    let now_ms = epoch_now() * 1000;
    let since = now_ms.saturating_sub(lookback_secs * 1000);
    let sql = format!(
        "SELECT m.session_id FROM session_message m JOIN (SELECT session_id, MAX(seq) AS s FROM session_message WHERE session_id IN (SELECT DISTINCT session_id FROM session_message WHERE type='idle' AND time_created >= {since}) GROUP BY session_id) last ON m.session_id = last.session_id AND m.seq = last.s WHERE m.type='idle' AND m.time_created >= {since} AND m.time_created <= {now_ms} AND m.data LIKE '%provider.free-limit%' AND m.session_id NOT IN (SELECT id FROM session_v2 WHERE time_archived IS NOT NULL);"
    );
    match query(&db, &sql) {
        Ok(out) => out
            .lines()
            .map(|l| l.split('|').next().unwrap_or("").trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Err(e) => {
            // Log each distinct error once (the guard polls every couple of
            // seconds; a persistent failure must not flood the log).
            use std::sync::{Mutex, OnceLock};
            static LAST_ERROR: OnceLock<Mutex<String>> = OnceLock::new();
            let slot = LAST_ERROR.get_or_init(|| Mutex::new(String::new()));
            if let Ok(mut g) = slot.lock() {
                if *g != e {
                    eprintln!("[agenthop:guard] stuck-session query failed: {e}");
                    *g = e;
                }
            }
            Vec::new()
        }
    }
}

const CLEAR_SQL: &str = "DELETE FROM state WHERE key IN ('free-limit','go-upsell') \
OR key LIKE '%free%limit%' OR key LIKE '%quota%exceeded%' OR key LIKE '%upsell%'; \
SELECT changes();";

fn drafts_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(a) = std::env::var("APPDATA") {
        out.push(PathBuf::from(&a).join("ai.opencode.desktop").join("drafts.sqlite"));
    }
    if let Ok(h) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        out.push(
            PathBuf::from(&h)
                .join(".config")
                .join("ai.opencode.desktop")
                .join("drafts.sqlite"),
        );
        out.push(
            PathBuf::from(&h)
                .join(".local")
                .join("share")
                .join("opencode")
                .join("drafts.sqlite"),
        );
    }
    if let Ok(l) = std::env::var("LOCALAPPDATA") {
        let base = PathBuf::from(&l).join("co.anomaly.opencode");
        out.push(base.join("drafts.sqlite"));
        if let Ok(rd) = std::fs::read_dir(&base) {
            for e in rd.flatten() {
                out.push(e.path().join("drafts.sqlite"));
            }
        }
    }
    out
}

/// Delete client-side free-limit lock rows from drafts.sqlite (never chats).
pub fn clear_free_limit_locks() -> Vec<String> {
    let mut results = Vec::new();
    for db in drafts_candidates() {
        if !db.exists() {
            continue;
        }
        match exec_sql(&db, CLEAR_SQL) {
            Ok(out) => results.push(format!(
                "cleared lock rows in {} ({})",
                db.display(),
                out.trim().lines().last().unwrap_or("?")
            )),
            Err(e) => results.push(format!("failed {}: {e}", db.display())),
        }
    }
    if results.is_empty() {
        results.push("no drafts.sqlite lock file found (skipped; newer builds may keep the lock in the main DB)".to_string());
    }
    results
}

pub fn find_opencode_exe() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(l) = std::env::var("LOCALAPPDATA") {
        // Desktop install (current builds put the CLI next to the desktop exe).
        candidates.push(
            PathBuf::from(&l)
                .join("Programs")
                .join("ai.opencode.desktop")
                .join("opencode-cli.exe"),
        );
        candidates.push(
            PathBuf::from(&l)
                .join("Programs")
                .join("ai.opencode.desktop")
                .join("resources")
                .join("opencode-cli.exe"),
        );
        candidates.push(PathBuf::from(&l).join("opencode").join("opencode.exe"));
    }
    if let Ok(pf) = std::env::var("ProgramFiles") {
        candidates.push(
            PathBuf::from(&pf)
                .join("ai.opencode.desktop")
                .join("opencode-cli.exe"),
        );
        candidates.push(
            PathBuf::from(&pf)
                .join("ai.opencode.desktop")
                .join("resources")
                .join("opencode-cli.exe"),
        );
    }
    if let Ok(h) = std::env::var("USERPROFILE") {
        candidates.push(PathBuf::from(&h).join(".opencode").join("bin").join("opencode.exe"));
        candidates.push(PathBuf::from(&h).join(".bun").join("bin").join("opencode.exe"));
    }
    if let Ok(a) = std::env::var("APPDATA") {
        candidates.push(PathBuf::from(&a).join("npm").join("opencode.cmd"));
        // Rune/stable channel builds keep versioned CLI copies here.
        let cli_root = PathBuf::from(&a).join("rune-opencode.stable").join("cli");
        if let Ok(rd) = std::fs::read_dir(&cli_root) {
            let mut versioned: Vec<PathBuf> = rd
                .flatten()
                .map(|e| e.path().join("opencode-cli.exe"))
                .filter(|p| p.exists())
                .collect();
            versioned.sort_by_key(|p| {
                p.metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            });
            if let Some(newest) = versioned.pop() {
                candidates.push(newest);
            }
        }
    }
    candidates.into_iter().find(|p| p.exists())
}
