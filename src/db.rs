//! OpenCode database access.
//!
//! Reads (stuck-session detection) and the small drafts lock cleanup run
//! through SQLite. On Windows the preferred backend is the built-in
//! `winsqlite3.dll` (present on every Windows 10/11 install), loaded at
//! runtime so the guard works on a clean machine with no `sqlite3.exe` and
//! no Python installed. If the DLL is unavailable or fails, the system
//! `sqlite3` CLI and then Python's stdlib `sqlite3` module are used as
//! fallbacks.
//!
//! Chat history tables are never written to — the only write is deleting the
//! free-limit lock rows from drafts.sqlite `state`, exactly like the original
//! openhop.

use crate::state::epoch_now;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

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

// ---------------------------------------------------------------------------
// Windows built-in SQLite (winsqlite3.dll), loaded dynamically so the exe has
// no import dependency on it: missing DLL -> graceful fallback.
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod winsqlite {
    use std::ffi::{c_char, c_int, c_void, CStr, CString};
    use std::path::Path;
    use std::ptr;
    use std::sync::OnceLock;

    type Sqlite3 = c_void;
    type Stmt = c_void;

    const SQLITE_OK: c_int = 0;
    const SQLITE_ROW: c_int = 100;
    const SQLITE_DONE: c_int = 101;
    const SQLITE_OPEN_READONLY: c_int = 0x0000_0001;
    const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;
    const SQLITE_OPEN_CREATE: c_int = 0x0000_0004;

    // winsqlite3.dll ships with Windows 10 (1607+) and Windows 11 in both
    // System32 (64-bit) and SysWOW64 / System32 (32-bit). It is loaded at
    // runtime rather than linked, so a machine without the DLL only loses
    // this backend (the exe still starts and falls back to sqlite3/Python).
    // The 32-bit DLL exports stdcall functions, hence `extern "system"`
    // (which is plain C on x64).
    // LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800 — never searches current dir or exe dir.
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

    extern "system" {
        fn LoadLibraryExW(
            lp_lib_file_name: *const u16,
            h_file: *mut c_void,
            dw_flags: u32,
        ) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const c_char) -> *mut c_void;
    }

    struct Api {
        open_v2: unsafe extern "system" fn(
            *const c_char,
            *mut *mut Sqlite3,
            c_int,
            *const c_char,
        ) -> c_int,
        prepare_v2: unsafe extern "system" fn(
            *mut Sqlite3,
            *const c_char,
            c_int,
            *mut *mut Stmt,
            *mut *const c_char,
        ) -> c_int,
        step: unsafe extern "system" fn(*mut Stmt) -> c_int,
        finalize: unsafe extern "system" fn(*mut Stmt) -> c_int,
        column_count: unsafe extern "system" fn(*mut Stmt) -> c_int,
        column_text: unsafe extern "system" fn(*mut Stmt, c_int) -> *const c_char,
        column_bytes: unsafe extern "system" fn(*mut Stmt, c_int) -> c_int,
        close: unsafe extern "system" fn(*mut Sqlite3) -> c_int,
        busy_timeout: unsafe extern "system" fn(*mut Sqlite3, c_int) -> c_int,
        errmsg: unsafe extern "system" fn(*mut Sqlite3) -> *const c_char,
    }

    unsafe fn sym<T>(module: *mut c_void, name: &str) -> Option<T> {
        let cname = CString::new(name).ok()?;
        let p = GetProcAddress(module, cname.as_ptr());
        if p.is_null() {
            None
        } else {
            Some(std::mem::transmute_copy::<*mut c_void, T>(&p))
        }
    }

    fn winsqlite_candidates() -> Vec<String> {
        let mut candidates: Vec<String> = Vec::new();
        if let Ok(root) = std::env::var("SystemRoot") {
            // Absolute system paths only (never bare "winsqlite3.dll", which
            // would allow local DLL hijacking from the working/exe directory).
            // Sysnative is the real System32 for a 32-bit process on 64-bit
            // Windows; wrong-bitness attempts fail harmlessly.
            candidates.push(format!(r"{root}\Sysnative\winsqlite3.dll"));
            candidates.push(format!(r"{root}\System32\winsqlite3.dll"));
            candidates.push(format!(r"{root}\SysWOW64\winsqlite3.dll"));
        }
        candidates
    }

    #[cfg(test)]
    pub fn dll_candidates_are_absolute() -> bool {
        let c = winsqlite_candidates();
        !c.is_empty() && c.iter().all(|p| std::path::Path::new(p).is_absolute())
    }

    fn load() -> Option<Api> {
        for c in winsqlite_candidates() {
            if !Path::new(&c).is_file() {
                continue;
            }
            let wide: Vec<u16> = c.encode_utf16().chain(std::iter::once(0)).collect();
            let module = unsafe {
                LoadLibraryExW(wide.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32)
            };
            if module.is_null() {
                continue;
            }
            let api = (|| -> Option<Api> {
                Some(unsafe {
                    Api {
                        open_v2: sym(module, "sqlite3_open_v2")?,
                        prepare_v2: sym(module, "sqlite3_prepare_v2")?,
                        step: sym(module, "sqlite3_step")?,
                        finalize: sym(module, "sqlite3_finalize")?,
                        column_count: sym(module, "sqlite3_column_count")?,
                        column_text: sym(module, "sqlite3_column_text")?,
                        column_bytes: sym(module, "sqlite3_column_bytes")?,
                        close: sym(module, "sqlite3_close")?,
                        busy_timeout: sym(module, "sqlite3_busy_timeout")?,
                        errmsg: sym(module, "sqlite3_errmsg")?,
                    }
                })
            })();
            if api.is_some() {
                return api;
            }
        }
        None
    }

    fn api() -> Option<&'static Api> {
        static API: OnceLock<Option<Api>> = OnceLock::new();
        API.get_or_init(load).as_ref()
    }

    pub fn available() -> bool {
        api().is_some()
    }

    unsafe fn err_text(api: &Api, db: *mut Sqlite3) -> String {
        if db.is_null() {
            return "sqlite: out of memory".to_string();
        }
        let p = (api.errmsg)(db);
        if p.is_null() {
            "sqlite: unknown error".to_string()
        } else {
            CStr::from_ptr(p).to_string_lossy().trim().to_string()
        }
    }

    /// Run one or more SQL statements; rows of result sets are returned as
    /// '|'-joined lines (the same shape the sqlite3 CLI prints).
    pub fn run(path: &Path, sql: &str, readonly: bool) -> Result<String, String> {
        let api = api().ok_or_else(|| "winsqlite3.dll not available".to_string())?;
        let path_str = path
            .to_str()
            .ok_or_else(|| "path is not valid Unicode".to_string())?;
        let cpath = CString::new(path_str).map_err(|_| "path contains NUL".to_string())?;
        let csql = CString::new(sql).map_err(|_| "SQL contains NUL".to_string())?;

        unsafe {
            let mut db: *mut Sqlite3 = ptr::null_mut();
            let flags = if readonly {
                SQLITE_OPEN_READONLY
            } else {
                SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE
            };
            let rc = (api.open_v2)(cpath.as_ptr(), &mut db, flags, ptr::null());
            if rc != SQLITE_OK {
                let e = err_text(api, db);
                if !db.is_null() {
                    (api.close)(db);
                }
                return Err(e);
            }
            (api.busy_timeout)(db, 5000);

            let mut out = String::new();
            let mut tail: *const c_char = csql.as_ptr();
            loop {
                while *tail != 0 && (*tail as u8 as char).is_ascii_whitespace() {
                    tail = tail.add(1);
                }
                if *tail == 0 {
                    break;
                }
                let mut stmt: *mut Stmt = ptr::null_mut();
                let mut next: *const c_char = ptr::null();
                let rc = (api.prepare_v2)(db, tail, -1, &mut stmt, &mut next);
                if rc != SQLITE_OK {
                    let e = err_text(api, db);
                    if !stmt.is_null() {
                        (api.finalize)(stmt);
                    }
                    (api.close)(db);
                    return Err(e);
                }
                if stmt.is_null() {
                    // Whitespace / comment only.
                    if next.is_null() || next == tail {
                        break;
                    }
                    tail = next;
                    continue;
                }
                loop {
                    let rc = (api.step)(stmt);
                    match rc {
                        SQLITE_ROW => {
                            let n = (api.column_count)(stmt);
                            let mut cols: Vec<String> = Vec::with_capacity(n.max(0) as usize);
                            for i in 0..n {
                                let p = (api.column_text)(stmt, i);
                                if p.is_null() {
                                    cols.push(String::new());
                                } else {
                                    let len = (api.column_bytes)(stmt, i).max(0) as usize;
                                    let bytes = std::slice::from_raw_parts(p as *const u8, len);
                                    cols.push(String::from_utf8_lossy(bytes).into_owned());
                                }
                            }
                            out.push_str(&cols.join("|"));
                            out.push('\n');
                        }
                        SQLITE_DONE => break,
                        _ => {
                            let e = err_text(api, db);
                            (api.finalize)(stmt);
                            (api.close)(db);
                            return Err(e);
                        }
                    }
                }
                (api.finalize)(stmt);
                if next.is_null() || next == tail {
                    break;
                }
                tail = next;
            }
            (api.close)(db);
            Ok(out)
        }
    }
}

#[cfg(not(windows))]
mod winsqlite {
    use std::path::Path;
    pub fn available() -> bool {
        false
    }
    pub fn run(_path: &Path, _sql: &str, _readonly: bool) -> Result<String, String> {
        Err("winsqlite3 is Windows-only".to_string())
    }
}

// ---------------------------------------------------------------------------
// Backend selection: winsqlite3 -> sqlite3 CLI -> Python
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Backend {
    WinSqlite,
    Cli,
    Python,
}

impl Backend {
    fn label(self) -> &'static str {
        match self {
            Backend::WinSqlite => "winsqlite3",
            Backend::Cli => "sqlite3",
            Backend::Python => "python",
        }
    }
}

fn backend_available(b: Backend) -> bool {
    match b {
        Backend::WinSqlite => winsqlite::available(),
        Backend::Cli => {
            static AVAILABLE: OnceLock<bool> = OnceLock::new();
            *AVAILABLE.get_or_init(|| {
                Command::new("sqlite3")
                    .arg("-version")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
            })
        }
        Backend::Python => {
            static AVAILABLE: OnceLock<bool> = OnceLock::new();
            *AVAILABLE.get_or_init(|| {
                // The Windows Store `python` stub fails with a non-zero exit
                // status when arguments are given, so this is safe to probe.
                Command::new("python")
                    .args(["-c", "import sqlite3"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
            })
        }
    }
}

/// Human-readable name of the SQLite backend the guard will use.
pub fn sqlite_backend_name() -> &'static str {
    for (b, name) in [
        (
            Backend::WinSqlite,
            "winsqlite3.dll (Windows built-in, no extra tools needed)",
        ),
        (Backend::Cli, "sqlite3 command-line tool"),
        (Backend::Python, "Python sqlite3 module"),
    ] {
        if backend_available(b) {
            return name;
        }
    }
    "NONE — install sqlite3 or Python, or use Windows 10/11 with winsqlite3.dll"
}

pub fn opencode_data_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(h) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        dirs.push(
            PathBuf::from(&h)
                .join(".local")
                .join("share")
                .join("opencode"),
        );
        dirs.push(PathBuf::from(&h).join(".config").join("opencode"));
    }
    if let Ok(a) = std::env::var("APPDATA") {
        dirs.push(PathBuf::from(a).join("opencode"));
    }
    if let Ok(l) = std::env::var("LOCALAPPDATA") {
        dirs.push(PathBuf::from(l).join("opencode"));
    }
    dirs
}

/// Most recently written `opencode*.db` in the OpenCode data dir.
pub fn opencode_db_path() -> Option<PathBuf> {
    let mut best: Option<(u64, PathBuf)> = None;
    for dir in opencode_data_dirs() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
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
            if best.as_ref().is_none_or(|(bt, _)| t > *bt) {
                best = Some((t, path));
            }
        }
    }
    best.map(|(_, p)| p)
}

fn run_cli(db: &Path, sql: &str, readonly: bool) -> Result<String, String> {
    let target = if readonly {
        format!(
            "file:{}?mode=ro",
            db.display().to_string().replace('\\', "/")
        )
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

fn run_python(db: &Path, sql: &str, readonly: bool) -> Result<String, String> {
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

/// Run SQL with the first working backend (winsqlite3 -> sqlite3 CLI -> Python).
fn run_sql(db: &Path, sql: &str, readonly: bool) -> Result<String, String> {
    let mut errors: Vec<String> = Vec::new();
    for backend in [Backend::WinSqlite, Backend::Cli, Backend::Python] {
        if !backend_available(backend) {
            continue;
        }
        let r = match backend {
            Backend::WinSqlite => winsqlite::run(db, sql, readonly),
            Backend::Cli => run_cli(db, sql, readonly),
            Backend::Python => run_python(db, sql, readonly),
        };
        match r {
            Ok(s) => return Ok(s),
            Err(e) => errors.push(format!("{}: {e}", backend.label())),
        }
    }
    if errors.is_empty() {
        Err(
            "no SQLite backend available (winsqlite3.dll, sqlite3 CLI and Python are all missing)"
                .to_string(),
        )
    } else {
        Err(errors.join("; "))
    }
}

fn query(db: &Path, sql: &str) -> Result<String, String> {
    run_sql(db, sql, true)
}

fn exec_sql(db: &Path, sql: &str) -> Result<String, String> {
    run_sql(db, sql, false)
}

/// Sessions whose very latest message is an idle row carrying the
/// provider.free-limit error, within the look-back window. Adapted from
/// openhop's stuck-session detection.
pub fn stuck_sessions(lookback_secs: u64) -> Vec<String> {
    let Some(db) = opencode_db_path() else {
        return Vec::new();
    };
    let now_ms = epoch_now() * 1000;
    let since = now_ms.saturating_sub(lookback_secs * 1000);
    let sql = format!(
        "SELECT m.session_id FROM session_message m JOIN (SELECT session_id, MAX(seq) AS s FROM session_message WHERE session_id IN (SELECT DISTINCT session_id FROM session_message WHERE type='idle' AND time_created >= {since}) GROUP BY session_id) last ON m.session_id = last.session_id AND m.seq = last.s WHERE m.type='idle' AND m.time_created >= {since} AND m.time_created <= {now_ms} AND m.data LIKE '%provider.free-limit%' AND m.session_id NOT IN (SELECT id FROM session_v2 WHERE time_archived IS NOT NULL);"
    );
    // Fallback without the session_v2 archive exclusion: if OpenCode's schema
    // drifts (table renamed/removed in a newer build) the primary query fails
    // and the guard would silently stop detecting stuck chats forever.
    let fallback_sql = format!(
        "SELECT m.session_id FROM session_message m JOIN (SELECT session_id, MAX(seq) AS s FROM session_message WHERE session_id IN (SELECT DISTINCT session_id FROM session_message WHERE type='idle' AND time_created >= {since}) GROUP BY session_id) last ON m.session_id = last.session_id AND m.seq = last.s WHERE m.type='idle' AND m.time_created >= {since} AND m.time_created <= {now_ms} AND m.data LIKE '%provider.free-limit%';"
    );
    let queried = match query(&db, &sql) {
        Ok(out) => Ok(out),
        Err(_) => query(&db, &fallback_sql),
    };
    match queried {
        Ok(out) => out
            .lines()
            .map(|l| l.split('|').next().unwrap_or("").trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Err(e) => {
            // Log each distinct error once (the guard polls every couple of
            // seconds; a persistent failure must not flood the log).
            use std::sync::Mutex;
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
        out.push(
            PathBuf::from(&a)
                .join("ai.opencode.desktop")
                .join("drafts.sqlite"),
        );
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
        for base in [
            PathBuf::from(&l)
                .join("Programs")
                .join("ai.opencode.desktop"),
            PathBuf::from(&l).join("Programs").join("opencode"),
            PathBuf::from(&l).join("opencode"),
        ] {
            candidates.push(base.join("opencode-cli.exe"));
            candidates.push(base.join("opencode.exe"));
            candidates.push(base.join("resources").join("opencode-cli.exe"));
        }
    }
    // 64-bit Program Files even when this is a 32-bit process.
    for key in ["ProgramFiles", "ProgramW6432"] {
        if let Ok(pf) = std::env::var(key) {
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
    }
    if let Ok(h) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        candidates.push(
            PathBuf::from(&h)
                .join(".opencode")
                .join("bin")
                .join("opencode.exe"),
        );
        candidates.push(
            PathBuf::from(&h)
                .join(".bun")
                .join("bin")
                .join("opencode.exe"),
        );
    }
    if let Ok(a) = std::env::var("APPDATA") {
        candidates.push(PathBuf::from(&a).join("npm").join("opencode.cmd"));
        candidates.push(PathBuf::from(&a).join("npm").join("opencode.exe"));
        // Rune/stable channel builds keep versioned CLI copies here.
        if let Ok(rd) = std::fs::read_dir(&a) {
            let mut versioned: Vec<PathBuf> = Vec::new();
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if !name.starts_with("rune-opencode.") {
                    continue;
                }
                if let Ok(versions) = std::fs::read_dir(e.path().join("cli")) {
                    for v in versions.flatten() {
                        let p = v.path().join("opencode-cli.exe");
                        if p.exists() {
                            versioned.push(p);
                        }
                    }
                }
            }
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
    // Anything on PATH (npm / bun / scoop / winget shims, custom installs).
    if let Ok(path) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path) {
            for name in ["opencode.exe", "opencode.cmd", "opencode.bat"] {
                let p = dir.join(name);
                if p.is_file() {
                    candidates.push(p);
                }
            }
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "agenthop-db-test-{}-{tag}.sqlite",
            std::process::id()
        ));
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", p.display()));
        }
        p
    }

    fn cleanup(p: &Path) {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", p.display()));
        }
    }

    #[cfg(windows)]
    #[test]
    fn winsqlite_runs_queries_and_writes() {
        if !winsqlite::available() {
            eprintln!("winsqlite3.dll not available on this machine; skipping");
            return;
        }
        let db = temp_db("win");
        let created = winsqlite::run(
            &db,
            "CREATE TABLE state(key TEXT, value TEXT); \
             INSERT INTO state VALUES ('free-limit','1'),('go-upsell','1'),('theme','dark'),('quota_exceeded_x','1'),('other','keep');",
            false,
        );
        assert!(created.is_ok(), "create failed: {:?}", created.err());

        let rows = winsqlite::run(&db, "SELECT key FROM state ORDER BY key;", true).unwrap();
        assert_eq!(
            rows,
            "free-limit\ngo-upsell\nother\nquota_exceeded_x\ntheme\n"
        );

        // Same DELETE + SELECT changes() pair the guard uses.
        // Removed: free-limit, go-upsell, quota_exceeded_x (3 rows).
        let out = winsqlite::run(&db, CLEAR_SQL, false).unwrap();
        assert_eq!(out.trim(), "3");
        let left = winsqlite::run(&db, "SELECT key FROM state ORDER BY key;", true).unwrap();
        assert_eq!(left, "other\ntheme\n");
        cleanup(&db);
    }

    #[cfg(windows)]
    #[test]
    fn winsqlite_handles_unicode_path_and_readonly_errors() {
        if !winsqlite::available() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("agenthop db اختبار {}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let db = dir.join("قاعدة.sqlite");
        let _ = std::fs::remove_file(&db);
        assert!(winsqlite::run(
            &db,
            "CREATE TABLE t(a TEXT); INSERT INTO t VALUES ('مرحبا');",
            false
        )
        .is_ok());
        assert_eq!(
            winsqlite::run(&db, "SELECT a FROM t;", true).unwrap(),
            "مرحبا\n"
        );
        // A readonly handle must refuse writes.
        assert!(winsqlite::run(&db, "INSERT INTO t VALUES ('x');", true).is_err());
        cleanup(&db);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn backend_is_selected() {
        // Every supported Windows 10/11 has at least one usable backend.
        assert_ne!(
            sqlite_backend_name().starts_with("NONE"),
            true,
            "no sqlite backend found"
        );
    }

    #[cfg(windows)]
    #[test]
    fn winsqlite_uses_absolute_system_paths_only() {
        assert!(winsqlite::dll_candidates_are_absolute());
    }
}
