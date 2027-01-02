mod config;
mod dashboard;
mod db;
mod guard;
mod proxy;
mod socks;
mod state;
mod warp;

use config::{Config, LaneKind};
use std::io::Write;
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub(crate) const VERSION: &str = "0.5.0";

/// True when `dir` can be created and written to (works on read-only or
/// protected folders such as Program Files, where the portable layout cannot
/// keep its data folder).
fn dir_writable(dir: &std::path::Path) -> bool {
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    let probe = dir.join(format!(".agenthop-write-test-{}", std::process::id()));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

pub(crate) fn agenthop_home() -> PathBuf {
    if let Ok(h) = std::env::var("AGENTHOP_HOME") {
        return PathBuf::from(h);
    }
    // Portable default: if the exe sits next to an agenthop.conf, keep the
    // program's data (pid/log) in a `data` folder beside the exe — the whole
    // install stays self-contained wherever it lives. If that folder is not
    // writable (e.g. extracted under Program Files), fall back to the user's
    // local app data.
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            if dir.join("agenthop.conf").exists() {
                let portable = dir.join("data");
                if dir_writable(&portable) {
                    return portable;
                }
            }
        }
    }
    #[cfg(windows)]
    {
        if let Ok(v) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(v).join("agenthop");
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".agenthop")
}

fn default_config_path() -> PathBuf {
    let local = PathBuf::from("agenthop.conf");
    if local.exists() {
        return local;
    }
    // Portable behaviour: also look next to the executable itself, so the
    // program finds its config no matter which folder it was launched from.
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let beside_exe = dir.join("agenthop.conf");
            if beside_exe.exists() {
                return beside_exe;
            }
        }
    }
    agenthop_home().join("agenthop.conf")
}

fn load_config(explicit: Option<&str>) -> Result<(Config, PathBuf), String> {
    let path = match explicit {
        Some(p) => PathBuf::from(p),
        None => default_config_path(),
    };
    let cfg = if path.exists() {
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        Config::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?
    } else {
        Config::default()
    };
    Ok((cfg, path))
}

fn pid_file() -> PathBuf {
    agenthop_home().join("agenthop.pid")
}

fn log_file() -> PathBuf {
    agenthop_home().join("agenthop.log")
}

fn cmd_run(cfg: Config) -> i32 {
    if let Err(e) = cfg.validate() {
        eprintln!("[agenthop] refusing to start: {e}");
        return 2;
    }
    // Preflight every listener so a busy port fails fast here instead of
    // leaving a half-dead daemon (one listener thread died, others run on).
    for (label, addr) in [
        ("HTTP", &cfg.listen),
        ("SOCKS5", &cfg.socks_listen),
        ("dashboard", &cfg.dashboard_listen),
    ] {
        if addr.is_empty() || addr == "none" {
            continue;
        }
        if std::net::TcpListener::bind(addr).is_err() {
            eprintln!("[agenthop] refusing to start: {label} address {addr} is already in use");
            return 2;
        }
    }
    let home = agenthop_home();
    let _ = std::fs::create_dir_all(&home);
    state::rotate_log_if_needed(&log_file(), cfg.log_max_bytes);
    let pid = std::process::id();
    let _ = std::fs::write(pid_file(), pid.to_string());
    eprintln!(
        "[agenthop] v{} pid={pid} config loaded, default_lane={}, allow_direct_fallback={}, clear_drafts_locks={}",
        VERSION, cfg.default_lane, cfg.allow_direct_fallback, cfg.clear_drafts_locks
    );

    let app = std::sync::Arc::new(state::AppState::new(cfg.clone()));
    let mut threads = Vec::new();

    if !cfg.dashboard_listen.is_empty() && cfg.dashboard_listen != "none" {
        let st = app.clone();
        let addr = cfg.dashboard_listen.clone();
        threads.push(std::thread::spawn(move || {
            if let Err(e) = dashboard::serve(st, addr) {
                eprintln!("[agenthop] dashboard listener failed: {e}");
            }
        }));
    }
    if cfg.guard {
        let st = app.clone();
        threads.push(std::thread::spawn(move || guard::run_guard(st)));
    }
    if !cfg.listen.is_empty() && cfg.listen != "none" {
        let st = app.clone();
        let addr = cfg.listen.clone();
        threads.push(std::thread::spawn(move || {
            if let Err(e) = proxy::serve_http(st, addr) {
                eprintln!("[agenthop] HTTP listener failed: {e}");
            }
        }));
    }
    if !cfg.socks_listen.is_empty() && cfg.socks_listen != "none" {
        let st = app.clone();
        let addr = cfg.socks_listen.clone();
        threads.push(std::thread::spawn(move || {
            if let Err(e) = proxy::serve_socks(st, addr) {
                eprintln!("[agenthop] SOCKS5 listener failed: {e}");
            }
        }));
    }
    if threads.is_empty() {
        eprintln!("[agenthop] nothing to listen on (listen/socks_listen empty)");
        return 2;
    }
    for t in threads {
        let _ = t.join();
    }
    let _ = std::fs::remove_file(pid_file());
    0
}

fn cmd_up(cfg: &Config, cfg_path: &PathBuf) -> i32 {
    let home = agenthop_home();
    if std::fs::create_dir_all(&home).is_err() {
        eprintln!("cannot create {}", home.display());
        return 2;
    }
    // Already running?
    if pid_alive() {
        println!(
            "agenthop is already running (pid {})",
            read_pid().unwrap_or(0)
        );
        return 0;
    }
    // Safety: strictly validate all listeners (including dashboard) and routes.
    if let Err(e) = cfg.validate() {
        eprintln!("cannot start: {e}");
        return 2;
    }
    state::rotate_log_if_needed(&log_file(), cfg.log_max_bytes);
    // Preflight: every configured listener must be bindable, otherwise a second
    // daemon could start, fail to bind and overwrite the pid file.
    for (label, addr) in [
        ("HTTP", &cfg.listen),
        ("SOCKS5", &cfg.socks_listen),
        ("dashboard", &cfg.dashboard_listen),
    ] {
        if addr.is_empty() || addr == "none" {
            continue;
        }
        if std::net::TcpListener::bind(addr).is_err() {
            eprintln!("cannot start: {label} address {addr} is already in use (another agenthop or program is running on it)");
            return 2;
        }
    }
    let log = match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_file())
    {
        Ok(f) => f,
        Err(e) => {
            eprintln!("cannot open log file: {e}");
            return 2;
        }
    };
    let log_err = match log.try_clone() {
        Ok(f) => f,
        Err(_) => return 2,
    };
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("cannot locate own exe: {e}");
            return 2;
        }
    };
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("run")
        .arg("--config")
        .arg(cfg_path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(log))
        .stderr(std::process::Stdio::from(log_err));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW = 0x0800_0000
        cmd.creation_flags(0x0800_0000);
    }
    match cmd.spawn() {
        Ok(child) => {
            let _ = std::fs::write(pid_file(), child.id().to_string());
            // Give it a moment to bind.
            std::thread::sleep(Duration::from_millis(400));
            if pid_alive() {
                println!("agenthop started (pid {})", child.id());
                println!("  HTTP proxy : http://{}", cfg.listen);
                println!("  SOCKS5     : socks5://{}", cfg.socks_listen);
                println!("  dashboard  : http://{}", cfg.dashboard_listen);
                println!("  log        : {}", log_file().display());
                0
            } else {
                eprintln!(
                    "agenthop exited immediately; see log: {}",
                    log_file().display()
                );
                2
            }
        }
        Err(e) => {
            eprintln!("failed to start agenthop: {e}");
            2
        }
    }
}

fn cmd_down() -> i32 {
    let Some(pid) = read_pid() else {
        println!("agenthop is not running (no pid file)");
        return 0;
    };
    if !pid_alive() {
        // Stale pid file (or the PID now belongs to an unrelated program):
        // never kill a process that is not AgentHop.
        println!("agenthop is not running (stale pid file removed)");
        let _ = std::fs::remove_file(pid_file());
        return 0;
    }
    #[cfg(windows)]
    {
        let st = std::process::Command::new(warp::system32_exe("taskkill.exe"))
            .args(["/PID", &pid.to_string(), "/F"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        match st {
            Ok(_) => println!("agenthop stopped (pid {pid})"),
            Err(e) => eprintln!("taskkill failed: {e}"),
        }
    }
    #[cfg(not(windows))]
    {
        let st = std::process::Command::new("kill")
            .arg(pid.to_string())
            .status();
        match st {
            Ok(_) => println!("agenthop stopped (pid {pid})"),
            Err(e) => eprintln!("kill failed: {e}"),
        }
    }
    let _ = std::fs::remove_file(pid_file());
    0
}

fn read_pid() -> Option<u32> {
    std::fs::read_to_string(pid_file())
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// Image name of `pid` via `tasklist` in CSV mode (same column layout in
/// every Windows display language). Returns None when no such process exists.
#[cfg(windows)]
fn process_name_for_pid(pid: u32) -> Option<String> {
    let out = std::process::Command::new(warp::system32_exe("tasklist.exe"))
        .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let line = line.trim();
        if !line.starts_with('"') {
            continue; // localized "INFO: no tasks..." line
        }
        // "image","pid","session name","session#","mem usage"
        let mut cols = line.split("\",\"");
        let image = cols.next()?.trim_matches('"').to_string();
        let pid_col = cols.next()?.trim().to_string();
        if pid_col == pid.to_string() {
            return Some(image);
        }
    }
    None
}

fn pid_alive() -> bool {
    let Some(pid) = read_pid() else { return false };
    #[cfg(windows)]
    {
        // Only trust the pid file when that PID is still an AgentHop exe
        // (agenthop.exe or agenthop-x86.exe); a recycled PID must not count.
        match process_name_for_pid(pid) {
            Some(name) => {
                let n = name.to_ascii_lowercase();
                n.starts_with("agenthop") && n.ends_with(".exe")
            }
            None => false,
        }
    }
    #[cfg(not(windows))]
    {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
}

fn is_loopback(addr: &str) -> bool {
    config::parse_loopback_addr(addr).is_ok()
}

fn probe_lane(cfg: &Config, lane_name: &str) -> (bool, u128, String) {
    let (host, port) = match cfg.probe.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(443)),
        None => (cfg.probe.clone(), 443),
    };
    let start = Instant::now();
    match proxy::dial_exact(cfg, lane_name, &host, port) {
        Ok(mut s) => {
            let _ = s.write_all(b"");
            (
                true,
                start.elapsed().as_millis(),
                format!("via {lane_name}"),
            )
        }
        Err(e) => (false, start.elapsed().as_millis(), e.to_string()),
    }
}

fn cmd_status(cfg: &Config) -> i32 {
    println!("AgentHop status");
    println!(
        "  daemon     : {}",
        if pid_alive() {
            format!("running (pid {})", read_pid().unwrap_or(0))
        } else {
            "stopped".into()
        }
    );
    println!("  HTTP proxy : http://{}", cfg.listen);
    println!("  SOCKS5     : socks5://{}", cfg.socks_listen);
    println!("  default    : {}", cfg.default_lane);
    println!("  dashboard  : http://{}", cfg.dashboard_listen);
    println!(
        "  guard      : {}",
        if cfg.guard {
            "on"
        } else {
            "off (config guard=on to enable)"
        }
    );
    println!("  probe      : {}", cfg.probe);
    println!("  lanes:");
    let mut ok_all = true;
    for lane in &cfg.lanes {
        let (ok, ms, note) = probe_lane(cfg, &lane.name);
        ok_all &= ok;
        let kind = match lane.kind {
            LaneKind::Direct => "direct".to_string(),
            LaneKind::Socks5 => format!("socks5 -> {}", lane.addr),
            LaneKind::Http => format!("http   -> {}", lane.addr),
        };
        println!(
            "    {:<12} {:<28} {} ({ms} ms) {}",
            lane.name,
            kind,
            if ok { "OK " } else { "FAIL" },
            if ok { String::new() } else { note }
        );
    }
    println!("  routes:");
    if cfg.routes.is_empty() {
        println!("    (none — everything uses the default lane)");
    }
    for r in &cfg.routes {
        println!(
            "    {:<30} -> {:<16} [{}]",
            r.pattern,
            r.lane,
            r.policy.as_str()
        );
    }
    if pid_alive() {
        if let Ok(mut s) = TcpStream::connect_timeout(
            &cfg.listen
                .parse()
                .unwrap_or_else(|_| "127.0.0.1:18080".parse().unwrap()),
            Duration::from_millis(500),
        ) {
            let _ = s.write_all(b"CONNECT ");
            println!("  proxy port : reachable");
        }
    }
    if ok_all {
        0
    } else {
        1
    }
}

fn cmd_doctor(cfg: &Config) -> i32 {
    let mut code = cmd_status(cfg);
    println!("doctor checks:");
    println!(
        "  build        : v{} {} ({} bit) — Windows 10 / 11",
        VERSION,
        std::env::consts::ARCH,
        usize::BITS
    );
    match db::find_opencode_exe() {
        Some(p) => println!("  opencode cli : {} (auto-continue available)", p.display()),
        None => println!("  opencode cli : NOT FOUND (guard cannot auto-send continue)"),
    }
    match db::opencode_db_path() {
        Some(p) => println!("  opencode db  : {}", p.display()),
        None => println!("  opencode db  : NOT FOUND (guard has no database to watch yet)"),
    }
    println!("  sqlite       : {}", db::sqlite_backend_name());
    match warp::find_curl() {
        Some(p) => println!("  curl (egress): {p}"),
        None => println!("  curl (egress): not found — using the built-in HTTP check"),
    }
    // VPN (Cloudflare WARP) status — the VPN required for hopping.
    if cfg.lane("warp").is_some() {
        let vs = warp::vpn_status(cfg);
        println!(
            "  vpn (WARP) : {}",
            if vs.ok() {
                "OK — connected, SOCKS lane reachable"
            } else {
                "NOT READY (run: agenthop vpn ensure)"
            }
        );
        println!(
            "               cli={} | service={} | tunnel={} | socks {}={}",
            if vs.cli_found { "found" } else { "MISSING" },
            if vs.service_running {
                "running"
            } else {
                "STOPPED"
            },
            if vs.connected {
                "connected"
            } else {
                "disconnected"
            },
            vs.socks_addr,
            if vs.socks_open { "open" } else { "closed" }
        );
        if !vs.detail.is_empty() {
            println!("               {}", vs.detail);
        }
        if !vs.ok() {
            code = 1;
        }
    }
    // Port checks.
    for (label, addr) in [
        ("HTTP proxy port", &cfg.listen),
        ("SOCKS5 port", &cfg.socks_listen),
    ] {
        let busy = TcpStream::connect_timeout(
            &addr
                .parse::<std::net::SocketAddr>()
                .unwrap_or_else(|_| "127.0.0.1:9".parse().unwrap()),
            Duration::from_millis(300),
        )
        .is_ok();
        println!(
            "  {label:<14}: {} ({addr})",
            if busy {
                "in use (agenthop or other)"
            } else {
                "free"
            }
        );
    }
    // Env sanity: warn if a stale proxy env points somewhere else.
    for k in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"] {
        if let Ok(v) = std::env::var(k) {
            if !v.is_empty() {
                println!("  env {k:<14}: {v}");
            }
        }
    }
    // If this terminal's proxy env does not point at this daemon, agents
    // launched from the desktop can bypass the proxy (and its fresh egress
    // address) entirely — the guard's hop would then have no effect on them.
    let http = format!("http://{}", cfg.listen);
    let https = std::env::var("HTTPS_PROXY").unwrap_or_default();
    let httpv = std::env::var("HTTP_PROXY").unwrap_or_default();
    if https != http && httpv != http {
        println!(
            "  note           : proxy env is not set to {http} here — run `agenthop env opencode` for the OpenCode desktop service, or `agenthop env set-windows` for terminals"
        );
    }
    if code != 0 {
        code = 1;
    }
    code
}

/// Service-env assignments that point the OpenCode desktop background
/// service at this daemon. (Pure builder, so it can be unit-tested.)
fn opencode_service_env(cfg: &Config) -> Vec<(String, String)> {
    vec![
        ("HTTPS_PROXY".to_string(), format!("http://{}", cfg.listen)),
        ("HTTP_PROXY".to_string(), format!("http://{}", cfg.listen)),
        (
            "NO_PROXY".to_string(),
            "localhost,127.0.0.1,::1".to_string(),
        ),
    ]
}

fn cmd_env(cfg: &Config, shell: &str) -> i32 {
    let http = format!("http://{}", cfg.listen);
    match shell {
        "powershell" => {
            println!("$env:HTTPS_PROXY = \"{http}\"");
            println!("$env:HTTP_PROXY  = \"{http}\"");
            println!("$env:ALL_PROXY   = \"socks5://{}\"", cfg.socks_listen);
            println!("$env:NO_PROXY    = \"localhost,127.0.0.1,::1\"");
            0
        }
        "bash" | "sh" | "zsh" => {
            println!("export HTTPS_PROXY=\"{http}\"");
            println!("export HTTP_PROXY=\"{http}\"");
            println!("export ALL_PROXY=\"socks5://{}\"", cfg.socks_listen);
            println!("export NO_PROXY=\"localhost,127.0.0.1,::1\"");
            0
        }
        "cmd" => {
            println!("set \"HTTPS_PROXY={http}\"");
            println!("set \"HTTP_PROXY={http}\"");
            println!("set \"ALL_PROXY=socks5://{}\"", cfg.socks_listen);
            println!("set \"NO_PROXY=localhost,127.0.0.1,::1\"");
            0
        }
        "set-windows" => {
            #[cfg(windows)]
            {
                for (k, v) in [
                    ("HTTPS_PROXY", http.as_str()),
                    ("HTTP_PROXY", http.as_str()),
                    ("ALL_PROXY", &format!("socks5://{}", cfg.socks_listen)),
                    ("NO_PROXY", "localhost,127.0.0.1,::1"),
                ] {
                    let st = std::process::Command::new(warp::system32_exe("setx.exe"))
                        .arg(k)
                        .arg(v)
                        .status();
                    match st {
                        Ok(s) if s.success() => println!("set user env {k}={v}"),
                        _ => eprintln!("setx {k} failed"),
                    }
                }
                println!(
                    "Note: already-running agents won't see it — restart the agent to pick it up."
                );
                0
            }
            #[cfg(not(windows))]
            {
                eprintln!("set-windows is Windows-only; use the bash snippet and export it in your shell profile.");
                2
            }
        }
        "unset-windows" => {
            #[cfg(windows)]
            {
                for k in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"] {
                    let _ = std::process::Command::new(warp::system32_exe("reg.exe"))
                        .args(["delete", r"HKCU\Environment", "/v", k, "/f"])
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .status();
                    println!("removed user env {k}");
                }
                0
            }
            #[cfg(not(windows))]
            {
                eprintln!("unset-windows is Windows-only");
                2
            }
        }
        "opencode" => {
            // Point the OpenCode desktop background service itself at this
            // proxy. Without this the desktop app talks directly and a hop
            // (fresh egress) has no effect on its traffic.
            let Some(exe) = db::find_opencode_exe() else {
                eprintln!("OpenCode CLI not found — install OpenCode desktop first, then re-run.");
                return 2;
            };
            println!(
                "pointing OpenCode service at AgentHop via {}",
                exe.display()
            );
            let mut code = 0;
            for (k, v) in opencode_service_env(cfg) {
                let st = std::process::Command::new(&exe)
                    .args(["service", "set", "env", &k, &v])
                    .status();
                match st {
                    Ok(s) if s.success() => println!("  {k}={v}"),
                    Ok(s) => {
                        eprintln!("  {k}: opencode cli exited with {}", s.code().unwrap_or(-1));
                        code = 1;
                    }
                    Err(e) => {
                        eprintln!("  {k}: failed to run opencode cli: {e}");
                        code = 1;
                    }
                }
            }
            if code == 0 {
                println!("Restart OpenCode completely (including its background service) so it picks up the new env.");
            }
            code
        }
        other => {
            eprintln!("unknown shell '{other}' (use powershell|bash|cmd|set-windows|unset-windows|opencode)");
            2
        }
    }
}

const EXAMPLE_CONF: &str = r#"# AgentHop config — copy to agenthop.conf (or %LOCALAPPDATA%\agenthop\agenthop.conf)
listen=127.0.0.1:18080
socks_listen=127.0.0.1:18081
dashboard_listen=127.0.0.1:18082
default_lane=direct
probe=one.one.one.one:443
# Guard: watch OpenCode for the free-limit error, hop WARP to a fresh
# address, clear the client lock and auto-send "continue" to the stuck chat.
guard=on
auto_continue=on
hop_cooldown_secs=20
max_hops_per_hour=10
# route=<pattern>><lane>   longest match wins; patterns: * , *.example.com , example.com
route=*.local>direct

[lane.direct]
type=direct

# Cloudflare WARP in proxy mode — this is the VPN that the hop rotates.
# AgentHop auto-repairs it before each hop; `agenthop vpn ensure` does it now.
[lane.warp]
type=socks5
addr=127.0.0.1:40000

# [lane.myproxy]
# type=socks5
# addr=127.0.0.1:1080
# username=
# password=
"#;

fn cmd_init() -> i32 {
    let home = agenthop_home();
    if std::fs::create_dir_all(&home).is_err() {
        eprintln!("cannot create {}", home.display());
        return 2;
    }
    let path = home.join("agenthop.conf");
    if path.exists() {
        println!("already exists: {}", path.display());
        return 0;
    }
    match std::fs::write(&path, EXAMPLE_CONF) {
        Ok(_) => {
            println!("wrote {}", path.display());
            0
        }
        Err(e) => {
            eprintln!("write failed: {e}");
            2
        }
    }
}

fn cmd_hop(cfg: &Config, force: bool) -> i32 {
    println!("hopping WARP egress (rotate-keys + endpoint reset + reconnect)...");
    match warp::hop(cfg, force) {
        Ok(msg) => {
            println!("{msg}");
            if cfg.clear_drafts_locks {
                for note in db::clear_free_limit_locks() {
                    println!("  unlock: {note}");
                }
            }
            0
        }
        Err(e) => {
            eprintln!("hop failed: {e}");
            1
        }
    }
}

fn cmd_vpn(cfg: &Config, ensure: bool) -> i32 {
    if ensure {
        println!("checking the VPN (Cloudflare WARP) and repairing if needed...");
        match warp::ensure_warp_ready(cfg) {
            Ok(()) => {
                println!("VPN ready: WARP connected and SOCKS lane reachable");
                0
            }
            Err(e) => {
                eprintln!("VPN not ready: {e}");
                1
            }
        }
    } else {
        let vs = warp::vpn_status(cfg);
        println!("AgentHop VPN status (Cloudflare WARP — required for hopping)");
        println!(
            "  cli        : {}",
            if vs.cli_found {
                "found"
            } else {
                "MISSING (install Cloudflare WARP)"
            }
        );
        println!(
            "  service    : {}",
            if vs.service_running {
                "running"
            } else {
                "STOPPED"
            }
        );
        println!(
            "  tunnel     : {}",
            if vs.connected {
                "connected"
            } else {
                "disconnected"
            }
        );
        println!(
            "  socks lane : {} ({})",
            vs.socks_addr,
            if vs.socks_open { "open" } else { "closed" }
        );
        if !vs.detail.is_empty() {
            println!("  warp says  : {}", vs.detail);
        }
        if vs.ok() {
            0
        } else {
            1
        }
    }
}

fn cmd_dashboard(cfg: &Config, cfg_path: &PathBuf) -> i32 {
    if !is_loopback(&cfg.dashboard_listen) {
        eprintln!(
            "refusing non-loopback dashboard address '{}'",
            cfg.dashboard_listen
        );
        return 2;
    }
    if !pid_alive() {
        println!("daemon not running — starting it...");
        let code = cmd_up(cfg, cfg_path);
        if code != 0 {
            return code;
        }
    }
    let url = format!("http://{}", cfg.dashboard_listen);
    println!("AgentHop dashboard: {url}");
    open_browser(&url);
    0
}

/// Open a URL in a browser (best effort, never blocks).
#[cfg(windows)]
fn open_browser(url: &str) {
    use std::process::{Command, Stdio};
    // The Windows URL association may point at a browser that is not actually
    // installed (e.g. Edge removed), so try well-known browser binaries
    // explicitly first and only then fall back to the shell association.
    let mut candidates: Vec<PathBuf> = Vec::new();
    for root in ["ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"]
        .iter()
        .filter_map(|k| std::env::var(k).ok())
    {
        let r = PathBuf::from(root);
        candidates.push(
            r.join("Google")
                .join("Chrome")
                .join("Application")
                .join("chrome.exe"),
        );
        candidates.push(
            r.join("Microsoft")
                .join("Edge")
                .join("Application")
                .join("msedge.exe"),
        );
        candidates.push(
            r.join("BraveSoftware")
                .join("Brave-Browser")
                .join("Application")
                .join("brave.exe"),
        );
        candidates.push(r.join("Mozilla Firefox").join("firefox.exe"));
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        candidates.push(
            PathBuf::from(local)
                .join("Google")
                .join("Chrome")
                .join("Application")
                .join("chrome.exe"),
        );
    }
    for browser in candidates {
        if browser.exists() {
            let spawned = Command::new(&browser)
                .arg(url)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .is_ok();
            if spawned {
                return;
            }
        }
    }
    let _ = Command::new(warp::system32_exe("cmd.exe"))
        .args(["/C", "start", "", url])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

#[cfg(target_os = "macos")]
fn open_browser(url: &str) {
    let _ = std::process::Command::new("open").arg(url).spawn();
}

#[cfg(all(unix, not(target_os = "macos")))]
fn open_browser(url: &str) {
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
}

fn print_help() {
    println!(
        "AgentHop — agent-agnostic local proxy daemon (Direct / WARP / custom lanes)\n\
\n\
USAGE:\n\
  agenthop up [--config PATH]        start daemon in background\n\
  agenthop down                      stop daemon\n\
  agenthop run [--config PATH]       run daemon in foreground\n\
  agenthop status [--config PATH]    daemon state + per-lane probe\n\
  agenthop doctor [--config PATH]    status + warp/port/env checks\n\
  agenthop hop [--force]             rotate WARP egress to a fresh IPv6 /64\n\
  agenthop vpn [ensure]              show VPN (WARP) status / repair & connect it\n\
  agenthop dashboard                 start daemon if needed, open dashboard in browser\n\
  agenthop env <powershell|bash|cmd> print env snippet for your agent/shell\n\
  agenthop env set-windows           persist user env vars (Windows)\n\
  agenthop env unset-windows         remove persisted user env vars (Windows)\n\
  agenthop env opencode              point OpenCode desktop service at this proxy\n\
  agenthop init                      write example config to the AgentHop home dir\n\
\n\
Any agent that respects HTTPS_PROXY / ALL_PROXY works: OpenCode, Claude Code,\n\
Codex, Cursor, Aider, Continue, curl, git, browsers (via SOCKS5 :18081), ...\n\
AgentHop never modifies any agent's own files."
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Extract --config
    let mut cfg_arg: Option<String> = None;
    let mut rest: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--config" && i + 1 < args.len() {
            cfg_arg = Some(args[i + 1].clone());
            i += 2;
        } else if let Some(v) = args[i].strip_prefix("--config=") {
            cfg_arg = Some(v.to_string());
            i += 1;
        } else {
            rest.push(args[i].clone());
            i += 1;
        }
    }

    let code = match rest.first().map(|s| s.as_str()) {
        None | Some("--help") | Some("-h") | Some("help") => {
            print_help();
            0
        }
        Some("init") => cmd_init(),
        Some("env") => {
            let shell = rest.get(1).map(|s| s.as_str()).unwrap_or("powershell");
            match load_config(cfg_arg.as_deref()) {
                Ok((cfg, _)) => cmd_env(&cfg, shell),
                Err(e) => {
                    eprintln!("{e}");
                    2
                }
            }
        }
        Some("down") => cmd_down(),
        Some(cmd @ ("run" | "up" | "status" | "doctor" | "hop" | "vpn" | "dashboard")) => {
            match load_config(cfg_arg.as_deref()) {
                Ok((cfg, path)) => match cmd {
                    "run" => cmd_run(cfg),
                    "up" => cmd_up(&cfg, &path),
                    "status" => cmd_status(&cfg),
                    "hop" => cmd_hop(&cfg, rest.iter().any(|a| a == "--force" || a == "-f")),
                    "vpn" => cmd_vpn(&cfg, rest.iter().any(|a| a == "ensure" || a == "repair")),
                    "dashboard" => cmd_dashboard(&cfg, &path),
                    _ => cmd_doctor(&cfg),
                },
                Err(e) => {
                    eprintln!("{e}");
                    2
                }
            }
        }
        Some(other) => {
            eprintln!("unknown command '{other}'");
            print_help();
            2
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opencode_service_env_points_at_daemon() {
        let cfg = Config::default();
        assert_eq!(
            opencode_service_env(&cfg),
            vec![
                (
                    "HTTPS_PROXY".to_string(),
                    "http://127.0.0.1:18080".to_string()
                ),
                (
                    "HTTP_PROXY".to_string(),
                    "http://127.0.0.1:18080".to_string()
                ),
                (
                    "NO_PROXY".to_string(),
                    "localhost,127.0.0.1,::1".to_string()
                ),
            ]
        );
    }
}
