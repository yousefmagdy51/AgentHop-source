//! Minimal line-based config (no external crates).
//!
//! Security defaults (v0.5.0):
//!   - All listeners must parse as loopback `SocketAddr` (`127.0.0.1:PORT` or `[::1]:PORT`).
//!   - Every route must reference a declared `[lane.*]` section (no silent fallback on typos).
//!   - Routes targeting non-direct lanes are FAIL-CLOSED (`VpnRequired`) by default unless
//!     explicitly marked `:allow_fallback` or global `allow_direct_fallback=on`.
//!   - `clear_drafts_locks` defaults to `off` (never modifies OpenCode `drafts.sqlite`).

use std::fmt;
use std::net::SocketAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaneKind {
    Direct,
    Socks5,
    Http,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutePolicy {
    /// Route may exit directly (either lane is `direct` or explicit fallback permitted).
    DirectAllowed,
    /// Route MUST exit through the configured VPN/proxy lane; NEVER fall back to `direct`.
    VpnRequired,
}

impl RoutePolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            RoutePolicy::DirectAllowed => "direct-allowed",
            RoutePolicy::VpnRequired => "fail-closed",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Lane {
    pub name: String,
    pub kind: LaneKind,
    /// Upstream address for socks5/http lanes, e.g. "127.0.0.1:40000".
    pub addr: String,
    pub username: String,
    pub password: String,
}

impl Lane {
    pub fn direct(name: &str) -> Self {
        Lane {
            name: name.to_string(),
            kind: LaneKind::Direct,
            addr: String::new(),
            username: String::new(),
            password: String::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Route {
    pub pattern: String,
    pub lane: String,
    pub policy: RoutePolicy,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub listen: String,
    pub socks_listen: String,
    pub dashboard_listen: String,
    pub default_lane: String,
    pub probe: String,
    pub lanes: Vec<Lane>,
    pub routes: Vec<Route>,
    /// Global escape hatch allowing non-direct lanes to fall back to `direct`.
    /// Defaults to `false` (fail-closed) in v0.5.0.
    pub allow_direct_fallback: bool,
    /// Watch OpenCode's database (read-only) for free-limit errors.
    pub guard: bool,
    /// After a successful hop, send "continue" to the stuck chat automatically.
    pub auto_continue: bool,
    /// Opt-in legacy cleanup for `drafts.sqlite` lock rows. Defaults to `false`.
    pub clear_drafts_locks: bool,
    pub hop_cooldown_secs: u64,
    pub max_hops_per_hour: u32,
    /// Maximum concurrent inbound proxy connections.
    pub max_connections: usize,
    /// Timeout for reading HTTP request headers or SOCKS5 handshake.
    pub header_timeout_secs: u64,
    /// Idle read/write timeout on active tunnel sockets.
    pub idle_timeout_secs: u64,
    /// Cache TTL for `vpn_status_cached` to avoid subprocess spam from dashboard polling.
    pub vpn_health_cache_secs: u64,
    /// Rotate daemon log when exceeding this size in bytes.
    pub log_max_bytes: u64,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            listen: "127.0.0.1:18080".to_string(),
            socks_listen: "127.0.0.1:18081".to_string(),
            dashboard_listen: "127.0.0.1:18082".to_string(),
            default_lane: "direct".to_string(),
            probe: "one.one.one.one:443".to_string(),
            lanes: vec![
                Lane::direct("direct"),
                Lane {
                    name: "warp".to_string(),
                    kind: LaneKind::Socks5,
                    addr: "127.0.0.1:40000".to_string(),
                    username: String::new(),
                    password: String::new(),
                },
            ],
            routes: Vec::new(),
            allow_direct_fallback: false,
            guard: false,
            auto_continue: true,
            clear_drafts_locks: false,
            hop_cooldown_secs: 20,
            max_hops_per_hour: 10,
            max_connections: 256,
            header_timeout_secs: 15,
            idle_timeout_secs: 120,
            vpn_health_cache_secs: 10,
            log_max_bytes: 2 * 1024 * 1024,
        }
    }
}

#[derive(Debug)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "config error: {}", self.0)
    }
}

impl std::error::Error for ConfigError {}

pub fn parse_bool(v: &str) -> bool {
    matches!(
        v.trim().to_ascii_lowercase().as_str(),
        "on" | "true" | "yes" | "1"
    )
}

/// Strictly parse a listener address and verify it binds loopback only.
pub fn parse_loopback_addr(addr: &str) -> Result<SocketAddr, String> {
    let trimmed = addr.trim();
    let sa: SocketAddr = trimmed
        .parse()
        .map_err(|_| format!("invalid listener address '{trimmed}': must be a literal IP:PORT such as 127.0.0.1:18080 or [::1]:18080"))?;
    if !sa.ip().is_loopback() {
        return Err(format!(
            "refusing non-loopback listener address '{trimmed}': AgentHop binds loopback (127.0.0.0/8 or ::1) only"
        ));
    }
    Ok(sa)
}

fn err<T>(msg: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError(msg.into()))
}

impl Config {
    pub fn lane(&self, name: &str) -> Option<&Lane> {
        self.lanes.iter().find(|l| l.name == name)
    }

    /// True if any configured route or default lane targets the named lane.
    pub fn uses_lane(&self, name: &str) -> bool {
        self.default_lane == name || self.routes.iter().any(|r| r.lane == name)
    }

    /// Longest matching route pattern wins; falls back to the default lane.
    #[cfg(test)]
    pub fn lane_for_host(&self, host: &str) -> String {
        self.route_for_host(host).0
    }

    /// Return `(lane_name, RoutePolicy)` for the given host.
    pub fn route_for_host(&self, host: &str) -> (String, RoutePolicy) {
        let host_l = host.to_ascii_lowercase();
        let host_l = host_l.trim_end_matches('.');
        let mut best: Option<(usize, &Route)> = None;
        for r in &self.routes {
            if pattern_matches(&r.pattern, host_l) {
                let len = r.pattern.len();
                if best.is_none_or(|(blen, _)| len > blen) {
                    best = Some((len, r));
                }
            }
        }
        match best {
            Some((_, r)) => (r.lane.clone(), r.policy),
            None => {
                let policy = match self.lane(&self.default_lane) {
                    Some(l) if l.kind == LaneKind::Direct => RoutePolicy::DirectAllowed,
                    Some(_) if self.allow_direct_fallback => RoutePolicy::DirectAllowed,
                    _ => RoutePolicy::VpnRequired,
                };
                (self.default_lane.clone(), policy)
            }
        }
    }

    /// Validate all listener addresses and route/lane invariants.
    pub fn validate(&self) -> Result<(), ConfigError> {
        for (label, addr) in [
            ("listen", &self.listen),
            ("socks_listen", &self.socks_listen),
            ("dashboard_listen", &self.dashboard_listen),
        ] {
            if addr.is_empty() || addr == "none" {
                continue;
            }
            parse_loopback_addr(addr).map_err(|e| ConfigError(format!("{label}: {e}")))?;
        }
        // Two listeners on the same address would leave a half-dead daemon
        // (the second bind fails inside its thread while the first runs on).
        let mut seen: Vec<&str> = Vec::new();
        for addr in [&self.listen, &self.socks_listen, &self.dashboard_listen] {
            if addr.is_empty() || addr == "none" {
                continue;
            }
            if seen.contains(&addr.as_str()) {
                return err(format!(
                    "duplicate listener address '{addr}': listen, socks_listen and dashboard_listen must differ"
                ));
            }
            seen.push(addr.as_str());
        }

        if self.lane(&self.default_lane).is_none() {
            return err(format!(
                "default_lane '{}' is not defined in [lane.*] sections",
                self.default_lane
            ));
        }

        for lane in &self.lanes {
            if lane.kind != LaneKind::Direct && lane.addr.is_empty() {
                return err(format!(
                    "lane '{}' of type {:?} needs addr=",
                    lane.name, lane.kind
                ));
            }
            if lane.username.is_empty() && !lane.password.is_empty() {
                return err(format!(
                    "lane '{}' sets password= without username= (auth would be silently ignored)",
                    lane.name
                ));
            }
            if lane.kind == LaneKind::Socks5
                && (lane.username.len() > 255 || lane.password.len() > 255)
            {
                return err(format!(
                    "lane '{}' username/password must be <= 255 bytes",
                    lane.name
                ));
            }
        }

        for r in &self.routes {
            if self.lane(&r.lane).is_none() {
                return err(format!(
                    "route '{}' references undefined lane '{}' (declare [lane.{}] or fix typo)",
                    r.pattern, r.lane, r.lane
                ));
            }
        }

        if self.max_connections == 0 || self.max_connections > 4096 {
            return err("max_connections must be between 1 and 4096");
        }
        Ok(())
    }

    pub fn parse(text: &str) -> Result<Config, ConfigError> {
        let mut cfg = Config::default();
        cfg.lanes.clear();
        cfg.routes.clear();
        let mut current_lane: Option<String> = None;
        let mut raw_routes: Vec<(usize, String, String, Option<RoutePolicy>)> = Vec::new();

        for (lineno, raw) in text.lines().enumerate() {
            let line = raw.trim().trim_start_matches('\u{feff}');
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                let inner = &line[1..line.len() - 1];
                match inner.strip_prefix("lane.") {
                    Some(name) if !name.trim().is_empty() => {
                        current_lane = Some(name.trim().to_string());
                    }
                    _ => return err(format!("line {}: unknown section [{inner}]", lineno + 1)),
                }
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                return err(format!("line {}: expected key=value", lineno + 1));
            };
            let key = key.trim();
            let value = value.trim().to_string();

            if let Some(lane_name) = &current_lane {
                if !cfg.lanes.iter().any(|l| &l.name == lane_name) {
                    cfg.lanes.push(Lane {
                        name: lane_name.clone(),
                        kind: LaneKind::Direct,
                        addr: String::new(),
                        username: String::new(),
                        password: String::new(),
                    });
                }
                let lane = cfg.lanes.iter_mut().find(|l| &l.name == lane_name).unwrap();
                match key {
                    "type" => {
                        lane.kind = match value.as_str() {
                            "direct" => LaneKind::Direct,
                            "socks5" => LaneKind::Socks5,
                            "http" => LaneKind::Http,
                            other => {
                                return err(format!(
                                    "line {}: unknown lane type '{other}'",
                                    lineno + 1
                                ))
                            }
                        }
                    }
                    "addr" => lane.addr = value,
                    "username" => lane.username = value,
                    "password" => lane.password = value,
                    other => {
                        return err(format!("line {}: unknown lane key '{other}'", lineno + 1))
                    }
                }
                continue;
            }

            match key {
                "listen" => cfg.listen = value,
                "socks_listen" => cfg.socks_listen = value,
                "dashboard_listen" => cfg.dashboard_listen = value,
                "default_lane" => cfg.default_lane = value,
                "probe" => cfg.probe = value,
                "allow_direct_fallback" => cfg.allow_direct_fallback = parse_bool(&value),
                "guard" => cfg.guard = parse_bool(&value),
                "auto_continue" => cfg.auto_continue = parse_bool(&value),
                "clear_drafts_locks" => cfg.clear_drafts_locks = parse_bool(&value),
                "hop_cooldown_secs" => {
                    cfg.hop_cooldown_secs = value.parse().map_err(|_| {
                        ConfigError(format!("line {}: invalid hop_cooldown_secs", lineno + 1))
                    })?
                }
                "max_hops_per_hour" => {
                    cfg.max_hops_per_hour = value.parse().map_err(|_| {
                        ConfigError(format!("line {}: invalid max_hops_per_hour", lineno + 1))
                    })?
                }
                "max_connections" => {
                    cfg.max_connections = value.parse().map_err(|_| {
                        ConfigError(format!("line {}: invalid max_connections", lineno + 1))
                    })?
                }
                "header_timeout_secs" => {
                    cfg.header_timeout_secs = value.parse().map_err(|_| {
                        ConfigError(format!("line {}: invalid header_timeout_secs", lineno + 1))
                    })?
                }
                "idle_timeout_secs" => {
                    cfg.idle_timeout_secs = value.parse().map_err(|_| {
                        ConfigError(format!("line {}: invalid idle_timeout_secs", lineno + 1))
                    })?
                }
                "vpn_health_cache_secs" => {
                    cfg.vpn_health_cache_secs = value.parse().map_err(|_| {
                        ConfigError(format!(
                            "line {}: invalid vpn_health_cache_secs",
                            lineno + 1
                        ))
                    })?
                }
                "log_max_bytes" => {
                    cfg.log_max_bytes = value.parse().map_err(|_| {
                        ConfigError(format!("line {}: invalid log_max_bytes", lineno + 1))
                    })?
                }
                "route" => {
                    let Some((pattern, target)) = value.split_once('>') else {
                        return err(format!(
                            "line {}: route must look like pattern>lane[:strict|fail_closed|allow_fallback]",
                            lineno + 1
                        ));
                    };
                    let target = target.trim();
                    let (lane_name, explicit_policy) = match target.split_once(':') {
                        Some((ln, pol)) => {
                            let p = match pol.trim().to_ascii_lowercase().as_str() {
                                "strict" | "fail_closed" | "fail-closed" | "vpn_required" => {
                                    RoutePolicy::VpnRequired
                                }
                                "allow_fallback" | "allow-fallback" | "direct_allowed" => {
                                    RoutePolicy::DirectAllowed
                                }
                                other => {
                                    return err(format!(
                                        "line {}: unknown route policy '{other}' (use strict|allow_fallback)",
                                        lineno + 1
                                    ))
                                }
                            };
                            (ln.trim().to_string(), Some(p))
                        }
                        None => (target.to_string(), None),
                    };
                    raw_routes.push((
                        lineno + 1,
                        pattern.trim().to_ascii_lowercase(),
                        lane_name,
                        explicit_policy,
                    ));
                }
                other => return err(format!("line {}: unknown key '{other}'", lineno + 1)),
            }
        }

        if cfg.lanes.is_empty() {
            let d = cfg.default_lane.clone();
            cfg.lanes.push(Lane::direct(&d));
        }

        for (lineno, pattern, lane_name, explicit_policy) in raw_routes {
            let Some(lane) = cfg.lane(&lane_name) else {
                return err(format!(
                    "line {lineno}: route '{pattern}' references undefined lane '{lane_name}'"
                ));
            };
            let policy = match explicit_policy {
                Some(p) => p,
                None if lane.kind == LaneKind::Direct => RoutePolicy::DirectAllowed,
                None if cfg.allow_direct_fallback => RoutePolicy::DirectAllowed,
                None => RoutePolicy::VpnRequired,
            };
            cfg.routes.push(Route {
                pattern,
                lane: lane_name,
                policy,
            });
        }

        cfg.validate()?;
        Ok(cfg)
    }
}

/// Patterns: `*` (all), `*.example.com` (subdomains), `example.com` (exact).
pub fn pattern_matches(pattern: &str, host_l: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return host_l == suffix || host_l.ends_with(&format!(".{suffix}"));
    }
    host_l == pattern
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_example() {
        let text = "\
listen=127.0.0.1:18080
default_lane=warp
route=*.local>direct
[lane.direct]
type=direct
[lane.warp]
type=socks5
addr=127.0.0.1:40000
";
        let cfg = Config::parse(text).unwrap();
        assert_eq!(cfg.listen, "127.0.0.1:18080");
        assert_eq!(cfg.lane_for_host("api.local"), "direct");
        assert_eq!(cfg.lane_for_host("anything.example.com"), "warp");
        assert_eq!(
            cfg.route_for_host("api.local").1,
            RoutePolicy::DirectAllowed
        );
        assert_eq!(
            cfg.route_for_host("anything.example.com").1,
            RoutePolicy::VpnRequired
        );
    }

    #[test]
    fn longest_route_wins() {
        let mut cfg = Config::default();
        cfg.routes = vec![
            Route {
                pattern: "*".into(),
                lane: "warp".into(),
                policy: RoutePolicy::VpnRequired,
            },
            Route {
                pattern: "*.example.com".into(),
                lane: "direct".into(),
                policy: RoutePolicy::DirectAllowed,
            },
        ];
        assert_eq!(cfg.lane_for_host("a.example.com"), "direct");
        assert_eq!(cfg.lane_for_host("other.com"), "warp");
    }

    #[test]
    fn rejects_unknown_lane_type() {
        let text = "[lane.x]\ntype=carrier-pigeon\n";
        assert!(Config::parse(text).is_err());
    }

    #[test]
    fn rejects_route_referencing_unknown_lane() {
        let text = "\
default_lane=direct
route=*.opencode.ai>nonexistent
[lane.direct]
type=direct
";
        let err = Config::parse(text).unwrap_err();
        assert!(err.to_string().contains("nonexistent"));
    }

    #[test]
    fn rejects_non_loopback_listeners() {
        for bad in [
            "listen=0.0.0.0:18080",
            "socks_listen=192.168.1.5:18081",
            "dashboard_listen=0.0.0.0:18082",
            "listen=localhost.evil.com:18080",
        ] {
            let text = format!("{bad}\n[lane.direct]\ntype=direct\n");
            assert!(Config::parse(&text).is_err(), "expected reject for {bad}");
        }
    }

    #[test]
    fn accepts_ipv6_loopback_listener() {
        let text = "listen=[::1]:18080\n[lane.direct]\ntype=direct\n";
        assert!(Config::parse(text).is_ok());
    }

    #[test]
    fn non_direct_route_defaults_to_fail_closed() {
        let text = "\
default_lane=direct
route=*.opencode.ai>warp
route=*.example.com>warp:allow_fallback
[lane.direct]
type=direct
[lane.warp]
type=socks5
addr=127.0.0.1:40000
";
        let cfg = Config::parse(text).unwrap();
        assert_eq!(
            cfg.route_for_host("models.opencode.ai"),
            ("warp".into(), RoutePolicy::VpnRequired)
        );
        assert_eq!(
            cfg.route_for_host("api.example.com"),
            ("warp".into(), RoutePolicy::DirectAllowed)
        );
        assert_eq!(
            cfg.route_for_host("other.test"),
            ("direct".into(), RoutePolicy::DirectAllowed)
        );
    }

    #[test]
    fn clear_drafts_locks_defaults_off() {
        let cfg = Config::default();
        assert!(!cfg.clear_drafts_locks);
        assert!(!cfg.allow_direct_fallback);
    }
}
