//! Minimal line-based config (no external crates).
//!
//! Format:
//!   listen=127.0.0.1:18080
//!   socks_listen=127.0.0.1:18081
//!   default_lane=direct
//!   probe=one.one.one.one:443
//!   route=*.example.com>warp
//!   route=10.0.0.0/8>direct
//!
//!   [lane.direct]
//!   type=direct
//!
//!   [lane.warp]
//!   type=socks5
//!   addr=127.0.0.1:40000

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaneKind {
    Direct,
    Socks5,
    Http,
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
    /// Watch OpenCode's database for free-limit errors and auto-hop + resume.
    pub guard: bool,
    /// After a hop, send "continue" to the stuck chat automatically.
    pub auto_continue: bool,
    pub hop_cooldown_secs: u64,
    pub max_hops_per_hour: u32,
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
            guard: false,
            auto_continue: true,
            hop_cooldown_secs: 20,
            max_hops_per_hour: 10,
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
    matches!(v.trim().to_ascii_lowercase().as_str(), "on" | "true" | "yes" | "1")
}

fn err<T>(msg: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError(msg.into()))
}

impl Config {
    pub fn lane(&self, name: &str) -> Option<&Lane> {
        self.lanes.iter().find(|l| l.name == name)
    }

    /// Longest matching route pattern wins; fall back to the default lane.
    pub fn lane_for_host(&self, host: &str) -> String {
        let host_l = host.to_ascii_lowercase();
        let mut best: Option<(usize, &Route)> = None;
        for r in &self.routes {
            if pattern_matches(&r.pattern, &host_l) {
                let len = r.pattern.len();
                if best.map_or(true, |(blen, _)| len > blen) {
                    best = Some((len, r));
                }
            }
        }
        match best {
            Some((_, r)) => r.lane.clone(),
            None => self.default_lane.clone(),
        }
    }

    pub fn parse(text: &str) -> Result<Config, ConfigError> {
        let mut cfg = Config::default();
        cfg.lanes.clear();
        cfg.routes.clear();
        let mut current_lane: Option<String> = None;

        for (lineno, raw) in text.lines().enumerate() {
            let line = raw.trim();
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
                let lane = cfg
                    .lanes
                    .iter_mut()
                    .find(|l| &l.name == lane_name)
                    .unwrap();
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
                    other => return err(format!("line {}: unknown lane key '{other}'", lineno + 1)),
                }
                continue;
            }

            match key {
                "listen" => cfg.listen = value,
                "socks_listen" => cfg.socks_listen = value,
                "dashboard_listen" => cfg.dashboard_listen = value,
                "default_lane" => cfg.default_lane = value,
                "probe" => cfg.probe = value,
                "guard" => cfg.guard = parse_bool(&value),
                "auto_continue" => cfg.auto_continue = parse_bool(&value),
                "hop_cooldown_secs" => {
                    cfg.hop_cooldown_secs = value.parse().unwrap_or(cfg.hop_cooldown_secs)
                }
                "max_hops_per_hour" => {
                    cfg.max_hops_per_hour = value.parse().unwrap_or(cfg.max_hops_per_hour)
                }
                "route" => {
                    let Some((pattern, lane)) = value.split_once('>') else {
                        return err(format!(
                            "line {}: route must look like pattern>lane",
                            lineno + 1
                        ));
                    };
                    cfg.routes.push(Route {
                        pattern: pattern.trim().to_ascii_lowercase(),
                        lane: lane.trim().to_string(),
                    });
                }
                other => return err(format!("line {}: unknown key '{other}'", lineno + 1)),
            }
        }

        if cfg.lane(&cfg.default_lane).is_none()
            && !cfg.lanes.iter().any(|l| l.name == cfg.default_lane)
        {
            // An empty config section list is fine only if the default lane exists.
            if cfg.lanes.is_empty() {
                let d = cfg.default_lane.clone();
                cfg.lanes.push(Lane::direct(&d));
            } else {
                return err(format!(
                    "default_lane '{}' is not defined in [lane.*] sections",
                    cfg.default_lane
                ));
            }
        }
        for lane in &cfg.lanes {
            if lane.kind != LaneKind::Direct && lane.addr.is_empty() {
                return err(format!("lane '{}' of type {:?} needs addr=", lane.name, lane.kind));
            }
        }
        Ok(cfg)
    }
}

/// Patterns: `*` (all), `*.example.com` (subdomains), `example.com` (exact),
/// `10.*` style prefix patterns are intentionally not supported.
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
    }

    #[test]
    fn longest_route_wins() {
        let mut cfg = Config::default();
        cfg.routes = vec![
            Route { pattern: "*".into(), lane: "warp".into() },
            Route { pattern: "*.example.com".into(), lane: "direct".into() },
        ];
        assert_eq!(cfg.lane_for_host("a.example.com"), "direct");
        assert_eq!(cfg.lane_for_host("other.com"), "warp");
    }

    #[test]
    fn rejects_unknown_lane_type() {
        let text = "[lane.x]\ntype=carrier-pigeon\n";
        assert!(Config::parse(text).is_err());
    }
}
