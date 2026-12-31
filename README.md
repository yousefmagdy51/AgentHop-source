# AgentHop

A clean, agent-agnostic local proxy daemon for AI coding agents and dev tools —
with Cloudflare WARP hop, a free-limit guard for OpenCode, and a live web
dashboard. Written in pure Rust **stdlib** (zero crates, offline build).

Instead of patching or hijacking one specific tool, AgentHop is a small
standalone daemon listening **only on loopback**:

| Endpoint | Purpose |
|---|---|
| `http://127.0.0.1:18080` | HTTP proxy (CONNECT + plain HTTP) |
| `socks5://127.0.0.1:18081` | SOCKS5 proxy |
| `http://127.0.0.1:18082` | Web dashboard |

Any agent that respects `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` — OpenCode,
Claude Code, Codex, Cursor, Aider, Continue, curl, git, Python/Node scripts —
can be routed through it unchanged. Host rules send specific domains through
WARP and everything else direct, with automatic fallback.

> **Honest note:** the free-limit workaround follows openhop's premise that the
> free tier counts usage per internet address. OpenCode may change how it
> counts at any time. Use at your own risk and respect the providers' terms.

---

## Quick start (Windows 10 & 11)

**Requirements**

- **Any Windows 10 or Windows 11 PC** — 64-bit (x64) or 32-bit (x86), home or
  business editions, LTSC, and ARM64 devices (via Windows' built-in emulation).
  No Visual C++ redistributable, no `sqlite3.exe` and no Python are needed:
  the exes statically link the C runtime and use Windows' built-in SQLite
  (`winsqlite3.dll`) for OpenCode's database.
- [Cloudflare WARP](https://1.1.1.1/) installed (free) — this is the VPN that
  makes hopping possible. You do **not** have to connect it manually: AgentHop
  puts it in proxy mode, connects, and repairs it automatically.
  *Note:* Cloudflare ships WARP for 64-bit Windows only. On 32-bit Windows the
  proxy, routing, dashboard and configurable lanes all work, but WARP hopping
  is unavailable — add any other SOCKS5/HTTP VPN as a lane in `agenthop.conf`
  instead.
- [OpenCode](https://opencode.ai/) desktop installed — only needed for the
  automatic free-limit guard (proxy routing works without it).

**Run it**

1. Download this repository (green **Code → Download ZIP**) or the release ZIP
   from the **Releases** page, and extract it to any folder.
2. Double-click **`Start-AgentHop.bat`** (or run `.\start-agenthop.ps1` in
   PowerShell). It picks the right build for your Windows automatically —
   `agenthop.exe` (64-bit) or `agenthop-x86.exe` (32-bit / ARM64) — starts the
   daemon in the background and opens the dashboard at
   <http://127.0.0.1:18082>.
3. Point your agent at AgentHop (see below).
4. Leave it running. When an OpenCode chat hits the free limit, the guard
   detects it, hops WARP to a fresh IPv6 /64 address, clears the lock and sends
   `continue` to the chat automatically — watch it happen in **Activity**.

**Stop / check**

```powershell
.\agenthop.exe status    # daemon + lane probes (direct / warp)
.\agenthop.exe doctor    # full health check incl. VPN (WARP), OpenCode, SQLite backend
.\agenthop.exe vpn       # VPN (WARP) status; `vpn ensure` repairs & connects
.\agenthop.exe down      # stop the daemon
```

On 32-bit Windows use `.\agenthop-x86.exe` for the same commands.

### Point an agent at AgentHop

**Any terminal agent (Claude Code, Codex, Aider, curl, git, …)** — persist the
env vars for new terminals:

```powershell
.\agenthop.exe env set-windows
# HTTPS_PROXY=http://127.0.0.1:18080
# HTTP_PROXY=http://127.0.0.1:18080
# ALL_PROXY=socks5://127.0.0.1:18081
# NO_PROXY=localhost,127.0.0.1,::1
```

Or per session: `.\agenthop.exe env powershell` and paste the lines.

**OpenCode desktop** — point its background service at the proxy, then restart
OpenCode. The CLI lives at
`%LOCALAPPDATA%\Programs\ai.opencode.desktop\opencode-cli.exe`:

```powershell
$oc = "$env:LOCALAPPDATA\Programs\ai.opencode.desktop\opencode-cli.exe"
& $oc service set env HTTPS_PROXY http://127.0.0.1:18080
& $oc service set env HTTP_PROXY  http://127.0.0.1:18080
& $oc service set env NO_PROXY    localhost,127.0.0.1,::1
```

The one-command equivalent (uses whichever CLI `doctor` finds):
`.\agenthop.exe env opencode` — then still restart OpenCode completely
(including its background service) so it picks up the new env.

**Cursor** — in `%APPDATA%\Cursor\User\settings.json`:

```json
{
  "http.proxy": "http://127.0.0.1:18080",
  "http.proxySupport": "on"
}
```

**Antigravity (`agy.exe`)** — it honors `HTTPS_PROXY`; set the env vars in the
terminal before launching, or in a shortcut:

```powershell
$env:HTTPS_PROXY='http://127.0.0.1:18080'
$env:HTTP_PROXY='http://127.0.0.1:18080'
$env:NO_PROXY='localhost,127.0.0.1,::1'
agy.exe
```

**Limits, plainly:** the proxy routing + manual **Hop** work with any agent.
The *automatic* guard (detect limit → hop → send `continue`) is OpenCode-only
because it reads OpenCode's database and uses OpenCode's CLI. Grok/xAI, Cursor
and Antigravity/Google limits are tied to the account, not the IP — hopping
changes the egress route there, it does not reset their quota.

---

## v0.4.1 — Stronger hop retry & one-command OpenCode routing

- **Hop escalation** — if Cloudflare hands back the same IPv6 /64 after the
  first rotation (so the free limit stays in place), the hop now re-checks
  after a short warm-up, retries with fresh keys/endpoint and a longer
  reconnect gap, and only as a last resort creates a new WARP registration
  (new device identity → fresh address pool). Hops that succeed on the first
  cycle behave exactly as before.
- **`agenthop env opencode`** — points the OpenCode desktop background
  service at the proxy in one command. Previously this was a manual
  three-line `service set env` ritual that was easy to miss; without it the
  desktop app bypassed the proxy and a hop had no effect on its traffic.
- **`doctor`** now hints when the terminal proxy env does not point at this
  daemon, so that bypass is visible instead of silent.

## v0.4.0 — Runs on every Windows 10 & 11

- **No runtime prerequisites** — both exes statically link the MSVC C runtime
  (no `VCRUNTIME140.dll` / Visual C++ redistributable to install) and import
  only DLLs that ship with Windows.
- **64-bit + 32-bit builds** — `agenthop.exe` (x64) and `agenthop-x86.exe`
  (x86 for 32-bit Windows 10 and Windows on ARM). `Start-AgentHop.bat` /
  `start-agenthop.ps1` detect the OS architecture and launch the right one.
- **Built-in SQLite** — OpenCode's database is read/written through Windows'
  own `winsqlite3.dll` (loaded at runtime) instead of shelling out to
  `sqlite3.exe` or Python; those two stay as automatic fallbacks.
- **Works without `curl.exe`** — Windows 10 builds before 1803 have no curl;
  the hop egress check now falls back to a built-in HTTP-over-SOCKS5 request.
  `curl`, `warp-cli` and the OpenCode CLI are also located in more standard
  places (`ProgramW6432`, Sysnative/SysWOW64, PATH, versioned Rune folders).
- **Safer daemon control** — the PID file is verified against the real process
  image before `status`/`down` trust it (a recycled PID is never killed), and
  an install folder that is not writable (e.g. `Program Files`) automatically
  keeps its data in `%LOCALAPPDATA%\agenthop` instead.
- **Smaller fixes** — direct lanes accept IPv6 literal hosts, `vpn` output uses
  plain ASCII separators, `doctor` reports build architecture, SQLite backend,
  OpenCode DB path and curl location, and `build.ps1` builds + tests both
  architectures without ever stopping or starting a running AgentHop.

## v0.3.0 — VPN self-healing, batched guard & VPN dashboard card

- **VPN (Cloudflare WARP) is the engine behind hopping** — without it the
  egress address cannot change. AgentHop watches it and repairs it itself:
  starts the `CloudflareWARP` service if stopped, recreates a missing
  registration, forces `proxy` mode, reconnects a dropped tunnel and waits
  until the SOCKS lane (`127.0.0.1:40000`) actually accepts connections.
  Every hop runs this check first; so do `agenthop vpn ensure` and the
  dashboard's **Ensure VPN** button.
- **New `agenthop vpn [ensure]`** command and **dashboard VPN card** (live
  client/service/tunnel/SOCKS status, `GET/POST /api/vpn`).
- **Guard fixes** — one hop now serves every chat stuck at the limit (no
  self-colliding double hops / cooldown errors), a recent manual hop is
  reused instead of failing, failed hops back off instead of spamming, and
  chats that gave up get a fresh set of attempts after 10 minutes.
- **Proxy retries** — the routed lane is retried 3× with backoff during WARP
  reconnects before falling back to direct.
- **CLI fixes** — `agenthop up` refuses to start if any listener port is
  already in use, `doctor` reports full VPN health, and `dashboard` reliably
  opens Chrome/Edge/Firefox/Brave even when the Windows URL association is
  broken. `build.ps1` builds, tests and deploys in one step.

## v0.2.0 — WARP hop, free-limit guard & dashboard

- **`agenthop hop [--force]`** — rotates the WARP egress identity
  (`tunnel rotate-keys` + `endpoint reset` + reconnect) and verifies the
  IPv6 /64 block actually changed (via `curl` through the warp SOCKS lane).
  Cooldown + per-device last-hop timestamp pacing.
- **Guard** (`guard=on`) — polls OpenCode's database (read-only, via system
  `sqlite3` or Python's stdlib sqlite3) for chats whose latest message is a
  `provider.free-limit` idle error. On detection it hops WARP, clears the
  client-side lock rows in `drafts.sqlite` (history is never touched), sends
  `continue` via `opencode run --session <id> continue` through the local
  proxy, and verifies the chat resumed. Caps: 3 attempts/chat, configurable
  hops/hour with backoff. Toggleable live from the dashboard.
- **Dashboard** — embedded web UI (no external assets): proxy endpoints with
  copy buttons, lane probes, Hop button, guard toggle, live connections,
  activity feed, per-shell env snippets, Arabic explanations.

## Lanes & routing

- **direct** — dial the target directly.
- **warp** — Cloudflare WARP in proxy mode (`warp-cli mode proxy`, SOCKS5 at
  `127.0.0.1:40000`). It is the VPN used for hopping.
- **custom socks5 / http upstreams** — any other VPN/proxy that exposes a
  local SOCKS5 or HTTP port: add it as a lane and route domains to it.
- Host rules (`*.example.com>warp`) with longest-match wins, and automatic
  fallback: routed lane → default lane → direct.
- DNS for socks5 lanes is resolved remotely (domain form), anti-DNS-leak by
  default. The daemon refuses non-loopback listen addresses.

## Config

`agenthop.conf` next to the exe (or `--config PATH`). See
[`agenthop.example.conf`](agenthop.example.conf) — the included config routes
`opencode.ai`, `x.ai`, `cursor.sh` and Google/Antigravity API hosts through
WARP and keeps everything else direct.

```ini
listen=127.0.0.1:18080
socks_listen=127.0.0.1:18081
dashboard_listen=127.0.0.1:18082
default_lane=direct
guard=on
auto_continue=on
hop_cooldown_secs=20
max_hops_per_hour=10
route=*.opencode.ai>warp
route=opencode.ai>warp

[lane.direct]
type=direct

[lane.warp]
type=socks5
addr=127.0.0.1:40000
```

Home dir (pid, log, last-hop) is `data\` next to the exe (if that folder is
read-only, `%LOCALAPPDATA%\agenthop` is used instead); override with
`AGENTHOP_HOME`. Config lookup: `--config`, `./agenthop.conf`, next to the exe,
then `%LOCALAPPDATA%\agenthop\agenthop.conf`.

## Build (zero downloads)

Pure Rust **stdlib** — no crates, no registry access needed. Both builds
statically link the C runtime (see `.cargo/config.toml`):

```powershell
rustup target add i686-pc-windows-msvc   # once, for the 32-bit build
.\build.ps1                              # tests + builds x64 and x86, copies both exes here
# or manually:
cargo build --release --target x86_64-pc-windows-msvc   # -> target\x86_64-pc-windows-msvc\release\agenthop.exe (~830 KB)
cargo build --release --target i686-pc-windows-msvc     # -> target\i686-pc-windows-msvc\release\agenthop.exe (~690 KB)
```

The script never stops or starts an AgentHop process; stop a running daemon
from this folder manually if it is locking the exe.

## Usage

```text
agenthop up [--config PATH]        start daemon in background
agenthop down                      stop daemon
agenthop run [--config PATH]       run daemon in foreground
agenthop status [--config PATH]    daemon state + per-lane probe
agenthop doctor [--config PATH]    status + VPN/port/env/opencode checks
agenthop hop [--force]             rotate WARP egress to a fresh IPv6 /64
agenthop vpn [ensure]              show VPN (WARP) status / repair & connect
agenthop dashboard                 start daemon if needed, open dashboard
agenthop env <powershell|bash|cmd> print env snippet
agenthop env set-windows           persist user env vars (Windows)
agenthop env unset-windows         remove persisted user env vars
agenthop env opencode              point OpenCode desktop service at this proxy
agenthop init                      write example config to the home dir
```

## Layout

| File | Role |
|---|---|
| `src/main.rs` | CLI: up/down/run/status/doctor/hop/vpn/dashboard/env/init |
| `src/config.rs` | Line-based config parser + routing rules |
| `src/proxy.rs` | HTTP CONNECT/plain-HTTP + SOCKS5 servers, lane dialing + fallback, tunneling |
| `src/socks.rs` | SOCKS5 client handshake (upstream lanes), base64 |
| `src/warp.rs` | WARP hop, egress /64 verification, VPN health & self-healing |
| `src/db.rs` | OpenCode DB stuck-chat detection + drafts lock cleanup (winsqlite3.dll, fallback sqlite3/Python) |
| `src/guard.rs` | Guard loop: detect → hop → unlock → continue → verify |
| `src/dashboard.rs` / `src/dashboard.html` | Embedded web dashboard + JSON API |
| `src/state.rs` | Shared state, activity events, live connection log |
| `build.ps1` | Offline test + build + deploy for x64 and x86 (never restarts AgentHop) |
| `.cargo/config.toml` | Static C runtime flags (no VC++ redistributable needed) |
| `Start-AgentHop.bat` / `start-agenthop.ps1` | One-click launcher: picks x64/x86 build, starts daemon, opens dashboard |
| `agenthop.exe` | Prebuilt release binary (Windows x64) |
| `agenthop-x86.exe` | Prebuilt release binary (Windows x86 — 32-bit Windows 10, Windows on ARM) |

## Roadmap

- Tor lane (opt-in, spawn/manage a local tor process)
- Windows service / systemd / launchd registration
- Kill-switch (block direct egress when the selected lane is down)
- Per-agent profiles
- Subscription import for custom lanes

## License

MIT — see [LICENSE](LICENSE).
