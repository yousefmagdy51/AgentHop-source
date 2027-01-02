# AgentHop v0.5.0 — Release Notes

## Security Fixes
- **Fail-closed VPN routing (H-1):** Non-direct routes default to `VpnRequired` (`fail-closed`). When the VPN lane is unavailable, AgentHop returns `502 Bad Gateway` instead of silently leaking traffic via `direct`. Explicit `:allow_fallback` or global `allow_direct_fallback=on` can opt in per route.
- **Dashboard CSRF & DNS rebinding protection (H-2):** Added per-launch 128-bit CSPRNG token (`X-AgentHop-Token`, constant-time check), strict `Host` validation, `Origin` validation, `Content-Type: application/json` enforcement on all `POST` endpoints, plus `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Cache-Control: no-store`.
- **Secure Windows DLL loading (H-3):** Removed bare `"winsqlite3.dll"` lookup. SQLite is loaded strictly from absolute `%SystemRoot%\Sysnative|System32|SysWOW64\winsqlite3.dll` using `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)`.
- **Strict config & loopback validation (M-1, M-5):** `listen`, `socks_listen`, and `dashboard_listen` are strictly parsed as `SocketAddr` and required to be loopback in both `up` and `run`. Routes referencing undefined lanes are rejected at startup.
- **System32 binary resolution (M-4):** `sc.exe`, `net.exe`, `taskkill.exe`, `tasklist.exe`, `setx.exe`, `reg.exe`, and `cmd.exe` are resolved via `%SystemRoot%\System32\`.
- **SOCKS5 credential bounds (L-1):** Rejects username/password longer than 255 bytes instead of truncating.
- **Removed public free proxy credentials from default `agenthop.conf`.**

## Reliability & OpenCode Data Safety
- **VPN state machine:** Added `DIRECT_ALLOWED`, `VPN_REQUIRED`, `VPN_CONNECTING`, `VPN_CONNECTED`, `VPN_DEGRADED`, `VPN_UNAVAILABLE`, and `RECOVERY_PENDING`.
- **Cached VPN health checks:** `GET /api/vpn` caches results (`vpn_health_cache_secs=10`) to stop spawning `sc`/`warp-cli` every 2s.
- **Connection limits & timeouts (M-2):** Added RAII `ConnSlot` enforcing `max_connections=256`, `header_timeout_secs=15`, and `idle_timeout_secs=120`.
- **Log rotation:** Rotates `agenthop.log` to `agenthop.log.1` when exceeding `log_max_bytes` (default 2 MB).
- **Atomic `last_hop.txt` writes (L-4).**
- **Exponential backoff (L-5):** Guard backs off `30s -> 60s -> 120s -> 240s -> 300s` on transient hop failures and pauses when `warp-cli` is missing.
- **Non-destructive OpenCode default:** `clear_drafts_locks` now defaults to `off` — AgentHop never writes to `opencode.db` or `drafts.sqlite` unless explicitly enabled.

## Upgrade & Rollback
- Backup of `v0.4.2` source, config, and binaries is stored in the timestamped backup directory created before release.
- To roll back: run `.\agenthop.exe down`, restore the backup files, and restart the previous executable.
