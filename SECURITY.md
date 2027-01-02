# AgentHop Security Model (v0.5.0)

## Threat Model & Guarantees
1. **Loopback-only exposure:** All three listeners (`listen`, `socks_listen`, `dashboard_listen`) are parsed as `SocketAddr` and rejected unless `ip.is_loopback()` (`127.0.0.0/8` or `::1`).
2. **Fail-closed routing:** Every route targeting a non-direct lane defaults to `VpnRequired` (`fail-closed`). If the lane is down, the proxy returns `502 Bad Gateway` (HTTP) or general failure (SOCKS5) and never silently sends traffic directly.
3. **End-to-end TLS preservation:** HTTPS `CONNECT` is strictly a TCP tunnel; AgentHop never intercepts or terminates TLS.
4. **Dashboard CSRF protection:** Every `POST` endpoint requires a valid `Origin` (when sent), `Content-Type: application/json`, and the per-launch 128-bit random `X-AgentHop-Token` header verified in constant time.
5. **Safe DLL & tool loading:** `winsqlite3.dll` is loaded exclusively from absolute `%SystemRoot%` paths with `LOAD_LIBRARY_SEARCH_SYSTEM32`. Windows system utilities are resolved from `%SystemRoot%\System32\`.
6. **OpenCode data integrity:** `opencode.db` is opened strictly read-only (`SQLITE_OPEN_READONLY`). Legacy `drafts.sqlite` lock deletion is disabled by default (`clear_drafts_locks=off`).

## Known Limitations
- Automatic IPv6 `/64` hopping requires **Cloudflare WARP** to be installed manually by the user.
- AgentHop is designed for single-user loopback workstations; inbound local proxy ports (`18080`, `18081`) do not require proxy authentication.
- If `curl.exe` is missing, the built-in egress verifier falls back to plain HTTP over SOCKS5 (less trustworthy than HTTPS `curl.exe`).
