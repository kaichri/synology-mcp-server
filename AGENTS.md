# Repository Agent Instructions (`synology-mcp-server`)

Concise project-specific engineering conventions for coding agents working in this repository.

## Architecture & Integration Principles

- **Prefer native existing interfaces over custom implementations:** Before building a custom client or sidecar, check what the target service already ships in the deployed version.
- **Keep CK MCP as the central integration point:** Avoid extra MCP servers, external relay services, SSH/Docker-exec bridges, or direct database/JSON file manipulation.
- **Optional Worker MCP upstream (`worker_client.py`):** `worker_execute` calls a separate Worker MCP container over the dedicated `external` Docker network `ck-worker-internal` only — never through the DSM reverse proxy and never via a new public hostname or port. Keep it optional (an unset `WORKER_MCP_URL` must never break startup, healthchecks or other tools), keep one tool call equal to one upstream order (no retry, no fallback, a refused or timed-out order is never resent), authenticate internally with a dedicated Worker client token that has the single scope `worker:execute`, and never forward external OAuth tokens to the worker. The tool stays hidden on the unauthenticated LAN listener *and* is refused server-side there; externally it requires `mcp:write` (54 external tools registered by default, 55 with optional web_search_multi; 48 visible to a normal grant by default, 49 with it; 29 LAN tools; the 25 OAuth-only tools hidden on LAN are the eight Worker tools, the two [forum tools](docs/telegram-forum.md) and the 15 OpenPortfolio tools, plus optional web_search_multi). Never log or echo the service token, and keep rollback independent of the shared network (the previous `docker-compose.yml` references neither the network nor the secret file). See [README](README.md#worker-mcp-delegation-internal-network).
- **Optional OpenPortfolio REST upstream (`openportfolio_client.py`):** CK MCP is a technical API client of the existing OpenPortfolio REST API (`/api/v1`); OpenPortfolio has no MCP endpoint and CK MCP never touches its database. Keep it optional (unset `OPENPORTFOLIO_URL` must never break startup or other tools), HTTPS only with certificate verification (never `verify=False`; private CA only via `OPENPORTFOLIO_CA_FILE`), no redirects, no retries, bounded deadlines and response sizes. All `openportfolio_*` tools are OAuth-only (hidden and refused on LAN) and require an allowlisted operator (`OPENPORTFOLIO_OPERATORS`, sha256 `ck_owner` digests; empty = disabled). Use two separate OpenPortfolio keys: read (`portfolio:read`) and write (`operations:prepare`, `imports:preview`). Writes are only proposals that the OpenPortfolio owner approves in the OpenPortfolio UI; never add a tool that approves, executes or books directly, and never add a mapping to direct OpenPortfolio write routes. Keep `OPERATION_KINDS` in sync with OpenPortfolio's operation registry. The Parqet connector is separate from CK MCP and stays untouched. See [docs/openportfolio-integration.md](docs/openportfolio-integration.md).
- **OpenClaw integration (`v2026.10.8`):**
  - Do **not** upgrade OpenClaw solely for the official MCP Relay (high migration/DSM-kernel risk, unnecessary for cron administration).
  - Prefer the bundled **`admin-http-rpc`** plugin (`POST /api/v1/admin/rpc` via existing `httpx`) over a custom WebSocket RPC client unless WebSocket-only methods are explicitly requested.
  - Keep OpenClaw optional (`OPENCLAW_URL` / `OPENCLAW_GATEWAY_TOKEN` / `OPENCLAW_RESOURCES_REGISTRY` unset must never break server startup or other MCP tools).
  - **Generic job resource management (`openclaw_resources.py`):** Use the 3 generic tools (`openclaw_resources_list`, `openclaw_resource_get`, `openclaw_resource_update`) backed by a read-only server-side registry (`openclaw-resources.json`, ignored in Git) rather than adding per-job MCP tools or arbitrary file-path access. Strictly separate executable code, declarative JSON configs, and runtime state/baselines, and never share mutable baseline files across independent monitor groups. Never return a root-level `"content"` key inside MCP tool JSON payloads (ChatGPT's MCP parser collides with `CallToolResult.content` and drops the payload to `{}`; use `"data"` + `"mediaType"`). Keep executable scripts and runtime status/baseline files strictly read-only (`:ro` mount), preserve external mounted production configs across all future deployments, and never make News Monitor feed URLs writable before replacing `execSync(curl)` with native `fetch()` plus SSRF/redirect/DNS-rebinding defenses.
  - See [docs/openclaw-integration.md](docs/openclaw-integration.md) for the full ADR, RPC allowlist, resource registry design, security model, and remaining hardening items.

## Security & Public Repository Hygiene

- **Never commit real deployment details or secrets:** Keep real NAS IPs, hostnames, SSH ports, usernames, Telegram chat IDs, job IDs, API keys, gateway tokens, and Argon2id hashes strictly in ignored local files (`.env`, `config.env`, `secrets/`) or machine-local agent docs. Use generic placeholders (`mcp.example.com`, `<NAS_LAN_IP>`) in tracked files.
- **Preserve OAuth & scope boundaries:** External tools enforce their required scope server-side in `listeners.py`: `mcp:read`, `mcp:write`, or the operator-only Worker admin scopes `mcp:admin:read` / `mcp:admin:write`, in addition to the relevant integration gates (`OPENCLAW_ALLOW_WRITE`, `OPENCLAW_ALLOW_RESOURCE_WRITE`, Worker admin tokens, operator allowlists and the explicit `WORKER_MCP_ALLOW_ADMIN_WRITE=true` opt-in for admin writes). Normal master clients keep only `worker_execute` and the bounded `worker_status` precheck; admin tools are hidden from their `tools/list`. OAuth-only Worker/forum tools stay hidden and refused on the LAN listener; legacy static bearer tokens remain read-only; `openrouter_get` also requires an authenticated OAuth identity.
- **Never commit or delete untracked personal files** present in the local workspace root.

## OAuth & Network Troubleshooting Heuristics

- **Check TCP and HTTPS reachability before debugging OAuth or MCP:** If MCP read calls from ChatGPT succeed while browser-based OAuth authorization from the local LAN times out, suspect **NAT-Loopback / Split-DNS** first rather than OAuth, Reverse Proxy, or MCP bugs.
- **HTTP 404 on `/` is a positive reachability signal:** During `curl --resolve <host>:443:<lan-ip> https://<host>/` tests, an HTTP 404 from nginx proves working TLS and reverse-proxy routing (only `/mcp`, `/oauth/*`, and `/.well-known/*` exist).
- **Known local workaround:** A temporary `hosts`-file entry mapping the public hostname to the NAS LAN IP unblocks LAN browser OAuth; Split-DNS is the recommended permanent fix. See [docs/openclaw-integration.md](docs/openclaw-integration.md#5-oauth-browser-troubleshooting-nat-loopback--split-dns).
- **After deploying new tools or scopes:** Remind the user to refresh Tool Discovery / reconnect the MCP connector in ChatGPT so new tools and `mcp:write` consent take effect. Admin scopes are never requested by normal connectors; an operator needs a separate grant that explicitly requests `mcp:read` plus the admin scope.

## Release policy (risk-based)

- Critical and High findings with real security relevance block a release.
- Medium findings are judged by concrete reachability, impact and existing safeguards.
- Low and Informational findings are documented and moved to the maintenance backlog.
- Do not re-investigate purely theoretical risks without concrete indications, and do not reopen completed audits while the audited artifacts are unchanged.
- Actual credential disclosure, authentication bypass, privilege escalation, data loss, wrong source attribution and significant operational regressions stay release blockers.
- Explicitly agreed release conditions and the existing security and deployment gates stay binding. The goal is a sufficiently secure, stable release, not theoretical perfection.

## NAS administration

Use the installed shared `nas-admin/local_cli.py` and [NAS runbook](docs/nas-deployment-management.md) for `ck-mcp`. Local checks, read operations and plans are allowed within the assigned task. Before `install` or `apply`, present the plan, target, affected services, downtime, backup scope and recovery implications. Require explicit operator approval in this conversation for that specific plan. Pass its unchanged digest via `--approved` once. Never infer consent from a digest, a worker response, a prior deployment or a failed attempt. After interruption read status and obtain new approval for any write including recovery or rollback. Legacy interactive sudo is reserved for explicitly authorized emergency recovery.

## Verification

- Run the full offline test suite (`python -m pytest -q`) before committing, including end-to-end MCP transport/OAuth tests in addition to internal unit tests; keep `tests/tool_schemas.json` synchronized with all exposed MCP tools.
- Pure documentation commits do not require redeploying the Synology container.
