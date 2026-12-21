# OpenClaw Integration (`admin-http-rpc`)

Native, optional integration between **Synology MCP Server** and a self-hosted or private-network **OpenClaw** instance (`v2026.10.8`) running on the same NAS or private network.

## 1. Architecture Decision

### Chosen Architecture

```text
ChatGPT -> Synology MCP Server (Python 3.14.11 / httpx) -> OpenClaw admin-http-rpc (POST /api/v1/admin/rpc, private LAN) -> Native OpenClaw Cron Scheduler -> Telegram
```

- **OpenClaw version:** `v2026.10.8` (no upgrade or state migration required; the bundled `admin-http-rpc` plugin has shipped with OpenClaw since May 2026 and is already present in `v2026.10.8`).
- **Transport & dependencies:** Stateless JSON-over-HTTP via the already installed `httpx==0.28.1` (**zero new Python dependencies**).
- **Authentication:** Private-network `Authorization: Bearer <OPENCLAW_GATEWAY_TOKEN>` stored server-side only (`config.env` / `OPENCLAW_GATEWAY_TOKEN_FILE`).
- **Original scope:** Phase A (status & cron reads), Phase B (cron CRUD & manual run), and `agents.list` — **9 MCP tools** in total. General agent conversation and session management (Phase C) are intentionally out of scope.

### Evaluated & Rejected Alternatives

| Alternative | Reason Rejected |
| :--- | :--- |
| **Official OpenClaw MCP Relay** | Requires upgrading OpenClaw, carries significant state/agent schema migration and DSM kernel compatibility risks, has open ChatGPT OAuth issues, adds an external relay service, and does not provide a direct cron CRUD interface. |
| **Custom Gateway WebSocket RPC Client** | Adds a new Python dependency (`websockets`), Ed25519 device identity & challenge-response signing, one-time device pairing, device-token persistence, and reconnect/heartbeat state management — unnecessary complexity when `admin-http-rpc` already exists in `v2026.10.8`. |
| **HTTP `POST /tools/invoke`** | Hard-denies `cron`, `gateway`, `nodes`, and `sessions_send` by default; less suitable for structured cron administration than the dedicated `admin-http-rpc` control-plane plugin. |
| **Telegram as Agent Bridge** | Unnecessary indirect channel with extra auth/correlation complexity and non-deterministic job management. |

## 2. MCP Tools & OpenClaw RPC Mapping

| MCP Tool | OpenClaw RPC Method(s) | External OAuth Scope | Annotations |
| :--- | :--- | :--- | :--- |
| `openclaw_topics_get` | `config.get`, `status`, `cron.list`, `channels.status` and Bot API reads | `mcp:read` | OAuth listener only |
| `openclaw_topics_update` | Forum checks, `cron.get`, `cron.add`, `cron.update`, Bot API and registry | **`mcp:write`** | One-time plan, OAuth listener only |
| `openclaw_status` | `health`, `status`, `cron.status` | `mcp:read` | `readOnly=true, idempotent=true` |
| `openclaw_agents_list` | `agents.list` | `mcp:read` | `readOnly=true, idempotent=true` |
| `openclaw_cron_list` | `cron.list` | `mcp:read` | `readOnly=true, idempotent=true` |
| `openclaw_cron_get` | `cron.get` | `mcp:read` | `readOnly=true, idempotent=true` |
| `openclaw_cron_runs` | `cron.runs` | `mcp:read` | `readOnly=true, idempotent=true` |
| `openclaw_cron_add` | `cron.add` | **`mcp:write`** | `readOnly=false, destructive=false` |
| `openclaw_cron_update` | `cron.update` | **`mcp:write`** | `readOnly=false, destructive=false` |
| `openclaw_cron_remove` | `cron.remove` | **`mcp:write`** | `readOnly=false, destructive=true` |
| `openclaw_cron_run` | `cron.run` | **`mcp:write`** | `readOnly=false, destructive=false` |

## 3. Configuration (`config.env`)

All settings are optional; when `OPENCLAW_URL` or `OPENCLAW_GATEWAY_TOKEN` is unset, existing CK-MCP tools continue working unaffected and `openclaw_*` tools return `OPENCLAW_NOT_CONFIGURED`.

| Variable | Default / Purpose |
| :--- | :--- |
| `OPENCLAW_URL` | Private HTTP(S) Gateway URL (e.g. `http://<NAS_LAN_IP>:18789`); public IPs/domains are rejected. |
| `OPENCLAW_GATEWAY_TOKEN` / `*_FILE` | Server-side Gateway bearer token; never logged or returned. |
| `OPENCLAW_ALLOW_WRITE` | `false` (kill-switch); must be `true` to permit `cron.add/update/remove/run`. |
| `OPENCLAW_ALLOWED_TELEGRAM_CHAT_IDS` | Comma-separated authorized Telegram chat IDs. Empty = all external deliveries refused. |
| `OPENCLAW_ALLOWED_AGENTS` | Optional comma-separated agent ID allowlist (e.g. `main`). |
| `OPENCLAW_TIMEOUT_SECONDS` | Request timeout in seconds (`20`, bounded `1..120`). |

## 4. Security Controls & Transparent Remaining Risks

### Implemented Controls

- **Hard RPC allowlist:** The 11 operations above remain separate from the [typed model operations](model-management.md) (no wildcards, no generic RPC tool).
- **Mandatory `mcp:write` enforcement:** Write tools advertise `securitySchemes: [{"type": "oauth2", "scopes": ["mcp:write"]}]` externally and are blocked server-side in `listeners.py` if the OAuth token lacks `mcp:write`. Writes are also refused server-side on the unauthenticated LAN listener, and OAuth-only tools (including the forum tools) are hidden there; legacy static bearer tokens are rejected for all write tools. The `OPENCLAW_ALLOW_WRITE` kill-switch applies independently.
- **Kill-switch:** `OPENCLAW_ALLOW_WRITE` defaults to `false`.
- **Schedule & payload hardening:** Only `schedule.kind ∈ {at, every, cron}` and `payload.kind ∈ {agentTurn, systemEvent}` are accepted. `command`, `script`, `on-exit`, `stream`, `trigger.script`, `allowUnsafeExternalContent=true`, and dangerous `toolsAllow` entries (`exec`, `shell`, `spawn`, `gateway`, `nodes`, `fs_write`, etc.) are rejected. Wildcard `toolsAllow` grants (`"*"`) are refused for new or updated cron jobs.
- **Delivery & agent allowlists:** External delivery is restricted to `mode="announce"`, `channel="telegram"`, and explicitly allowlisted chat IDs; omitted `delivery` on `openclaw_cron_add` is forced to `{"mode": "none"}`.
- **Update & run integrity:** `openclaw_cron_update` loads the existing job via `cron.get`, validates the full merged job, and passes `expectedConfigRevision`. `openclaw_cron_run` validates the stored job before execution.
- **Idempotency & no blind write retries:** `openclaw_cron_add` supplies a deterministic `declarationKey` (or validates a caller-provided key) to prevent duplicate jobs after timeouts; non-idempotent writes are never retried automatically.
- **Secret redaction & private network only:** Gateway tokens are stripped from all error messages and payloads; OpenClaw is never exposed publicly.

### Remaining Risks & Future Hardening Points

1. **Broad Gateway Token Authority (`v2026.10.8`):** `OPENCLAW_GATEWAY_TOKEN` grants full operator defaults (`operator.admin`) on OpenClaw `v2026.10.8`. CK MCP's allowlist restricts exposed MCP operations, not the underlying token's authority if the CK MCP host/container were compromised.
2. **Legacy Cron Jobs with Wildcard `toolsAllow` (Migration Risk):** `openclaw_cron_add` defaults an omitted `payload.toolsAllow` to `["session_status"]`. Explicit grants must be a non-empty subset of `OPENCLAW_ALLOWED_CRON_TOOLS | {"session_status"}`; wildcard (`"*"`) and forbidden tools are refused. `openclaw_cron_update` may only narrow an existing grant (or replace a legacy wildcard grant with an allowed subset) and never widen it. Existing legacy jobs that already store `toolsAllow: ["*"]` are **not** migrated automatically; `openclaw_cron_update` dry-run reports a warning (`Existing wildcard tool policy`). Operators should review and narrow or disable such jobs before relying on minimal grants.
3. **Dedicated Automation Agent:** Long-term, creating a dedicated OpenClaw agent with minimal tool permissions for scheduled jobs is preferable to reusing `main`.
4. **Container Network Isolation:** Isolate OpenClaw and this server on a dedicated private Docker network and do not expose the OpenClaw Gateway publicly.
5. **Future OpenClaw Upgrades:** Evaluate independently of this integration (the `admin-http-rpc` contract is also verified unchanged in `v2026.12.5`, where paired device tokens are additionally supported over HTTP).

## 5. OAuth Browser Troubleshooting: NAT Loopback / Split-DNS

### Symptom

Existing MCP read calls from ChatGPT continue to work (they originate from OpenAI's cloud servers), while **browser-based OAuth authorization** (e.g. reconnecting or granting `mcp:write`) from a client inside the **same LAN** fails with a connection timeout on `https://mcp.example.com`.

The same applies to Claude custom connectors (v0.3.1+): Claude's discovery, token and MCP calls come from Anthropic's cloud, but the CK MCP consent page opens in the local browser and is subject to the same NAT-Loopback / Split-DNS behaviour.

### Diagnostic Steps (Windows PowerShell)

Verify TCP and HTTPS reachability before debugging OAuth or MCP configuration:

```powershell
Resolve-DnsName mcp.example.com
Resolve-DnsName mcp.example.com -Server 1.1.1.1

Test-NetConnection mcp.example.com -Port 443
Test-NetConnection <NAS_LAN_IP> -Port 443

curl.exe -v --connect-timeout 5 --resolve mcp.example.com:443:<NAS_LAN_IP> https://mcp.example.com/
```

**Interpretation:**
- Both DNS queries return the same public DDNS IP, `Test-NetConnection mcp.example.com -Port 443` fails from the LAN, while `Test-NetConnection <NAS_LAN_IP> -Port 443` succeeds and `curl.exe --resolve ... https://mcp.example.com/` completes TLS and returns **HTTP 404** on `/` → this confirms a **NAT-Loopback / NAT-Hairpinning** issue in the local router, **not** an OAuth, DNS, TLS, or reverse-proxy failure (HTTP 404 on `/` is expected because only `/mcp`, `/oauth/*`, and `/.well-known/*` are served).

### Verified Local Workaround & Long-Term Solution

- **Local workaround (Windows):** Add `<NAS_LAN_IP> mcp.example.com` to `C:\Windows\System32\drivers\etc\hosts` (as Administrator), run `ipconfig /flushdns`, and verify `Test-NetConnection mcp.example.com -Port 443` resolves to `<NAS_LAN_IP>` with `TcpTestSucceeded : True`.
  - *Caveat:* A static hosts entry remains active outside the home network and must be removed or disabled when traveling.
- **Long-term recommendation:** Configure **Split-DNS / Local DNS Override** on the local router or DNS server so `mcp.example.com` resolves to `<NAS_LAN_IP>` inside the LAN and to the public DDNS IP externally, keeping the HTTPS hostname and TLS certificate unchanged. Do not modify CK MCP, OAuth, OpenClaw, or the DSM reverse proxy for a pure NAT-loopback issue.

## 6. Generic OpenClaw Job Resource Management (`openclaw_resources.py`)

OpenClaw `v2026.10.8`'s `admin-http-rpc` plugin does **not** expose workspace or job-file endpoints (`agents.files.*` and `agents.workspace.*` return `INVALID_REQUEST`). To manage script-backed OpenClaw jobs without per-job MCP tools or generic filesystem/shell access, CK MCP provides a declarative, server-side registered resource layer (`openclaw_resources.py`).

### Exposed Generic Tools (3 Tools)

| MCP Tool | Scope | Purpose |
| --- | --- | --- |
| `openclaw_resources_list` | `mcp:read` | Lists registered resources (`ok`, `resources`, `count`, `writeEnabled`, plus per-resource `revision`, `sizeBytes`, `updatedAt`, `exists`). |
| `openclaw_resource_get` | `mcp:read` | Reads one registered resource by stable `resource_id` (supports `metadata_only` and `include_schema`; returns payload under `data` + `mediaType` — never a root-level `content` key, avoiding ChatGPT's MCP client `"content"` key collision bug that drops responses to `{}`). |
| `openclaw_resource_update` | `mcp:write` + `OPENCLAW_ALLOW_RESOURCE_WRITE=true` | Validates and atomically updates a writable `kind: "config"` JSON resource with mandatory `expected_revision`, `dry_run`, no-op detection (`ok`, `valid`, `wouldChange`, `currentRevision`, `nextRevision`), and pre-write backup. |

### Registry, Validation & Concurrency

- **Read-only registry:** Configured via `OPENCLAW_RESOURCES_REGISTRY` (see [openclaw-resources.example.json](../openclaw-resources.example.json)). New job resources are added purely via registry entries without adding new MCP tools or Python modules.
- **Zero new dependencies:** Uses `jsonschema` (Draft 2020-12, already installed by `mcp==2.2.0`) combined with a closed schema-keyword allowlist (unknown keywords fail closed), `NaN`/`Infinity` rejection, nesting-depth and byte-size limits, `x-uniqueBy`, `x-allowedUrlHosts`, and optional named semantic validators (e.g. `market-monitor-v1`).
- **Exclusive locking & atomic writes:** Revision verification (`expected_revision`), validation, pre-write backup (`.backups/`, last 5 retained), and atomic file replacement (`O_CREAT|O_EXCL|O_NOFOLLOW` temp file + `fsync` + `chmod 0644` + `os.replace`) run inside an exclusive per-resource cross-process lock (`fcntl.flock` + thread `RLock`). Revision conflicts fail immediately with `revision_conflict` (no automatic retry).
- **Symlink & traversal protection:** Every path component under `allowedReadRoots`/`allowedWriteRoots` is checked via `lstat` + `O_NOFOLLOW`; symlinks and paths outside allowed roots are rejected.

### Minimal Docker Mounts (No OpenClaw Compose Changes Required)

Keep `openclaw/config/` (`openclaw.json`, SQLite DBs), `openclaw/auth/`, and `workspace/memory/` completely unmounted from CK MCP. Mount only:

| Host Path | Container Path (`synology-mcp`) | Mode | Purpose |
| --- | --- | --- | --- |
| `.../openclaw/workspace/scripts` | `/openclaw-scripts` | `:ro` | Read-only access to registered `.mjs` scripts and runtime status/baseline files |
| `.../openclaw/workspace/job-configs` | `/openclaw-job-configs` | `:rw` | Owned `10001:1000` (`0750`), files `0644`: CK MCP writes validated JSON configs and the auto-provisioned `.openclaw-search-token`; OpenClaw (`1000:1000`) reads them |
| `.../mcp-server/openclaw-resources.json` | `/run/config/openclaw-resources.json` | `:ro` | Server-side resource registry (immutable to both containers) |

### Reference Use Case & Future Jobs

- **Market Monitor (Example):** Externalizes assets, categories, ISINs, providers, and thresholds into `job-configs/market-monitor.json` with strictly isolated groups (`--group=market` vs. `--group=crypto`), separate baseline files (`market-baseline-market.json` / `market-baseline-crypto.json`), and separate lock/temp files — eliminating cross-job baseline-stealing. The generic resource workflow (`openclaw_resource_get` → `dry_run` validation → atomic `openclaw_resource_update` with automatic backup and revision verification) is covered by offline tests and a dry-run flow; operators validate the full end-to-end flow in their own environment.
  - **Exchange & Calendar Architecture (v4):** Optional backwards-compatible schema fields (`tradingCalendar`, `defaultMaxQuoteAgeSeconds`, `closingGraceSeconds`, `exchange`, `fallbackSymbol`, `fallbackExchange`, `quoteType`, `maxQuoteAgeSeconds`) support trading-calendar-aware monitoring with quote-freshness validation (rejecting stale/missing/future/wrong-currency/wrong-exchange quotes), a closing-price grace window, per-source baselines (`assetId|provider|exchange|symbol|currency|quoteType`), and cross-source alert deduplication. Trading-calendar, exchange and symbol assumptions are provider-specific and belong in private job configuration, not in this repository.
  - **Data-Provider Disclaimer:** Example jobs use external public or unofficial data endpoints without SLA, guaranteed availability, or a formal commercial automation license; operators must review each provider's terms before use and keep provider-specific access assumptions in private job configuration.
- **YouTube Monitor:** Already externalized (`youtube-channels.json`) and can be registered read-only or moved to `job-configs/` without new MCP tools.
- **Telegram Forum Topics (`telegram-topics.config`):** Declarative registry of logical Telegram forum topic targets (see [telegram-topics.example.json](../telegram-topics.example.json), configured via `OPENCLAW_TELEGRAM_TOPICS_FILE` and registered as a 6th resource in `openclaw-resources.json`).
  - **Security boundary (`telegram-topics-v1`):** Use [forum operations](telegram-forum.md) for all topic changes. Generic MCP writes to this resource are blocked. The server requires one explicit allowlisted forum and verifies its OpenClaw configuration.
  - **Canonical addressing & backwards compatibility:** `openclaw_cron_add` / `openclaw_cron_update` accept logical topic IDs (`delivery.target: "research"` or `delivery.to: "research"` / `"topic:research"`), explicit canonical `-100<groupId>:topic:<threadId>`, or legacy private DM chat IDs, and normalize all topic deliveries to OpenClaw `v2026.10.8`'s native `<chatId>:topic:<threadId>` format. Unrouted supergroup broadcasts, unregistered/disabled topics, and unauthorized groups are rejected fail-closed.
  - **Enriched read metadata:** `openclaw_cron_list` and `openclaw_cron_get` attach additive, backwards-compatible fields (`target`, `groupId`, `groupName`, `topicName`, `threadId`, `targetValid`) to `delivery` without returning any root-level `"content"` key.
  - **OpenClaw group lockdown:** Configure `channels.telegram.groupPolicy: "allowlist"`, explicit `groupAllowFrom` user IDs, and remove `groups["*"]` in favor of only the explicitly allowed private supergroup ID (granting the bot only `Manage Topics` admin permission).
- **News Monitor (deferred):** Do **not** enable writable feed URLs until `news-status.mjs` replaces `execSync(curl ...)` with native `fetch()` **and** enforces SSRF protections (no private IP/loopback targets, safe redirect handling, DNS-rebinding mitigation).
- **Preservation across deployments:** External mounted configs (`job-configs/*.json`) and the NAS-local registry (`openclaw-resources.json`) are excluded from Git and Docker build contexts so future CK MCP updates never overwrite live production configurations with repository examples.

### Native OpenClaw Web Search via CK MCP

The optional native `web_search` provider adapter is documented in
[OpenClaw search provider](openclaw-search-provider.md). CK MCP exposes an
additional token-gated endpoint on the existing LAN listener at `/openclaw/mcp`
(never on the public OAuth listener). The endpoint accepts the dedicated
OpenClaw search client token and restricts tools server-side to `web_search` and
`web_fetch`; `/mcp` and all existing OAuth/legacy behavior remain unchanged.
`web_search` keeps its text default and adds an optional `structured: true`
mode used by the adapter, plus optional Direct-Exa-only `freshness`,
`date_after`/`date_before` and `domain_filter` arguments. Filtered requests
never fall back to Remote Exa and never silently ignore filters. The adapter reads the auto-provisioned
`.openclaw-search-token` from the existing job-configs mount, so no new mount,
Compose service or WAN port is required. The one-time plugin installation uses
the official Gateway `plugins.install` path with a temporary, subsequently
removed device pairing; normal operation requires no paired device.
The token file is `0644` inside the `0700` workspace because CK MCP runs as
`10001:10001` and OpenClaw as `1000:1000`; `0600` would break the plugin.
See the provider document for the UID/GID analysis and the prepared (not yet
executed) Docker-secret migration.

### Remaining Optional Improvements (Not Yet Implemented)

- Dedicated automation agent (instead of `main`) for MCP-managed cron jobs.
- Exchange-specific trading calendars (e.g., exchange-scoped holidays and trading sessions instead of a single uniform holiday calendar) for market-monitor jobs.
- Permanent Split-DNS for LAN browser OAuth flows.
- Automated data synchronization without ChatGPT if ever desired.
- Writable YouTube monitor config when needed, News Monitor `fetch()` + SSRF hardening, additional generic resources, and independent future OpenClaw upgrade evaluation.

## 7. Deployment, ChatGPT Tool Discovery & Rollback

- **Enable OpenClaw plugin (one-time on NAS):** `openclaw plugins enable admin-http-rpc` (reversible via `disable`).
- **ChatGPT reconnect:** After deploying new MCP tools or scopes, disconnect and reconnect the connector in ChatGPT so Tool Discovery refreshes the external tool surface (54 tools registered by default, 55 with optional web_search_multi; 48 visible to a normal master grant by default, 49 with it; the six Worker admin tools require operator admin scopes; 29 on the LAN listener) and the OAuth consent flow grants `mcp:write`.
- **Immediate write rollback:** Set `OPENCLAW_ALLOW_WRITE=false` and/or `OPENCLAW_ALLOW_RESOURCE_WRITE=false` in `config.env` and recreate the container, or disable `admin-http-rpc` in OpenClaw.
- **Full rollback:** Restore the timestamped NAS project backup, `openclaw.json` backup, and tagged rollback Docker image without running `docker compose down -v`.

See [OAuth model plans, provider identity, isolated testing and native cron updates](model-management.md).
