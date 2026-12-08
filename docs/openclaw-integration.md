# OpenClaw Integration (`admin-http-rpc`)

Native, optional integration between **Synology MCP Server** (`d:\mcp-server`) and a private **OpenClaw** instance (`v2026.10.8`) running on the same Synology NAS.

## 1. Architecture Decision

### Chosen Architecture

```text
ChatGPT -> Synology MCP Server (Python 3.13 / httpx) -> OpenClaw admin-http-rpc (POST /api/v1/admin/rpc, private LAN) -> Native OpenClaw Cron Scheduler -> Telegram
```

- **OpenClaw version:** `v2026.10.8` (no upgrade or state migration required; the bundled `admin-http-rpc` plugin has shipped with OpenClaw since May 2026 and is already present in `v2026.10.8`).
- **Transport & dependencies:** Stateless JSON-over-HTTP via the already installed `httpx==0.28.1` (**zero new Python dependencies**).
- **Authentication:** Private-network `Authorization: Bearer <OPENCLAW_GATEWAY_TOKEN>` stored server-side only (`config.env` / `OPENCLAW_GATEWAY_TOKEN_FILE`).
- **Scope:** Phase A (status & cron reads), Phase B (cron CRUD & manual run), and `agents.list` — **9 MCP tools** in total. General agent conversation and session management (Phase C) are intentionally out of scope.

### Evaluated & Rejected Alternatives

| Alternative | Reason Rejected |
| :--- | :--- |
| **Official OpenClaw MCP Relay** | Requires upgrading OpenClaw, carries significant state/agent schema migration and DSM kernel (`4.4.302+`) compatibility risks, has open ChatGPT OAuth issues, adds an external relay service, and does not provide a direct cron CRUD interface. |
| **Custom Gateway WebSocket RPC Client** | Adds a new Python dependency (`websockets`), Ed25519 device identity & challenge-response signing, one-time device pairing, device-token persistence, and reconnect/heartbeat state management — unnecessary complexity when `admin-http-rpc` already exists in `v2026.10.8`. |
| **HTTP `POST /tools/invoke`** | Hard-denies `cron`, `gateway`, `nodes`, and `sessions_send` by default; less suitable for structured cron administration than the dedicated `admin-http-rpc` control-plane plugin. |
| **Telegram as Agent Bridge** | Unnecessary indirect channel with extra auth/correlation complexity and non-deterministic job management. |

## 2. MCP Tools & OpenClaw RPC Mapping

| MCP Tool | OpenClaw RPC Method(s) | External OAuth Scope | Annotations |
| :--- | :--- | :--- | :--- |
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

- **Hard RPC allowlist:** Only the 11 verified methods above are permitted (no wildcards, no generic RPC tool).
- **Mandatory `mcp:write` enforcement:** Write tools advertise `securitySchemes: [{"type": "oauth2", "scopes": ["mcp:write"]}]` externally and are blocked server-side in `listeners.py` if the OAuth token lacks `mcp:write` (legacy static bearer tokens are also rejected for write tools).
- **Kill-switch:** `OPENCLAW_ALLOW_WRITE` defaults to `false`.
- **Schedule & payload hardening:** Only `schedule.kind ∈ {at, every, cron}` and `payload.kind ∈ {agentTurn, systemEvent}` are accepted. `command`, `script`, `on-exit`, `stream`, `trigger.script`, `allowUnsafeExternalContent=true`, and dangerous `toolsAllow` entries (`exec`, `shell`, `spawn`, `gateway`, `nodes`, `fs_write`, etc.) are rejected.
- **Delivery & agent allowlists:** External delivery is restricted to `mode="announce"`, `channel="telegram"`, and explicitly allowlisted chat IDs; omitted `delivery` on `openclaw_cron_add` is forced to `{"mode": "none"}`.
- **Update & run integrity:** `openclaw_cron_update` loads the existing job via `cron.get`, validates the full merged job, and passes `expectedConfigRevision`. `openclaw_cron_run` validates the stored job before execution.
- **Idempotency & no blind write retries:** `openclaw_cron_add` supplies a deterministic `declarationKey` (or validates a caller-provided key) to prevent duplicate jobs after timeouts; non-idempotent writes are never retried automatically.
- **Secret redaction & private network only:** Gateway tokens are stripped from all error messages and payloads; OpenClaw is never exposed publicly.

### Remaining Risks & Future Hardening Points

1. **Broad Gateway Token Authority (`v2026.10.8`):** `OPENCLAW_GATEWAY_TOKEN` grants full operator defaults (`operator.admin`) on OpenClaw `v2026.10.8`. CK MCP's allowlist restricts exposed MCP operations, not the underlying token's authority if the CK MCP host/container were compromised.
2. **Omitted `payload.toolsAllow` Inherits Broad OpenClaw Default:** When a caller omits `payload.toolsAllow` on `openclaw_cron_add`, `openclaw_client.py` omits `toolsAllow` from the RPC payload (`openclaw_client.py` only validates `toolsAllow` when explicitly passed). OpenClaw then assigns its default (`toolsAllow: ["*"]`, `scheduledToolPolicy.mode: "trusted"`), so read-only behavior for prompt-driven jobs is currently prompt-enforced rather than technically constrained. **Future hardening option:** require an explicit minimal `toolsAllow` allowlist or default to a narrow read-only tool set in `openclaw_client.py`.
3. **Dedicated Automation Agent:** Long-term, creating a dedicated OpenClaw agent with minimal tool permissions for scheduled jobs is preferable to reusing `main`.
4. **Container Network Isolation:** `openclaw-gateway` and `synology-mcp` currently communicate over the private NAS LAN interface; attaching both to a shared internal Docker bridge network would further reduce LAN exposure.
5. **Future OpenClaw Upgrades:** Evaluate independently of this integration (the `admin-http-rpc` contract is also verified unchanged in `v2026.12.5`, where paired device tokens are additionally supported over HTTP).

## 5. OAuth Browser Troubleshooting: NAT Loopback / Split-DNS

### Symptom

Existing MCP read calls from ChatGPT continue to work (they originate from OpenAI's cloud servers), while **browser-based OAuth authorization** (e.g. reconnecting or granting `mcp:write`) from a client inside the **same LAN** fails with a connection timeout on `https://mcp.example.com`.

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

## 6. Deployment, ChatGPT Tool Discovery & Rollback

- **Enable OpenClaw plugin (one-time on NAS):** `openclaw plugins enable admin-http-rpc` (reversible via `disable`).
- **ChatGPT reconnect:** After deploying new MCP tools or scopes, disconnect and reconnect the connector in ChatGPT so Tool Discovery refreshes all 21 tools and the OAuth consent flow grants `mcp:write`.
- **Immediate write rollback:** Set `OPENCLAW_ALLOW_WRITE=false` in `config.env` and recreate the container, or disable `admin-http-rpc` in OpenClaw.
- **Full rollback:** Restore the timestamped NAS project backup, `openclaw.json` backup, and tagged rollback Docker image without running `docker compose down -v`.
