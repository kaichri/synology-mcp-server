# Google Gemini Web Custom MCP Connector (CIMD)

The Google Gemini web interface (`gemini.google.com`) authenticates custom MCP connectors using **OAuth 2.1 + PKCE `S256` + CIMD (Client ID Metadata Document)** with `token_endpoint_auth_method: "none"`, matching the existing ChatGPT and Claude architecture in `ck-mcp` (`kaichri/synology-mcp-server`).

- **No DCR (RFC 7591):** Dynamic Client Registration remains disabled.
- **No static client secret:** Google's CIMD document declares `token_endpoint_auth_method: "none"`, `grant_types: ["authorization_code", "refresh_token"]`, `response_types: ["code"]`, and `scope: "mcp:read offline_access"`.
- **Disabled by default:** Leaving both configuration variables unset keeps Gemini disabled and behavior identical to `main`.

## Configuration (Exact Allowlist)

Configure both variables in the ignored local environment (never commit real provider IDs or hostnames to Git):

```dotenv
MCP_OAUTH_GEMINI_CLIENT_ID=https://accountlinking.google.com/clientidmetadata/user_bound_provider/user_bound_custom-mcp-<PROVIDER_ID>
MCP_OAUTH_GEMINI_REDIRECT_URI=https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-<PROVIDER_ID>
MCP_OAUTH_GEMINI_ALLOW_WRITE=false
```

### Fail-Closed Startup Validation

- Either **both** `MCP_OAUTH_GEMINI_CLIENT_ID` and `MCP_OAUTH_GEMINI_REDIRECT_URI` are empty/unset (disabled), or **both** must be set and valid.
- `MCP_OAUTH_GEMINI_CLIENT_ID` must match `https://accountlinking.google.com/clientidmetadata/user_bound_provider/user_bound_custom-mcp-[A-Za-z0-9_-]{8,128}`.
- `MCP_OAUTH_GEMINI_REDIRECT_URI` must match `https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-[A-Za-z0-9_-]{8,128}`.
- Both must share the **exact same `<PROVIDER_ID>` suffix**. Wildcards, query strings, fragments, non-canonical URLs, and non-matching IDs fail closed at startup.
- `MCP_OAUTH_GEMINI_ALLOW_WRITE` defaults to `false` and accepts only `"true"` or `"false"`. Setting it to `"true"` without an active, valid Gemini CIMD configuration fails closed at startup.

### Managed NAS Overlay (`nas-admin`)

On a Synology NAS managed by `nas-admin` ([NAS runbook](nas-deployment-management.md)), `ck-mcp` overlays accept `MCP_OAUTH_GEMINI_CLIENT_ID` and `MCP_OAUTH_GEMINI_REDIRECT_URI` **strictly as an atomic pair**, plus the optional boolean `MCP_OAUTH_GEMINI_ALLOW_WRITE` (`"true"` or `"false"`, no new secret mounts, no generic env var allowlist):

- **Enable read-only (default):** Pass both CIMD variables with matching `<PROVIDER_ID>` (and optionally `"MCP_OAUTH_GEMINI_ALLOW_WRITE": "false"`).
- **Enable write opt-in:** Requires active, valid Gemini CIMD configuration (either in the same overlay or already present on `ck-mcp`) plus `"MCP_OAUTH_GEMINI_ALLOW_WRITE": "true"`.
- **Provider ID rotation / change (B-L-02):** Whenever changing `MCP_OAUTH_GEMINI_CLIENT_ID` and `MCP_OAUTH_GEMINI_REDIRECT_URI` to a new provider ID, always specify `"MCP_OAUTH_GEMINI_ALLOW_WRITE"` explicitly (`"false"` or `"true"`) in the same overlay rather than relying on an inherited value.
- **Reset to read-only:** Pass `"MCP_OAUTH_GEMINI_ALLOW_WRITE": "false"`. Existing Gemini write access tokens, write refresh tokens, and in-flight write authorization codes are immediately suspended while read-only Gemini, ChatGPT, and Claude tokens remain valid.
- **Disable Gemini:** Pass both CIMD variables as `""` (automatically clears `MCP_OAUTH_GEMINI_ALLOW_WRITE` as well).

## Permission Model: Read-Only Default vs. Optional Write Parity

- **Visible OAuth Pages vs. Technical MCP Server Name (L-01):** The technical MCP `initialize` identifier (`serverInfo.name`) remains `"Synology MCP"` to preserve existing connector identities, while the visible OAuth consent and redirect pages display **`CK MCP`** / **`CK MCP Anmeldung`**.
- **Initial HTTP `401` Scope Discovery & Chromium Callback Compatibility (`v0.11.1`, M-01):**
  - Only when **both** Gemini CIMD is enabled **and** `MCP_OAUTH_GEMINI_ALLOW_WRITE=true`, unauthenticated HTTP `401` responses on `/mcp` send `WWW-Authenticate: Bearer resource_metadata="https://<host>/.well-known/oauth-protected-resource"` without `scope="mcp:read"`. Per the MCP 2025-11-25 Authorization Specification, clients fall back to `scopes_supported` (`["mcp:read", "mcp:write"]`) from Protected Resource Metadata so clients without interactive HTTP `403` step-up (such as Gemini Web) can request `mcp:write` during initial consent.
  - Whenever Gemini is disabled **or** `MCP_OAUTH_GEMINI_ALLOW_WRITE=false`, HTTP `401` keeps `scope="mcp:read"` unchanged (preserving existing ChatGPT, Claude, and Gemini read-only discovery behavior).
  - Existing HTTP `403 insufficient_scope` responses (`scope="mcp:read"` / `scope="mcp:read mcp:write"`) remain unchanged, and existing read-only tokens are never escalated automatically.
  - `POST /oauth/authorize` delivers the validated OAuth callback as an HTTP `200` HTML page with `Refresh: 0;url=<callback>` and strict `Content-Security-Policy: ... form-action 'self'` (matching `parqet_signin.py`), avoiding Chromium's silent `form-action` block on multi-hop redirects (`oauth-redirect.googleusercontent.com` → `gemini.google.com`) in Chrome and Edge without weakening CSP.
- **Default (`MCP_OAUTH_GEMINI_ALLOW_WRITE=false`):** Strictly read-only at three independent layers: `/oauth/authorize` (`invalid_scope` for any write/admin scope), `tools/list` (hiding all non-allowed tools), and `tools/call` (server-side `insufficient_scope` and fail-closed `read_only_client_may_use` gate).
- **Optional Write Parity (`MCP_OAUTH_GEMINI_ALLOW_WRITE=true`):** Reuses the existing ChatGPT/Claude regular permission model (`mcp:read`, `mcp:write`, `offline_access`):
  - Existing read-only tokens stay strictly read-only and cannot escalate on refresh.
  - Calling a `SCOPE_WRITE` tool with a read-only token returns **HTTP `403 Forbidden`** with `WWW-Authenticate: Bearer ..., error="insufficient_scope", scope="mcp:read mcp:write"` and `_meta["mcp/www_authenticate"]` without executing the tool.
  - `mcp:write` is granted only after explicit owner login and consent displaying the German write warning.
  - `mcp:admin:read` and `mcp:admin:write` remain **permanently excluded** for Gemini.
  - Additional tool/operator gates (`OPENPORTFOLIO_OPERATORS`, `WORKER_MCP_ADMIN_*_OPERATORS`, `SEARCH_PROVIDER_GRANTS`, `OPENCLAW_ALLOW_WRITE`, `OPENCLAW_ALLOW_RESOURCE_WRITE`) remain enforced unchanged.
  - Switching `MCP_OAUTH_GEMINI_ALLOW_WRITE` back to `false` immediately invalidates existing Gemini write access tokens (`verify_access`) and write refresh tokens (`authenticate_refresh_token`).

| Category | Tools | Side Effects | Gemini `tools/list` | Gemini `tools/call` |
| --- | --- | --- | --- | --- |
| **Regular read tools (12)** | `current_time`, `web_search`, `web_deep_search`, `web_fetch`, `web_search_and_fetch`, `youtube_*` (3), `x_*` (4) | Read-only external retrieval / clock | Visible | Allowed (`mcp:read`) |
| **Optional search provider (1)** | `web_search_multi` | Read-only; disabled by default (`SEARCH_MULTI_ENABLED=false`); paid providers gated by `SEARCH_PROVIDER_GRANTS` (`ck_owner`) | Visible only if enabled | Allowed (`mcp:read`); paid providers blocked unless explicitly granted |
| **OpenRouter (2)** | `openrouter_get` / `openrouter_update` | `get`: read-only; `update`: mutates config | `get` visible; `update` **hidden** | `get` allowed; `update` **blocked** (`mcp:write`) |
| **OpenClaw (17)** | 9 read (`status`, `agents_list`, `models_get`, `cron_list`, `cron_get`, `cron_runs`, `resources_list`, `resource_get`, `topics_get`) / 8 write (`models_update`, `model_test`, `cron_add`, `cron_update`, `cron_remove`, `cron_run`, `resource_update`, `topics_update`) | Read tools inspect state; write tools mutate config, trigger cron runs, or execute billable model tests | Read visible; all 8 write **hidden** | Read allowed; all 8 write **blocked** (`mcp:write`) |
| **Worker & Worker-Admin (8)** | `worker_status` / `worker_execute` / 4 admin read / 2 admin write | `worker_status`: non-billable precheck; `worker_execute`: billable delegated execution; admin: operator config/history | Only `worker_status` visible; `worker_execute` & all 6 admin **hidden** | `worker_status` allowed; `worker_execute` & all 6 admin **blocked** |
| **OpenPortfolio (16)** | 12 read / 4 write (`operation_prepare`, `operation_cancel`, `import_preview`, `sync`) | Private financial data / state proposals & sync trigger; gated by `OPENPORTFOLIO_OPERATORS` (`ck_owner`) | **All 16 hidden** (unless Gemini `ck_owner` explicitly allowlisted for read tools) | **All 16 blocked** (4 write by `mcp:write`, 12 read by `OPENPORTFOLIO_OPERATORS`) |
| **Parqet (dynamic mirrored)** | Upstream Parqet MCP tools | Governed strictly by CK MCP scopes (`readOnlyHint: true` → `mcp:read`, everything else/unannotated/unknown → `mcp:write`, per `AGENTS.md`) | Only `readOnlyHint: true` visible | Only `readOnlyHint: true` allowed; all write/unannotated/unknown **blocked** (`mcp:write`) |
| **CK AI Platform** | Not present in this repository | N/A | N/A | N/A |
| **LAN-only endpoints** | `/healthz`, `/openclaw/mcp` | Bound exclusively to `:8000` LAN listener | Unreachable on `:8001` | Unreachable on `:8001` |
| **New / unknown local tools** | Any tool not in `READ_ONLY_CLIENT_LOCAL_TOOLS` | Unknown / potentially mutating | **Hidden** (fail-closed) | **Blocked** (fail-closed) |

## Security Model

1. **Exact CIMD Allowlist & SSRF Protection:** Only the exact configured `MCP_OAUTH_GEMINI_CLIENT_ID` is ever fetched by `OAuthService.query_client()`. Non-allowlisted IDs are rejected with `invalid_client` before any outbound network call. Fetches use `timeout=5`, `follow_redirects=False`, `trust_env=False`, full TLS verification against `accountlinking.google.com`, `Accept: application/json`, strict `application/json` content-type validation, and a 64 KiB body cap.
2. **Metadata & Redirect-URI Pinning:** Google's CIMD document lists 6 redirect URIs (production, sandbox, and test hosts across `/r/` and `/a/`). `ck-mcp` validates that all listed URIs belong exclusively to Google's official redirect hosts for that exact `<PROVIDER_ID>` and that `MCP_OAUTH_GEMINI_REDIRECT_URI` is included. At runtime, `ReadOnlyCIMDClient.check_redirect_uri()` accepts **only** the single exact configured production `MCP_OAUTH_GEMINI_REDIRECT_URI` (sandbox, test, and `/a/` URIs are rejected on both `/oauth/authorize` and `/oauth/token`).
3. **PKCE, Resource, and State Binding:** PKCE `S256` and exact `resource` (`https://<public_host>/mcp`) remain mandatory. The maximum `state` length stays **2048** for ChatGPT and Claude and is extended to **4096** exclusively for Gemini.
4. **Token Isolation & Replay Protection:** Refresh token rotation revokes the entire token family on replay; authorization code replay revokes the issued family. Cross-client code exchange, refresh, and revoke fail.

## Deactivation, Client-Specific Revocation & Rollback

The SQLite schema of `/data/oauth.sqlite3` is **unchanged**, preserving compatibility with `nas-admin`'s `schema` rollback strategy. No new generic administration infrastructure is added and no global `revoke-all` is required.

> [!IMPORTANT]
> **Temporary flag suspension vs. permanent revocation (B-I-01):**
> - Setting `MCP_OAUTH_GEMINI_ALLOW_WRITE=false` or clearing `MCP_OAUTH_GEMINI_CLIENT_ID`/`MCP_OAUTH_GEMINI_REDIRECT_URI` is a **temporary suspension** enforced in runtime code (`verify_access`, `authenticate_refresh_token`, `query_authorization_code`). It immediately blocks affected tokens/codes on v0.11.0+, but leaves `revoked=0` in `/data/oauth.sqlite3`.
> - Running `oauth_admin.py revoke-client` is a **permanent revocation** persisted in SQLite (`tokens.revoked=1`, `codes.used=1`, pending flows deleted, metadata cache cleared). Neither re-enabling the flag nor rolling back to an older container image can re-activate permanently revoked grants.

### Authorized Operational Procedure (Existing NAS Management Boundary)

1. **Immediate Temporary Suspension (ChatGPT & Claude unaffected):**
   - Apply a `ck-mcp` overlay via `nas plan configure ck-mcp` → `nas apply configure ck-mcp --approved <Plan-Hash>` with `"MCP_OAUTH_GEMINI_ALLOW_WRITE": "false"` (to suspend write grants only) or both `MCP_OAUTH_GEMINI_CLIENT_ID: ""` and `MCP_OAUTH_GEMINI_REDIRECT_URI: ""` (to suspend Gemini completely).
   - `verify_access()`, `authenticate_refresh_token()`, and `query_authorization_code()` immediately reject the suspended Gemini tokens/codes; ChatGPT and Claude tokens remain valid.
2. **Permanent Client-Specific Revocation (required before rollback to any predecessor version or permanent offboarding):**
   - Execute `oauth_admin.py revoke-client` inside the running `ck-mcp` container (or offline against `/data/oauth.sqlite3`) via authorized NAS admin access:
     ```bash
     docker exec synology-mcp python oauth_admin.py revoke-client --client-id "https://accountlinking.google.com/clientidmetadata/user_bound_provider/user_bound_custom-mcp-<PROVIDER_ID>"
     ```
   - Permanently sets `tokens.revoked=1` and `codes.used=1` for that exact `client_id`, deletes pending consent entries for that client, and removes its cached metadata. ChatGPT, Claude, and legacy bearer tokens are untouched. Re-enabling Gemini later never re-activates revoked tokens.
3. **Rollback to Any Predecessor Container (`nas plan rollback ck-mcp`) (B-M-01):**
   - **Always run step 2 (`revoke-client`) before rolling back** to **any** predecessor version that does not fully enforce the current Gemini write policy (including images predating `verify_access()` client-allowlist checks or predating `MCP_OAUTH_GEMINI_ALLOW_WRITE=false` enforcement on access tokens, refresh tokens, and in-flight authorization codes). Once persisted in SQLite (`revoked=1`), every predecessor version also rejects all Gemini grants immediately while ChatGPT and Claude continue working.
4. **Restoring an Older `/data` Backup:**
   - A `/data` backup taken while Gemini grants were active (`revoked=0`) does not contain later revocations. Before exposing the external listener after restoring such a backup, keep Gemini deactivated and run `oauth_admin.py revoke-client --client-id "<GEMINI_CLIENT_ID>"` against the restored database so revoked Gemini grants cannot be silently re-activated.

## Live Acceptance Test Plan (`gemini.google.com`) (L-02)

After an approved NAS deployment, execute the following live acceptance sequence against the real Google Gemini web interface (tested in Firefox, Chrome, and Edge):

1. **OAuth authorization (two valid paths depending on client behavior):**
   - **Variant A – Initial explicit Read/Write consent (`MCP_OAUTH_GEMINI_ALLOW_WRITE=true`):** Connect or reconnect the custom MCP connector using `https://<host>/mcp` with empty Client ID and Client Secret fields. Verify the CK MCP consent page shows the Google callback host and **explicitly displays the German `mcp:write` warning**, then approve consent.
   - **Variant B – Initial Read consent + Write step-up:** Connect with `mcp:read` only, verify read-only tool calls succeed, invoke a write tool with the read-only token, confirm CK MCP blocks it with HTTP `403 insufficient_scope`, and — if the client initiates step-up — approve the subsequent consent screen displaying the German `mcp:write` warning.
2. **Read-only MCP tool call:** Invoke a read-only tool (e.g., `current_time`, `web_search`, `openclaw_resources_list`, `openclaw_resource_get`) and confirm a valid response.
3. **Controlled non-persisting write permission test (`dry_run=true`):**
   - Read a writable config resource via `openclaw_resources_list` and `openclaw_resource_get` to obtain its `resource_id`, current `revision`, and current `data`.
   - Call `openclaw_resource_update` once with the **exact unchanged `content`**, `expected_revision` set to the current revision, and **`dry_run=true`**.
   - Verify HTTP `200` and non-persisting validation output (`wouldChange: false`, no file changes).
   - **Never perform persisting test modifications (`dry_run=false`, test cron jobs, or other mutating writes) without separate explicit operator approval.**
4. **Deactivation, rollback, and revocation:** Reset `MCP_OAUTH_GEMINI_ALLOW_WRITE=false` (confirm immediate rejection of the Gemini write token) and/or run `oauth_admin.py revoke-client --client-id "<GEMINI_CLIENT_ID>"`; verify ChatGPT and Claude continue working without re-login. Note that a plain container image rollback to `v0.11.0` does **not** revoke already-issued Gemini write grants in `/data/oauth.sqlite3`.

### Live Acceptance Result (`v0.11.1`, 2026-12-25)

- **Overall:** **GO** — Gemini Read/Write **GO** (Chrome & Firefox, 64 tools, explicit OAuth write consent + Google tool consent, non-persisting `openclaw_resource_update` `dry_run=true` on `market-monitor.config` PASS), Claude full regression **PASS** (64 tools, no re-login), ChatGPT read regression **PASS** (no re-login; write not re-tested post-`v0.11.1`). No persisting write tests were performed.
- **Operational note:** When upgrading an existing read-only Gemini connector to `mcp:write`, **full connector re-registration** in `gemini.google.com` is required (disconnect/reconnect alone keeps the cached read-only scope). The jump from 59 to 64 visible tools reflects the 5 mirrored write-capable Parqet tools that `listeners.py` exposes only once `mcp:write` is present in the access token. See [v0.11.1 release notes](releases/v0.11.1.md) for full details.

## Maintenance Notes

- **SQLite URI path encoding (L-03):** Opening SQLite paths via `file:` URIs without proper URI path encoding is a cross-platform issue (affecting paths with special characters across operating systems). It is tracked as a separate maintenance item with no unrelated changes in this release.
- **Windows vs. Linux test coverage:** On Windows hosts, 14 skip messages cover 200 Linux/POSIX-specific test cases (POSIX ownership/modes/locks, Linux root fixtures, `SIGKILL`, `resource`), which are executed separately in a Linux environment.
