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
```

### Fail-Closed Startup Validation

- Either **both** variables are empty/unset (disabled), or **both** must be set and valid.
- `MCP_OAUTH_GEMINI_CLIENT_ID` must match `https://accountlinking.google.com/clientidmetadata/user_bound_provider/user_bound_custom-mcp-[A-Za-z0-9_-]{8,128}`.
- `MCP_OAUTH_GEMINI_REDIRECT_URI` must match `https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-[A-Za-z0-9_-]{8,128}`.
- Both must share the **exact same `<PROVIDER_ID>` suffix**. Wildcards, query strings, fragments, non-canonical URLs, and non-matching IDs fail closed at startup.

### Managed NAS Overlay (`nas-admin`)

On a Synology NAS managed by `nas-admin` ([NAS runbook](nas-deployment-management.md)), `ck-mcp` overlays accept `MCP_OAUTH_GEMINI_CLIENT_ID` and `MCP_OAUTH_GEMINI_REDIRECT_URI` **strictly as an atomic pair** (no new secret mounts, no generic env var allowlist):

- **Enable:** Pass both variables with matching `<PROVIDER_ID>`.
- **Disable:** Pass both variables as `""` (removes both from the container environment cleanly).

## Read-Only Permission Matrix for Gemini

Gemini is enforced as strictly read-only at three independent layers: `/oauth/authorize` (`invalid_scope` for any write/admin scope), `tools/list` (hiding all non-allowed tools), and `tools/call` (server-side `insufficient_scope` and fail-closed `read_only_client_may_use` gate).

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

The SQLite schema of `/data/oauth.sqlite3` is **unchanged**, preserving full compatibility with `nas-admin`'s `schema` rollback strategy.

1. **Immediate Deactivation (no global `revoke-all` needed):**
   - Deactivate Gemini via `nas plan configure ck-mcp` with both `MCP_OAUTH_GEMINI_CLIENT_ID: ""` and `MCP_OAUTH_GEMINI_REDIRECT_URI: ""`.
   - `OAuthService.verify_access()` checks `is_allowed_client_id(claims["client_id"])`, so existing Gemini **access tokens** and **refresh tokens** are rejected immediately after restart, while ChatGPT and Claude tokens remain valid.
2. **Permanent Client-Specific Revocation (survives reactivation & predecessor rollback):**
   - Run offline inside the container or against `/data/oauth.sqlite3`:
     ```bash
     python oauth_admin.py revoke-client --client-id "https://accountlinking.google.com/clientidmetadata/user_bound_provider/user_bound_custom-mcp-<PROVIDER_ID>"
     ```
   - Permanently marks all Gemini tokens as `revoked=1`, marks Gemini codes as `used=1`, deletes pending Gemini consent flows, and clears cached Gemini metadata—without affecting ChatGPT, Claude, or the legacy bearer token. Re-enabling Gemini later never re-activates revoked tokens.
3. **Rollback to Predecessor Container:**
   - Run `oauth_admin.py revoke-client` **before** rolling back to a predecessor image that predates the `verify_access()` client-allowlist check. Once revoked in SQLite, even the predecessor container rejects all Gemini access and refresh tokens immediately. (Without prior `revoke-client`, the predecessor rejects refresh tokens immediately, while unexpired access tokens would remain valid until their remaining TTL of at most `MCP_ACCESS_TOKEN_SECONDS`.)

## Maintenance Notes

- **Windows SQLite temp-dir behavior (L-03):** Existing Windows test runs can leave SQLite WAL/SHM handles open briefly in shared temp directories; running `pytest` with a dedicated `--basetemp` directory avoids transient Windows file-lock collisions. This is tracked as a separate existing maintenance topic unrelated to Gemini CIMD.
