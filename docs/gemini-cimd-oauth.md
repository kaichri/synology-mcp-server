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

The SQLite schema of `/data/oauth.sqlite3` is **unchanged**, preserving compatibility with `nas-admin`'s `schema` rollback strategy. No new generic administration infrastructure is added and no global `revoke-all` is required.

> [!IMPORTANT]
> **Deactivation is not permanent revocation.** Clearing `MCP_OAUTH_GEMINI_CLIENT_ID` and `MCP_OAUTH_GEMINI_REDIRECT_URI` immediately blocks Gemini access and refresh tokens on images that include `OAuthService.verify_access()` client-allowlist enforcement, but leaves `revoked=0` in `/data/oauth.sqlite3`.

### Authorized Operational Procedure (Existing NAS Management Boundary)

1. **Immediate Deactivation (ChatGPT & Claude unaffected):**
   - Apply a `ck-mcp` overlay via `nas plan configure ck-mcp` → `nas apply configure ck-mcp --approved <Plan-Hash>` with both `MCP_OAUTH_GEMINI_CLIENT_ID: ""` and `MCP_OAUTH_GEMINI_REDIRECT_URI: ""`.
   - `OAuthService.verify_access()` rejects Gemini access tokens immediately and `/oauth/token` rejects Gemini refresh tokens immediately; ChatGPT and Claude tokens remain valid.
2. **Permanent Client-Specific Revocation (required before predecessor rollback or permanent offboarding):**
   - Execute `oauth_admin.py revoke-client` inside the running `ck-mcp` container (or offline against `/data/oauth.sqlite3`) via authorized NAS admin access:
     ```bash
     docker exec synology-mcp python oauth_admin.py revoke-client --client-id "https://accountlinking.google.com/clientidmetadata/user_bound_provider/user_bound_custom-mcp-<PROVIDER_ID>"
     ```
   - Permanently sets `tokens.revoked=1` and `codes.used=1` for that exact `client_id`, deletes pending consent entries for that client, and removes its cached metadata. ChatGPT, Claude, and legacy bearer tokens are untouched. Re-enabling Gemini later never re-activates revoked tokens.
3. **Rollback to a Predecessor Container (`nas plan rollback ck-mcp`):**
   - **Always run step 2 (`revoke-client`) before rolling back** to a predecessor image that predates the `verify_access()` client-allowlist check. Once persisted in SQLite (`revoked=1`), the predecessor container also rejects all Gemini access and refresh tokens immediately while ChatGPT and Claude continue working.
4. **Restoring an Older `/data` Backup:**
   - A `/data` backup taken while Gemini grants were active (`revoked=0`) does not contain later revocations. Before exposing the external listener after restoring such a backup, keep Gemini deactivated and run `oauth_admin.py revoke-client --client-id "<GEMINI_CLIENT_ID>"` against the restored database so revoked Gemini grants cannot be silently re-activated.

## Maintenance Notes

- **SQLite URI path encoding (L-03):** Opening SQLite paths via `file:` URIs without proper URI path encoding is a cross-platform issue (affecting paths with special characters across operating systems). It is tracked as a separate maintenance item with no unrelated changes in this release.
- **Windows vs. Linux test coverage:** On Windows hosts, 14 skip messages cover 200 Linux/POSIX-specific test cases (POSIX ownership/modes/locks, Linux root fixtures, `SIGKILL`, `resource`), which are executed separately in a Linux environment.
