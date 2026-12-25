# Google Gemini Web Custom MCP Connector (CIMD)

The Google Gemini web interface (`gemini.google.com`) authenticates custom MCP connectors using **OAuth 2.1 + PKCE `S256` + CIMD (Client ID Metadata Document)** with `token_endpoint_auth_method: "none"`, matching the existing ChatGPT and Claude architecture in `ck-mcp`.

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
- Both must share the **exact same `<PROVIDER_ID>` suffix**. Wildcards, query strings, fragments, and non-matching IDs fail closed at startup.

## Security Model

1. **Exact CIMD Allowlist & SSRF Protection:** Only the exact configured `MCP_OAUTH_GEMINI_CLIENT_ID` is ever fetched by `OAuthService.query_client()`. Any other Google or third-party `client_id` is rejected immediately with `invalid_client` without any outbound network request. Fetches use `timeout=5`, `follow_redirects=False`, `trust_env=False`, `Accept: application/json`, strict `application/json` content-type validation, and a 64 KiB body limit.
2. **Metadata & Redirect-URI Pinning:** Google's CIMD document lists 6 redirect URIs (production, sandbox, and test hosts across `/r/` and `/a/`). `ck-mcp` verifies that all listed URIs belong exclusively to Google's official redirect hosts for that exact `<PROVIDER_ID>` and that `MCP_OAUTH_GEMINI_REDIRECT_URI` is included. At runtime, `ReadOnlyCIMDClient.check_redirect_uri()` accepts **only** the single exact configured production `MCP_OAUTH_GEMINI_REDIRECT_URI` (sandbox, test, and `/a/` URIs are rejected).
3. **PKCE, Resource, and State Binding:** PKCE `S256` and exact `resource` (`https://<public_host>/mcp`) remain mandatory on `/oauth/authorize` and `/oauth/token`. Maximum `state` length is raised to 4096 characters to accommodate Google's opaque state tokens.
4. **Read-Only Defense in Depth:**
   - `/oauth/authorize` rejects any request for `mcp:write` or `mcp:admin:*` from Gemini with `invalid_scope`.
   - `tools/list` hides all write and admin tools from Gemini.
   - Direct `tools/call` requests to write or admin tools are rejected server-side with `insufficient_scope`.
5. **Identity & Token Isolation:** Gemini receives its own `ck_owner = sha256(json.dumps([sub, client_id]))`, keeping operator-allowlisted integrations (OpenPortfolio, Worker Admin, multi-provider search grants) closed. Tokens and refresh families are strictly bound to `client_id`.
6. **Zero Impact on ChatGPT & Claude:** Existing CIMD allowlists, `/.well-known/oauth-authorization-server` metadata, `/data/oauth.sqlite3` schema, and active grants remain completely unchanged.
