# CK MCP v0.3.1 – Claude OAuth Compatibility Report

Status as of 2026-12-18: deployed to production, live-verified with ChatGPT and Claude, and released as v0.3.1. The maintainer waived the live refresh gate for the release: refresh rotation passed the automated tests, while the live observation after access-token expiry is still pending.

## Summary

| Item | Status |
| --- | --- |
| Automated tests (offline, mocked Claude metadata) | Full suite green: 801 passed, 3 skipped |
| Live verification with Claude | Yes, after the production deployment (connector, consent and tool use by the operator) |
| Claude's published CIMD document | Fetched without redirects (HTTP 200, `application/json`); test data mirrors it |
| Independent Worker MCP review | Not performed: no Worker tool was available in the implementing session, and calling the worker outside CK MCP is not allowed by AGENTS.md |
| Refresh-token rotation | Automated tests passed; live observation after expiry **pending** (release gate waived by the maintainer) |

## Production deployment and live verification (2026-12-18)

The deployment used the shared NAS administration. The image was first built from the reviewed commit without downtime. Its revision label matched, and every runtime file was hash-identical to Git. The promote followed with a verified cold backup of the data volumes, including the OAuth SQLite database and signing key. The previous v0.3.0 container is retained as the rollback point. Worker and OpenClaw revisions, reverse proxy, DDNS, port forwarding, tokens and scopes were not changed.

| Check | Result |
| --- | --- |
| CK downtime | about 54 s (about 50 s cold backup, about 4 s cutover); no OpenClaw cron run affected |
| Service health | all healthy, 0 restarts, no OOM; Worker and OpenClaw containers unchanged |
| Public OAuth discovery | authorization server metadata, protected resource metadata (both paths) and the 401 challenge correct; no DCR |
| Live CIMD | ChatGPT and Claude client IDs render the consent page with the matching return host; cross-provider callbacks and the Claude Code client ID are rejected |
| LAN smoke tests | `current_time`, `web_search`, `web_fetch`, `youtube_metadata`, `openclaw_status`, `openclaw_cron_list` ok; 29 LAN tools |
| Existing ChatGPT connection | works without reconnecting (`current_time`); existing grants remain valid |
| Claude custom connector | CIMD connection, consent, token exchange, tool discovery and tool use succeeded |
| OAuth database upgrade/rollback | verified offline: v0.3.0 tokens keep working on v0.3.1; after a rollback, ChatGPT grants stay valid |
| Refresh after more than 1 h | automated: passed; live: **pending** |

Side finding: `worker_status` reports `NOT_CONFIGURED`. This is not a regression. The production configuration had no precheck token (`WORKER_MCP_PRECHECK_TOKEN_FILE`, Worker scope `worker:read`) under v0.3.0 either. The Worker code is unchanged, and secret mounts and limits are identical before and after the deployment. Adding it requires a new Worker token and is a separate change.

## Root cause

`OAuthService.query_client()` accepted only client IDs matching `https://chatgpt.com/oauth/(<id>/)?client.json`. Claude sends `https://claude.ai/oauth/mcp-oauth-client-metadata`, so `query_client()` returned `None` and Authlib answered `invalid_client` ("The client does not exist on this server."). Two further checks would have blocked the flow afterwards: `valid_redirect()` accepted only ChatGPT callbacks, and the consent page CSP allowed `form-action` only to `https://chatgpt.com`, so the browser would have blocked the redirect to `claude.ai`.

Claude's published metadata document (fetched 2026-12-17):

```json
{"client_id":"https://claude.ai/oauth/mcp-oauth-client-metadata","client_name":"Claude","client_uri":"https://claude.ai",
 "redirect_uris":["https://claude.ai/api/mcp/auth_callback"],
 "grant_types":["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:jwt-bearer"],
 "response_types":["code"],"token_endpoint_auth_method":"none"}
```

## Other incompatibilities and ChatGPT-specific assumptions

| Area | Finding | Resolution |
| --- | --- | --- |
| Redirect validation | ChatGPT patterns only, not bound to the client | provider-specific: exact callback for Claude, ChatGPT unchanged |
| Consent CSP (`form-action`) | fixed to `https://chatgpt.com` | CSP limited to the request's validated callback host |
| Token endpoint authentication | `none` fits Claude | Claude's document must declare `token_endpoint_auth_method=none` |
| Scopes | Claude uses the `WWW-Authenticate` scope (`mcp:read`) plus `offline_access` | compatible, no extension |
| Resource (RFC 8707) | Claude sends the canonical URL including `/mcp` | compatible; optional on refresh, rejected on mismatch |
| Refresh rotation | Claude expects the new token in the same response and `invalid_grant` for an invalid token | satisfied and tested |
| JWT-bearer grant in Claude's document | not implemented | rejected with `unsupported_grant_type`; no effect on the code flow |
| Claude Code | own client ID with loopback callbacks | intentionally unsupported and rejected |
| Network | Claude uses IPv4 only and needs a public A record; any WAF or geo filter must admit Anthropic's ranges | confirmed by the live connection |
| LAN browser consent | same NAT loopback / split DNS pitfall as ChatGPT | documented |
| `_meta.securitySchemes` in `tools/list` | OpenAI-specific, harmless for Claude | unchanged |

## Changed files

- `oauth_server.py`: ChatGPT and Claude constants; provider-bound `valid_redirect(client_id, uri)`; `Client.check_redirect_uri` checks the policy **and** the exact metadata entry; `query_client()` additionally accepts the exact Claude ID and requires `client_name` and `token_endpoint_auth_method=none` for Claude; `consent_csp(host)`; the consent page shows the return host. Fetching (no redirects, `trust_env=False`, 5 s, 64 KiB, exact content type), caching (1 h fresh, 24 h stale on outage only), PKCE, state, resource, scopes, rotation, revocation and the database schema are unchanged.
- `tests/test_oauth.py`, `tests/test_hardening.py`: new and parametrized tests (see below).
- `README.md`, `SECURITY.md`, `CHANGELOG.md`, `docs/openclaw-integration.md`, `docs/nas-deployment-management.md` (deployment, smoke and rollback procedure).

No new dependencies, no database migration, no tool changes (`tests/tool_schemas.json` unchanged).

## Tests

Full suite (`python -m pytest -q`): **801 passed, 3 skipped** (v0.3.0 baseline without the Claude tests: 783 passed, 3 skipped).

New coverage:

- Complete Claude flow: discovery (401, protected resource and authorization server metadata), consent, code with PKCE, token, refresh rotation, replay detection, revocation, MCP `initialize`, `tools/list`, `tools/call` (`current_time`).
- Code and token binding: wrong verifier, wrong callback, wrong resource, one client's code redeemed by the other.
- Invalid and lookalike client IDs without any network fetch: `http`, subdomain spoofing, port, userinfo, backslash, trailing dot, case, path variants and encodings, whitespace, `claude.com`, `www.`, the Claude Code ID, `/confidential_client`.
- Callback attacks: cross-provider in both directions, query, fragment, port, foreign host; no `Location` header on rejection.
- Manipulated metadata: wrong `client_id`, missing name, empty or foreign callbacks, confidential authentication, missing grant and response types.
- Fetch failures: redirects (302/307, not followed), wrong content type, more than 64 KiB, 404, non-JSON, non-object. Stale cache only on 5xx or transport errors and only up to 24 h.
- Isolation: separate cache entries; refresh and revocation tokens are not interchangeable between ChatGPT and Claude; refresh can only narrow the scope.
- Invalid scopes, resources and PKCE parameters parametrized for both providers. Full ChatGPT regression through the existing suite.

## Security review

- No generic HTTPS allowance: Claude is an exact string, ChatGPT an unchanged `fullmatch` pattern. The fetch URL is always the validated constant, so there is no new SSRF path.
- Callbacks are checked twice (provider policy and exact metadata entry). A Claude document listing a ChatGPT callback is rejected as a whole and never cached.
- The CSP extension uses the host from Authlib's `Location`, which is only built from a validated callback. An invalid redirect yields 400 without `Location`.
- No privilege extension: Claude's challenge scope is `mcp:read`; write and admin tools stay scope-checked server-side.
- Existing grants: database schema and ChatGPT path unchanged, no token rotation, no database recreation.
- Residual notes (not blockers): the global rate limits are shared by both providers; the cache is fresh for 1 h while Anthropic sends `max-age=300`. If Anthropic changes its document (for example, adds a callback), validation fails closed and `invalid_client` returns.

Parts of the implementation originated from an earlier uncommitted draft in the working tree. That draft was reviewed line by line, extended with tests and documentation, and corrected (a removed disclaimer in `SECURITY.md` was restored).

## Remaining risks

1. Refresh rotation has not yet been observed live beyond the one-hour access-token lifetime.
2. Claude Desktop and Cowork share the connector with Claude Web; individual clients may behave differently after Anthropic updates.
3. Changes to Claude's metadata document break the connector until CK MCP is updated (fail closed).
4. No independent Worker MCP review.

## Deployment and rollback procedure

Follows the [NAS runbook](../nas-deployment-management.md#ck-mcp-v031-claude-oauth), `ck-mcp` only. Commits after the deployed build change documentation only; the runtime files of the release commit are hash-identical to the deployed image.

1. `nas status`, then `nas plan build ck-mcp --target <commit>`; present the plan and run it after approval.
2. `nas plan promote ck-mcp`: target revision, image IDs, a brief stop of CK and Worker for the verified cold backup (including the OAuth SQLite database and signing key), then the cutover. Present the plan hash for separate approval. No changes to Worker revision, OpenClaw, reverse proxy, DDNS or ports.
3. Health checks: LAN `/healthz` 200; external `/mcp` 401 with `WWW-Authenticate`; both `.well-known` documents; restart counters.
4. Smoke tests: ChatGPT first (read-only tool call, observe renewal), then Claude Web (add the connector, consent shows `claude.ai`, `current_time`), then Desktop and Cowork. Never record tokens or codes.
5. Rollback on failure: `nas status`, `nas diagnose ck-mcp`, `nas plan rollback ck-mcp` with renewed approval. The predecessor uses the same OAuth volume, so ChatGPT grants are preserved. Already issued Claude access tokens stay valid until they expire; revoke them first if needed. Restore the database only after established data loss.
