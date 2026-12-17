# OpenClaw CK MCP Search Provider

Native OpenClaw `web_search` integration backed by the existing CK MCP Exa
search infrastructure. OpenClaw keeps its native tool, untrusted content
envelope, cron preflight and tool policies; CK MCP keeps its existing Exa
Direct/Remote fallback logic and limits. The adapter does not add a result
cache; `tools.web.search.cacheTtlMinutes` is currently not honored by this
provider, and repeated searches reach CK MCP/Exa unless the upstream handles
them.

## Architecture

```text
OpenClaw cron jobs / chat sessions
              |
GPT / DeepSeek / local LLMs
              |
Native OpenClaw web_search (tools.web.search.provider = "ck-mcp")
              |
ck-mcp-search plugin (OpenClaw extension, installed via plugins.install)
              |
MCP Streamable HTTP, POST /openclaw/mcp + dedicated bearer token
              |
CK MCP (LAN listener :8000) -- token gate, tool allowlist {web_search, web_fetch}
              |
CK MCP tool web_search (structured=true)
              |
Existing Exa router -> Exa Direct / Remote MCP fallback
```

The adapter does not run a second search implementation, does not add an LLM
inference step and does not introduce a new container, network or WAN port.

## Components

| Component | Location |
| --- | --- |
| Plugin package | [`openclaw-plugins/ck-mcp-search`](../openclaw-plugins/ck-mcp-search) |
| Provider id | `ck-mcp` |
| Plugin id | `ck-mcp-search` |
| Example configuration | [`openclaw-plugins/ck-mcp-search/openclaw.config.example.json`](../openclaw-plugins/ck-mcp-search/openclaw.config.example.json) |
| CK MCP endpoint | `http://<NAS_LAN_IP>:8000/openclaw/mcp` (existing LAN listener) |
| CK MCP search tool | `web_search` with additive optional `structured: true` |

## Configuration

The plugin manifest owns `plugins.entries.ck-mcp-search.config.webSearch.*`.
The example configuration contains placeholders only; never commit real tokens.

| Path | Required | Meaning |
| --- | --- | --- |
| `tools.web.search.provider` | yes | `ck-mcp` to select the provider explicitly. |
| `tools.web.search.timeoutSeconds` | no | Global search timeout, 1-120 s; default 60 s (CK MCP Exa auto fallback can legitimately need up to ~50 s). |
| `tools.web.search.maxResults` | no | Default result count, 1-10; default 5. |
| `plugins.entries.ck-mcp-search.enabled` | yes | `true`. |
| `plugins.entries.ck-mcp-search.config.webSearch.baseUrl` | yes | Private URL ending exactly in `/openclaw/mcp`. Plain HTTP is restricted to loopback and RFC1918 LAN addresses. |
| `plugins.entries.ck-mcp-search.config.webSearch.apiKey` | yes | Credential source: `file:/home/node/.openclaw/workspace/job-configs/.openclaw-search-token` (default auto-provisioned file), a literal token, or an env SecretRef `{ "source": "env", "id": "CK_MCP_SEARCH_TOKEN" }`. An explicit but unresolved value never falls back to an unrelated ambient token. Never reuse `MCP_AUTH_TOKEN`, OAuth tokens, gateway tokens or the Worker token. |
| `plugins.entries.ck-mcp-search.config.webSearch.timeoutSeconds` | no | Per-provider override, 1-120 s. |

## CK MCP provision

CK MCP accepts the dedicated token only on the existing LAN listener at
`/openclaw/mcp`. The normal `/mcp` LAN listener and the OAuth listener at `:8001`
are unchanged. The token endpoint is not routed by the reverse proxy and needs
no WAN port.

By default CK MCP provisions a random token once in the existing read-write
job-configs mount: `/openclaw-job-configs/.openclaw-search-token` (the same
directory is `/home/node/.openclaw/workspace/job-configs` inside OpenClaw). This
requires no new container mount, environment variable or secret and preserves
the NAS admin baseline (`managed` / `mounts_match`). The file is created with
mode `0644` inside the `0700` OpenClaw workspace using an atomic temp-file +
`os.replace`, is readable by the OpenClaw process, and is not executable. An
invalid/truncated default file is replaced and regenerated on startup; an
explicitly configured `OPENCLAW_SEARCH_TOKEN_PATH` fails closed instead. CK MCP
logs only that provisioning occurred, never the token. The example OpenClaw
configuration points at this file with `file:...`; the plugin reads it on each
search, so no secret is stored in `openclaw.json`. The token file lives inside
the agent workspace and is therefore readable by the OpenClaw UID (and included
in OpenClaw workspace backups); rotate it if that workspace is exposed.

Explicit configuration overrides auto-provisioning: set
`OPENCLAW_SEARCH_CLIENT_TOKEN` (or a mode-600 `OPENCLAW_SEARCH_CLIENT_TOKEN_FILE`)
in CK MCP, or point `OPENCLAW_SEARCH_TOKEN_PATH` at a different writable regular
file. CK MCP refuses tokens shorter than 32 printable characters or equal to
`MCP_AUTH_TOKEN`; the plugin refuses symlinks, parent segments, oversized files
and malformed values. Never put the token in prompts, reports, Git, images or
logs.

Why the file default instead of a new Docker secret: `nas-admin` pins container
and mount identity, its `configure` action accepts only limited integer
environment values, and a new mount or environment variable would make
`managed`/`mounts_match` false and block later deployments until a separate
re-baseline. A dedicated Docker secret (`OPENCLAW_SEARCH_CLIENT_TOKEN_FILE` via a
new Compose secret) remains the cleaner target once the operator approves and
performs that administrative change. The file path is already backed up with
the OpenClaw workspace; treat those backups as secret-bearing.

### Token rotation

Default auto-provisioned file:

1. Delete `/openclaw-job-configs/.openclaw-search-token` (or rotate/remove it
   from the approved host path).
2. Restart CK MCP with the same container (`nas` restart; no config/mount
   change). CK MCP creates a new token file on startup.
3. Verify `web_search` through `/tools/invoke` and a real search; the plugin
   reads the rotated file automatically, without an OpenClaw config change.
4. Treat the old token as revoked; OpenClaw requests using it receive 401.

If an explicit `OPENCLAW_SEARCH_CLIENT_TOKEN` / `_FILE` is used instead:
update the CK MCP secret and recreate CK MCP, update the OpenClaw credential
with a revision-checked `config.patch`, and verify; remove old values from
backups when no longer needed.

Revocation is immediate by removing/rotating the token in CK MCP; the endpoint
returns 401 and OpenClaw reports a clear authentication error.

## Deployment

1. Back up the CK MCP configuration, OpenClaw config and plugin state.
2. Build and deploy CK MCP from the reviewed commit. No Dockerfile or Compose
   change is required; the existing LAN port and mounts are preserved. The NAS
   admin deployment backup briefly pauses CK MCP and Worker MCP for a consistent
   snapshot; Worker MCP image and configuration stay unchanged.
3. Install the plugin from a versioned git tag/bundle copied from this
   repository (see below). The installed copy persists in the OpenClaw
   extensions directory.
4. Apply the example configuration with a revision-checked `config.patch`,
   substituting only the real endpoint (the example already uses the
   auto-provisioned token file). If an explicit token is used, keep it out of
   logs and reports.
5. Verify unauthenticated `/openclaw/mcp` returns 401 and a tool call with the
   provisioned file token lists only `web_search`/`web_fetch`.
6. Run `/tools/invoke` `web_search` and, only with explicit operator approval
   and no unwanted Telegram delivery, an isolated cron run. Verify CK MCP
   receives the search endpoint request and no other provider is selected.

For a reproducible manual install:

```bash
node --test test
CK_SEARCH_URL=http://<NAS_LAN_IP>:8000/openclaw/mcp \
CK_SEARCH_TOKEN=<dedicated-token> node test/live-search.mjs
```

The production install uses the official `plugins.install` Gateway method with
a git source scoped to the reviewed plugin directory. Local repository paths are
not exposed to the Gateway; the plugin is installed from a temporary local git
server reachable on the LAN and removed afterwards. The plugin has no npm
dependencies and no install scripts.

## Robustness and security

- The plugin performs MCP `initialize`, `notifications/initialized` and
  `tools/call` only; sessions are closed best-effort with `DELETE`.
- Request timeout defaults to 60 s (1-120 s configurable). Up to two attempts
  are made only for network errors, `408`, `429`, `5xx` and rate limits, with
  bounded exponential backoff and jitter. Authentication, validation, timeouts,
  MCP tool errors and malformed responses are never retried.
- At most four searches run concurrently per plugin process.
- MCP responses are capped at 2 MiB; result rows are capped at ten, snippets at
  2,000 characters, titles at 500 and URLs at 2,048.
- Redirects are forbidden (`redirect: "error"`); the bearer token is sent only
  to the configured private endpoint and never to another host. HTTP is
  rejected for non-private hosts. TLS verification remains enabled.
- The token is never logged or placed in provider error messages; MCP tool
  errors are sanitized and token-echoing output is redacted.
- The auto-provisioned token file is created only inside the existing shared
  job-configs mount, is never executable, and is read on each request so
  rotation requires only a file replacement and CK MCP restart. The LAN `/mcp`
  listener remains trusted-LAN and unauthenticated by design; the dedicated
  token protects the OpenClaw path and contains the secret's blast radius to
  `web_search`/`web_fetch`. The token gate is not a LAN network segmentation:
  an actor with LAN access to `/mcp` can still use the existing open listener,
  and an MCP session created on `/openclaw/mcp` can be replayed on `/mcp` if
  the LAN host is reachable. Do not treat the token as protection against a
  compromised LAN client; segment the LAN or add a separate authenticated
  listener if that threat is in scope.
- Search output is untrusted external content. The provider only maps titles,
  URLs, snippets and publication times; OpenClaw's native `web_search` boundary
  wraps the prose and strips forged trust markers. Nothing from a result is
  executed, and no instructions in results are followed.
- CK MCP keeps its existing Exa Direct/Remote fallback, cooldowns and limits.
  The plugin does not select a second paid provider or fall back to another
  OpenClaw search provider when `ck-mcp` is explicitly selected.
- CK MCP `web_search` currently supports only `query` and `count`. The core
  OpenClaw schema offers extra filters (`freshness`, `date_*`, `country`, etc.);
  the adapter rejects non-empty unsupported filters explicitly instead of
  silently ignoring them, so a model can retry with a plain query.
- Empty CK MCP results are returned as a `no_results` provider error, not as a
  successful empty search. Transport, auth, upstream and malformed-response
  failures are also errors, so missing price/news evidence is never converted
  into a silent `NO_REPLY` success.

### `web_fetch` decision

OpenClaw's native `web_fetch` is local and supports optional fallback providers
through `webFetchProviders`. CK MCP `web_fetch` is available to the dedicated
search client, but the adapter does not replace the native process because the
fallback-provider contract and local readability/SSRF behavior are separate from
the search contract. Native `web_fetch` remains unchanged and continues to be
governed by OpenClaw's tool policy and timeout settings.

## Verification

Unit tests cover request/response mapping, empty and invalid results, auth
failures, timeouts, HTTP 429/5xx, retry limits, malformed MCP responses, secret
redaction, size limits, concurrency and cancellation:

```bash
node --test openclaw-plugins/ck-mcp-search/test/plugin.test.mjs
```

CK MCP tests cover the dedicated token endpoint, tool isolation and structured
search output:

```bash
python -m pytest -q tests/test_openclaw_search.py tests/test_business_regression.py
```

Live qualification must also cover GPT-6 Luna, GPT-6.1 Sol and DeepSeek through
OpenClaw, plus isolated cron sessions and the Stock Watchlist regression
(Stuttgart primary, Xetra/Tradegate fallback, Netflix NASDAQ/USD, freshness and
thresholds). Only observed tool calls and sources count as proof.

## Rollback

1. Remove the provider selection (or set `tools.web.search.provider` to a
   verified fallback) with a revision-checked `config.patch`; keep the plugin
   installed but unused.
2. Optionally uninstall the plugin with the official `plugins.uninstall`
   operation after confirming no remaining references.
3. If CK MCP is implicated, restore the preserved previous CK MCP image/config
   via the documented NAS admin rollback; do not delete the OAuth volume.
4. For Phase A job changes, restore each job's recorded previous `configRevision`
   / payload from the pre-change snapshot; no database edits are required.

The temporary git install server and any temporary device pairing used for
installation are removed after the install; see the deployment report for the
exact revisions and digests.
