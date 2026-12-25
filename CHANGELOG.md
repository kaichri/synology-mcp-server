# Changelog

All notable changes to this project are documented here. The format follows
Keep a Changelog and the project uses semantic versioning for public releases.

## [Unreleased]

## [0.11.1] - 2026-12-25

**v0.11.1 – Gemini Write Scope Discovery & Chromium OAuth Callback Compatibility**

See the [v0.11.1 release notes](docs/releases/v0.11.1.md). No Docker images are published.

### Fixed

- **OAuth 401 scope discovery for Gemini write opt-in (`listeners.py`):** When both Gemini CIMD is enabled and
  `MCP_OAUTH_GEMINI_ALLOW_WRITE=true`, unauthenticated HTTP `401` responses on `/mcp` omit `scope="mcp:read"` (keeping
  `resource_metadata`) so clients without interactive HTTP `403` step-up (such as Google Gemini Web) fall back to
  `scopes_supported` (`["mcp:read", "mcp:write"]`) per MCP 2025-11-25. Whenever Gemini is disabled or
  `MCP_OAUTH_GEMINI_ALLOW_WRITE=false`, HTTP `401` retains `scope="mcp:read"` unchanged. All HTTP `403 insufficient_scope`
  challenges, explicit write consent warnings, token isolation, and admin-scope exclusions remain unchanged.
- **Chromium `form-action` multi-hop callback compatibility (`oauth_server.py`):** `POST /oauth/authorize` delivers
  previously validated OAuth callback URLs as an HTTP `200` HTML page with `Refresh: 0;url=<callback>` and strict
  `Content-Security-Policy: ... form-action 'self'` (matching `parqet_signin.py`), fixing silent callback blocks in
  Chrome and Edge on multi-hop redirects (`oauth-redirect.googleusercontent.com` → `gemini.google.com`) without
  weakening CSP.

### Changed

- Visible OAuth consent and redirect pages display `CK MCP` / `CK MCP Anmeldung`, while the technical MCP
  `serverInfo.name` remains `"Synology MCP"` to preserve existing connector identities.
- Updated live acceptance documentation in `docs/gemini-cimd-oauth.md` for both authorization paths and controlled
  non-persisting `openclaw_resource_update` (`dry_run=true`) verification.

## [0.11.0] - 2026-12-25

**v0.11.0 – Google Gemini CIMD OAuth Connector**

See the [v0.11.0 release notes](docs/releases/v0.11.0.md). No Docker images are published.

### Added

- Optional exact-allowlist CIMD support for the Google Gemini web custom MCP connector (`MCP_OAUTH_GEMINI_CLIENT_ID`,
  `MCP_OAUTH_GEMINI_REDIRECT_URI`), disabled by default, with mandatory PKCE `S256`, exact single production redirect-URI
  pinning, and client-specific `state` length up to 4096 characters (ChatGPT and Claude remain at 2048).
- Optional write opt-in `MCP_OAUTH_GEMINI_ALLOW_WRITE=false` (default `false`): defaults to strict read-only (write and
  unclassified local tools hidden in `tools/list` and blocked server-side); when set to `true`, reuses the regular
  ChatGPT/Claude `mcp:read`/`mcp:write` consent and HTTP `403 insufficient_scope` step-up model while keeping admin scopes
  permanently excluded. Switching back to `false` immediately suspends existing Gemini write access tokens, refresh tokens,
  and in-flight write authorization codes.
- Client-specific permanent revocation command `python oauth_admin.py revoke-client --client-id <id>` (revokes only the
  selected client's tokens, codes, pending flows, and metadata cache without affecting ChatGPT, Claude, or the SQLite schema).
- `OAuthService.verify_access()` now verifies that the token's `client_id` is still enabled.
- Bounded `nas-admin` `ck-mcp` overlay support for `MCP_OAUTH_GEMINI_CLIENT_ID`, `MCP_OAUTH_GEMINI_REDIRECT_URI` (atomic pair),
  and `MCP_OAUTH_GEMINI_ALLOW_WRITE` (`"true"`/`"false"`, requires active Gemini CIMD configuration).

### Changed

- Existing ChatGPT, Claude, OpenClaw, OpenPortfolio, Parqet, Worker, LAN, ports, mounts, and `/data/oauth.sqlite3` schema
  remain unchanged.

## [0.10.0] - 2026-12-25

**v0.10.0 – OpenPortfolio Sync Trigger**

See the [v0.10.0 release notes](docs/releases/v0.10.0.md). No Docker images are published.

### Added

- `openportfolio_sync`: starts OpenPortfolio's own Parqet sync (OpenPortfolio v0.4.0) and returns status, change counts, quote
  update and valuation revision. It has no arguments, needs `mcp:write` and the new key scope `parqet:sync`, and starts no
  second run. Whether external triggers are allowed and changes are applied is decided by the owner in OpenPortfolio.

### Changed

- `nas-admin` gives new and rotated `ck-mcp-write` keys the additional scope `parqet:sync`. Existing keys keep working for
  everything else.
- The baseline for the next helper update is the installed v0.9.0 state.

## [0.9.1] - 2026-12-24

**v0.9.1 – Parqet Sign-in in Chromium Browsers**

### Fixed

- The Parqet sign-in at `/oauth/parqet` did nothing visible in Chrome and Edge. Parqet redirects its authorization address on
  to another host, and Chromium applies `form-action` of the Content Security Policy to the whole redirect chain of a form.
  CK MCP now answers with a page that opens Parqet. No other behavior changes, and no `nas update` is needed.

## [0.9.0] - 2026-12-24

**v0.9.0 – Parqet Proxy and OpenClaw Read Access**

See the [v0.9.0 release notes](docs/releases/v0.9.0.md). No Docker images are published.

### Added

- Parqet proxy: mirrors all tools of the official Parqet MCP server for authenticated clients, unchanged and without a tool
  list. Read-only tools need `mcp:read`, all others `mcp:write`. The owner connects a private Parqet integration at
  `/oauth/parqet`; without a connection nothing changes. See [docs/parqet-proxy.md](docs/parqet-proxy.md).
- OpenClaw: the existing token of `/openclaw/mcp` is now a regular grant with the single scope `mcp:read`. Besides
  `web_search` and `web_fetch` it reaches the read-only Parqet tools and, once allowlisted as an operator, the OpenPortfolio
  read tools. Write and administrative tools stay refused.

### Changed

- The Dockerfile copies two new modules, so the NAS helpers need one `nas update` before this version can be deployed.
  `INSTALLED_ARTIFACTS` pins the installed v0.7.1 helpers as the baseline.
- OpenPortfolio is a private project now; links to its repository were removed.

## [0.8.0] - 2026-12-24

**v0.8.0 – OpenPortfolio Parqet Sync**

See the [v0.8.0 release notes](docs/releases/v0.8.0.md). No Docker images are published.

### Added

- OpenPortfolio Parqet sync: `openportfolio_import_preview` accepts `source_type` `PARQET_SYNC` with plain text parts,
  `openportfolio_imports` shows its state and previews (`view=parqet_sync`) and `openportfolio_operation_prepare`
  proposes `parqet_sync.commit`. No new tool, key, scope or setting; existing calls are unchanged. Needs OpenPortfolio
  v0.2.0.

### Changed

- `nas-admin` pins OpenPortfolio to the v0.2.0 release commit. The recipes and the installed NAS helpers are unchanged, so
  this release needs no `nas update` when the v0.7.1 helpers are installed.

## [0.7.1] - 2026-12-23

**v0.7.1 – Write-Client Support for OpenPortfolio API Management**

See the [v0.7.1 release notes](docs/releases/v0.7.1.md) and the
[NAS deployment management runbook](docs/nas-deployment-management.md).
This is a small functional follow-up to v0.7.0. It extends the existing
`nas-admin` API-client lifecycle and the helper upgrade baseline; the CK MCP
runtime, MCP tools and OAuth contracts are unchanged. No Docker images are
published.

### Added

- `ck-mcp-write` as a second managed OpenPortfolio API client with the fixed scopes `operations:prepare` and
  `imports:preview`. `api-client-create`, `-rotate` and `-revoke` manage the read and write clients
  independently, with separate token files (`openportfolio_read_token`, `openportfolio_write_token`), registry
  entries and approvals. The write key never receives a direct booking scope.
- Client-kind-specific probes for key acceptance and the five-second revocation measurement: read keys use
  `GET /api/v1/summary`, write keys use `GET /api/v1/operations`. Revoking one client leaves the other client's
  key and token file untouched.
- Targeted write-client regression tests for independent create/rotate/revoke, token-file permissions and
  inodes, scope separation, capacity and drift handling, deployment-time revocation, write-profile mounts and
  the CLI `--target ck-mcp-write` path.

### Changed

- `INSTALLED_ARTIFACTS` now pins the helpers installed with v0.7.0 (`94ceb3f`) as the upgrade baseline for
  v0.7.1. A v0.6.1 installation updates to v0.7.0 first; v0.7.0 upgrades once to the v0.7.1 helpers.
- `api-client-create` and `api-client-rotate` refuse to apply while the installed helpers or recipes are
  outdated, so a write-client plan cannot be sent to helpers that do not know the target.
- Documentation and release notes describe the v0.7.1 capability, the M6.5-B state and the separately approved
  M6.5-C runbook (including revoking and recreating the write key without a container restart).

### Fixed

- API-client acceptance and revocation measurements use a route permitted for the client's own kind; the
  previous single `/api/v1/summary` probe would reject a write-only key with `403 INSUFFICIENT_SCOPE` instead of
  observing its effect.

## [0.7.0] - 2026-12-23

**v0.7.0 – Simplified NAS-Admin Deployments, API Clients & Rollback Safety**

See the [v0.7.0 release notes](docs/releases/v0.7.0.md) and the
[NAS deployment management runbook](docs/nas-deployment-management.md).
This release changes the NAS-Admin helpers, tests and documentation; the CK MCP
runtime and MCP tool contracts are unchanged. The helper update and the
OpenPortfolio registry-directory migration were verified on DSM; the isolated
Docker qualification and the separately tracked functional Read-Key and ledger
acceptance are described in the release notes. No Docker images are published.

### Added

- `nas plan release` / `nas apply release`: one approval for the complete deployment of one or more managed
  services, with the rollback strategy as part of the plan. No password prompt; the sudo rules are unchanged.
- Automatic return to the predecessor after a failed cutover. It is limited to unchanged SQLite schemas; an
  incompatible migration is held with its verified backup, and `rollback --target <backup>` restores both.
- `api-client-create`, `-rotate` and `-revoke` for the CK MCP read key of OpenPortfolio, and a release
  profile that moves the API client registry to a directory mount. No restart or state re-pin.
- `accept <service>` reviews and pins an intended external change with one approval.

### Changed

- Plan digests bind the relevant state of the affected services and expire after four hours. Healthchecks and
  unrelated services no longer make a plan stale. Real drift is reported by service and property.
- Failed builds are repeated with identical input and no longer leave a pending operation.
- A plain `rollback` requires proof that the predecessor can read the current data: the same image, or a compatible
  schema recorded at its cutover. Older predecessors without this record need a new release or a verified backup.

### Fixed

- `INSTALLED_ARTIFACTS` names the helpers installed with v0.6.1, so the next `nas update` is accepted.
- Docker build state is no longer written to the integrity-checked program directory.

## [0.6.0] - 2026-12-22

**v0.6.0 – OpenPortfolio Integration & NAS-Admin Baseline**

See the [v0.6.0 release notes](docs/releases/v0.6.0.md) and the
[OpenPortfolio integration documentation](docs/openportfolio-integration.md).
No Docker images are published as part of this release. OpenPortfolio
integration is optional and disabled unless configured. This entry prepares the
release; it does not claim a tag, push or deployment.

### Added

- Optional OpenPortfolio REST integration (`openportfolio_client.py`, OpenPortfolio M6): 15 OAuth-only
  `openportfolio_*` tools (overview, master data, positions, transactions, performance, income, cash,
  credit, collateral, read-only credit simulation, import/sync status, operation status; proposals,
  cancellation and import previews). Writes are proposals that the OpenPortfolio owner approves in the
  OpenPortfolio UI. Operator allowlist, separate read/write keys, HTTPS with verification, no redirects or
  retries, bounded responses. M6.1 review findings F-01 to F-09 are remediated locally in M6.1a, followed
  by the M6.3b contract and M6.4d security corrections below. Not deployed; activation requires a
  separately approved deployment.
- `nas-admin` OpenPortfolio integration (M6.3c; S-11, S-13, S-15): bounded runtime profile for `ck-mcp`,
  fixed read-only mounts for the read and optional write token files with metadata and TOCTOU checks,
  controlled `extra_hosts`, the qualified OpenPortfolio recipe revision, and the OpenPortfolio hardening,
  volume and secret checks.
- Static IPv4/IPAM preservation for the single-network OpenPortfolio profile in `nas-admin`: exactly one
  valid static IPv4 address in `IPAMConfig` on the primary network is accepted, while IPv6, extra IPAM
  fields, `Links`/`DriverOpts`, static addresses on secondary networks and static profiles for CK MCP,
  Worker MCP and OpenClaw remain rejected. Network identity (network and NetworkID) and IPAM configuration
  are bound into plans, drift checks and candidate verification; enrollment plans require the target to
  appear as a discovered candidate and reject other or unsupported targets before a plan is created;
  `promote`/`configure` keep the profile and `rollback` restores the previous container with its original
  profile. Address conflicts are rejected by Docker at candidate start and remain recoverable.
- Generation-36 NAS-Admin update baseline: `INSTALLED_ARTIFACTS` in `nas-admin/local_cli.py` now pins the
  artifacts installed on the NAS from the v0.5.0 release (`09e897e`): `control.py`, `operations.py`,
  `resources.py` and `ck-mcp.Dockerfile`. Launchers, the Worker MCP recipe and the OpenPortfolio Dockerfile
  pin remain unchanged. With matching installed artifacts, `nas update --check` reports
  `old_matches_installed=true`.

### Changed

- Default tool discovery now includes the 15 OAuth-only OpenPortfolio tools: 54 registered tools and 48
  tools for a normal `mcp:read`/`mcp:write` OAuth grant (55/49 when optional `web_search_multi` is enabled);
  the LAN listener still exposes 29. The v0.5.0 search defaults and features are unchanged, and the
  OpenPortfolio tools stay disabled while `OPENPORTFOLIO_URL` is unset. Refresh client discovery after
  upgrading.

### Fixed

- M6.1a OpenPortfolio remediation: include `openportfolio_client.py` in the production image and NAS
  build context (F-01); use `PARQET_HISTORICAL_SYNTHETIC` as the Parqet import `sourceType` while keeping
  `PARQET_SYNTHETIC_EXAMPLE_V0` as the CSV format marker (F-02); map `openportfolio_performance` costs to the
  actual `accountId`-only endpoint and reject unsupported view parameters (F-03); document and contract-test
  the real stress/trade fields (F-04); fail closed with `CONFIG` for malformed URLs/CA bundles and `SECRET_MODE`
  for unreadable token files (F-05); make timeout hints and the replay `approval` block status-aware (F-06);
  add two-client OAuth allowlist, exact operation-kind, reference-server and production-image smoke tests
  (F-07); document the `nas-admin` deployment gap, minimal extension and runbook (F-08); correct token-mode,
  costs, income, sync-status, operations, import and stress/trade documentation (F-09); treat a null account
  list from a fresh OpenPortfolio as empty in `openportfolio_cash`.
- M6.3b OpenPortfolio contract (S-09): gateway errors, lost connections and unreadable or oversized answers to
  writes are reported as unclear (`retryable: false`, `dispatch: possibly_sent`, `next: CHECK_STATUS`) instead of
  retryable; only refusals that OpenPortfolio itself made before any effect stay retryable. `openportfolio_imports`
  pages batches and rows and filters rows by status, matching the compact preview answers. Still 15 tools, no
  automatic write retries.
- M6.4d security corrections: SC-07 binds MCP sessions to the authenticated client identity instead of a
  session ID alone and rejects cross-identity and cross-path reuse; SC-01 restricts `nas-admin` builds and
  deploys to the qualified OpenPortfolio recipe revision (older targets and a moved `HEAD` are refused);
  SC-02 makes the OpenPortfolio profile complete, removing inherited `OPENPORTFOLIO_*` variables and the
  fixed write mount when the effective profile has no write key while preserving foreign configuration.

## [0.5.0] - 2026-12-22

**v0.5.0 – Multi-Provider Search & Aggregation**

See the [v0.5.0 release notes](docs/releases/v0.5.0.md) and the
[multi-provider search architecture](docs/architecture/search-providers-v0.5.0.md).
No Docker images are published as part of this release. All new search providers
and `web_search_multi` remain disabled by default.

### Added

- Optional OAuth-only `web_search_multi` tool (`SEARCH_MULTI_ENABLED=false` by
  default) supporting explicit single-provider selection and deterministic
  2–3 provider aggregation (`SEARCH_AGGREGATION_ENABLED=false` by default) using
  conservative URL deduplication and exact-fraction Reciprocal Rank Fusion
  (`k = 60`) with full per-source provenance (`search_router.py`,
  `search_providers.py`, `search_merge.py`).
- Per-identity OAuth provider grants (`SEARCH_PROVIDER_GRANTS`) and optional
  single keyless auto-fallback list (`SEARCH_AUTO_FALLBACKS`, empty by default;
  paid providers rejected). LAN, OpenClaw and legacy static bearer clients are
  excluded from all new providers.
- Fail-closed SQLite usage and budget ledger (`/data/search-usage.sqlite3`,
  `search_usage.py`) with atomic pre-dispatch reservations (`BEGIN IMMEDIATE`,
  `PRAGMA synchronous = FULL`), per-minute/daily/monthly/USD ceilings, operator
  CLI (`status`, `lock`, `unlock`, `restore-lock`), and post-restore lock
  enforcement (always locking `deepseek` on restore and quarantining damaged
  ledger files with `-wal`/`-shm`).
- Bounded NAS administration support (`nas-admin`) for v0.5.0 search settings,
  pinned read-only DeepSeek key mount, post-restore ledger locking, and separate
  operator-approved `search-ledger-lock` / `search-ledger-unlock` actions.
- Public multi-provider search architecture doc and v0.5.0 release notes.

### Changed

- `Dockerfile` and `.dockerignore` include `search_usage.py`,
  `search_providers.py`, `search_router.py`, `search_merge.py` and default
  `SEARCH_USAGE_DATABASE=/data/search-usage.sqlite3`.
- Existing MCP tool schemas (`tests/tool_schemas.json`), `web_search` default
  Exa behavior, OAuth scopes/tables, Worker MCP and OpenClaw contracts remain
  unchanged when `SEARCH_MULTI_ENABLED=false` (39 registered / 33 normal OAuth /
  29 LAN tools; 40 / 34 / 29 when enabled).

### Fixed

- Lone UTF-16 surrogates from upstream providers are replaced with `U+FFFD` in
  `web_search`, `web_fetch`, `web_deep_search`, `web_search_and_fetch`, and
  `web_search_multi`, preventing UTF-8 serialization failures.
- Out-of-range provider date values in `exa_provider.py` (`_instant`) are
  treated as unverifiable instead of raising `OverflowError`.
- Compressed provider responses (gzip/deflate) are decoded in 64 KiB increments
  and aborted at 2 MiB to bound memory usage.

## [0.4.0] - 2026-12-21

**v0.4.0 – Search Reliability & Security**

See the [v0.4.0 release notes](docs/releases/v0.4.0.md), the
[search reliability architecture](docs/architecture/search-reliability-v0.4.0.md)
and the [public release checklist](docs/public-release-checklist.md). No Docker
images are published as part of this release.

### Added

- Structured `filter_validation` and `result_validation` reporting for
  `web_search`, including counts for removed rows and
  `unverified_published_date`, plus explicit `SEARCH_FILTER_UNVERIFIABLE` and
  malformed-response errors.
- Fetch response validation and source-attribution checks for Exa Direct and
  Remote Exa MCP, retaining validated pages on partial failures.
- Deterministic regression coverage for search filters, Direct/Remote fetch
  mapping and hardening, OAuth transaction concurrency, logging safety and
  unchanged MCP tool schemas; Node contract tests for the OpenClaw search
  integration are included in CI.
- Public architecture overview and v0.4.0 release notes.

### Changed

- `web_search` uses a 50-second monotonic total budget with per-attempt limits;
  attempts with insufficient remaining time are skipped without being sent or
  counted. The Direct quota/rate breaker allows one controlled half-open probe.
  Filtered requests never fall back to Remote Exa.
- `web_fetch` accepts only validated public HTTP(S) URLs and requires a unique
  URL/ID match for each result; Remote plain text is accepted only for one
  block and one requested URL.
- OAuth client-metadata resolution now runs before SQLite write transactions
  with a per-request client snapshot. Request-time validation of secret files,
  integer lifetimes and the public HTTPS origin/port format is stricter.
- Third-party logs are rebuilt from a fixed allowlist of safe messages;
  exception summaries contain only class and source location, and startup
  failures emit only known field names or fixed codes.
- Runtime moves to Python 3.14.11 with refreshed Debian packages and
  hash-pinned Python dependencies; CI uses Python 3.14.11 and Node 24.24.0.
- No MCP tool schemas, OAuth scopes, OAuth database tables or OpenClaw plugin
  contracts are changed.

### Fixed

- OAuth client-metadata fetches no longer run inside the database write
  transaction; concurrent authorization, code consumption and refresh rotation
  remain serialized.
- Search rows that provably violate active filters are dropped and reported,
  and inconsistent fetch URL/ID mappings or response blocks no longer produce
  unattributed pages.
- Sensitive values such as session IDs, request URLs, tool arguments, provider
  payloads, credentials and raw exception tracebacks no longer reach
  formatted third-party log output.

## [0.3.2] - 2026-12-18

Status: released as v0.3.2 after maintainer approval and a green CI run. The
runtime of this version is in production since 2026-12-18 (`be12d2a`) and
live-verified with ChatGPT and Claude. No Docker images are published.
`worker_execute` succeeded through Claude on the local and the cloud route. An
earlier cloud order through Claude was rejected by the provider's rate limit and
was not repeated. The existing ChatGPT connection works without reconnecting.

Open verification: the operator's own Worker execute token logged in
successfully when it was rotated on 2026-12-18. It has not been tested again
since the final Worker restart and the v0.3.2 deployment.

Upgrade note: existing Claude connections keep read access. To use write tools
in Claude, reconnect the connector once and approve `mcp:write`. The README
describes the steps. ChatGPT needs no reconnect.

### Fixed

- Claude custom connectors could never obtain `mcp:write`, because Claude asks
  for a missing scope only after HTTP 403 and CK MCP answered with a tool error.
  Write calls of the Claude client without `mcp:write` now receive that 403. The
  owner reconnects the connector and approves the wider grant on the consent
  page. Admin tools and ChatGPT are unchanged.

### Changed

- The consent page names all tool groups that `mcp:write` covers and points out
  that Worker orders can cause cloud costs.

### Added

- `nas configure ck-mcp` can mount the separate Worker precheck token that
  `worker_status` needs, read-only and pinned by file identity.
- `nas configure worker-mcp` accepts the proven-completion setting for a local
  Worker route. The unproven setting `distinct` is refused.
- `nas update --check` reports whether the installed administration matches the
  release that the update replaces.
- A Worker rollback keeps the ledger schema when both images support it.

## [0.3.1] - 2026-12-18

Status: released as v0.3.1 after maintainer approval and a green CI run.
Deployed to production on 2026-12-18 and live-verified with ChatGPT and Claude
(custom connector via CIMD). Refresh-token rotation passed the automated tests;
the live refresh observation after access-token expiry is still pending. No
Docker images are published as part of this release.

### Fixed

- Claude custom connectors (Claude Web, Desktop and Cowork) failed with
  `invalid_client` because `query_client()` accepted only ChatGPT CIMD URLs.

### Added

- Claude as a second explicitly trusted public OAuth client: exact client ID
  `https://claude.ai/oauth/mcp-oauth-client-metadata` and exact callback
  `https://claude.ai/api/mcp/auth_callback`. Claude's metadata must name
  itself, list only that callback and use `token_endpoint_auth_method=none`.
- The consent page shows the validated callback host, and its CSP
  `form-action` is limited to CK MCP and that provider.
- Offline tests for the Claude OAuth/MCP flow, lookalike and manipulated
  client IDs and metadata, fetch failures, stale-cache rules, cross-provider
  callbacks and tokens, and credential isolation between ChatGPT and Claude.

### Security

- Callback validation is now bound to the provider: a Claude client cannot use
  a ChatGPT callback and vice versa, even if its metadata lists one.
- Unchanged: no DCR, no confidential clients, no JWT-bearer grant, no Claude
  Code loopback callbacks; SSRF, redirect, timeout, size and cache rules; PKCE
  S256, state, resource binding, scopes, refresh rotation and revocation. The
  OAuth database schema and existing ChatGPT grants are unchanged.

## [0.3.0] - 2026-12-17

Status: released as v0.3.0.

### Added

- Native OpenClaw `web_search` provider adapter (`ck-mcp-search`) backed by CK
  MCP and the existing Exa Direct/Remote routing, with a dedicated token-gated
  `/openclaw/mcp` listener path and server-side `web_search`/`web_fetch`
  allowlist.
- Plugin package version `0.2.0` for the filter-capable provider adapter.
- Optional `structured=true` output for CK MCP `web_search`, keeping the
  existing text response as the compatible default.
- Direct-only search filters: `freshness` (`day`/`week`/`month`/`year`),
  `date_after`/`date_before` (`YYYY-MM-DD`) and `domain_filter` (hostnames,
  paths or wildcard subdomains). Filtered requests never fall back to Remote
  Exa, which does not support these fields, and are never silently ignored.
- Filter compatibility guard: a filter-capable plugin requires CK MCP's
  `filters` confirmation echo and fails closed (`filters_not_applied`) against
  an older CK MCP that would silently ignore unknown arguments; unfiltered
  requests remain interoperable. CK MCP must be deployed before the plugin and
  both should be rolled back as a pair.
- Dedicated OpenClaw search-client token with automatic atomic provisioning in
  the existing job-configs mount, `*_FILE` support and tested rotation.
- Offline coverage for the provider adapter, token gate/tool isolation,
  Exa filter mapping, Direct-only fallback rules, cron model validation and
  regression cases.
- CI now runs the plugin Node tests (`node --test`) in addition to the Python
  suite.
- Operational documentation for token UID/GID behaviour, the `0600` assessment
  and a prepared (not yet executed) Docker-secret migration.

### Changed

- OpenClaw's search provider can be selected explicitly as `ck-mcp`; optional
  filters are forwarded to CK MCP and validated there.
- Cron model guard allows a job-level model override whose primary is the
  inherited fallback, while updates without a model override still require a
  non-empty fallback chain.
- The affected OpenClaw research jobs can return to their original model after
  the CK MCP search path was qualified end-to-end with GPT-6 Luna, GPT-6.1 Sol
  and the OpenRouter preset.

### Fixed

- Managed `web_search` is no longer suppressed in isolated Codex cron runs when
  the provider is selected explicitly.
- Empty CK MCP search results and unsupported filters return explicit errors
  instead of a successful empty result or silent filter loss.
- Invalid/truncated auto-provisioned token files are regenerated atomically;
  explicitly configured token paths fail closed.
- The OAuth refresh-lifetime regression tolerates the legitimate one-second
  wall-clock skew between consecutive token expiry timestamps; token semantics
  are unchanged.
- A test fixture no longer contains a real LAN address; the local branch
  history was rewritten before publication so the address is not in the
  public history.

### Security

- Dedicated search token is accepted only at `/openclaw/mcp`; the path is not
  routed by the OAuth listener and `/mcp`, OAuth and existing clients remain
  unchanged.
- CK MCP fails closed at startup if the dedicated search token equals a known
  existing secret (`MCP_AUTH_TOKEN`, gateway token, Exa key, Worker tokens or
  remote MCP token).
- Token values are never logged or included in provider errors; plugin output
  redaction covers token echoes.
- Existing LAN `/mcp` remains trusted-LAN and unauthenticated by design; the
  token is not a network segmentation boundary. This is documented as a
  residual risk with the session-replay note.

### Deployment notes

- The CK MCP deployment requires a revision-checked plan/apply via the
  documented NAS administration flow; the Worker MCP image is not changed and
  is only briefly paused for the consistent backup.
- OpenClaw plugin installation uses a temporary device pairing and a temporary
  LAN Git server, both removed after installation.
- Released as v0.3.0 after maintainer approval and a green CI run; no Docker
  images are published as part of this release.

## [0.2.0] - 2026-12-15

Previous public tag. See `docs/public-release-checklist.md` and repository
history for earlier changes.
