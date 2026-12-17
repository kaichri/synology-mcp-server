# OpenClaw Search: Hardening, Model Restoration and Release Preparation

Status: 2026-12-17 (Europe/Vienna). Public summary; complete operational
records (plan digests, image IDs, backup references and raw evidence) are
kept in the private operator records under
`.venv/deployment/openclaw-websearch/`.

## 1. Outcome and GO/NO-GO

| Subject | Status |
| --- | --- |
| Security status | **GO with documented residual risks**; no critical vulnerability found |
| Token file / `0600` | **Not changed**: `0600` would revoke OpenClaw's read access; analysis and migration prepared |
| Cron job models | **Stock Watchlist and Energy Tariff Monitor restored to `openai/gpt-6-luna`**, original fallbacks/thinking restored |
| Search provider hardening | **GO**: filters only for Direct Exa, actual filter echo, fail-closed for mixed versions |
| Tests | **757 passed, 3 skipped**; plugin **26/26**; clean-source run and fresh venv **757/3** and **26/26** |
| Production status | **GO**: CK MCP, Worker MCP and OpenClaw healthy; new CK MCP version active; filters verified end-to-end |
| Release preparation | **GO**; version **v0.3.0**, plugin **0.2.0** |
| GitHub push / public release | **GO**; operator approval granted; publish v0.3.0 from the final release commit, tag/release only after successful CI |

By explicit instruction, the regular 13:00 Stock Watchlist run was not
awaited; it remains a pending, non-blocking production observation. The
isolated GPT-6 Luna test after restoration was successful.

## 2. Security Status

### 2.1 Token File, UID/GID and `0600`

With the current container/mount configuration, the token file **cannot be
changed to `0600`** without breaking functionality:

- CK MCP runs as UID/GID `10001:10001`, OpenClaw as `1000:1000`.
- The mount `/openclaw-job-configs` is owned by `10001:1000` with mode
  `0750` (not setgid); CK MCP creates the file with mode `0644` and
  OpenClaw reads it using the "other" read permission. Successful production
  read access is evidenced by the search runs.
- `0600` would revoke access for UID 1000; so would `0640` as long as
  the file group is not `1000`. Changing the mode alone would cause an outage.
- Direct `stat` on the host was not possible for the unprivileged NAS user
  because of the `0700` workspace; the assessment is based on container
  UID/GID, mount metadata, write code and successful read access.
- The host user outside the containers cannot traverse the workspace.
  Inside the OpenClaw workspace, the file is readable by the agent and in
  workspace backups. The token grants only `web_search`/`web_fetch`;
  OpenClaw itself already has network access to `/mcp`.

**Docker secret migration** has been prepared but **not activated**:
`OPENCLAW_SEARCH_CLIENT_TOKEN_FILE` and `file:` tokens are tested; a
migration would require new Compose secrets/mounts in CK MCP and OpenClaw,
a NAS admin re-baseline and coordinated container restarts. This is not
possible without operator approval or as a low-risk incidental step.

### 2.2 Endpoint and Tool Boundary

Verified using local ASGI/raw HTTP probes and production read-only probes:

- `/openclaw/mcp` with no token, an incorrect token, legacy token, Basic
  authentication or query token: **401**; trailing slash and wrong host:
  **404/421**; wrong origin: **403**; the token is not echoed back.
- On `/openclaw/mcp`, **all 37 non-search tools** are denied;
  `tools/list` contains exactly `web_search` and `web_fetch`.
  `current_time`, `openclaw_models_get`, `openclaw_cron_update`,
  `worker_execute` and other tools are inaccessible.
- Path variants (`/openclaw/%6dcp`, `/openclaw/./mcp`, `/openclaw/foo/../mcp`,
  `/openclaw/mcp/`, `//openclaw/mcp`) return **401/404** under uvicorn/in
  production, with no bypass. The TestClient 200 for `//openclaw/mcp` was
  an httpx URL-join artifact (host `openclaw`, path `/mcp`), not a
  server bypass.
- The external OAuth listener does not route `/openclaw/mcp` (**404**);
  the path is not accessible from the WAN. `/mcp` remains the existing
  open LAN interface (**200**).
- `/tools/invoke` and `/api/v1/admin/rpc` at the gateway require the
  gateway token (**401** without authentication); the search token is separate
  and is checked fail-closed at CK MCP startup against `MCP_AUTH_TOKEN`,
  `OPENCLAW_GATEWAY_TOKEN`, `EXA_API_KEY`, `MCP_REMOTE_TOKEN` and worker
  tokens.
- **Residual:** An MCP session created on `/openclaw/mcp` can be reused
  on the open LAN `/mcp`; `/mcp` intentionally remains unauthenticated.
  The search token does not provide LAN segmentation. A compromised LAN
  client or OpenClaw agent can use the existing open LAN tool surface
  independently of the search token.
- **Residual:** The MCP SDK may log session IDs at INFO level; production
  visibility was not tested. Logs must be protected.

## 3. Cron Job Models

| Job | Model | Job fallbacks | Thinking | Status |
| --- | --- | --- | --- | --- |
| Stock Watchlist | `openai/gpt-6-luna` | none (inherited global preset) | `low` | restored; original `configRevision`/payload confirmed |
| Energy Tariff Monitor | `openai/gpt-6-luna` | none (inherited global preset) | `low` | restored; isolated E2E test successful |
| Job Radar, Weather, Market News, YouTube, Crypto, Market Prices, Closing Price, Heartbeat, Memory | unchanged | unchanged | unchanged | untouched |

Global default models and fallbacks were not changed. The temporary
DeepSeek/OpenRouter configuration remains available as a documented
rollback path.

Following provider qualification, Stock Watchlist ran successfully with
the OpenRouter preset at 11:00 and 12:00. After restoration, an isolated
GPT-6 Luna end-to-end test was completed successfully; the regular 13:00
run remains a pending, non-blocking production observation (see Section 4).
Energy was tested end-to-end in isolation with GPT-6 Luna; the next regular
run is on 2027-01-01.

## 4. Actual Web Search Calls

All data comes from session histories/production RPCs; isolated
qualification jobs used `delivery.mode="none"` and were removed.

| Run | Duration | Actual calls | Result/source |
| --- | --- | --- | --- |
| GPT-6 Luna, simple search test | 16.3 s | 2 `web_search` | `provider=ck-mcp`; Stuttgart Stock Exchange |
| OpenRouter preset (DeepSeek), simple search test | 11.6 s | 2 `web_search`, 2 `web_fetch` | `provider=ck-mcp`; Stuttgart Stock Exchange |
| GPT-6.1 Sol (Codex), simple search test | 17.5 s | 1 `web_search`, 2 `web_fetch` | `provider=ck-mcp`; Stuttgart Stock Exchange |
| Stock Watchlist, 11:00 (DeepSeek) | 29.0 s | 6 `web_search`, 0 `web_fetch` | Status ok, `NO_REPLY`, no delivery |
| Stock Watchlist, 12:00 (DeepSeek, hardened stack) | 17.8 s | 2 `web_search`, 0 `web_fetch` | Status ok, `NO_REPLY`, no delivery |
| Stock Watchlist, 13:00 (GPT-6 Luna, after restoration) | not awaited | – | Pending, non-blocking production observation; not a completion blocker |
| Stock Watchlist, isolated GPT-6 Luna qualification after restoration | 16.5 s | 3 `web_search`, 0 `web_fetch` | Status ok, `NO_REPLY`; `freshness="day"` successful, `country`/`language` explicitly rejected once |
| Energy, isolated DeepSeek qualification | 56.2 s | 11 `web_search`, 2 `web_fetch`, 0 browser | Status ok, tariff report |
| Energy, isolated GPT-6 Luna qualification (hardened stack) | 46.3 s | 11 `web_search`, 3 `web_fetch`, 0 browser | Status ok; `country`/`language` rejected once, no silent filter loss |
| Production endpoint, filtered search | 0.65 s | `domain_filter` + `freshness` | `provider=ck-mcp`, 2 results, `filters` echo present |
| Production endpoint, date filters | 0.75 s | `date_after` + `date_before` | `provider=ck-mcp`, 2 results, `filters` echo present |

The 12:00 run is the last observed production cron run; the 13:00 run
remains a pending, non-blocking production observation. The other model
runs are isolated qualifications. Each `NO_REPLY` was supported by actual
search calls and price checks, not assessed as text alone.

## 5. Search Provider Hardening

- **Filters:** `freshness` (`day`/`week`/`month`/`year`),
  `date_after`/`date_before` (`YYYY-MM-DD`, `date_before` exclusive at
  00:00 UTC) and `domain_filter` (include-only, hostname/path or plain
  `*.` wildcard, max. 20) are implemented. They are applied only by
  **Direct Exa**. Exa Remote MCP does not support these fields and is never
  used for filtered requests; without Direct, the result is
  `filters_require_direct`.
- **No silent omission:** When filters are requested, the plugin requires
  the `filters` echo from CK MCP. If missing (e.g. new plugin against old
  CK MCP) or different, the plugin returns `filters_not_applied`;
  unfiltered calls remain compatible across versions. Deployment: CK MCP
  first, then the plugin; rollback as a pair.
- **Denylist/wildcard boundaries:** `-domain` is rejected with
  `unsupported_domain_denylist`, `*.domain/path` with
  `invalid_domain_filter`; Exa's `excludeDomains` is not exposed
  through the core `domain_filter`.
- **Errors/health:** `/healthz` checks database readiness, not Exa.
  CK MCP outage, authentication failure, timeout, 429/5xx, malformed
  responses and missing filter confirmation are reported as errors; there
  is no silent fallback or fabricated success. A `network_error` test is
  included.
- **No cache:** No search cache was introduced for time-sensitive
  financial data; every search goes to CK MCP/Exa.

## 6. Tests and Review

- **Python:** 757 passed, 3 skipped (full run); clean-source export again
  757/3; a fresh disposable venv was installed using the pinned
  `requirements-dev.txt` (hash verification), `pip check` clean,
  and tests from that environment again 757/3.
- **Plugin:** 26/26; clean-source export 26/26.
- **OAuth flake:** The previously intermittent one-second failure in the
  refresh lifetime test was tolerated as a legitimate second-boundary
  difference and confirmed 5/5 in isolation; token semantics unchanged.
- **Security probes:** Authentication matrix, 37/37 tool denials, path
  variants, session replay, filter echo, mixed-version errors, remote-only
  errors; secret scan (custom marker scan + Gitleaks) in the tree and
  reachable history without findings.
- **Independent review:** No critical/high code defect in the final
  state; H1 (mixed-version filter loss), M1 (token isolation),
  M2 (domain semantics), M3 (CI plugin tests), L1/L2 were fixed;
  H2 (report) was addressed by the sanitized version and this report.
  Residual risks/L4/L5 are documented below.
- **CI:** The workflow now runs Python and plugin tests (Node 24.22.1);
  a GitHub CI run had not yet occurred because no push had taken place.

## 7. Production Status (Read-only)

- **Containers:** CK MCP, Worker MCP and OpenClaw `healthy`,
  `managed=true`, `mounts_match=true`, `pending=null`, 0 restarts.
  CK MCP runs the hardened image; the predecessor image is retained as a
  rollback point. Worker and OpenClaw images are unchanged from the baseline.
- **OpenClaw:** `health.ok=true`, 20 plugins loaded, `ck-mcp-search`
  loaded, `plugins.errors=[]`, hot reload active, Telegram `ready`;
  `0 paired`, `0 pending`;
  `tools.web.search={provider:"ck-mcp",maxResults:5,timeoutSeconds:60}`,
  configuration valid; `apiKey` is redacted in `config.get`
  (`__OPENCLAW_REDACTED__`, so its on-disk form cannot be established
  read-only).
- **Network/endpoints:** `/healthz` 200, `/openclaw/mcp` without token
  401, `/mcp` 200; filtered production search via the OpenClaw provider
  returns `provider=ck-mcp`, results and a confirmed `filters` echo;
  an unsupported filter (`country`) is explicitly rejected.
- **Cron:** 12 configured jobs (11 active, ETH/BTC disabled); Stock/Energy
  restored; no temporary qualification jobs, no pairing/Git server remnants.
- **Logs:** No plugin errors; warning
  `WEB_SEARCH_PROVIDER_INVALID_AUTODETECT` occurred only transiently
  during plugin reloads (09:25/10:36 UTC), not during normal operation;
  since 11:00 UTC, three unrelated session warnings (SQLite write, slow
  lifecycle operation), no search provider errors.
- **Security probes:** Authentication/allowlist/path/session matrix as in
  Section 2; no critical vulnerability.

## 8. Release Preparation

- **Version:** **v0.3.0** (next minor after the public v0.2.0 tag;
  additive filters, provider adapter and endpoint; no known breaking
  changes). Plugin version **0.2.0**.
- **Commits:** Provider/recovery baseline `d689fa0`; hardening/deployment
  commit `89134bd`; the final report/test commit contains this report and
  does not change runtime code. The deployment target commit for the
  hardened CK MCP version is `89134bd`; code and installed plugin come
  from that revision; the public tree is compared via `git diff`.
- **History hygiene:** The previous detailed operational version containing
  deployment hashes was removed from the public branch before publication
  and moved to private operator records; public history contains no actual
  LAN addresses, job IDs/chat IDs, tokens or plan/image digests. Old
  test/intermediate commits are unreachable and must not be pushed.
- **Push rule:** Only `origin main` and tag `v0.3.0` (after approval
  and successful CI); no `--mirror`, `--all`, reflog or old-commit push.
- **Release checklist:** Clean-source installation with pinned dependencies
  and `pip check` complete; no new runtime dependencies, plugin without
  npm dependencies; MIT license and copyright (2026 kaichri) verified;
  plugin package now declares MIT; no vendored third-party components;
  existing dependency license checks remain unchanged. Operator approval
  for push/tag/release granted; GitHub CI is the last gate before tag
  and release.
- **Publication:** Approval granted; only `main` and annotated tag
  `v0.3.0` will be published from the final release commit (no force
  push, `--all`, `--mirror` or old commits).

## 9. Remaining Residual Risks

- **CK MCP dependency:** `ck-mcp` is the only `web_search` provider;
  explicit errors rather than silent fallback if unavailable.
- **Token in workspace:** `0644` in the `0700` workspace; rotation and
  Docker secret migration paths prepared. `0600` does not work without
  ownership/ACL/secret changes.
- **LAN boundary:** `/mcp` remains open; session replay on `/mcp`
  possible; the token protects the dedicated path and tool allowlist,
  not the LAN.
- **Filters:** Direct-only; explicit errors when Direct is unavailable or
  echo missing; `domain_filter` include-only, no denylist; result may
  require handling `filters_not_applied`/`filters_require_direct` and
  a retry.
- **Preset backend/costs:** `openrouter/@preset/openclaw-cloud` and model
  costs/quota cannot be verified over the read-only connection.
- **Observations:** MCP SDK session IDs in INFO logs (production not
  checked); on-disk `file:` form of `apiKey` is redacted by `config.get`
  and not independently readable; Worker MCP review and local LLM were
  unavailable.

## 10. Rollback

1. **Filter/plugin rollback:** Roll back CK MCP and plugin as a pair
   (first disable the plugin/provider or revert plugin to 0.1.0, then
   CK MCP). CK MCP-only rollback with the new plugin causes filtered
   calls to fail closed; no silent loss.
2. **CK MCP:** Restore the retained predecessor image using the documented
   NAS admin rollback (new approval required); do not delete the OAuth
   volume.
3. **Models:** Backups of DeepSeek/preset configuration exist for
   Stock/Energy; restore via revision-checked `cron.update`. The current
   original configuration is confirmed by `configRevision` comparison.
4. **Token:** Rotate/remove the file via approved host access; a CK MCP
   rollback removes the endpoint. If compromise is suspected, rotate the
   token and disable the OpenClaw provider.

## 11. Private Evidence

- `.venv/deployment/openclaw-websearch/review-hardening/` (review,
  security probes, production read-only snapshots)
- `.venv/deployment/openclaw-websearch/backup/` (job backups, session
  histories of qualification runs)
- `.venv/deployment/openclaw-websearch/release-scan/` (Gitleaks,
  clean-source export, security probe)
- `.venv/deployment/openclaw-websearch/reports/` (detailed operational
  version with plan/image/config hashes)
