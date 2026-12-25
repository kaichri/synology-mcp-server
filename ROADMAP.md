# CK MCP Roadmap

Last updated: 2026-12-24. This is a living, tentative roadmap, not a release commitment. Provider availability, terms, security and qualification gates determine actual scope.

## v0.4.0 — Search Reliability & Security

- Feature freeze: finish search/fetch integrity, bounded deadlines, filter validation, OAuth concurrency and logging hardening.
- Complete dependency risk assessment, independent acceptance, reproducible qualification and controlled deployment before release.
- Preserve existing tool contracts and client compatibility. No new search providers in this release.

## v0.5.0 — Multi-Provider Search & Aggregation

Status: released. All new providers remain disabled by default.

Implemented scope:

- [x] New optional tool `web_search_multi`, off by default and hidden while off. The caller names one to three providers. There is no `mode` parameter: one provider is an explicit selection without fallback, two or three are aggregated.
- [x] `web_search` keeps its schema and its default Exa behavior. It never aggregates by default. An operator may configure at most one free keyless provider as an additional fallback after a failed Exa chain; this list is empty by default, and paid providers are rejected in it.
- [x] New providers require an authenticated OAuth identity with an operator grant per provider. LAN, OpenClaw and legacy bearer clients cannot reach them, directly or through fallback.
- [x] Deterministic aggregation of independent index families: conservative URL deduplication, Reciprocal Rank Fusion (RRF, k = 60), retained provenance and explicit partial results. No LLM routing or ranking. Exa Direct and Remote are not independent of each other. Agreement is not proof of truth.
- [x] Unsupported filters reject the call before dispatch. With a date filter, `web_search_multi` drops results without a verifiable publication date.
- [x] Persistent request and cost limits with reservation before dispatch. Paid use starts locked and needs an explicit operator unlock. No automatic retries, top-ups or quota circumvention.
- [x] Technical post-restore ledger lock (`search_usage.py restore-lock` and NAS restore integration) plus local Docker and E8 NAS administration integration.

Provider status:

| Provider | Status | Default |
|---|---|---|
| Exa Direct, Exa Remote MCP | Existing baseline | Unchanged in `web_search` |
| DeepSeek Search (paid, prepaid credit) | Implemented, tested with synthetic responses only, not live-qualified | Disabled and locked |
| Tavily Keyless | Experimental. Terms and exhaustion behavior unresolved, not live-qualified | Disabled |
| Parallel Keyless (MCP) | Experimental. Response format confirmed with one synthetic query; terms, quality and limits not qualified | Disabled |

Still open:

- [ ] Per provider: clarify terms and data handling, run a bounded live qualification of relevance, latency, filter correctness and cost, then activate by explicit operator approval.
- [ ] No new paid subscriptions, payment methods, paid proxies or automatic PAYGO/overages. The server cannot recognize confidential query text, so grants stay narrow and clients should confirm calls to paid providers.

Not part of v0.5.0: aggregation by default in `web_search`, Firecrawl Keyless, SearXNG, Brave, and new providers for OpenClaw or scheduled jobs. Each needs its own evaluation and approval.

## v0.6.0 — OpenPortfolio Integration & NAS-Admin Baseline

Status: released as v0.6.0 on 2026-12-22; v0.6.1 is a test-only CI hotfix. The OpenPortfolio integration is optional and remains disabled unless explicitly configured.

- [x] Optional OAuth-only, operator-allowlisted REST client for OpenPortfolio with 12 read tools and 3 proposal tools; owner approval happens in OpenPortfolio. Verified locally on 2026-12-22; see `docs/openportfolio-integration.md`.
- [x] Independent M6.1 functional and security review; findings F-01 to F-09 remediated locally in M6.1a with production-image, reference-server and Python 3.14.11 verification; see `docs/openportfolio-integration.md`.
- [x] M6.3b contract clarifications for unclear writes and paged import rows, and M6.3c `nas-admin` support for the bounded OpenPortfolio profile, token mounts, `extra_hosts` and the qualified recipe revision.
- [x] M6.4d security corrections SC-07 (MCP session ownership), SC-01 (qualified recipe revision) and SC-02 (complete OpenPortfolio profile), locally tested.
- [x] Static IPv4/IPAM configuration of the single-network OpenPortfolio profile is preserved by `nas-admin` and bound into plans, drift checks and candidate verification.
- [x] Generation-36 NAS-Admin update baseline: `INSTALLED_ARTIFACTS` pins the artifacts installed from the v0.5.0 release (`09e897e`).
- [x] Independent final confirmation of M6.4d (M6.4e): SC-07, SC-01, SC-02 and O1 are closed; no remaining implementation blocker.
- [x] M6.5-B read-only OpenPortfolio integration: completed on DSM on 2026-12-23 with the existing read key.
- [x] M6.5-C write-key activation and acceptance (v0.7.1): write key created and revoked without restart (effective in 0.05 s), synthetic proposal rejected in the UI with unchanged ledger, final read and write access confirmed; M7 remains separate.

## v0.7.0 — Simplified NAS-Admin Deployments, API Clients & Rollback Safety

Status: released on 2026-12-23. See the [v0.7.0 release notes](docs/releases/v0.7.0.md) and the
[NAS deployment management runbook](docs/nas-deployment-management.md).

- [x] `nas plan release` / `nas apply release`: one approval and no password for regular deployments of one or more managed services, with cold backup, health/acceptance checks and an explicit rollback strategy.
- [x] Automatic return on failed cutover with data barriers; incompatible migrations are held with their verified backup.
- [x] OpenPortfolio API-client lifecycle (`api-client-create`, `-rotate`, `-revoke`) and the one-time registry-directory migration, without container restart or manual state re-pin.
- [x] Controlled drift acceptance (`accept`) and approvals bound to relevant service state, with a four-hour expiry and a per-service operation counter.
- [x] Rollback proof: same image or recorded compatible schema; `rollback --target` restores the verified cutover backup and predecessor together.
- [x] Verification: helper update and registry-directory migration on DSM; isolated Docker acceptance (30 of 30); complete offline suite (1860 tests). Functional Read-Key and ledger acceptance remain part of the separate M6.5-B work.

## v0.7.1 — Write-Client Support for OpenPortfolio API Management

Status: released on 2026-12-23. See the [v0.7.1 release notes](docs/releases/v0.7.1.md) and the
[NAS deployment management runbook](docs/nas-deployment-management.md).

- [x] `ck-mcp-write` added to the `nas-admin` API-client lifecycle: `api-client-create`, `-rotate` and `-revoke` support both clients independently; the write key carries only `operations:prepare` and `imports:preview`, never a direct booking scope.
- [x] Client-kind-specific probes (`/api/v1/summary` for read, `/api/v1/operations` for write) for acceptance and the five-second revocation measurement; both clients can coexist and revoking one leaves the other working.
- [x] `INSTALLED_ARTIFACTS` moved to the installed v0.7.0 helpers (`94ceb3f`) as the v0.7.1 upgrade baseline.
- [x] M6.5-C productive activation and acceptance: helper update from v0.7.0, write key via `api-client-create`, CK MCP write profile with verified cold backup, synthetic proposal rejected in the UI, write-key revocation measured in 0.05 s without restart, final read and write access confirmed. One sudo password, no manual registry or state edits, no real booking.

## v0.8.0 — OpenPortfolio Parqet Sync

Status: released and deployed on 2026-12-24. See the [v0.8.0 release notes](docs/releases/v0.8.0.md).

- [x] `PARQET_SYNC` in the existing OpenPortfolio tools: upload of text parts, state and history, proposal of the commit.
- [x] `nas-admin` pins OpenPortfolio v0.2.0; recipes and installed helpers unchanged.
- [x] Separately approved deployment (OpenPortfolio first, then CK MCP).

## v0.9.0 — Parqet Proxy and OpenClaw Read Access

Status: released on 2026-12-24. See the [v0.9.0 release notes](docs/releases/v0.9.0.md).

- [x] Transparent proxy for the official Parqet MCP server with its own private integration; access by CK MCP scopes only.
- [x] Compared with the official server: identical tool list, all read tools and errors; write tools in a test portfolio.
- [x] OpenClaw token as a regular `mcp:read` grant, without write or administrative tools.
- [ ] Separately approved helper update, deployment, Parqet sign-in and acceptance.
- [ ] Known external limitation: a successful deletion with `parqet_delete_activities` is not proven.

## v0.10.0 — OpenPortfolio Sync Trigger

Status: released on 2026-12-25. See the [v0.10.0 release notes](docs/releases/v0.10.0.md).

- [x] `openportfolio_sync` starts OpenPortfolio's own Parqet sync; no sync logic, schedule or status tool in CK MCP.
- [x] `nas-admin` gives the scope `parqet:sync` to `ck-mcp-write` only.
- [ ] Separately approved helper update, key rotation, deployment and acceptance.

## Later

### Specialized Research

- [ ] Evaluate direct GitHub release/commit/PR/issue search, Hugging Face model and quantization discovery, and arXiv research search using supported upstream interfaces.
- [ ] Prefer authoritative source APIs to generic search where appropriate. Keep tools bounded, read-only and independently qualified.

### Extended Research & Monitoring

- [ ] Evaluate RSS/Atom feeds and source-specific release monitoring.
- [ ] Extend deep research with validated aggregation and fetch, source provenance and optional ranking improvements while preserving existing contracts.
- [ ] Evaluate quota-aware caching only where appropriate; avoid stale time-critical financial data.

## Separate maintenance backlog

- [ ] Continue dependency updates and risk-based security qualification, including native dependencies and documented residual-risk decisions.
- [ ] Improve diagnostics without exposing sensitive data; address accepted low-priority reliability findings.
- [ ] Keep NAS administration, backup/restore and OpenClaw home migration separate from search feature releases. Require independent qualification and explicit approval for affected operations.

## Release principles

Keep changes small, backwards compatible and evidence-driven. Use pinned official artifacts, targeted regression tests, independent review and reproducible release qualification. Never deploy or activate new providers solely because a roadmap item exists. Update this document when release scope changes.
