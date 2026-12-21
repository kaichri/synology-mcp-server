# CK MCP Roadmap

Last updated: 2026-12-21. This is a living, tentative roadmap, not a release commitment. Provider availability, terms, security and qualification gates determine actual scope.

## v0.4.0 — Search Reliability & Security

- Feature freeze: finish search/fetch integrity, bounded deadlines, filter validation, OAuth concurrency and logging hardening.
- Complete dependency risk assessment, independent acceptance, reproducible qualification and controlled deployment before release.
- Preserve existing tool contracts and client compatibility. No new search providers in this release.

## v0.5.0 — Multi-Provider Search & Aggregation

- [ ] Qualify Exa Direct and Remote MCP as the existing baseline; evaluate Tavily Keyless first, then DeepSeek Search, Parallel MCP and other suitable free candidates. Firecrawl Keyless and self-hosted SearXNG are optional later evaluations; no commitment to deploy them. Brave requires a suitable sustainable cost model.
- [ ] Verify automated-use terms, durable free quotas, actual index independence, latency, quality, privacy, domain/date filtering and failure semantics. Exa Direct and Remote are not independent providers.
- [ ] Implement a small deterministic provider router with capability checks, shared deadlines, bounded concurrency, circuit breakers and partial-result handling. No LLM routing or ranking.
- [ ] Preserve backward compatibility: optional `mode` parameter (`auto`, `single`, `aggregate`); omitted mode means `auto`. `single` uses one provider with controlled fallback. `aggregate` requests eligible providers in parallel. Once qualified, enable free aggregation by default within `auto` via server-side policy, with an operator opt-out. Existing clients and scheduled jobs should benefit without prompt changes. Explicit mode support in the OpenClaw plugin is optional.
- [ ] Start with at most three concurrent providers. Aggregate only when at least two suitable independent providers are available. Deduplicate canonical URLs conservatively, merge ranks using Reciprocal Rank Fusion (RRF), retain provenance and validate filters. Agreement is not proof of truth. Never silently weaken filters.
- [ ] No new paid subscriptions, payment methods, paid proxies or automatic PAYGO/overages. Existing Exa/DeepSeek accounts are exceptions only within explicitly approved budgets. Additional paid aggregation calls are disabled by default. Free quotas fail closed; no quota circumvention. No reliance on temporary trial credits as a durable solution.
- [ ] Enforce privacy and authorization before each provider dispatch. A model-supplied mode or public-data claim cannot override policy. DeepSeek is disabled until a trustworthy per-request public-data authorization mechanism and budget controls are qualified. No automatic DeepSeek dispatch for legacy/LAN/OpenClaw or time-critical financial queries without a separately approved policy and qualification.
- [ ] Benchmark public synthetic queries for relevance, coverage, latency, filter correctness, cost and resource use. Enable providers and automatic aggregation only after qualification and explicit operator approval.
- [ ] Resolve tool discovery/authorization consistency before expanding exposed tools.

## v0.5.1 — Specialized Research

- [ ] Evaluate direct GitHub release/commit/PR/issue search, Hugging Face model and quantization discovery, and arXiv research search using supported upstream interfaces.
- [ ] Prefer authoritative source APIs to generic search where appropriate. Keep tools bounded, read-only and independently qualified.

## v0.6.0 — Extended Research & Monitoring

- [ ] Evaluate RSS/Atom feeds and source-specific release monitoring.
- [ ] Extend deep research with validated aggregation and fetch, source provenance and optional ranking improvements while preserving existing contracts.
- [ ] Evaluate quota-aware caching only where appropriate; avoid stale time-critical financial data.

## Separate maintenance backlog

- [ ] Continue dependency updates and risk-based security qualification, including native dependencies and documented residual-risk decisions.
- [ ] Improve diagnostics without exposing sensitive data; address accepted low-priority reliability findings.
- [ ] Keep NAS administration, backup/restore and OpenClaw home migration separate from search feature releases. Require independent qualification and explicit approval for affected operations.

## Release principles

Keep changes small, backwards compatible and evidence-driven. Use pinned official artifacts, targeted regression tests, independent review and reproducible release qualification. Never deploy or activate new providers solely because a roadmap item exists. Update this document when release scope changes.
