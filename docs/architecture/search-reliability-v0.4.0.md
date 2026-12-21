# CK MCP v0.4.0 – Search Reliability & Security Architecture

This overview describes the public architecture of the v0.4.0 search,
reliability and security changes. It complements the [README](../../README.md),
the [OpenClaw search provider documentation](../openclaw-search-provider.md)
and the [v0.4.0 release notes](../releases/v0.4.0.md). It is not a deployment
runbook or an audit report.

## Scope and compatibility

- **Providers:** Exa Direct and Remote Exa MCP are the only search providers.
  DeepSeek, Tavily, Firecrawl and multi-provider aggregation are out of scope
  and remain planned for v0.5.0 and later.
- **Stable interfaces:** existing MCP tool names and input schemas, the
  OpenClaw search plugin contract, the OAuth database schema and the
  environment interface remain compatible. No new OAuth scopes are added.
- **Behavior changes:** search filters are validated, deadlines are bounded,
  fetch responses require consistent source attribution, OAuth client metadata
  resolution runs outside write transactions, and third-party logging is
  sanitized through an allowlist.

## Search path (`web_search`, `web_search_and_fetch`)

`web_search` validates its filters before dispatch and then uses the configured
Exa provider path:

- **`direct`:** Exa Direct only. A missing key or failed request returns a
  classified error.
- **`remote_mcp`:** Remote Exa MCP only; the Direct key is never sent to it.
- **`auto`:** Direct when a key exists, otherwise Remote. Eligible Direct
  failures (authentication, quota, rate limit, timeout, availability) may use
  one Remote attempt. Invalid requests and content-policy rejections do not.

**Filter validation.** Filters (freshness, date range, include domains) are
passed to Exa Direct and additionally checked locally against the returned
rows where the contract permits. CK removes only rows that provably violate a
filter; provider-supplied metadata is not independently verified. A non-empty
list dropped in full returns `SEARCH_FILTER_UNVERIFIABLE`; a non-empty Direct
list with no usable row is a provider error (`EXA_UNAVAILABLE`). Mixed lists
retain valid rows and report counts through `filter_validation`
(`domain_mismatch`, `invalid_url`, `outside_date_range`,
`unverified_published_date`) and `result_validation`. Filtered requests never
fall back to Remote Exa.

**Deadline and breaker.** `web_search` uses a 50-second monotonic total budget;
each Direct attempt is capped at 25 seconds, and a Remote fallback receives
only the remaining time. Attempts with insufficient budget are skipped without
being sent or counted as errors. A Direct quota/rate circuit breaker allows one
controlled half-open probe. Deadlines are cooperative: synchronous parsing,
rendering, transport and cancellation cleanup can extend the observed
response time.

**Known limits.** Provider metadata and actual publication dates remain
externally supplied. Results without a verifiable publication date remain and
are counted. Time-critical finance/news clients should inspect
`filter_validation` and publication dates rather than treating native filtering
or the partial local check as a hard freshness guarantee. Local date checks can
be conservative at UTC day boundaries.

## Fetch path (`web_fetch`, `web_fetch_exa`)

`web_fetch` accepts only validated public HTTP(S) URLs: standard ports, no
embedded credentials, no localhost or `.local` names, no private, multicast or
reserved IP literals and no single-label hostnames; input URLs are bounded and
deduplicated before dispatch.

For each provider result, CK checks the response shape:

- Direct and Remote results must map uniquely to the requested URL. A
  URL-shaped result ID may supply a missing URL only when it agrees with a
  supplied URL. A single result cannot prove a redirect; changes to scheme,
  `www`, path or query can therefore produce a fetch error.
- Validated pages retain usable text or highlights. Partial failures keep the
  pages that passed validation. Contradictory or unsupported response shapes
  are rejected conservatively; this validates response consistency and does
  not prove the provider's true source.
- Remote plain-text blocks are kept separate from structured rows. Plain text is
  accepted only for one block and one requested URL; invalid separate envelopes
  do not invalidate valid pages from other blocks. Remote plain text can
  conservatively reject legitimate footnotes, JSON code blocks and status
  lines. In `auto`, eligible failures can add one Remote batch for affected
  URLs, with possible additional latency and cost.

The OpenClaw search plugin remains unchanged. It maps the new filter error to
`provider_error`; genuine empty results remain `no_results`. An invalid search
URL can appear as `no_results` in OpenClaw. Remote MCP is a limited fallback,
not guaranteed unlimited or free.

## OAuth transaction and concurrency

OAuth authorization-code and refresh flows remain processed by Authlib with
PKCE and RS256 access tokens. Client metadata resolution (CIMD) for trusted
ChatGPT and Claude clients now happens **before** entering a SQLite write
transaction, using a per-request client snapshot. Inside the transaction,
client lookup answers from that snapshot and performs no network I/O; code
consumption, token issuance and refresh rotation remain serialized within the
store transaction.

This prevents a slow or stalled metadata request from holding the OAuth
database write lock while preserving transactional code/refresh handling.
Concurrent authorization, code exchange and refresh operations may still wait
for the active write transaction. Request-time configuration validation is
stricter for secret-file errors, integer token lifetimes and the public HTTPS
origin/port format. No OAuth clients, scopes or database tables are added or
removed.

## Sensitive logging hardening

Third-party SDK, HTTP, SSE and server loggers are rebuilt from a fixed
allowlist of safe messages, prefixes and templates before they reach the root
log handlers. Unknown messages become a generic safe line instead of being
redacted by regular expression. The sanitized path excludes:

- session IDs, request URLs and query/OAuth parameters, headers and bodies;
- tool arguments and provider payloads;
- credentials, tokens and secret file contents;
- raw exception text and full tracebacks.

Exception summaries contain only the exception class and source locations;
startup failures emit only a known field name or a fixed error code. Log levels
for third-party loggers are bounded so verbose debug output cannot bypass the
allowlist.

## Runtime, dependencies and tests

- The image uses Python 3.14.11 on a digest-pinned slim base image. Python
  dependencies are installed with hash-pinned requirements and verified by
  `pip check` and package `RECORD` checks; Debian packages are refreshed from
  the distribution repository during the image build.
- CI runs the offline Python test suite on Python 3.14.11 and the Node tests on
  Node 24.24.0: the OpenClaw plugin tests and the search contract tests.
- Regression coverage includes filter contracts, Direct/Remote fetch mapping
  and hardening, deadlines and breaker behavior, OAuth transaction concurrency,
  logging safety and the unchanged MCP tool schemas. Tests use synthetic
  fixtures, local HTTP listeners and mocks; no paid provider calls are required.

## Deployment note

The application remains a single CK MCP service with separate trusted-LAN and
OAuth-authenticated HTTP listeners. Optional Worker MCP, OpenClaw and
OpenRouter integrations are unchanged by this release. No Docker images are
published as part of the release.
