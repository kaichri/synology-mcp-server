# Multi-Provider Search & Aggregation Architecture (v0.5.0)

Public architecture and operator reference for CK MCP v0.5.0.

## Overview

CK MCP v0.5.0 adds an optional, OAuth-gated multi-provider search router (`search_router.py`), provider adapters (`search_providers.py`), deterministic result merging (`search_merge.py`), and a persistent SQLite usage/budget ledger (`search_usage.py`).

All new capabilities are **disabled by default**:

| Setting | Default | Purpose |
| --- | --- | --- |
| `SEARCH_MULTI_ENABLED` | `false` | Enables `web_search_multi` and exposes it in OAuth `tools/list` |
| `SEARCH_AGGREGATION_ENABLED` | `false` | Allows 2–3 providers in one `web_search_multi` call |
| `SEARCH_PROVIDER_GRANTS` | empty | Comma-separated `provider:<sha256-ck_owner>` identity grants |
| `SEARCH_AUTO_FALLBACKS` | empty | At most one keyless provider (`tavily_keyless` or `parallel_keyless`) after Exa failure in `web_search`; paid providers are rejected |
| `DEEPSEEK_SEARCH_API_KEY_FILE` | empty | Read-only secret file path (`/run/secrets/deepseek_search_api_key`) |
| `DEEPSEEK_SEARCH_DAILY_LIMIT` | `50` | Daily request ceiling (`1`–`100`) |
| `DEEPSEEK_SEARCH_MONTHLY_LIMIT` | `1000` | Monthly request ceiling (`1`–`3000`) |
| `SEARCH_PAID_MONTHLY_LIMIT_USD` | `0.75` | Global paid monthly USD ceiling (`> 0` to `2.25`) |
| `SEARCH_USAGE_DATABASE` | `/data/search-usage.sqlite3` | Persistent SQLite ledger path inside `/data` |

Invalid search configuration never breaks server startup or `web_search`; it fails closed for `web_search_multi` and auto-fallbacks (`SEARCH_CONFIG_INVALID`).

## Tool Contract & Access Boundaries

- **`web_search` (unchanged by default):** Keeps its v0.4.0 input schema and Exa Direct / Remote MCP behavior. Only when `SEARCH_AUTO_FALLBACKS` is explicitly configured and an authenticated OAuth caller holds a matching grant can a failed Exa chain fall back to one keyless provider.
- **`web_search_multi` (optional, OAuth-only):**
  - Requires an authenticated OAuth identity (`mcp:read`). Hidden and refused on the unauthenticated LAN listener, `/openclaw/mcp`, and legacy static bearer tokens.
  - Accepts `query`, `providers` (1 to 3 items from `exa_direct`, `exa_remote_mcp`, `deepseek`, `tavily_keyless`, `parallel_keyless`), `num_results` (1–20, default 5), `freshness`, `date_after`, `date_before`, and `domain_filter`.
  - One provider runs an explicit single-provider search with no fallback. Two or three providers run in parallel across independent index families (`exa_direct` and `exa_remote_mcp` cannot be combined).
  - Unsupported filters reject the entire call before dispatch (`SEARCH_FILTER_UNSUPPORTED`, zero upstream requests and zero ledger reservations). Under active date filters, `web_search_multi` drops undated results.

## Aggregation & Ranking (`search_merge.py`)

- Pure, deterministic functions with zero network calls and zero caching.
- Per-provider deduplication uses a conservative canonical URL key (preserving scheme, `www` vs apex, path case, non-standard ports, client-side route fragments `#!`/`#/`, and non-tracking query parameters while stripping standard tracking parameters such as `utm_*`, `gclid`, `fbclid`).
- Cross-provider ranking uses exact-fraction Reciprocal Rank Fusion (`score = sum(1 / (60 + rank))`) with deterministic tie-breakers: RRF score descending, provider count descending, best single rank ascending, fixed registry order (`exa_direct`, `exa_remote_mcp`, `deepseek`, `tavily_keyless`, `parallel_keyless`), and canonical URL key ascending.
- Every merged result carries `sources[]` with original provider URLs, ranks, and provider-reported publication dates. Results are marked `untrusted: true`.

## Provider Status

| Provider | Billing | Status in v0.5.0 | Default |
| --- | --- | --- | --- |
| `exa_direct`, `exa_remote_mcp` | Existing Exa configuration | Production baseline | Active in `web_search` |
| `deepseek` | Prepaid credit (USD 0.00075/request) | Implemented, tested offline with synthetic fixtures | Disabled & locked |
| `tavily_keyless` | Keyless (free tier) | Experimental, not live-qualified | Disabled |
| `parallel_keyless` | Keyless MCP (free tier) | Experimental, not live-qualified | Disabled |

## Budget Ledger & Restore Lock (`search_usage.py`)

- `/data/search-usage.sqlite3` stores per-provider minute, day, and month counters (`usage` table) and lock/clock state (`state` table).
- Reservations execute before upstream dispatch inside `BEGIN IMMEDIATE` with `PRAGMA synchronous = FULL`. Committed reservations are never refunded on timeouts, errors, or empty responses.
- A fresh database starts with `deepseek` locked (`locked = 1`).
- **Operator CLI (run as UID 10001, never root):**
  - `python search_usage.py status` — inspect lock state and current UTC period counters.
  - `python search_usage.py lock <provider>` — lock a provider immediately.
  - `python search_usage.py restore-lock [providers...]` — fail-closed post-restore lock: always locks `deepseek` regardless of backup state; if locking fails or the database is damaged/unwritable, quarantines `search-usage.sqlite3`, `-wal`, and `-shm` so a missing ledger starts locked; exits non-zero if quarantine also fails.
  - `python search_usage.py unlock <provider> --month-count <N>` — explicit operator unlock with conservative current UTC month count. Never lowers a higher locally recorded count and refreshes the monotonic clock marker.

## Security & Resource Bounds

- **Incremental decompression:** HTTP/MCP transports decompress gzip/deflate in 64 KiB steps and abort at 2 MiB decoded bytes to prevent decompression memory bombs.
- **Deadlines & cancellation:** `web_search_multi` enforces a 30-second monotonic total budget, skips dispatch with `< 5 s` remaining, and cancels in-flight provider tasks cleanly.
- **Safe logging & Unicode:** Logs emit only structured metadata (mode, providers, outcome code, timing, counts, boolean filter flags) with no queries, URLs, keys, or identities. Lone UTF-16 surrogates are replaced with `U+FFFD` across all web search/fetch tool outputs.
