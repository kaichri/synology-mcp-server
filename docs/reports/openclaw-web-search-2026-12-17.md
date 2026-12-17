# OpenClaw Web Search: Recovery and CK MCP Provider

Public summary as of 2026-12-17. The complete operational records with plan
digests, image IDs, backup references and container revisions are retained in
the operator's private records; they are deliberately excluded from the public
source tree.

<a id="ergebnis"></a>

## Outcome

| Subject | Decision |
| --- | --- |
| Phase A – Evidence and job matrix | **GO** |
| Phase A – Recovery of affected research jobs | **GO** |
| Phase B – Implementation of the CK MCP search provider | **GO** |
| Phase B – Controlled activation | **GO** |
| Overall approval | **GO with conditions** (residual risks below) |

## Root Cause

The Stock Watchlist ran in an isolated Codex cron run. Without an explicitly
selected search provider, the Codex runtime suppressed the managed
`web_search` tool; the narrow `toolsAllow` also disabled native Codex search.
The preflight reported “no web search provider is selected”, and the session
found only `web_fetch`. Changing the model alone did not fix the issue: the
first run with the OpenRouter preset completed without errors, but still used
only `web_fetch`.

An explicit provider (`tools.web.search.provider="ck-mcp"`) enforces the
managed search path under Codex as well. CK MCP's model validation additionally
produced `MODEL_INVALID` for an unqualified preset reference and
`MODEL_FALLBACK` when the primary was the inherited fallback itself;
`thinking="medium"` is not available on the preset.

<a id="umsetzung"></a>

## Implementation

- **CK MCP:** token-protected LAN path `/openclaw/mcp`, tool allowlist
  `{web_search, web_fetch}`, optional `structured=true`, dedicated search
  client token with atomic provisioning in the existing `job-configs` mount
  and rotation through file/restart.
- **OpenClaw plugin `ck-mcp-search`:** native provider `ck-mcp` with
  MCP Streamable HTTP client, 60-second timeout without timeout retries,
  bounded retries only for transient errors, token redaction and strict
  result mapping.
- **Filters:** `freshness`, `date_after`/`date_before` and `domain_filter`
  are implemented for Exa Direct only; Remote Exa MCP does not support them
  and is never silently used with filters. Unsupported filters and empty
  results are reported as explicit errors.
- **Cron model validation:** a job override to the inherited fallback may
  have a single-candidate chain; without a model override, a nonempty
  fallback chain remains mandatory.
- **Operations:** Stock Watchlist and Energy Tariff Monitor were first
  switched to the OpenRouter preset, qualified with `ck-mcp`, and returned
  to their original model after successful verification. Weather, Job Radar,
  script jobs, memory and heartbeat remained unchanged.

<a id="verifikation"></a>

## Verification

- **GPT-6 Luna, GPT-6.1 Sol (Codex) and OpenRouter preset:** actual
  `web_search` calls with `provider="ck-mcp"` and sources; no Telegram
  delivery from isolated qualification runs.
- **Stock Watchlist:** isolated qualification and regular runs with
  actual search calls; no threshold triggered, `NO_REPLY`.
- **Energy Tariff Monitor:** isolated run with search and fetch calls,
  without browser, status OK; next regular run January 1, 2027.
- **Tests:** complete Python suite and plugin tests passed; details in the
  December 17, 2026 hardening report.
- **Independent review:** no critical findings; remaining residual risks
  are documented.

<a id="sicherheit-und-restrisiken"></a>

## Security and residual risks

- The token protects the OpenClaw path and the tool allowlist, but is not
  LAN network segmentation: `/mcp` remains the existing open LAN interface.
  An MCP session created on `/openclaw/mcp` can be reused on `/mcp` if
  the LAN host is reachable.
- The token is stored as a `0644` file in the `0700` OpenClaw workspace
  because CK MCP runs as `10001:10001` and OpenClaw as `1000:1000`;
  `0600` would remove the plugin's read access. The Docker secret migration
  is prepared, but not activated.
- `ck-mcp` is the only `web_search` provider; a CK MCP outage produces
  explicit errors instead of a silent fallback. `/healthz` checks database
  readiness, not Exa availability; search failures are detected at tool level.
- Preset backend, price and quota for `openrouter/@preset/openclaw-cloud`
  cannot be verified through the existing read-only connection.
- No search cache was introduced for time-critical financial data.

## Rollback

1. Disable the provider or switch to a verified provider through
   revision-checked `config.patch`; optionally uninstall the plugin.
2. In case of CK MCP issues, restore the retained predecessor image using
   the documented NAS admin rollback (new approval required).
3. Revert jobs using their backed-up `configRevision`/payloads; no direct
   database changes.
4. The token file can be rotated or removed through approved host access;
   the endpoint disappears when CK MCP is rolled back.
