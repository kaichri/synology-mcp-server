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
`OPENCLAW_SEARCH_CLIENT_TOKEN` (or `OPENCLAW_SEARCH_CLIENT_TOKEN_FILE` pointing
at a protected secret file readable by the CK MCP UID) in CK MCP, or point
`OPENCLAW_SEARCH_TOKEN_PATH` at a different writable regular file. CK MCP
refuses tokens shorter than 32 printable characters or equal to
`MCP_AUTH_TOKEN`; the plugin refuses symlinks, parent segments, oversized files
and malformed values. Never put the token in prompts, reports, Git, images or
logs.

Beim Start prüft CK MCP zusätzlich fail-closed, dass der Suchtoken nicht mit
bereits konfigurierten Geheimnissen übereinstimmt (`MCP_AUTH_TOKEN`,
`OPENCLAW_GATEWAY_TOKEN`, `EXA_API_KEY`, `MCP_REMOTE_TOKEN` sowie die
Worker-Token). Ein absichtlich gleich gesetzter Wert verhindert den Start,
statt eine Wiederverwendung still zu akzeptieren.

Why the file default instead of a new Docker secret: `nas-admin` pins container
and mount identity, its `configure` action accepts only limited integer
environment values, and a new mount or environment variable would make
`managed`/`mounts_match` false and block later deployments until a separate
re-baseline. A dedicated Docker secret (`OPENCLAW_SEARCH_CLIENT_TOKEN_FILE` via a
new Compose secret) remains the cleaner target once the operator approves and
performs that administrative change. The file path is already backed up with
the OpenClaw workspace; treat those backups as secret-bearing.

### Dateiberechtigungen, UID/GID und 0600-Prüfung

Stand 17.12.2026 wurde geprüft, ob die Token-Datei ohne Funktionsverlust auf
`0600` umgestellt werden kann. Ergebnis: **nicht mit der aktuellen
Container-/Mount-Konfiguration**.

- CK MCP läuft als `mcp` mit **UID/GID 10001:10001** (`Dockerfile`).
- OpenClaw läuft als **1000:1000**; das gemeinsame Mount
  `/openclaw-job-configs` ist `10001:1000` mit Modus `0750` (nicht setgid).
  Die von CK MCP atomar erzeugte Datei erhält daher `10001:10001` und Modus
  `0644`; OpenClaw liest sie über das „other“-Leserecht. Der erfolgreiche
  produktive `web_search`-Lauf belegt diesen Lesezugriff.
- Ein direktes `stat` auf dem Host war für den nicht-privilegierten
  NAS-Benutzer wegen des `0700`-Workspace nicht möglich; die Aussage stützt
  sich auf Container-UID/GID, Mount-Metadaten, Schreibcode und den
  erfolgreichen Lesezugriff.
- `0600` würde OpenClaw (UID 1000) den Zugriff entziehen; `0640` würde
  ebenfalls fehlschlagen, solange die Dateigruppe nicht `1000` ist. Eine
  reine Modusänderung ohne Eigentümer-/Gruppen-/ACL-Anpassung ist daher ein
  Ausfallrisiko und wurde **nicht** vorgenommen.
- Auf dem NAS kann der Host-Benutzer außerhalb der Container das
  `0700`-Workspace-Verzeichnis nicht durchqueren (read-only Probe:
  `Permission denied`); die Datei ist damit nicht für beliebige NAS-Benutzer
  lesbar. Innerhalb des OpenClaw-Workspace ist sie für den Agenten und in
  Workspace-Backups lesbar. Blast Radius: nur `web_search`/`web_fetch`.
- Mögliche, aber nicht ohne Betreiberfreigabe umgesetzte Alternativen:
  (a) `0640` mit Gruppe `1000` durch Gruppen-Ergänzung/Setgid/ACL,
  (b) Docker-Secret mit identischem Mount in CK MCP und OpenClaw,
  (c) ein separater authentifizierter Token-Endpunkt. Alle ändern
  Container-/Mount-Identität oder erfordern eine neue Vertrauensgrenze.

### Docker-Secret-Migration (vorbereitet, nicht aktiviert)

Der Code ist für die Migration vorbereitet: CK MCP akzeptiert
`OPENCLAW_SEARCH_CLIENT_TOKEN_FILE` (getestet) und das Plugin akzeptiert
`file:<absoluter Pfad>` (getestet, inklusive Rotation). Die Migration wurde
**nicht durchgeführt**, weil sie nicht ohne Re-Baseline und Container-Neustart
kompatibel ist:

1. Compose-Overlay für CK MCP um ein Secret
   `openclaw_search_token` (Datei aus dem geschützten Secret-Store) und
   `OPENCLAW_SEARCH_CLIENT_TOKEN_FILE=/run/secrets/openclaw_search_token`
   erweitern; Modus/Owner so wählen, dass UID 10001 lesen kann (z. B. `0444`
   oder `0440` mit passender Gruppe).
2. Dasselbe Secret read-only in OpenClaw mounten und
   `plugins.entries.ck-mcp-search.config.webSearch.apiKey` auf
   `file:/run/secrets/openclaw_search_token` umstellen.
3. CK MCP und OpenClaw mit denselben Token-Werten neu erstellen; danach die
   auto-provisionierte Datei `.openclaw-search-token` entfernen und rotieren.
4. Vorher `nas-admin`-Baseline/Re-Baseline für das neue Mount/Env klären,
   Backup und Rückfallpfad auf die 0644-Datei dokumentieren.

Ohne diese administrativen Schritte bleibt die 0644-Datei die kompatible
Lösung; die Migration ist bewusst aufgeschoben, nicht vergessen.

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
  `web_search`/`web_fetch` for anyone who obtains the token. OpenClaw itself
  can reach `/mcp` over the LAN regardless (its existing `synology` MCP
  connection); the token gate is not a LAN network segmentation:
  an actor with LAN access to `/mcp` can still use the existing open listener,
  and an MCP session created on `/openclaw/mcp` can be replayed on `/mcp` if
  the LAN host is reachable. Do not treat the token as protection against a
  compromised LAN client; segment the LAN or add a separate authenticated
  listener if that threat is in scope.
- Kompatibilität: Die MCP-SDK ignoriert unbekannte Tool-Argumente. Deshalb
  prüft das Plugin 0.2.0 bei jeder gefilterten Anfrage das `filters`-Echo der
  Antwort und lehnt fehlende oder abweichende Bestätigungen mit
  `filters_not_applied` ab. Ungefilterte Anfragen bleiben zwischen alten und
  neuen Versionen kompatibel. **Deployment-Reihenfolge:** zuerst CK MCP mit
  Filter-/Echo-Unterstützung deployen, danach Plugin 0.2.0 installieren/
  aktualisieren. **Rollback:** CK MCP und Plugin möglichst als Paar
  zurückrollen; ein CK-MCP-Rollback allein lässt gefilterte Aufrufe
  fail-closed scheitern, ein Plugin-Rollback allein bleibt mit dem neuen
  CK MCP kompatibel (das alte Plugin sendet keine Filter). Keine
  Mischversion ruft Remote Exa mit Filtern auf.
- Search output is untrusted external content. The provider only maps titles,
  URLs, snippets and publication times; OpenClaw's native `web_search` boundary
  wraps the prose and strips forged trust markers. Nothing from a result is
  executed, and no instructions in results are followed.
- CK MCP keeps its existing Exa Direct/Remote fallback, cooldowns and limits.
  The plugin does not select a second paid provider or fall back to another
  OpenClaw search provider when `ck-mcp` is explicitly selected.
- CK MCP `web_search` supports optional `freshness` (`day`/`week`/`month`/
  `year`), `date_after`/`date_before` (`YYYY-MM-DD`) and `domain_filter`
  (hostnames, paths or `*.` wildcards, up to 20 entries). Semantics:
  `freshness` maps to Exa `startPublishedDate` in UTC (rolling 24 h/7 d,
  previous month clamped to month end, previous year with OpenClaw/JS
  normalization, matching OpenClaw's Exa provider);
  `date_after` maps to `00:00:00.000Z` that day (inclusive);
  `date_before` maps to `00:00:00.000Z` that day (exclusive, matching
  "published before"); `freshness` and `date_*` are mutually exclusive;
  `domain_filter` maps to Exa `includeDomains` and is **include-only**:
  hostnames, hostname/path prefixes, or pure `*.` wildcard subdomains
  (wildcard plus path and `-domain` denylist entries are rejected explicitly;
  Exa's `excludeDomains` is not exposed through the core `domain_filter`
  argument).
- These filters are applied **only** by Direct Exa. The Exa Remote MCP tool
  `web_search_exa` advertises only `query`, `objective` and `numResults`;
  CK MCP therefore never forwards filters to Remote and never falls back to
  Remote for a filtered request. If Direct is unavailable or fails, the call
  returns `EXA_INVALID_REQUEST: filters_require_direct` (or the Direct error);
  the model can retry without filters. No filter is silently ignored.
  The plugin additionally requires CK MCP's `filters` echo whenever it sent a
  filter; an older CK MCP that ignores unknown tool arguments is detected and
  rejected with `filters_not_applied` instead of returning unfiltered results.
  Remaining core arguments (`country`, `language`, `search_lang`, `ui_lang`,
  `max_tokens`, ...) are still rejected with `unsupported_filters`.
  CK MCP's structured `web_search` responses include an additive `filters`
  object when filters were used; the text rendering is unchanged. The
  OpenClaw provider mapping keeps the standard OpenClaw result fields.
- No search cache is added: repeated or filtered searches always reach CK
  MCP/Exa, so time-critical price data is not served from a stale cache.
- Empty CK MCP results are returned as a `no_results` provider error, not as a
  successful empty search. Transport, auth, upstream and malformed-response
  failures are also errors, so missing price/news evidence is never converted
  into a silent `NO_REPLY` success.
- Health checks remain bounded: CK MCP `/healthz` checks database readiness,
  not Exa availability; an Exa or CK MCP outage surfaces as a bounded
  `provider_error`/clear transport error in OpenClaw and never as a fabricated
  result. The plugin has explicit tests for unreachable CK MCP, auth failure,
  timeouts, 429/5xx retry limits and malformed responses. Filtered requests have
  an additional explicit failure mode (`filters_require_direct`) instead of a
  silent downgrade.

### `web_fetch` decision

OpenClaw's native `web_fetch` is local and supports optional fallback providers
through `webFetchProviders`. CK MCP `web_fetch` is available to the dedicated
search client, but the adapter does not replace the native process because the
fallback-provider contract and local readability/SSRF behavior are separate from
the search contract. Native `web_fetch` remains unchanged and continues to be
governed by OpenClaw's tool policy and timeout settings.

## Verification

Unit tests cover request/response mapping, filter forwarding and rejection,
empty and invalid results, auth failures, timeouts, HTTP 429/5xx, retry limits,
malformed MCP responses, secret redaction, size limits, concurrency and
cancellation:

```bash
node --test openclaw-plugins/ck-mcp-search/test/plugin.test.mjs
```

CK MCP tests cover the dedicated token endpoint, tool isolation, structured
search output, filter validation/mapping and the Direct-only filter rule:

```bash
python -m pytest -q tests/test_openclaw_search.py tests/test_business_regression.py
```

Live qualification must also cover GPT-6 Luna, GPT-6.1 Sol and DeepSeek through
OpenClaw, plus isolated cron sessions and the Stock Watchlist regression
(Stuttgart primary, Xetra/Tradegate fallback, Netflix NASDAQ/USD, freshness and
thresholds). Only observed tool calls and sources count as proof. A filtered
live call must additionally demonstrate the CK MCP `filters` echo (or fail with
`filters_not_applied`); an unfiltered result alone is not evidence that filters
were applied.

## Rollback

1. Remove the provider selection (or set `tools.web.search.provider` to a
   verified fallback) with a revision-checked `config.patch`; keep the plugin
   installed but unused.
2. Optionally uninstall the plugin with the official `plugins.uninstall`
   operation after confirming no remaining references.
3. If CK MCP is implicated, restore the preserved previous CK MCP image/config
   via the documented NAS admin rollback; do not delete the OAuth volume.
   Roll back the plugin to the previous version (or disable the provider)
   **together** with CK MCP: a filter-capable plugin against the old CK MCP
   fails filtered calls with `filters_not_applied` (fail-closed, no silent
   filter loss).
4. For Phase A job changes, restore each job's recorded previous `configRevision`
   / payload from the pre-change snapshot; no database edits are required.

The temporary git install server and any temporary device pairing used for
installation are removed after the install; exact deployment revisions, image
digests, plan digests and backup references are kept in the private operator
records and deliberately not published.
