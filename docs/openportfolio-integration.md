# OpenPortfolio integration (optional)

Status: M6.3c NAS-Admin integration and deployment preparation are implemented and locally tested on 2026-12-22.
M6.4d closes the M6.4c findings SC-07, SC-01 and SC-02 locally and requalifies the CK MCP production image.
**Not deployed.** No productive NAS, key or OpenPortfolio change was made. Independent final confirmation of
M6.4d and an explicit deployment approval (M6.5) remain required.

CK MCP connects AI clients to a private [OpenPortfolio](https://github.com/kaichri/open-portfolio) instance,
similar to how the separate Parqet connector works for Parqet. CK MCP is a technical **API client of the
existing OpenPortfolio REST API** (`/api/v1`):

- OpenPortfolio has **no MCP endpoint** and runs unchanged as its single container.
- CK MCP never accesses the OpenPortfolio database, receipts, backups or secrets.
- All financial calculations stay in OpenPortfolio; CK MCP passes the REST results through.
- The Parqet connector is not part of CK MCP and is not changed by this integration.

```
AI client ──OAuth (mcp:read / mcp:write)──▶ CK MCP ──HTTPS + opk_ key──▶ Synology reverse proxy ──▶ OpenPortfolio /api/v1
                                              │                                                        │
                                              └─ proposals only ────────────────────────────▶ owner approves in OpenPortfolio UI (/approvals)
```

## Security model

| Control | Behaviour |
| --- | --- |
| Listener | All 15 `openportfolio_*` tools are OAuth-only: hidden from LAN `tools/list` and refused server-side on LAN and for legacy static tokens. |
| Scopes | 12 read tools need `mcp:read`; `openportfolio_operation_prepare`, `openportfolio_operation_cancel` and `openportfolio_import_preview` need `mcp:write`. |
| Operator allowlist | `OPENPORTFOLIO_OPERATORS` lists the allowed `ck_owner` digests (SHA-256 hex of `json.dumps([sub, client_id])`, as for the Worker admin allowlists). Empty or unset keeps every tool disabled (`NOT_CONFIGURED`); other identities get `FORBIDDEN`. The M6.1a transport test proves this with two independently authorized OAuth clients. |
| OpenPortfolio keys | Two separate API client keys: read key (`portfolio:read`) for read tools, write key (`operations:prepare`, `imports:preview`) for proposals, import previews and their status. Keys must differ. Without a write key, `openportfolio_operations` and the three write tools return `WRITE_NOT_CONFIGURED`. |
| Writes | No tool books anything. `openportfolio_operation_prepare` stores an immutable proposal in OpenPortfolio; only the OpenPortfolio owner (browser session + CSRF) can approve it, bound to the payload digest, and OpenPortfolio executes it exactly once. CK MCP has no approve/execute tool. |
| Transport | HTTPS only, certificate verification always on (default trust store or `OPENPORTFOLIO_CA_FILE`), `follow_redirects=False`, `trust_env=False`, no retries. Ordinary tools use one request per call. The cash-account aggregation is the sole bounded fan-out: one shared deadline `OPENPORTFOLIO_TIMEOUT_SECONDS` (1–60, default 15) and one aggregate 2 MiB raw-response budget across the account list and balance responses, in addition to per-request caps. Request cap 64 KiB (imports 10 MiB). |
| Secrets | Token files must be regular, non-symlink files and contain one `opk_` token. On POSIX all group/other permission bits must be clear (`mode & 0o077 == 0`; `0600` is recommended); NTFS has no POSIX permission bits, so that check is skipped on Windows. Tokens are never logged or returned; a response echoing a token is refused (`REDACTED`). |
| Configuration errors | HTTP is rejected. `OPENPORTFOLIO_URL` must be bare `https://<host>[:port]` without path, query, fragment, credentials or trailing `?`/`#`; malformed IPv6, ports and authority values fail closed. An unreadable or unparsable private CA bundle fails closed before any request. URL/CA/token values and parser messages are not echoed: the error is `{"code": "CONFIG"}`, `SECRET_MODE` or `SECRET_FORMAT`. |
| Validation | Scopes, dates, ids, pagination, operation kinds and request ids are validated before any request. Ids are URL-escaped path segments. View-specific parameters are strict (see [Contract notes](#contract-notes)); unsupported combinations are rejected with `ARGUMENT` before any upstream call. |

## Configuration

| Variable | Required | Meaning |
| --- | --- | --- |
| `OPENPORTFOLIO_URL` | yes (else disabled) | Bare `https://<host>[:port]`; no path, query, fragment or credentials |
| `OPENPORTFOLIO_READ_TOKEN_FILE` | yes | Secret file with the `portfolio:read` key |
| `OPENPORTFOLIO_WRITE_TOKEN_FILE` | no | Secret file with the `operations:prepare,imports:preview` key; needed for status too |
| `OPENPORTFOLIO_OPERATORS` | yes | Comma-separated `ck_owner` digests |
| `OPENPORTFOLIO_TIMEOUT_SECONDS` | no | 1–60, default 15 |
| `OPENPORTFOLIO_CA_FILE` | no | Private CA bundle; verification is never disabled |

Keys are created on the OpenPortfolio side with `openportfolio api-client-token` (see OpenPortfolio
`docs/operations/nas-deployment.md`, section 11), for example `--id ck-mcp-read --scopes portfolio:read` and
`--id ck-mcp-write --scopes operations:prepare,imports:preview`. Mount both token files read-only for the CK MCP
user (`mcp`, UID/GID `10001:10001`), **owned by `10001:10001` with mode `0600`** (regular files, no symlinks,
single hardlink, distinct inodes for read and write); never commit them and never include them in service backups.
Use synthetic keys on the reference server and delete them with the temporary server directory.

## Contract notes

### Costs (`openportfolio_performance`, view `costs`)

OpenPortfolio `GET /api/v1/costs` reads only the optional `accountId` query parameter and returns
`totalFeesEur`, `totalTaxesEur` and `netCashDeltaEur`; it has no scope or date filter and no separate interest
figure. The tool therefore:

- accepts only `scope=all` and the optional `account_id` (all other values are `ARGUMENT` before a request);
- returns the global cost summary when `account_id` is omitted, otherwise that account's summary;
- rejects `as_of`, `from_date` and `to_date` for this view instead of forwarding them or presenting global values
  as filtered values;
- rejects `account_id` for `performance` and `allocation`, `as_of` for `performance`, and `from_date`/`to_date`
  for `allocation`.

No calculation or aggregation was added to CK MCP. Date-range or per-scope cost reporting would be an
OpenPortfolio contract extension, not a CK MCP workaround.

### Credit simulation (`openportfolio_credit_simulation`)

Both kinds accept a JSON `request` object; unknown fields are rejected by OpenPortfolio's strict decoder
(`422 INVALID_JSON`). Decimal values are strings, as in the rest of the REST API.

- `stress`: optional `facilityId`, `asOf` (`YYYY-MM-DD`), `scenarioName`, `globalDropPct` (0–70),
  `assetClassDrops` (object: `EQUITY`/`ETF`/`ETC`/`BOND` to decimal string), `instrumentDrops` (object:
  instrument id to decimal string), `globalLendingReductionPct` (0–100), `instrumentLendingFactorsPct`
  (object: instrument id to decimal string, 0–100), `creditDeltaEur` (positive = draw, negative = repay),
  `interestRateDeltaPct` (for example `"+1.50"` or `"-0.50"`).
- `trade`: required `side` (`BUY`/`SELL`), `instrumentId`, `grossAmountEur`; optional `facilityId`, `asOf`,
  `feeEur`, `fundingSource` (`CREDIT` default or `CASH`) and `overrideLendingPct`.

The former descriptions (`lendingHaircuts`, `creditDelta`, `rateChange`) were wrong and have been removed.

### Import source type (`openportfolio_import_preview`)

The OpenPortfolio `sourceType` enum is `FLATEX_PDF` or `PARQET_HISTORICAL_SYNTHETIC`. The Parqet CSV carries
`PARQET_SYNTHETIC_EXAMPLE_V0` as its format marker in the first data row (header
`format_marker;external_id;trade_date;...`); that marker is document content, not an API enum. The tool
accepts only the two enum values and rejects `PARQET_SYNTHETIC_EXAMPLE_V0` as `source_type` before uploading.

### Proposals, replay and timeouts

Reusing `request_id` with an identical body returns the existing operation and its actual status. The
`approval` block in the prepare result follows that status:

| Operation status | `approval.required` | Meaning |
| --- | --- | --- |
| `PENDING` | `true` | Nothing was booked; the owner must approve this exact payload in OpenPortfolio. |
| `EXECUTING` | `false` | Wait/check status; do not approve or resend. |
| `SUCCEEDED` | `false` | Already succeeded; no approval is needed. |
| `FAILED`, `REJECTED`, `CANCELLED`, `EXPIRED` | `false` | Final; cannot be approved again. Use a fresh `request_id` only for a new intended write. |
| `OUTCOME_UNKNOWN` | `false` | Check the ledger and operations; do not resend blindly. |

A `TIMEOUT` on a write is never reported as a definite failure and is never retried. The hint depends on the
operation: for `operation_prepare` list `openportfolio_operations` and match the same `requestId` (there is no
`request_id` filter); for `operation_cancel` read the operation by `operation_id`; for `import_preview` check
`openportfolio_imports` view `batches` (the preview never changes the ledger). The same request id and an
identical body are idempotent; do not claim a booking succeeded until `openportfolio_operations` shows
`SUCCEEDED`.

The same rule holds for every other unclear answer to a write (M6.3b, S-09): a lost connection, an unreadable or
oversized answer, or a 5xx/408 without proof of a rollback, in particular 502/503/504 from the reverse proxy.
The error then carries `retryable: false`, `dispatch: "possibly_sent"`, `next: "CHECK_STATUS"` and the matching
status hint. `retryable: true` on a write means that OpenPortfolio itself refused it before any effect: a
structured 429 (rate limit, quota or `IMPORT_BUSY`) or the rolled back `IMPORT_PREVIEW_TIMEOUT` (503); `retry_after_seconds` is
passed on when present. Daily quotas also answer 429, so follow `retry_after_seconds` instead of polling. CK MCP itself
never repeats a write.

### Import previews and rows (M6.3b)

`openportfolio_import_preview` returns a summary (batch id, version, totals, documents) without rows. Read rows with
`openportfolio_imports` view `batch` (`limit` up to 200, `offset`, optional row `status`, `itemsPage.hasMore`);
view `batches` returns summaries (`limit` up to 100). Resolutions are accepted only for rows with status
`CONFLICT_REVIEW` of the same batch (`RESOLUTION_NOT_APPLICABLE`, `UNKNOWN_RESOLUTION_ITEM`,
`UNRESOLVED_CONFLICTS`, all 422). OpenPortfolio limits rows per batch, open previews, daily previews and daily proposals per
key; unused previews expire. Its documentation lists the values. A finished `import.commit` reports
`committedCount` and `skippedCount`; the booked events are available through `openportfolio_transactions`.
CK MCP has no tool to discard a preview: the owner does that in OpenPortfolio.

### Income and Coinbase sync status

`openportfolio_income` reports booked `DIVIDEND` events (gross, taxes, net), including staking rewards that were
imported as `DIVIDEND` events. Separate `INTEREST` ledger events are not part of `/api/v1/income`.

`openportfolio_imports` view `sync_status` reports the Coinbase status subset: latest run, recent `runs`,
`lastCursor`, reconciliation, pending transfers and open conflicts. It is not a full checkpoint listing.

## Network path (prepared, not applied)

Prefer the existing HTTPS infrastructure: CK MCP calls the same hostname as the browser through the Synology
reverse proxy. Because of the known NAT loopback / split-DNS limitation, resolve that name **inside the CK MCP
container only** to the Docker host gateway:

```yaml
services:
  mcp-server:
    extra_hosts:
      - "<OPENPORTFOLIO-HOSTNAME>:host-gateway"
```

This needs no WAN port forwarding, no global DNS/router/firewall change, no new Docker network and no change to
OpenPortfolio. TLS keeps terminating at the reverse proxy with the regular certificate, which the image's
`ca-certificates` trust store accepts; no private CA mount is expected. Before activation (after approval)
verify: the Docker version supports `host-gateway`; the DSM firewall allows the CK MCP bridge network to reach
port 443 of the host; `GET /healthz` returns 200 and `GET /api/v1/summary` without a token returns 401 from
inside the container. A shared plain-HTTP Docker network between both containers is not recommended.

## Deployment (M6.3c · implemented in `nas-admin`, not applied)

**No deployment has been performed.** Production uses `nas-admin`; a manual `docker compose up` bypass is not
a safe shortcut. `nas-admin` would see a recreated container as unmanaged, and `nas plan update/deploy/configure/
rollback` refuse unmanaged or drifted services. The existing operator launchers and the private deployment
archive stay unchanged.

### Implemented `nas-admin` integration (M6.3c: S-11, S-13, S-15)

1. **CK MCP OpenPortfolio configuration (`nas-admin/nas_side/resources.py`):**
   - Explicitly allowlisted variables for `ck-mcp` only: `OPENPORTFOLIO_URL`, `OPENPORTFOLIO_OPERATORS`,
     `OPENPORTFOLIO_TIMEOUT_SECONDS` (1–60), `OPENPORTFOLIO_READ_TOKEN_FILE` (`/run/secrets/openportfolio_read_token`),
     and optional `OPENPORTFOLIO_WRITE_TOKEN_FILE` (`/run/secrets/openportfolio_write_token`).
   - `OPENPORTFOLIO_CA_FILE` is rejected fail-closed (the reverse proxy uses the regular public certificate).
   - Incomplete or conflicting overlays fail closed: if any `OPENPORTFOLIO_*` variable or `extra_hosts` is set,
     `OPENPORTFOLIO_URL` (bare HTTPS, no credentials/path/query/fragment), non-empty `OPENPORTFOLIO_OPERATORS`
     (64-char lowercase hex digests, no duplicates), and `OPENPORTFOLIO_READ_TOKEN_FILE` are mandatory.
2. **S-13 secure token mounts (`resources.py`, `operations.py`, `control.py`):**
   - Fixed read-only bind sources next to the existing `worker_mcp_token` directory (`openportfolio_read_token`,
     optional `openportfolio_write_token`), fixed targets in `ADDABLE_BINDS["ck-mcp"]`.
   - Enforced metadata checks (without reading or logging token contents): regular file, no symlinks
     (`resolve(strict=True)`), single hardlink (`st_nlink == 1`), **owner `10001:10001`**, **strict mode `0600`**,
     size 16–1024 bytes, distinct inodes from `worker_mcp_token` and distinct inodes between read and write tokens.
   - Plan-bound `identity` digest in `status`, re-checked before and after `switch` (TOCTOU protection); excluded
     from service backups.
3. **Controlled `extra_hosts` (`resources.py`, `operations.py`):**
   - Optional `extra_hosts: ["<validated-host>:host-gateway"]` for `ck-mcp` only, where `<validated-host>` is a DNS
     hostname matching `OPENPORTFOLIO_URL` exactly. Existing foreign `ExtraHosts` entries are preserved; `switch`
     verifies `ExtraHosts` parity on the created container.
   - **NAS-specific verification still pending:** `host-gateway` support on the target NAS Docker 24.0.x engine and
     DSM firewall reachability from the CK MCP bridge network to host port 443 must be verified on the NAS during M6.5.
4. **S-15 & S-11 OpenPortfolio recipe (`local_cli.py`, `operations.py`, `resources.py`):**
   - `RECIPES["openportfolio"]` pinned to `430f80fcb4d9674b0e0edf84b7f3ed6657d197f1e6e9cdc39d48ef4cdad5e0ea`
     (`RECIPE_REVISIONS["openportfolio"] = "bbb002f40e9780df597301b320f4f781dc0469d3"`), while
     `INSTALLED_ARTIFACTS["openportfolio.Dockerfile"]` remains pinned to the currently installed NAS baseline
     (`9a68af03…`) for `nas update`.
   - `recipe("openportfolio", item)` allows `/data` (required volume), `/backups` (optional volume), `/tmp` (tmpfs),
     and read-only secret binds `/run/secrets/openportfolio_owner_password_hash` and
     `/run/secrets/openportfolio_api_clients`; rejects all other mounts and enforces `10001:10001`, `read_only`,
     `cap_drop: ALL`, `no-new-privileges`, `mem_limit <= 256m`, loopback-only `127.0.0.1` port bindings, and
     mandatory single-host `OPENPORTFOLIO_TRUSTED_PROXIES` (`/32` or `/128`, 1–2 entries, no broad private CIDRs or
     wildcards — S-11).
   - **Security scan note for M6.4:** The M6.3b-Q Trivy `0.77.0` scan of the CK MCP production image recorded 0 Python
     package findings (`pip-audit 2.10.1`: 0), 0 secrets, and 211 Debian 13.8 OS package findings with 0 available
     fix versions (`private/reports/m6.3b-local-qualification/m63b-20261222140631/extra/trivy-ckmcp.json`). Risk-based
     assessment of these OS findings belongs to M6.4; do not filter or dismiss them blanketly.

### M6.4d security corrections (SC-07, SC-01, SC-02)

- **SC-07 – MCP session ownership:** `ExternalAuthorization` derives the SDK session principal from the verified
  OAuth identity (`ck_owner`) or the explicit legacy token and stores it in `scope["user"]`; it never places the real
  token in that object. `OpenClawSearchAuthorization` binds search-token sessions to a separate principal so they
  cannot cross into the unauthenticated LAN `/mcp` session space. A known session ID alone, a foreign OAuth/legacy
  credential, and cross-path reuse are refused (`404`, or `401` without authentication) without echoing the session ID.
  Owner refresh, parallel requests and the existing OAuth, scope, operator and 15-tool OpenPortfolio surface remain
  functional. Regression tests: `tests/test_session_binding.py`.
- **SC-01 – qualified recipe revision:** `local_cli.source()` rejects any resolved commit that differs from
  `RECIPE_REVISIONS["openportfolio"]` when using the current `RECIPES`; `build`/`deploy` without `--target` use the
  pinned revision instead of `HEAD`. Explicit older targets and a moved `HEAD` are refused. `nas qualify` keeps using
  `ARCHIVED_RECIPES` and remains separate. Regression tests: `tests/test_nas_openportfolio_sc01.py`.
- **SC-02 – complete OpenPortfolio profile:** an overlay containing any `OPENPORTFOLIO_*` variable replaces the full
  effective OpenPortfolio environment; omitted inherited variables are removed. When the effective environment has no
  write key, the fixed `/run/secrets/openportfolio_write_token` bind is removed from the planned container, and
  `switch()` allows only that removal (foreign mounts/configuration are preserved and all planned/actual mounts are
  checked). The read-only profile therefore reports `configured: false` and `mounted: false`; the host token file is
  never deleted and the key is not revoked. A later rollback can restore a predecessor that still carries the write
  mount, so key revocation in OpenPortfolio remains the authoritative step. Regression tests:
  `tests/test_nas_openportfolio_sc02.py`.
- **Local requalification:** full offline CK MCP suite (`tests/test_session_binding.py` plus OAuth/scope/operator,
  OpenPortfolio, transport and NAS-Admin tests) and the rebuilt CK MCP production image were qualified locally. The
  image is built from `197ea5469baa242a1b036e9ec67666fbc8278b06` (`sha256:b01409e49db711e48d5f06bbd3ac6c0ffeb2870504ffb866fad55c217b67df29`,
  298,549,032 B, Python 3.14.11, UID/GID `10001`), with 0 Gitleaks findings in the new commits/build context and
  211 unfixed Debian 13.8 OS findings (0 fixable, 0 Python package findings, 0 secrets) in Trivy 0.77.0.

### Staged deployment runbook (M6.5, only after M6.4 sign-off and operator approval)

1. **Update `nas-admin` generation first:** Run `nas update --check`; confirm `old_matches_installed=true`, approve
   and apply once via `nas update --approved <digest>`.
2. **Stufe A – OpenPortfolio update:** Take and verify a pre-update OpenPortfolio backup (and confirm an encrypted
   Off-NAS backup with tested offline restore before real financial data). Build and promote OpenPortfolio from
   `bbb002f40e9780df597301b320f4f781dc0469d3` via `nas-admin`; `nas-admin` now requires this qualified revision and
   rejects older targets or a moved `HEAD`. Verify `/data` and `/backups` preservation,
   `OPENPORTFOLIO_TRUSTED_PROXIES` single-host proxy IP, reverse-proxy timeout ≥ 65 s on `/api/v1/operations/*/approve`
   and `/api/v1/imports*`, `/healthz` 200, login, and backup/restore compatibility. Do not import real financial data.
3. **Stufe B – CK MCP read-only integration (no write key):** Create only the read token (`portfolio:read`) on
   OpenPortfolio and store it on the NAS next to `worker_mcp_token` as `openportfolio_read_token`, owned by
   `10001:10001`, mode `0600` (regular file, 1 hardlink). Build and promote CK MCP, then apply a read-only
   `nas plan configure ck-mcp --target <profile.json>` containing `OPENPORTFOLIO_URL`, `OPENPORTFOLIO_OPERATORS`,
   `OPENPORTFOLIO_READ_TOKEN_FILE` and `extra_hosts: ["<host>:host-gateway"]` (no `OPENPORTFOLIO_WRITE_TOKEN_FILE`).
   The read-only profile is complete and removes any inherited OpenPortfolio write variable and fixed write mount;
   if a write key was ever configured, revoke it separately in OpenPortfolio (`"revoked": true` or remove its entry
   in `openportfolio-api-clients.json`, effective within 5 s without restart) and confirm `status` shows
   `openportfolio_write_token.configured=false` and `.mounted=false`.
   Verify `nas status`/`diagnose` (managed, `mounts_match`, OAuth probe `[401, 200, 200]`, no token leakage), verify
   from inside the CK MCP container without token: `GET https://<host>/healthz` → `200` and
   `GET https://<host>/api/v1/summary` → `401`, then verify an allowlisted read tool succeeds and a non-allowlisted
   OAuth client receives `FORBIDDEN`.
4. **Stufe C – Write-key activation (only after M6.4 sign-off and separate operator approval):** Create a distinct
   write token (`operations:prepare,imports:preview`) as `openportfolio_write_token` (`10001:10001`, `0600`, distinct
   inode), add `OPENPORTFOLIO_WRITE_TOKEN_FILE` in a second approved `nas plan configure ck-mcp`, re-verify, and test
   proposal-only execution with owner approval on synthetic data.
5. **Token rotation and revocation (single-file bind mounts):**
   - Atomic file replacement (`rename`) on the host changes the inode while a running container stays bound to the
     old inode. To rotate a token safely: add the new key in OpenPortfolio `openportfolio-api-clients.json`, replace
     the host token file (`10001:10001`, `0600`), recreate the CK MCP container via an approved `nas-admin`
     configure/restart cycle so the new inode is mounted and re-pinned, verify API calls succeed, then revoke the old
     key in OpenPortfolio.
   - **Revocation is authoritative in OpenPortfolio** (`"revoked": true` or removal in `openportfolio-api-clients.json`,
     effective within 5 s without restart). A CK MCP rollback does **not** revoke an OpenPortfolio key.
6. **Rollback:**
   - **CK MCP:** `nas plan rollback ck-mcp` (after fresh approval) restores the immediate predecessor (removing the
      latest configure layer: OpenPortfolio env vars, mounts and `extra_hosts`), preserving `/data`, OAuth grants and
      other services. A predecessor from an earlier proposal-only profile may restore its write mount; local removal
      never deletes the token source or revokes the key. Revoke OpenPortfolio API keys separately in OpenPortfolio.
   - **OpenPortfolio:** Migration `0010` is additive and forward-only; never blindly start an older image against a
     migrated database. For schema rollback, stop OpenPortfolio, verify and offline-restore the pre-update backup
     bundle (using the newer image for verify/dry-run/restore), and only then start the previous image.

## Tools

| Tool | Scope | OpenPortfolio endpoint(s) |
| --- | --- | --- |
| `openportfolio_overview` | read | `GET /api/v1/summary` |
| `openportfolio_master_data` | read | `GET /api/v1/{portfolios,accounts,instruments,credit-facilities[/{id}],views}` |
| `openportfolio_positions` | read | `GET /api/v1/positions[/{instrumentId}]` |
| `openportfolio_transactions` | read | `GET /api/v1/activities[/{id}]` (filters, `limit`/`offset`) |
| `openportfolio_performance` | read | `GET /api/v1/performance` (performance), `/allocation` (allocation), `/costs` (costs; global or `account_id` only) |
| `openportfolio_income` | read | `GET /api/v1/income` (booked `DIVIDEND` events; no separate `INTEREST`) |
| `openportfolio_cash` | read | `GET /api/v1/accounts` + `GET /api/v1/accounts/{id}/balance` (cash accounts, max 20; a null account list is treated as empty) |
| `openportfolio_credit` | read | `GET /api/v1/credit`, `/credit/risk`, `/credit/history`, `/credit/rates`, `/credit/reported-snapshots`, `/credit/scenarios` |
| `openportfolio_collateral` | read | `GET /api/v1/credit/collateral`, `/credit/lending-factors` |
| `openportfolio_credit_simulation` | read | `POST /api/v1/credit/stress`, `/credit/simulate-trade` (read-only simulations) |
| `openportfolio_imports` | read | `GET /api/v1/imports[/{batchId}]` (paged, row status filter), `/imports/migration/plan`, `/integrations/coinbase` (sync status subset) |
| `openportfolio_operations` | read (write key) | `GET /api/v1/operations[/{id}]` (own proposals only; list includes `requestId`; no `request_id` filter) |
| `openportfolio_operation_prepare` | write | `POST /api/v1/operations` (idempotent replay returns actual status) |
| `openportfolio_operation_cancel` | write | `POST /api/v1/operations/{id}/cancel` |
| `openportfolio_import_preview` | write | `POST /api/v1/imports` (multipart preview, ledger unchanged) |

Results are returned as `{"ok": true, "data": ...}`. Errors are structured, for example
`{"ok": false, "error": {"code": "UPSTREAM", "status": 409, "upstream_code": "REQUEST_ID_REUSED", "retryable": false}}`.
Malformed configuration returns only the fault code (for example `{"code": "CONFIG"}`), never the URL, path or
parser text. After a `TIMEOUT` on a write, follow the operation-specific hint above instead of resending
blindly.

## Tests

- `tests/test_session_binding.py`: SC-07 session isolation for OAuth, legacy and OpenClaw search paths, session-ID-alone
  refusal, owner refresh, parallel authenticated sessions and tool-role visibility.
- `tests/test_nas_openportfolio_sc01.py`: SC-01 explicit and implicit qualified-revision checks, older targets and moved
  `HEAD` refusal, and invariant archived-recipe handling.
- `tests/test_nas_openportfolio_sc02.py`: SC-02 first read-only deployment, proposal-only-to-read-only cleanup,
  read-only-to-proposal-only approval, contradictory/orphaned configuration, foreign mount preservation, candidate
  drift rejection and rollback.
- `tests/test_openportfolio.py` (offline): configuration and CA/URL refusals before any request, key
  separation, allowlist over the real MCP transport with two OAuth clients, LAN/legacy hiding and refusal, scopes,
  TLS verification, redirects, timeouts and per-tool hints, replay approval states, size limits, token echo,
  argument validation including view-specific costs/performance/allocation rules, cash aggregation and the
  null-account-list case, multipart import preview enum/marker handling, exact operation kinds/statuses, LAN
  hiding, absence of Parqet tools and the 15-tool scope map.
- `tests/test_docker_packaging.py`: always-on check that every root `*.py` runtime module is copied by the
  `Dockerfile` and whitelisted in `.dockerignore`; opt-in production-image smoke test when `M6_DOCKER_IMAGE` names
  a built image (imports `server`/`openportfolio_client` and dispatches all 15 tools inside the real image).
  The smoke test failed against the pre-fix image (`ModuleNotFoundError: openportfolio_client`).
- `tests/test_openportfolio_reference.py` (opt-in): real REST contract checks against an isolated OpenPortfolio
  reference server (since M6.3b a build with the compact import contract, no longer `8533c3c`), including a real Parqet import preview with unchanged ledger, costs
  global-vs-account equality, stress/trade accepted fields versus rejected old fields, all 13 operation kinds
  known by the registry, an import approval bound to the owner review (M6.3b), exact registry parity with `internal/api/operations_http.go`, and all 15 tools reaching
  their REST contracts. It is skipped unless `M6_REFERENCE_URL` is set.

### Reference-server setup (local, isolated, not committed)

Shortcut on Linux, WSL or Git Bash: `scripts/m6-e2e/run.sh <openportfolio> <ck-mcp> <python>` in the OpenPortfolio
checkout performs all steps below, runs its own end-to-end script and then this test file.

Do not modify `D:\open-portfolio`. In a temporary directory outside both repositories:

1. `git -C D:\open-portfolio archive --format=zip -o <tmp>\op.zip <M6.3b commit>`, extract it, create a stub
   `web/dist/index.html` (the checkout has no built frontend) and run
   `go build -o <tmp>\openportfolio.exe ./cmd/openportfolio`. Build the TLS proxy from
   `D:\open-portfolio\scripts\m6-e2e\tlsproxy.go`.
2. Generate a self-signed certificate for `localhost` (`openssl req -x509 -newkey rsa:2048 -nodes -days 2
   -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" -keyout key.pem -out cert.pem`) and start the
   proxy on a loopback TLS port in front of the HTTP server.
3. Create the owner password hash with `openportfolio hash-password` and the synthetic API tokens with
   `openportfolio api-client-token --id ck-mcp-read --scopes portfolio:read --token-out ...` and
   `--id ck-mcp-write --scopes operations:prepare,imports:preview --token-out ...`; combine both JSON outputs
   into a clients file outside the data/backup directories. Drive the CLI through Python `subprocess` bytes on
   Windows to avoid PowerShell BOM/encoding issues.
4. Run `openportfolio.exe serve` with `OPENPORTFOLIO_ENV=production`, the owner hash, fresh temp
   `OPENPORTFOLIO_DATA_DIR`/`OPENPORTFOLIO_BACKUP_DIR`, `OPENPORTFOLIO_COOKIE_SECURE=true`,
   `OPENPORTFOLIO_API_CLIENTS_FILE` and a loopback listen address. Stop both processes and remove the temp data
   when finished; use only synthetic data.
5. Set `M6_REFERENCE_URL`, `M6_REFERENCE_CA_FILE`, `M6_REFERENCE_READ_TOKEN_FILE`,
   `M6_REFERENCE_WRITE_TOKEN_FILE`, `M6_REFERENCE_OPERATORS`, `M6_REFERENCE_OWNER_PASSWORD` and optionally
   `M6_REFERENCE_SOURCE_DIR` (the unchanged OpenPortfolio checkout, for registry parity), then run
   `python -m pytest -q tests/test_openportfolio_reference.py`.

## Verification evidence (M6.1a)

| Check | Result |
| --- | --- |
| Targeted red run before fixes | `tests/test_openportfolio.py` + `tests/test_docker_packaging.py`: 30 failed, 39 passed, 1 skipped |
| Targeted green run after fixes | `tests/test_openportfolio.py` + `tests/test_docker_packaging.py` with `M6_DOCKER_IMAGE=ck-mcp:m6.1a-local`: 71 passed |
| Production image build | Local `docker build` from the fixed `Dockerfile` (base `python:3.14.11-slim-trixie`); local image `ck-mcp:m6.1a-local` (pre-commit build ID `sha256:093adac474552cd8e266b89cfdaacb32913c7c35db173531e33beaf06917c1ad`), rebuilt from the final commit for the handoff. Pre-fix image `ck-mcp:m6.1a-before` failed the image smoke test with `ModuleNotFoundError`. |
| Reference integration | 6 passed against isolated OpenPortfolio `8533c3c` on loopback through the TLS proxy: Parqet preview + unchanged ledger, costs account filter, stress/trade fields, 13 operation kinds, registry parity, all 15 tools; 0 ledger changes from preview. |
| Python 3.14.11 | In a `python:3.14.11-slim-trixie` test image with `requirements-dev.txt`: `tests/test_openportfolio.py`, `tests/test_docker_packaging.py`, `tests/test_hardening.py`, `tests/test_search_router.py`, `tests/test_oauth.py`, `tests/test_worker_admin.py`: **304 passed, 1 skipped** (the Docker smoke test is skipped without Docker inside the container). |
| Full offline suite, Python 3.13.15 | **1467 passed, 17 skipped** (10 pre-existing skip reasons + 1 Docker image gate + 6 reference gates) |
| NAS admin | `tests/test_nas_precheck.py`, `tests/test_nas_deployment.py`, `tests/test_nas_search_v050.py`, `tests/test_nas_update.py`: 183 passed |

The exact M6.1a commit is the final HEAD of branch `feature/openportfolio-m6`; its ID is reported in the
remediation response. The local, non-published remediation report at
`docs/reviews/m6.1a-remediation-report.md` records the per-finding red/green evidence, changed files and
remaining limits (`docs/reviews/` is excluded from publication by repository policy).

## M6.1 review handoff (2026-12-22)

- **CK MCP release base:** `72919c83594cb39b9b52cd968967e715aa1a14fc` (`v0.5.0`, `origin/main` after fetch).
- **Original local M6:** `51f760dda328ea612647f8b76065df3734fe1980`; preserved by local ref
  `backup/openportfolio-m6-51f760d`.
- **Port:** branch `feature/openportfolio-m6`, worktree `D:\mcp-server.wt-openportfolio-m6`; cherry-pick commit
  `44230c973b49eb551396302ec40ed722c54c3be5`.
- **Transport hardening:** commit `9aef658ed2393d17675c571bfbd15eaac8b9c222`. The cash aggregation now has one
  shared deadline and one aggregate 2 MiB response-body budget; ordinary tools retain one request per call.
- **OpenPortfolio reference:** `8533c3c85ea3d1c56009116bd4c98bd88477be83` at `D:\open-portfolio`, unchanged.
  Its `HANDOFF.md` and review reports were not modified.
- **Verification at M6.1 handoff:** `tests/test_openportfolio.py` 39 passed; full offline suite 1436 passed, 10
  skipped using Python 3.13.15 and synthetic fixtures. The 15 tool definitions and all 13 operation kinds were
  checked against the OpenPortfolio reference. OAuth/LAN/legacy gates, scopes, operator allowlist, separate keys
  and proposal-only writes were covered. The optional v0.5.0 `web_search_multi` gate remains intact.
- **M6.1 review:** the read-only review's medium cash fan-out finding was remediated; its final re-review found
  no concrete remaining blocker. The official independent M6.1 review then reported findings F-01 to F-09
  (one blocker: production image missing `openportfolio_client.py`; plus contract, configuration, replay,
  test-coverage, deployment-doc and documentation findings). These are addressed in M6.1a below.
- **Review head at M6.1 handoff:** `feature/openportfolio-m6`; the handoff commit was the final HEAD and its exact
  ID was recorded in the accompanying review response. No productive `main` change, push, deployment, NAS change,
  productive token or real financial data was used.

## M6.1a remediation handoff (2026-12-22)

- **Base:** `b31723866a6b0e78b08c2ad2a2d598433b73fd7d` (M6.1 handoff head on `feature/openportfolio-m6`).
- **Remediation:** F-01 Docker packaging (`Dockerfile`, `.dockerignore`, NAS recipe hash, required-context set,
  static + image smoke tests); F-02 import source enum; F-03 costs contract (only `accountId`, strict view
  parameters, documented limits); F-04 stress/trade field documentation plus real contract tests; F-05 URL/CA
  configuration errors; F-06 timeout hints and status-aware replay approval; F-07 OAuth-identity end-to-end
  allowlist, exact operation kinds, real reference tests, image smoke; F-08 deployment gap analysis and minimal
  `nas-admin` extension scope/runbook; F-09 documentation corrections. Also fixed a discovered nil-list edge
  case: OpenPortfolio returns `{"items": null}` for an empty account list; `openportfolio_cash` now treats it as
  empty instead of a response error.
- **Verification:** see the table above (updated targeted, image, reference, Python 3.14.11 and full offline
  results). All prior gates remain intact: 54 public / 48 normal / 29 LAN tools (55 / 49 / 29 with
  `web_search_multi`), OAuth/LAN/legacy/scope/allowlist gates, separate read/write keys, proposal-only writes
  and runtime bounds. `tests/tool_schemas.json` has the added optional `account_id` on
  `openportfolio_performance`.
- **Deployment:** not performed. `nas-admin` runtime configuration support for OpenPortfolio is documented as a
  minimal extension scope, not implemented; no NAS, production image, key or OpenPortfolio change was made.
- **Review status:** M6.1a is ready for independent re-review; a separate explicit approval is required before
  M6.2 release/deployment. No blocker is known in the remediated scope, but M6.1a was self-verified rather than
  independently re-reviewed.
