# OpenPortfolio integration (optional)

Status: M6.1 review findings F-01 to F-09 are remediated locally on 2026-12-22 (OpenPortfolio milestone M6.1a).
**Not deployed.** No productive NAS, image, key or OpenPortfolio change was made. An independent re-review
and an explicit deployment approval remain required.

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
user (UID/GID 10001), owned by root, with no group/other access (`0600` recommended); never commit them. Use
synthetic keys on the reference server and delete them with the temporary server directory.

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

## Deployment (prepared, not applied; M6.2)

**No deployment was performed in M6.1a.** Production uses `nas-admin`; a manual `docker compose up` bypass is not
a safe shortcut. `nas-admin` would see a recreated container as unmanaged, and `nas plan update/deploy/configure/
rollback` refuse unmanaged or drifted services. The existing operator launchers and the private deployment
archive stay unchanged.

### Current limitation and minimal `nas-admin` extension

The M6.1a work updates the pinned CK MCP recipe and source-context requirement so that the production image can
be built and deployed by the existing update path. However, the current `nas-admin` profile validator cannot
yet express the OpenPortfolio runtime configuration:

- `resources.validate_overlay` accepts only the existing CK search settings and integer limits; it rejects
  `OPENPORTFOLIO_URL`, `OPENPORTFOLIO_OPERATORS`, `OPENPORTFOLIO_TIMEOUT_SECONDS` and the two token paths.
- `operations.ADDABLE_BINDS` / `switch` allow only the precheck token, the DeepSeek key and the Claw policy
  mount; the two OpenPortfolio token mounts are not allowed.
- `validate_overlay`/`overlay` do not handle container-local `extra_hosts`.

The minimal extension, to be implemented and reviewed separately before M6.2 deployment, is:

1. `nas-admin/nas_side/resources.py`: validate `OPENPORTFOLIO_URL` (bare HTTPS host; no path/query/fragment or
   credentials), `OPENPORTFOLIO_OPERATORS` (comma-separated 64-hex `ck_owner` digests),
   `OPENPORTFOLIO_TIMEOUT_SECONDS` (1–60) and fixed secret target paths; derive root-owned read-only sources
   `openportfolio_read_token` and optional `openportfolio_write_token` from the existing execute-token parent
   directory, following `deepseek_key_file`/`deepseek_key_mount`; validate regular-file, identity, owner and
   mode checks; accept one `extra_hosts` entry `<OPENPORTFOLIO_HOST>:host-gateway` only when it matches
   `OPENPORTFOLIO_URL`; reject `OPENPORTFOLIO_CA_FILE` unless a third fixed read-only mount is intentionally
   added (the public reverse-proxy certificate needs no private CA).
2. `nas-admin/nas_side/operations.py`: add the two fixed targets to `ADDABLE_BINDS` and the switch allowlist;
   preserve an existing `HostConfig.ExtraHosts` through recipe/switch comparisons, and allow exactly the
   validated mapping.
3. `nas-admin/nas_side/control.py`: install the token mounts and `extra_hosts` before cutover, re-check token
   identities before and after the switch, expose presence/mount metadata in status/diagnose without secret
   values, and cover rollback to a container without OpenPortfolio configuration.
4. Tests: valid/invalid URL, operator list and timeout; fixed source/target and mode checks; secret non-leakage;
   `extra_hosts`/URL mismatch rejection; switch allowlist and rollback; CK OAuth probe and managed-state checks.
   Update the existing exact-allowlist assertions in `tests/test_nas_precheck.py` (and any new generation tests)
   together with the implementation.

No `nas-admin` runtime extension was added in M6.1a. Until it is reviewed and merged, deployment of OpenPortfolio
functionality remains blocked; the image can be built and smoke-tested locally as described below.

### Runbook after the extension is approved

1. **Prepare keys (OpenPortfolio side).** Create a read key (`portfolio:read`) and, only if proposals are wanted,
   a distinct write key (`operations:prepare,imports:preview`) on a staging OpenPortfolio first. Store them as
   root-owned `0600` files at the fixed admin paths next to the existing execute token; keep the URL and operator
   digest in ignored local profile files only. Compute the operator digest from the OAuth client's verified
   `(sub, client_id)`.
2. **Update the admin generation first.** Run `nas update --check`; confirm `old_matches_installed=true`, the
   old recipe (`ck-mcp.Dockerfile` `119c5b7d…`, live v0.4.0 baseline) and the new recipe
   (`6520642b922d65a9d78f131e4cbdf576bddc9f8478a8dd7986a7c0a0906e1c74`). Approve and apply the unchanged plan
   digest via `nas update --approved <digest>` (no downtime). After a successful update, sync
   `INSTALLED_ARTIFACTS` to the new generation in a separate reviewed commit, following the repository
   generation convention.
3. **Build and stage the dormant image.** `nas plan build ck-mcp --target <reviewed commit>`, approve, then
   inspect/export the image for labels and vulnerability scan. `nas plan promote ck-mcp`, approve. The cutover
   uses existing CK configuration (no `OPENPORTFOLIO_*` yet), so the tools return `NOT_CONFIGURED`; verify
   `managed`, `mounts_match`, `qualified`, health, restarts and OAuth probe `[401, 200, 200]`.
4. **Activate read access.** Create the local profile with `OPENPORTFOLIO_URL`, `OPENPORTFOLIO_OPERATORS`, the
   read token target and the validated `extra_hosts` mapping. `nas plan configure ck-mcp --target <file>`;
   verify the maintenance window `[ck-mcp, worker-mcp]`, backup scope and empty warnings before approving.
   Apply once. Verify `nas status`/`diagnose`: read-only mounts, managed state, OAuth probe, no token values in
   logs/status. From the operator console confirm OpenPortfolio reachability (`/healthz` 200; unauthenticated
   `/api/v1/summary` 401), then call an allowlisted read tool and confirm a non-allowlisted identity receives
   `FORBIDDEN`.
5. **Add write access separately.** Only after read access is verified, add the write token target in a second
   approved `configure`; re-verify, and test `openportfolio_operations` plus a synthetic proposal/approval on
   the staging instance before real use.
6. **Rollback.** After a fresh approval, `nas plan rollback ck-mcp` restores the immediate predecessor (previous
   image, without the newest configure layer; `/data` and OAuth grants are retained). Only one predecessor is
   retained: if read and write were staged as two configures, one rollback removes only the write layer. Revoke
   or rotate the OpenPortfolio API keys separately. If interrupted, read `status`/`diagnose` first and obtain a
   new approval for `recover` or `rollback`; never infer approval from a prior digest.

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
