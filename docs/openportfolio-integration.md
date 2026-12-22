# OpenPortfolio integration (optional)

Status: ported to CK MCP v0.5.0 and verified locally on 2026-12-22 (OpenPortfolio milestone M6). **Not deployed.**
The M6.1 independent functional and security review and an explicit deployment approval remain required.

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
| Operator allowlist | `OPENPORTFOLIO_OPERATORS` lists the allowed `ck_owner` digests (SHA-256 hex of `json.dumps([sub, client_id])`, as for the Worker admin allowlists). Empty or unset keeps every tool disabled (`NOT_CONFIGURED`); other identities get `FORBIDDEN`. |
| OpenPortfolio keys | Two separate API client keys: read key (`portfolio:read`) for read tools, write key (`operations:prepare`, `imports:preview`) for proposals and their status. Keys must differ. Without a write key the proposal tools return `WRITE_NOT_CONFIGURED`. |
| Writes | No tool books anything. `openportfolio_operation_prepare` stores an immutable proposal in OpenPortfolio; only the OpenPortfolio owner (browser session + CSRF) can approve it, bound to the payload digest, and OpenPortfolio executes it exactly once. CK MCP has no approve/execute tool. |
| Transport | HTTPS only, certificate verification always on (default trust store or `OPENPORTFOLIO_CA_FILE`), `follow_redirects=False`, `trust_env=False`, no retries. Ordinary tools use one request per call. The cash-account aggregation is the sole bounded fan-out: one shared deadline `OPENPORTFOLIO_TIMEOUT_SECONDS` (1–60, default 15) and one aggregate 2 MiB raw-response budget across the account list and balance responses, in addition to per-request caps. Request cap 64 KiB (imports 10 MiB). |
| Secrets | Token files must be regular files with mode 600 (no symlinks) containing one `opk_` token. Tokens are never logged or returned; a response echoing a token is refused (`REDACTED`). Connection errors report only the exception class. |
| Validation | Scopes, dates, ids, pagination, operation kinds and request ids are validated before any request. Ids are URL-escaped path segments. |

## Configuration

| Variable | Required | Meaning |
| --- | --- | --- |
| `OPENPORTFOLIO_URL` | yes (else disabled) | `https://<OPENPORTFOLIO-HOSTNAME>` without path, query or credentials |
| `OPENPORTFOLIO_READ_TOKEN_FILE` | yes | Secret file with the `portfolio:read` key |
| `OPENPORTFOLIO_WRITE_TOKEN_FILE` | no | Secret file with the `operations:prepare,imports:preview` key |
| `OPENPORTFOLIO_OPERATORS` | yes | Comma-separated `ck_owner` digests |
| `OPENPORTFOLIO_TIMEOUT_SECONDS` | no | 1–60, default 15 |
| `OPENPORTFOLIO_CA_FILE` | no | Private CA bundle; verification is never disabled |

Keys are created on the OpenPortfolio side with `openportfolio api-client-token` (see OpenPortfolio
`docs/operations/nas-deployment.md`, section 11). Mount both token files as Compose secrets with mode 600 for
the CK MCP user; never commit them.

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
OpenPortfolio. TLS keeps terminating at the reverse proxy with the regular certificate. Before activation
(after approval) verify: the Docker version supports `host-gateway`; the DSM firewall allows the CK MCP bridge
network to reach port 443 of the host; `GET /healthz` returns 200 and `GET /api/v1/summary` without a token
returns 401 from inside the container. A shared plain-HTTP Docker network between both containers is not
recommended.

## Tools

| Tool | Scope | OpenPortfolio endpoint(s) |
| --- | --- | --- |
| `openportfolio_overview` | read | `GET /api/v1/summary` |
| `openportfolio_master_data` | read | `GET /api/v1/{portfolios,accounts,instruments,credit-facilities[/{id}],views}` |
| `openportfolio_positions` | read | `GET /api/v1/positions[/{instrumentId}]` |
| `openportfolio_transactions` | read | `GET /api/v1/activities[/{id}]` (filters, `limit`/`offset`) |
| `openportfolio_performance` | read | `GET /api/v1/performance`, `/allocation`, `/costs` |
| `openportfolio_income` | read | `GET /api/v1/income` |
| `openportfolio_cash` | read | `GET /api/v1/accounts` + `GET /api/v1/accounts/{id}/balance` (cash accounts, max 20) |
| `openportfolio_credit` | read | `GET /api/v1/credit`, `/credit/risk`, `/credit/history`, `/credit/rates`, `/credit/reported-snapshots`, `/credit/scenarios` |
| `openportfolio_collateral` | read | `GET /api/v1/credit/collateral`, `/credit/lending-factors` |
| `openportfolio_credit_simulation` | read | `POST /api/v1/credit/stress`, `/credit/simulate-trade` (read-only simulations) |
| `openportfolio_imports` | read | `GET /api/v1/imports[/{batchId}]`, `/imports/migration/plan`, `/integrations/coinbase` (sync status and conflicts) |
| `openportfolio_operations` | read (write key) | `GET /api/v1/operations[/{id}]` (own proposals only) |
| `openportfolio_operation_prepare` | write | `POST /api/v1/operations` |
| `openportfolio_operation_cancel` | write | `POST /api/v1/operations/{id}/cancel` |
| `openportfolio_import_preview` | write | `POST /api/v1/imports` (multipart preview, ledger unchanged) |

Results are returned as `{"ok": true, "data": ...}`. Errors are structured, for example
`{"ok": false, "error": {"code": "UPSTREAM", "status": 409, "upstream_code": "REQUEST_ID_REUSED", "retryable": false}}`.
After a `TIMEOUT` on a proposal (`dispatch: possibly_sent`), check `openportfolio_operations` instead of
resending; resending with the same `request_id` and identical body is idempotent in OpenPortfolio.

## Tests

`tests/test_openportfolio.py` covers configuration and allowlist refusals before any request, key separation,
TLS verification, redirects, timeouts, size limits, token echo, argument validation, the cash aggregation,
multipart import previews, LAN hiding and OAuth scopes, and the absence of Parqet tools. No live OpenPortfolio
instance is needed.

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
- **Verification:** `tests/test_openportfolio.py` 39 passed; full offline suite 1436 passed, 10 skipped using
  Python 3.13.15 and synthetic fixtures. The 15 tool definitions and all 13 operation kinds were checked against
  the OpenPortfolio reference. OAuth/LAN/legacy gates, scopes, operator allowlist, separate keys and proposal-only
  writes remain covered. The optional v0.5.0 `web_search_multi` gate remains intact.
- **Review:** the read-only review's medium cash fan-out finding was remediated; its final re-review found no
  concrete remaining blocker. The official independent M6.1 review is still pending.
- **Review head:** `feature/openportfolio-m6`; the handoff commit is the final HEAD and its exact ID is recorded
  in the accompanying review response. No productive `main` change, push, deployment, NAS change, productive
  token or real financial data was used.
