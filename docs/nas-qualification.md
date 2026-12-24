# NAS acceptance criteria

This document defines the acceptance criteria for the optional passwordless NAS administration path: the Python CLI ([`nas-admin/local_cli.py`](../nas-admin/local_cli.py)) and its root-side helper installed on a Synology NAS. The [NAS administration runbook](nas-deployment-management.md) describes the operating model, commands, approval boundary and recovery procedure.

These criteria are a checklist for the operator to verify in their own environment. They are **not** a claim that a particular device, DSM release or deployment has passed acceptance. Record the observed results, evidence and any deviations in the operator's private local archive.

## Purpose and scope

- The administration path covers read operations, plans and explicitly approved write operations for the managed Compose services (`ck-mcp`, `worker-mcp`, `openclaw`) and for additional services enrolled through `enroll`.
- Acceptance covers the installed bundle, the privileged helper, access control and negative permission cases, service isolation and health, functional boundaries, lifecycle and recovery behavior, and handling of platform changes.
- Container image publication, production cutover and a formal independent security review are separate tracks. Acceptance of the administration path does not approve them.

## Preconditions

- The operator approves the exact plan, target and digest before any privileged installation or write operation.
- Qualification runs against an explicitly approved isolated target. Production is not switched during acceptance, and no service is stopped for a cold backup unless the operator separately approves it.
- A verified backup and a tested rollback path are available before qualification writes anything.
- No inference or other paid provider calls are made without separate approval.
- The installer's bundle hash and the source-archive state are known before execution.
- An independent administrative rescue session (interactive sudo or equivalent) is available throughout acceptance.

## Acceptance criteria

### 1. Bundle and source-archive integrity

- `nas check` produces the installer in memory and reports the exact package hash. The hash shown to the operator before installation matches the package that is installed.
- A later change to the privileged helper or a pinned Dockerfile uses the separate, hash-approved `update` path, never the fresh-install path. The update binds the known old artifact hashes, a root-private backup, the new artifact hashes and the unchanged service/container state; a fresh `status` exposes the installed artifacts, and recipe-dependent writes are refused while those hashes are missing or stale.
- Source archives and build inputs are compared with the expected Git states or release archives. Deviations caused solely by line endings (for example CRLF) are recorded and must not be used as a build source.
- The installed helper, its configuration and its policies match the verified bundle. No file in the privileged path is writable by an unprivileged account.

### 2. Access, roles and negative permission cases

- The passwordless entry points are usable only as intended and without a further sudo prompt.
- The following attempts fail without gaining privileges: both entry points with extra arguments, an unknown action, an invalid or stale plan, a wrong role, an extra or unknown field, a foreign service, an invalid volume field, a direct Docker call, a direct Python or shell invocation with a cold sudo cache, and a consumed plan.
- Effective permissions are checked with reduced privileges, not only through the installer's own self-check.
- Installation creates no new SSH users or keys, no new listeners and no reverse-proxy routes. SSH configuration, authorized keys and local TCP listeners are unchanged before and after installation.
- Root-private state (state, audit, policies and profiles) passes an access test with reduced privileges. The Docker socket is not accessible to application containers.

### 3. Isolation and health

- Every managed service reports private IPC namespaces, `no-new-privileges`, the expected mounts, health `healthy`, zero restarts and no unexpected restriction.
- No service gains capabilities or published ports beyond its approved configuration; host IPC and joining a foreign container remain blocked.
- Container and image IDs of running production services remain unchanged during read-only and approval-denied checks.
- Read-only mounts are verified as read-only; writable mounts are limited to the approved data volume.
- Health endpoints respond as expected, and log checks find no unexplained failures. Bounded error classes and pattern hashes may support triage without exposing user data.

### 4. Functional boundaries

- `nas status` and `nas diagnose <service>` report the expected service, image, health, mount, network and platform information. Status distinguishes platform qualification (`qualified`), managed state, mount match and per-service restriction.
- CK MCP: OAuth checks return the expected status codes; scripts and registry are read-only, while the approved job-configuration area is writable.
- Worker MCP: the configured model is checked against the LAN catalog before a worker switch. A missing or mismatched model blocks the switch in the precheck, without inference or model changes.
- OpenClaw: the gateway is reachable and healthy, its data mounts are accounted for, and no unexpected writer is active.

### 5. Lifecycle and recovery

- For each running managed service, build, deploy and backup plans are produced successfully. Promote, start, stop, restart, save-profile/configure, reconnect, restore and rollback plans are validated where applicable.
- Rollback is rejected when no managed predecessor exists.
- Backup verifies the copy and the SQLite database. Restore reconstructs data in an isolated private directory and does not switch production data without a separate administrative decision.
- An interrupted operation is identified by `status` (open operation, generation and lock). A second writer and re-execution of a stale plan are rejected.
- After a failure before a switch, recovery is checked; after a switch, rollback is performed only on explicit approval. For the CK/Worker backup group, rollback order is observed (CK before Worker), and startup after a backup is Worker before CK.
- The update path leaves existing container IDs, images, volumes and operation state unchanged; its backup and automatic rollback are verified with a fresh read/status and invalid-write self-test. A hard interruption is resolved through the rescue path from the `admin-update-*` backup, never by an automatic retry.
- Audit and state output contain no user payloads.

### 6. Platform changes

- A change to DSM, Container Manager or Python changes the platform identity. Regular write operations stay locked until the new platform state has been re-reviewed.
- Only after re-verification of permissions, services and diagnostics does `requalify` restore regular writes for a supported patch level. New version families or changed trusted programs require administrative review.
- The administration path does not repair privileged rules at boot.

### 7. Measured no-prompt target (95 %)

- Record every regular maintenance order over a representative operating period, including failed orders, manual workarounds and previously unknown cases. Count each order once.
- The numerator is the number of orders fully completed without any further sudo prompt. The denominator is all regular maintenance orders, including orders that needed fallback procedures. One-time installation is outside this operating period.
- The 95 % target counts as evidence only after it has been measured. The number of tests or individual subcommands is not a substitute for the measured result.
- Orders that needed an approved emergency fallback count in the denominator and are reported separately with their cause.

## Evidence and reporting

- Keep exact device versions, hashes, incident details, internal paths and project-specific notes in the operator's private local archive. Public documentation stays generic.
- For each criterion, record the observed result, the check used, and any deviation or accepted risk. Report failed or not-yet-tested criteria explicitly; do not mark a device as accepted while criteria remain open.
- Re-run the affected criteria after any change to the installer, the helper, the platform, the managed services or the trusted programs.

## Regular deployment and API clients

Qualify these points after installing helpers that support `release`. Test failures and drift with synthetic containers, not with productive services.

- A release with at least two healthchecks between plan and apply completes with one approval and no password prompt.
- A failed health or acceptance check returns to the same predecessor container. An incompatible schema change is held, a plain `rollback` without proof of compatible data is refused, and `rollback --target` with the backup named in the plan restores service and data.
- A foreign container, mount, network, secret or registry change between approval and cutover stops the release before the next cutover and is never pinned as the new baseline.
- Moving the API client registry keeps every client. Creation, rotation and revocation leave container IDs, start times and mount pins unchanged. A rotation at 32 entries is refused with every existing key still working.
- A revocation approval is refused after the client received another key.
- An independent client measures at most five seconds from writing the registry to the first `401`, also during a running release.
- Read and write clients can exist at the same time with separate keys, token files (`openportfolio_read_token`, `openportfolio_write_token`, each `10001:10001`, `0600`, distinct inodes) and scopes (`portfolio:read` only for read; `operations:prepare`, `imports:preview` and, since v0.10.0, `parqet:sync` only for write). No direct booking scope exists.
- Create, rotate and revoke work independently for `ck-mcp-write`: revoking the write key leaves the read key working and its token file and registry entry unchanged. The write key's acceptance and revocation are measured on `GET /api/v1/operations`; the read key uses `GET /api/v1/summary`. Rotating or revoking one client never affects the other.
- A write key created through `api-client-create --target ck-mcp-write` enables only the proposal and import-preview tools after the approved read/write profile is applied; a synthetic proposal is rejected in the OpenPortfolio UI with no booking and an unchanged ledger.

### v0.7.0 status

The helper update and the OpenPortfolio registry-directory migration were performed on DSM using the documented
approval flow. The release completed, the managed services remained healthy, the approved registry content and
Read-Token file identity were unchanged, and rollback readiness was verified. The functional Read-Key HTTP probe and
ledger verification were not repeated and remain part of the separate OpenPortfolio integration acceptance (M6.5-B).

The following points were qualified only locally or with synthetic fixtures, not by inducing failures on the
productive services:

- **Isolated Docker acceptance (30 of 30):** synthetic containers on Linux with the unchanged helpers under Python
  3.8; API-key creation, HTTP 200, revocation and HTTP 401 (revocation effective within five seconds, observed at
  2.3 s and 1.1 s during a deployment, without restart); compatible rollback, migration lock, restore with a matching
  backup and connection loss during a release; detection of a foreign network and a changed registry, acceptance of
  a reviewed registry change, and rejection of a stale revocation approval. The isolated Docker run replaced the
  full OpenPortfolio binary with a small test service that used the original registry code; the full OpenPortfolio
  binary passed 9 of 9 independent tests.
- **Automated tests with a simulated Docker engine only:** a hard abort during cutover, `accept` for a container or
  mounts, and a stale release plan.
- **Complete offline Python suite:** 1860 tests passed.

### v0.7.1 status

Local qualification for the write client (v0.7.1):

- Targeted regression tests: `tests/test_nas_write_client.py` plus the existing `tests/test_nas_api_clients.py` (74 passed) cover independent create, rotate and revoke, scope separation, file permissions and inodes, capacity and drift, deployment-time revocation, write-profile mounts, CLI target handling and the outdated-helper gate.
- Complete offline suite: 1874 passed, 14 skipped (Linux container, Python 3.14.11, clean bytecode cache).
- The NAS-Admin suite (`tests/test_nas_*.py`) passes in the same environment with the new tests (603 passed, 6 skipped).

The productive M6.5-C steps were performed on DSM after separate operator approvals: helper update from v0.7.0 to
v0.7.1 with one sudo password and no service interruption; write key via `api-client-create` without restart;
CK MCP write-profile release with verified cold backup; synthetic proposal rejected in the OpenPortfolio UI with
`REJECTED` and unchanged ledger; write-key revocation measured at `effective_after_seconds=0.05` without restart
while the read key stayed unchanged; final write key created and both `openportfolio_overview` and
`openportfolio_operations` confirmed working. Measured values are recorded in the
[v0.7.1 release notes](releases/v0.7.1.md) and the operator's private acceptance record.
