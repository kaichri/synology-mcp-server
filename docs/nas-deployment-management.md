# Shared NAS Management

As of December 23, 2026. This runbook describes optional shared NAS management for Synology NAS devices with LAN SSH access. Reads and writes use this SSH access without further password prompts. The [acceptance criteria](nas-qualification.md) specify the checks through which the operator approves this management system for their environment.

<a id="betriebsmodell"></a>

## Operating model

MCP-capable agents and local automation use the same Python CLI from the CK MCP checkout. It writes JSON to stdout and signals errors with a nonzero exit code. An agent executes the calls. The operator confirms the specific intervention in the conversation. During initial setup, the operator enters the DSM password once in the terminal opened by OpenSSH. The agent never reads, stores or transmits the password itself.

The connection uses LAN SSH access with an existing key and pinned host key. The installer creates no new users, additional SSH keys, listeners or proxy routes. Application containers receive no Docker access. DSM administrator privileges remain a separate trust boundary. The operating model assumes a trusted agent workstation.

**Approval boundary.** The agent presents the action, target, specific revision or image ID, effects on neighboring services, downtime, backup and rollback. Exactly one write call follows only after explicit approval of that plan. The SHA-256 value binds installation, platform, helper integrity, target, payload, an expiry of four hours and the relevant state of the affected services: container, image, run state, restarts, mounts, networks, isolation, secret file identities and the predecessor. It does not bind healthcheck history, unrelated services or enrollment candidates, so regular monitoring never makes a plan stale. An operation counter per service prevents repeated execution. The hash prevents mix-ups. A holder of the SSH access can calculate it independently. The NAS cannot independently verify consent in the chat. Arbitrary application code within approved builds can also access the respective application data. Reviewing the target commit is therefore part of approval.

<a id="einheitlicher-agentenaufruf"></a>

## Unified agent invocation

In the table, `nas` denotes the invocation `python <CK-Checkout>/nas-admin/local_cli.py`. It is not an additional shell alias to install. The caller can be in any project directory. On Windows the agent launches the installer in a separate console. Local paths are read from the ignored `nas-admin/local/local.env`. Configurable paths are shown in [config.env.example](../nas-admin/config.env.example). After moving the checkout, verify paths to keys, source checkouts and optional launcher directories.

| Invocation | Effect |
| --- | --- |
| `nas check` | Checks local files and qualified hashes and builds the installer in memory. Returns the exact package hash. |
| `nas update --check` | Checks local files, recipes and the known baseline; returns update hash, old/new hashes and a status snapshot. Makes no change. |
| `nas update --approved <Update-Hash>` | One-time approved replacement of management files and pinned recipes on an existing installation. Creates a root-private backup first and restores it on failure. |
| `nas qualify` | Compares CK and Worker Git blobs with archived reference package sets. |
| `nas install --approved <Paket-Hash>` | One-time privileged bootstrap. Requires separate explicit approval. |
| `nas status` | Service and image IDs, health, latest probe exit codes, restarts, OOM, predecessor, pending operation, prepared images, last successful action, platform check, network/IPAM identity (`isolation.networks`), `network_match`, and enrollable candidates (`candidates`). |
| `nas diagnose <Dienst>` | Permissions and mount targets, networks, port exposure, resources, Compose version, log patterns, CK OAuth or Worker model check. |
| `nas export-image <Dienst> --target <Pfad>` | Exports the prepared (otherwise running) image of a managed service as a Docker archive to the caller's local path; returns image ID, OCI/downgrade labels and SHA-256. For unfiltered scanning/SBOM and label evidence; no NAS state change. |
| `nas backups <Dienst>`, `nas profiles <Dienst>`, `nas discover` | Verified backups, versioned management configurations or containers eligible for enrollment (`discover` returns service and container ID; status/plan candidates add the network identity). |
| `nas plan <Aktion> <Dienst> [--target <Ziel>]` | Generates the proposal based on current state. The plan may still fail subsequent operational preconditions. |
| `nas plan release --target <Manifest>` | One plan for a complete deployment of one or more services, including the way back. See [regular deployment](#regular-deployment). |
| `nas apply release --target <Manifest> --approved <Plan-Hash>` | Executes that plan once: builds, backups, cutovers, health and acceptance checks, automatic return. Exit code 3 if it did not complete. |
| `nas apply <Aktion> <Dienst> [--target <Ziel>] --approved <Plan-Hash>` | Repeats the read-only check and sends the explicitly approved order once. |

The placeholders in the commands denote package hash, service, path, action and target, respectively. Permitted standard services are the managed Compose services (`ck-mcp`, `worker-mcp`, `openclaw`); additional services are enrolled through `enroll` if they meet the prerequisites. The following table applies to `plan` and `apply`.

| Action | Target and limits |
| --- | --- |
| `build` | Full Git commit ID, otherwise HEAD; for a pinned recipe such as OpenPortfolio, the configured `RECIPE_REVISIONS` commit is required and used when no target is given. For OpenClaw, SHA-256 digest from the official GHCR repository. Prepares an image and records its ID. |
| `promote` | Last prepared image of this service. Compare the old and new image IDs before approval. |
| `deploy` | Same target specification as build. Includes image preparation, cold backup and cutover. |
| `start`, `stop`, `restart` | Only the registered container ID. Start and restart wait for health. |
| `save-profile`, `configure` | Local JSON file with bounded Compose service fields or SHA-256 of a saved profile. Saving alone does not change containers. Applying creates a replacement container after backup with the same mounts, network attachments and static IPAM profile. For `ck-mcp`, an OpenPortfolio profile is complete: omitted inherited `OPENPORTFOLIO_*` variables and the fixed write mount are removed when the effective profile has no write key (SC-02). |
| `reconnect` | Reconnects CK or Worker to the shared network recorded during setup, provided name and ID match. |
| `backup` | New backup under the operation ID with verification and checksums. |
| `restore` | Backup ID from `backups`. Reconstructs data in isolation in a new private directory and records ownership and mode information separately. Switching production data is an independent administrative decision. |
| `rollback` | Restarts the previous container of this service. Requires a predecessor retained by the management system itself. Subsequent data and revocations remain effective. Allowed only with proof that the predecessor can read the current data: the same image, or the database schemas recorded at its cutover are still compatible. Unknown, unreadable or changed data is refused; then `--target <Backup-ID>` restores the verified `/data` backup of that cutover together with the predecessor. The replaced data stays beside the volume as `nas-retired-*`. |
| `api-client-create`, `api-client-rotate` | OpenPortfolio only, `--target ck-mcp-read|ck-mcp-write [--days 90]`. Issues or rotates the selected client's key for CK MCP without a restart. The read client receives `portfolio:read`; the write client receives only `operations:prepare`, `imports:preview` and `parqet:sync`. The token is written only to its protected file (`openportfolio_read_token` or `openportfolio_write_token`). The other client's key, file and registry entry stay untouched. Refused while installed helpers or recipes are outdated; update the helpers first. |
| `api-client-revoke` | OpenPortfolio only, `--target ck-mcp-read|ck-mcp-write`. Refuses every key of this client within five seconds after the registry is written; the other client keeps working. Works during a deployment, with drift and with a pending operation. The approval covers exactly the key IDs shown in the plan for that client. It can be repeated after an interruption, but is refused as soon as the client has other keys. |
| `accept` | Accepts an intended external change of this service (container, mounts, network or API registry) after reviewing the drift shown in the plan. The fixed security recipe still applies. No restart, no manual state edit. |
| `recover` | After an interrupted action, starts and checks still-registered containers in the affected group. If a replacement has already been deployed, the rollback path requiring approval is `rollback`. |
| `repair-permissions` | Sets private profile and verified archive directories to 0700 and their root-owned regular files to 0600. |
| `enroll` | Full container ID from `discover`. Enrollment checks service identity, isolation, scope and network/IPAM profile. The plan binds the discovered candidate's network identity; missing, changed or unsupported candidates are refused before a plan is created. |
| `requalify` | After separate review of a patch update, records the new platform identifier for the entire installation. The specified standard service serves as reference. |

`nas check`/`nas install` form the installer for new installations and refuse an existing installation. Use `nas update` for recipe or management changes. Before any change it verifies known hashes of installed management files, recipes and launchers, the state of all three services, and an empty pending operation list. As with the installer, the new package file is first transferred without privileges to `/tmp`, checked against its hash under a one-time interactive `sudo` and executed. New files are atomically replaced, the installation's integrity list is updated and read/write self-tests are repeated. No new SSH users, keys, listeners, proxy rules or permanent sudo rules are created. The previous management installation is saved in `admin-update-*` under the private state directory; the update restores it automatically on error. After a hard interruption, check actual state through emergency access and restore the backup manually; there is no automatic restart.

Installed management files and recipes appear in `nas status` under `artifacts` as SHA-256 values; the integrity check binds them to the acceptance baseline. `nas plan` warns when these values are missing or differ from the local files and recipes. `nas apply build`, `deploy`, `promote` and `rollback` refuse all changes beforehand. After an update, all plans must be recreated because status has changed. Recipe binding separates current build recipes from archived v0.0.5 recipes used exclusively by `nas qualify`.

For pinned OpenPortfolio recipes, `source()` resolves the supplied commit (or the pinned `RECIPE_REVISIONS` entry for an implicit target) and refuses any commit other than the qualified revision. `HEAD` is therefore never a silent fallback for a moved OpenPortfolio checkout; `nas qualify` continues to use `ARCHIVED_RECIPES` for its historical release archive checks.

Example CK profile:

```json
{
  "environment": {
    "WORKER_MCP_MAX_OUTPUT_TOKENS": 16384,
    "WORKER_MCP_MAX_TIMEOUT_MS": 210000,
    "WORKER_MCP_DEADLINE_SECONDS": 240
  }
}
```

The service scope includes the values defined in the [resource module](../nas-admin/nas_side/resources.py), CPU weight and RAM limit in bytes. Worker also permits the local model ID and MVP route configuration: `WORKER_ROUTES` (only `qwen`, `glm`, `openrouter`), corresponding `WORKER_ROUTE_<NAME>_*` values, `WORKER_REQUEST_LIMIT_USD`, `WORKER_MONTH_LIMIT_USD`, `WORKER_CONFIG_FILE` and clearing `WORKER_PROFILE_QUALITY` for route mode. `WORKER_ROUTE_*_OR_API_KEY_FILE` accepts only paths under `/run/secrets` or `/run/secrets.shared`; secret contents are never accepted as environment variables. Before switching, the agent compares enabled local routes with the configured LAN catalog. This check triggers no inference. Arbitrary shell commands, interpreters, Docker arguments, complete Compose files, additional ports, host mounts, secret contents, external paths and changes to application file permissions are excluded. Profile versions are root-private. Subsequent recreation through the DSM UI or old Compose files may lose the changes and requires a new comparison.

In route mode, `nas diagnose worker-mcp` reports the non-secret route summary (`configuration`), metadata status of the OpenRouter key file (`openrouter_key`, without contents), and aggregated ledger states (`ledger`: schema, requests/attempts/reservations by status, active route blocks and event counts). Open `held`/`unresolved` states can thus be checked before and after a switch without modifying the SQLite file.

`nas export-image` is limited to `worker-mcp` and `ck-mcp`, prefers the image prepared in `status.builds`, and verifies archive integrity locally. The archive is needed temporarily only for scanning/SBOM and is deleted afterwards; it contains no secrets, but includes the complete application image contents.

<a id="regular-deployment"></a>

## Regular deployment

A regular deployment needs two commands, one approval and no password. The existing argument-free `read` and `write` entry points are used unchanged. Only `nas update`, which replaces the helpers themselves, asks for the DSM password once.

```json
{"units": [
  {"service": "worker-mcp", "revision": "<commit>"},
  {"service": "ck-mcp", "revision": "<commit>", "profile": {"cpu_shares": 512}},
  {"service": "openportfolio", "image": "current", "profile": {"api_clients_directory": true}}
]}
```

Each service appears at most once, in the order of execution. `revision` builds a commit (for OpenClaw the official image digest), `image` takes `current` or the image prepared by an earlier `build`. `profile` uses the bounded fields of `configure`; the Claude profiles keep their own action. An optional `"rollback": "hold"` demands a stop instead of an automatic return. Commands, paths, Docker arguments and other fields are rejected.

1. **Preflight** checks pins, health, recipes, profiles and secrets of all affected backup groups. Nothing changes.
2. **Builds** run while every service is up. A transient failure is repeated up to three times with the identical input. If a build still fails, nothing has changed and the same approval can be applied again until it expires, as long as input and state are unchanged.
3. **Per service:** compare with the expected state, verified cold backup, compare again, one cutover for image and configuration, healthcheck, acceptance.
4. **Report** with status, old and new images, backup IDs, duration and, on failure, the reason. It stays available as `release` in `nas status`; `pending.step` shows the progress of a running release.

The executor advances its expected state only for transitions it made and verified itself. The expected state comes from the approved plan, never from a later observation. Any other change stops the release before the next cutover and names service, property and the way out: undo it, or review it with `nas plan accept <service>`. If nothing was replaced and every service runs, no operation stays pending. If the connection is lost, the release continues on the NAS and the client only reads the status.

The plan states the rollback strategy of every service before the approval:

| Strategy | Used for | Behavior after a failed cutover |
| --- | --- | --- |
| `automatic` | configuration change with the same image | Returns to the predecessor. |
| `schema` | new image of CK MCP, Worker MCP, OpenPortfolio | Returns only while the schema of every existing SQLite database in `/data` is provably unchanged, or the Worker ledger contract converts it. Otherwise the service is held. |
| `hold` | new OpenClaw image, or on request | Never returns automatically once the new image has started. |

A candidate that never started always returns. A held service stays stopped with its data untouched, and its verified backup ID is already part of the approved plan. Repair it with a new release, or return with `nas plan rollback <service> --target <backup>`. OpenClaw stores its data in bind mounts; its backup can only be restored to an isolated directory, and the plain `rollback` remains an explicit operator decision. Services completed earlier in the same release keep their new version.

A plain `rollback` needs the same proof later on. The record is written before every cutover, so an interrupted migration is covered. Predecessors retained by helpers without this record, such as an OpenPortfolio image from before migration 0010, cannot be started by a plain `rollback` unless they use the same image. Use a new release, or a verified backup of that cutover.

Limits: the schema check cannot see a changed meaning of data inside an unchanged schema. Data written between the backup and the cutover is not part of the backup; a rollback with backup keeps it only in `nas-retired-*`. A candidate that never becomes healthy is detected after about two minutes.

## OpenPortfolio API clients

Docker binds the inode of a single file. After an atomic replacement the container would keep the old registry, and the changed inode would count as mount drift. The release profile `{"api_clients_directory": true}` therefore moves the registry once from `<name>.json` to the fixed sibling directory `<name>/clients.json`, mounted read-only. All clients, scopes, expiry dates and revocations are copied unchanged. The container is accepted only if it sees exactly this content. If the move fails, the file layout with all clients stays in use. After success the old file is emptied on its inode, so an old container cannot revive a key. A later `rollback` first hands the current registry to the predecessor.

`nas status` lists clients, scopes and expiry, never token digests. Two managed clients can exist independently: `ck-mcp-read` (`portfolio:read`, token file `openportfolio_read_token`) and `ck-mcp-write` (`operations:prepare`, `imports:preview`, `parqet:sync`, token file `openportfolio_write_token`). Each has its own key ID, token file, scope set and approval; creating, rotating or revoking one leaves the other client's key, file and entries untouched. The write key permits proposals, import previews and the sync trigger only; it never receives a direct booking scope or `portfolio:read`. The acceptance and revocation measurements use a route of the client's own kind (`GET /api/v1/summary` for read, `GET /api/v1/operations` for write), because the other route answers `403 INSUFFICIENT_SCOPE` and only a revoked key answers `401`.

The digest of the last managed content is kept in the private state directory. A foreign change blocks deployments until `nas plan accept openportfolio`, but never a revocation. OpenPortfolio rejects a registry with more than 32 entries, more than two keys per client or duplicate key IDs as a whole. Every change is therefore checked completely before it is written, and revoked entries remain until an explicit review removes them, so both clients share the same 32-entry limit. At 32 entries a rotation is refused and nothing changes; remove an unused entry and accept the reviewed result. Otherwise do not edit the registry by hand. CK MCP reads its token file on every call, so a rotation rewrites the token on the same inode while both keys are valid and then revokes the old key.

<a id="einmalige-installation-und-abnahme"></a>

## One-time installation and acceptance

1. The agent checks `check`, `qualify`, the host key, current DSM/Container Manager version and local test results. Keep independent administrative emergency access available. Present installation scope and hash before confirmation.
2. After approval, the agent starts `install`. It first transfers package bytes without privileges into a temporary file. A single interactive sudo call verifies the same bytes read into memory against the local hash and executes them. On success, the client removes the temporary file and checks access again in a fresh SSH connection.
3. The [bootstrap](../nas-admin/install/bootstrap.py) checks DSM, engine, active include directive, parent directories, ACLs and existing containers. It refuses to overwrite an existing installation. Tools are in a root-owned installation directory; private state is in a root-private state directory. The sudo drop-in permits only the argument-free `read` and `write` entry points for the designated account, with `NOPASSWD: NOSETENV`. Both run using isolated system Python and a fixed path. The roles separate operation types. The operator may receive both permissions. [sudoers argument rules](https://man7.org/linux/man-pages/man5/sudoers.5.html)
4. The installer checks with visudo where available. A separate watchdog removes its own drop-in after 150 seconds if the completion marker is missing. The installer checks with reduced privileges, an empty sudo cache, actual status and a deliberately invalid write call. On detected failure it removes the files it just created. A hard interruption may leave directories behind. In that case, check the actual state.
5. After setup the agent verifies status, diagnostics, rejection of additional arguments, unauthorized roles and stale plans. In status, `qualified` denotes the verified platform and management integrity. Additionally evaluate `managed`, `mounts_match`, `network_match` and `restriction` for each service; `isolation.networks` reports each endpoint's network ID and IPAM configuration. Docker can specify the primary network by ID. The management system maps it to the already connected network. The `shareable` setting denotes a separate IPC namespace. Host IPC and joining another container remain prohibited. [Docker IPC modes](https://docs.docker.com/reference/cli/docker/container/run/#ipc-settings---ipc)

<a id="ablauf-bei-änderungen-und-störungen"></a>

## Procedure for changes and incidents

The management programs read the effective configuration of registered containers. They do not execute scripts stored in the writable project directory. Qualified runtime, health, image and SQLite backup functions are checked by hash during packaging. The historical overall procedure contains interactive checkpoints and automatic rollback. The agent workflow replaces that control process. Production details supplied by private launchers remain outside Git.

CK and Worker form one backup group. For both, the agent first pauses CK and then Worker. The existing backup launcher verifies data volumes, SQLite integrity, OAuth signing key and open Worker orders. Worker is then started before CK. Deployments subsequently switch the target service with its own brief interruption. New application data can be created between backup and cutover. For a coordinated release, list Worker before CK in one release manifest. Roll back CK before Worker. Operational acceptance includes OAuth, tool discovery, LAN restrictions and the separately approved client test.

OpenClaw backs up the gateway's mounted configuration, workspace and authentication areas. Other managed services back up their respective data volumes. Exclude additional writers before maintenance. Private archives are stored as plaintext on the NAS and contain sensitive data. Other host configurations, additional secret files and offsite backups require the existing separate backup strategy. The OpenClaw layer archive supports relative symlinks confined to their archive root. Archives without an explicit layer inventory restore only regular files and directories.

### CK MCP v0.3.1 Claude OAuth

1. After a green test run, use the reviewed local commit ID for `nas plan build ck-mcp --target <commit-ID>`. The build takes the Git blobs from the local checkout. Before approval, review the current state, the qualified recipes and the planned revision. Run the build once the operator has approved the specific plan.
2. Check the prepared image with `nas status`: `builds.ck-mcp` must carry the ID that was just built, because an older prepared image may still be recorded there. Verify the revision label and content against the commit with `nas export-image ck-mcp`, then create `nas plan promote ck-mcp`. Present the target revision, old and new image ID, expected maintenance window, affected services, backup scope, way back and plan hash before the separate approval. The standard flow briefly stops CK and Worker for the verified cold backup of their data volumes, including the OAuth SQLite database and signing key. The CK cutover follows. The duration depends on the backup and the health checks. If Worker must stay continuously available, defer the cutover to an approved maintenance window. Worker and OpenClaw receive no new revision or configuration with this release.
3. After the cutover, check health and restart counters of the affected services. For CK, check the internal LAN `/healthz` (200) and the external `/mcp` challenge (401 with `WWW-Authenticate`). Check both OAuth discovery documents through the existing public URL. Test a read-only tool call over the existing ChatGPT connection and observe a normal renewal. With an approved Claude test grant, check Web first, then Desktop and Cowork: the consent redirect, the tool list and `current_time`, and observe a normal renewal. Keep tokens, codes and credentials out of the record.
4. After an interruption or a failed probe, first run `nas status` and `nas diagnose ck-mcp`. For an approved way back, create `nas plan rollback ck-mcp` and run it only after renewed approval with its unchanged hash. The predecessor keeps using the current OAuth volume, so ChatGPT grants and interim revocations are preserved. It may still accept already issued Claude access tokens until they expire. If immediate withdrawal is required, revoke the affected Claude test families separately with approval before rolling back. Plan a restore from backup data separately only if data loss has been established. After the rollback, check health and ChatGPT again.

### CK worker_status precheck token

`worker_status` needs `WORKER_MCP_PRECHECK_TOKEN_FILE` in CK and a Worker token with exactly the scope `worker:read`. `configure ck-mcp` accepts this one variable, with the single value `/run/secrets/worker_precheck_token`. It then adds exactly one read-only bind mount. The source is `worker_precheck_token` in the directory of the mounted execute token. No other path, no admin token variable, no operator allowlist and no `WORKER_MCP_ALLOW_ADMIN_WRITE` is accepted. Before any change, the file must be a regular, non-redirected file with a single link, the owner and group of the execute token, no group or world bits, 16 to 1024 bytes, and a different inode from the execute token. The management system checks metadata only and never reads the content. `status` binds the plan to this file's identity, so replacing the file after approval makes the plan stale. `diagnose ck-mcp` reports presence, mode and the check results under `precheck_token`.

1. Create the Worker token with scope `worker:read` and a separate client name in an approved token window. Add its `entry` to the Worker token file. Place the token value in the precheck file as root with mode 0600 and the owner of the execute token. Only the operator handles the value. The Worker reads its token file only at start, so a Worker restart is needed.
2. Check `nas diagnose ck-mcp`: `precheck_token` must report `present`, `regular`, `private`, `owner`, `separate`, `single_link` and `size` as true and `mounted` as false.
3. `nas plan configure ck-mcp --target <overlay.json>` with `{"environment": {"WORKER_MCP_PRECHECK_TOKEN_FILE": "/run/secrets/worker_precheck_token"}}`. Run it after approval with the unchanged hash. The cutover works like any `configure`: cold backup of the CK/Worker group, then the CK switch with OAuth acceptance.
4. Call `worker_status` over the existing connector. It must not return `NOT_CONFIGURED`. A `SECRET_MODE` or `SECRET_FORMAT` error indicates a file problem; an authorization error indicates a token or scope problem.
5. The way back is `nas plan rollback ck-mcp`. The predecessor has no precheck mount; its mount pin comes from the state recorded before the cutover. A later deploy keeps the mount, and its rollback returns to the configured container. After a later deploy, removing the mount needs a separately approved path; `configure` cannot unset the variable.

The file must have exactly one link. The management system re-checks its identity right before and right after the cutover, because Docker resolves the bind at container start. The precheck file and the execute token are pinned by inode. Rotate a token by rewriting the content in place (same inode); an atomic replacement makes the CK/Worker group report mount drift and blocks further changes until a reviewed reconfiguration. Once a `configure` has recorded mount pins in `state.json`, an earlier management version would not read them. A downgrade of the management programs after that point is not supported through `nas update`.

Docker Compose validates bounded configuration changes. The actual cutover uses Engine API v1.43 via the local Unix socket, the previous container configuration and the fixed image ID. This avoids evaluating arbitrary Compose inputs with root privileges. The previous container is retained in a stopped state. An initial rollback to a version predating installation requires the earlier qualified emergency recovery documents. Older predecessors and backups consume space and are deliberately not deleted automatically. [Compose trust model](https://docs.docker.com/compose/trust-model/), [Docker Engine API](https://docs.docker.com/reference/api/engine/version/v1.43/)

After an SSH interruption or timeout, first retrieve `status` and compare the operation ID with `last` or `pending`. A global lock and the existing launcher locks prevent concurrent writers. An interrupted call may continue running on the NAS. Wait if the lock is held. The agent never automatically repeats a write call. A pending operation blocks further regular changes. If container identity is uncertain, the predecessor is missing or data is incompatible, use emergency access. Root-private `audit.jsonl` documents start, outcome and rejections. Generation and pending operations reside in `state.json`. Local root administrators can modify these files.

### CK search usage ledger after a restore

Applies from v0.5.0, which stores request and cost counters in `/data/search-usage.sqlite3`. A restored older copy cannot be recognized as old: its counters and its unlocked state look valid, and usage since the backup is missing. `nas restore ck-mcp` automatically locks `deepseek` in any restored `search-usage.sqlite3` inside the isolated restore tree before writing its completion marker (and quarantines damaged ledger files together with `-wal` and `-shm`), and `rollback` keeps the current `/data` volume. When switching restored data into production:

1. Keep CK stopped. Before its first start with restored data, run the fail-closed post-restore lock as the unprivileged container user (UID 10001), without network access: `python search_usage.py restore-lock` (or via `nas plan/apply search-ledger-lock ck-mcp` with `{"mode": "restore-lock", "providers": ["deepseek"]}`). This always locks `deepseek`, regardless of the state stored in the backup.
2. If locking fails or the ledger is damaged/unwritable, `restore-lock` automatically moves `search-usage.sqlite3` and its `-wal` and `-shm` files aside so a missing ledger starts with `deepseek` locked. If quarantine also fails, `restore-lock` exits non-zero and CK must not start.
3. Start CK and confirm with `nas search-ledger ck-mcp` (read-only) or `python search_usage.py status` (as UID 10001) that `deepseek` is locked.
4. Determine this UTC month's usage as the highest value from the restored ledger, the provider dashboard and your own records. Allow for dashboard delay. If it cannot be determined reliably, leave DeepSeek locked until the next UTC month.
5. Unlock only as a separate, explicitly approved operator decision (`nas plan/apply search-ledger-unlock ck-mcp` or `python search_usage.py unlock deepseek --month-count <N>`), never as part of a restore, recovery or rollback plan, and not before the next UTC day, because the daily counter is not reconstructed. A higher local count is never lowered.

Run CLI commands as the container's default user (UID 10001), never as root. Even `status` creates a missing file, and a root-owned file would block the service (`nas search-ledger ck-mcp` reads SQLite in `mode=ro` with `PRAGMA query_only = ON` and never creates files).

Copying a volume, snapshot or file back by hand bypasses this procedure. The provider may then spend the forgotten amount again. Only a prepaid balance without automatic top-up limits that loss.

### CK MCP OpenPortfolio runtime configuration

`nas-admin` validates the bounded OpenPortfolio runtime profile for `ck-mcp` (M6.3c): `OPENPORTFOLIO_URL`,
`OPENPORTFOLIO_OPERATORS`, `OPENPORTFOLIO_TIMEOUT_SECONDS`, the fixed read-only token sources next to the execute
token, and one URL-matched `<host>:host-gateway` `extra_hosts` entry. Incomplete/conflicting overlays and
`OPENPORTFOLIO_CA_FILE` fail closed. A manual Compose recreation is not a safe shortcut: it produces an unmanaged
container and blocks managed update/deploy/configure/rollback checks.

M6.4d tightens two boundaries (SC-01/SC-02): build/deploy uses only the qualified OpenPortfolio revision, and an
OpenPortfolio profile is complete, so switching from a proposal-only to a read-only profile removes inherited
`OPENPORTFOLIO_*` values and the fixed write token mount. Source token files are never deleted by a profile
change. Revoke an API key through the regular `nas api-client-revoke` action (or, outside NAS-Admin, in
OpenPortfolio) and verify `status` shows `configured: false` and `mounted: false` where the profile no longer
requests it. A rollback can restore a predecessor with the old write mount, so revocation in OpenPortfolio remains
authoritative. M6.5-B applied the read-only profile on DSM; the write profile is activated in the separately
approved M6.5-C step described in [openportfolio-integration.md](openportfolio-integration.md).

The complete deployment runbook and staged approval requirements are documented in
[openportfolio-integration.md](openportfolio-integration.md). Each deployment, helper update or API-client
write still requires its own approved plan.

A successful `/healthz` response does not prove a working deployment. Also check an authenticated `tools/list`, one call of an existing tool and the LAN and OpenClaw tool lists.

## OpenClaw Claude subscription

The approved route runs Anthropic's unchanged Claude Code 2.1.345 as the OpenClaw Gateway user. The Linux x64 executable is pinned to the SHA-256 from the verified Anthropic release manifest. NAS administration keeps the active OpenClaw image, all three nested mounts and the existing network and port bindings. The only new writable attachment is the local Docker volume named `openclaw-home` at `/home/node`. The volume must have the installation label, local driver and no driver options. It uses `NoCopy`. A later OpenClaw deployment made with NAS administration retains the mount. A Compose recreation outside NAS administration needs an equivalent reviewed mount declaration and a new mount-pin check. [OpenClaw Docker documentation](https://docs.openclaw.ai/install/docker/networking-and-storage#claude-cli-backend-in-docker) · [Anthropic release verification](https://code.claude.com/docs/en/setup#verify-the-manifest-signature)

Run `nas home-inventory openclaw` on a qualified, running source before planning a migration. This read-role action uses the fixed Docker Engine diff and rootfs export for the pinned OpenClaw container. It reports the Home-relative scope as absolute container paths, file types, sizes, UID/GID, modes, image origin, likely role, and intended treatment. The three nested mounts are outside the inventory. It marks deleted image entries as absent and conservatively preserves unclassified data. Sensitive-looking name components are redacted. File bytes and link targets stay on the NAS. Per-file integrity information is used internally in the snapshot and is only exposed as one aggregate revision. The source export is bounded and the review should also record its elapsed time and storage requirements. [Docker rootfs export semantics](https://docs.docker.com/reference/cli/docker/container/export/#description)

Review the live inventory, including warnings or unsupported objects, and use an explicit local proposal with `"claude_home": true` and `"home_revision"` set to the ready inventory's exact `revision`. A proposal without a revision keeps the original blocking guard for changes to the old Home. Planning checks the reviewed revision again on the running source alongside the fixed destination, payload, installed helpers and container identity. Applying rechecks it before any state change and reads it again after stopping the original container. A mismatch stops the cutover. Unknown credential or configuration files remain in the private migration scope. Existing Claude configuration, unsafe directory ancestors, unsupported links or special metadata require separate review.

For each step run `plan` or `update --check` against the live state, present the exact hash, then run the separately approved operation once. A later step binds to the installed helpers, the new state generation and the current containers, so capture its hash after the previous step has completed.

| Step | Scope and maintenance |
| --- | --- |
| `update --check` and approved `update` | Verify exact installed artifacts, platform, generation and managed container IDs. Update only the NAS helpers and verify the same sudo policy. No container downtime. The installer stores a root-private helper backup and restores it on caught failure. For a power loss between helper replacements, inspect the backup via the separately authorized emergency route. |
| `configure openclaw --target <reviewed-home-profile.json>` | Stage and verify the binary before stopping OpenClaw. Capture the three mounted layers and the filtered original Home in the same maintenance stop. Populate the fixed volume and verify file contents, owner, mode and the complete destination tree before starting the same image. Keep the predecessor. Estimate the window from the live export and the amount to copy, including the health check. |
| `claude-login openclaw` | Use a separate private operator terminal and the existing sudo entry point. The exact command runs as UID/GID 1000 and can only open Anthropic's subscription login. Complete browser authorization and verify Usage Credits are disabled for the account before enabling models. The CLI saves and refreshes its native login. No Gateway restart is planned. |
| `claude-models openclaw` | The Gateway applies the two fixed `claude-cli` entries with Fast Mode disabled using the approved config revision. The action refuses an existing Anthropic credential or conflicting provider route. Afterward verify both rows in the active model catalog and compare the primary, fallback and all Cron definitions. A hot reload is required. |
| `configure ck-mcp --target nas-admin/profiles/ck-claude-model-policy.json` | After verifying native subscription use and the two active catalog rows, add only the generated read-only policy for Sonnet 5.5 and Opus 5.5 at `/run/config/model-policy.json`. CK MCP uses the existing policy reader. The standard verified CK/Worker cold backup briefly stops both services, then only CK MCP is recreated. Reserve a 5–10 minute maintenance window. No inference probe is part of this action. |

After the home is mounted, the cold backup archives all four mount layers individually. Parent archives omit the nested mount targets. The private vault contains the archive checksums and a manifest mapping each archive to its mount target. Restore verifies the checksums, isolates each layer and creates the completion marker only after extraction. Restored regular files are private and non-executable. Original ownership and mode are recorded separately. Verify those records before any separate restoration into service. Unsafe paths, escaping links, hardlinked source files and special files fail the backup or restore. Claude login data belongs only in the private live home and private NAS backup vault.

If a migration stops after copying starts, use the normal read-only status check and a newly approved recovery to resume the original container. The detached partial volume and any verified archive remain private. A populated or previously attached volume requires a separate reviewed handling plan before another migration. NAS administration never automatically deletes that volume or reuses its contents.

For recovery, read `status` and `diagnose`, then use a fresh, separately approved recovery or rollback hash. Before detaching the home, disable the CK policy via the CK predecessor when applicable and remove the two model entries with `claude-models-rollback openclaw`. The cleanup refuses models referred to by current routes or Cron definitions. The OpenClaw container rollback preserves the shared configuration and can start the old image even if the Claude home is unavailable. The detached volume can stay private for diagnosis. Reuse of a previously attached volume containing OAuth state requires separate review. The previous cold backup remains an isolated restore point.

<a id="updates-erweiterung-und-rücknahme"></a>

## Updates, extension and removal

After DSM or Container Manager updates, first check SSH, sudo drop-in, effective permissions, mounts, services and diagnostics. If the platform identifier has changed, regular write access is blocked. Within the qualified DSM/Container Manager/Python scope, `requalify` may be considered after review. Missing rules, changed trusted programs or new version families require administrative review. The solution does not repair privileged rules on boot.

During regular provisioning by a Docker administrator, new stateless services can receive the label `io.ck.nas-ops=managed` and a name `nas-app-<name>`. They require a health check, non-privileged user, dropped capabilities, no data mounts and the specified isolation settings. After `discover` and approved `enroll`, diagnosis and lifecycle operations become available. For stateful services, first qualify build context, data boundaries, probe, backup group and rollback path in the central code, and add one entry to `POLICY` in the resource module; releases, automatic return and data barrier then apply without further code. A change to the privileged program or a pinned Dockerfile requires controlled administrative replacement; only the hash-bound `nas update` with prior approval is intended for this. There is no self-writable script or plugin path and no automatic retrieval of new rules or recipes.

To deactivate, use emergency access to check active orders, block new access by removing only the management system's own sudo drop-in, verify the effective policy, and then take the unambiguously identified program directory out of operation. Retain private backups, journal and audit for recovery. Before reverting to the previous launcher in an emergency, compare its old image IDs and actual mounts with the current state. After acceptance, interactive sudo procedures are restricted to such explicitly authorized emergencies.

## Static IPv4 profile for OpenPortfolio

An existing OpenPortfolio installation may use an internal Docker network with one fixed IPv4 address and no
published host ports, with the reverse proxy targeting that fixed address. `recipe("openportfolio", item)` accepts
that profile only when the primary endpoint's `IPAMConfig` contains exactly one canonical unicast `IPv4Address`.
IPv6, extra IPAM keys, `Links`, `DriverOpts`, static addresses on secondary networks and static profiles for CK MCP,
Worker MCP or OpenClaw remain rejected with `static network settings unsupported`. Dynamic endpoints and the existing
CK MCP, Worker MCP and OpenClaw network profiles remain accepted unchanged. No arbitrary network, subnet, gateway or
host-port parameter can be supplied through an overlay.

Synthetic example (not production values): internal bridge `10.253.255.0/29`, container address `10.253.255.2`,
alias `portfolio`, no published ports. The management system never creates, recreates or edits that network. Each
replacement uses the same network name/network ID and static address; host port bindings are compared and unchanged.

`status` and every plan expose each endpoint's network ID and IPAM configuration in `isolation.networks`. Enrolled
services carry a `network_match` pin; changing the network identity, static address or IPAM configuration blocks
regular managed operations until rollback. Enrollment candidates in the plan include their `network` identity, so
candidate invalidates the enrollment plan. `switch()` verifies the created candidate's network names and IPAM
before start (a created container has no network ID yet) and the started candidate's full network ID/IPAM identity
after start; a discrepancy stops at `candidate mismatch` or `candidate network mismatch` and remains recoverable
through the retained predecessor. Rollback does not recreate
the predecessor and verifies its network identity against the stored pin (`predecessor network drift`). Docker
accepts the create request and detects an address conflict when starting the candidate (`docker-start-failed`); the
old container remains the retained predecessor and the documented rollback path applies. Tests use simulated Docker
and an isolated synthetic Docker network only; public examples contain synthetic addresses.

## Project status

The local `INSTALLED_ARTIFACTS` pin set in `nas-admin/local_cli.py` names the helpers that the next `nas update` expects to replace: those installed with v0.7.1 (`682539f`). Helpers are versioned apart from the containers. A CK MCP container release replaces only the image; the helpers change only with `nas update`. v0.8.0 changed neither helpers nor recipes, so an installation that runs the CK MCP v0.8.0 container still has the v0.7.1 helpers. v0.9.0 copies two new modules in the Dockerfile. The recipe is installed with the helpers, so v0.9.0 needs one `nas update` with one DSM password before its release; the Python helpers themselves stay the same. Before any update, run `nas update --check`: `old_matches_installed` must be `true`. v0.6.1 installations first update to v0.7.0 and v0.7.1. Plans created before an update are not valid afterwards.

**v0.7.0 validation:** The v0.7.0 helpers were installed on a DSM system with one approval and one sudo password, without interrupting the managed services. A one-unit release then moved the OpenPortfolio API client registry to its directory layout with one approval and no password. The release completed; the approved registry content and Read-Token file identity were unchanged, the predecessor and a verified backup were retained, and a plain rollback was ready. The checks performed on DSM and the cases qualified only with isolated Docker or simulated tests are listed in the [v0.7.0 release notes](releases/v0.7.0.md).

**v0.7.1 validation:** The v0.7.1 helper update ran from the installed v0.7.0 baseline generation 44 with one approval and one sudo password, without interrupting a managed service (`pending=null`, `integrity/qualified=true`). A separately approved `api-client-create --target ck-mcp-write` created the write key without a restart; one approved `ck-mcp` release with the complete read/write profile added the write mount and completed in 110.9 s with a verified cold backup. A synthetic proposal was created by the allowlisted operator, rejected in the OpenPortfolio UI (`REJECTED`, ledger unchanged), and a separately approved write-key revocation was effective in 0.05 s without a container restart while the read key stayed unchanged. A final approved `api-client-create` left a working write key; both read and write tools were confirmed. The measured values are recorded in the [v0.7.1 release notes](releases/v0.7.1.md) and the operator's private acceptance record.

**OpenClaw home migration: DEFERRED.** The `/home/node` inventory (`nas home-inventory openclaw`), the reviewed home profile mechanism (`configure openclaw` with `claude_home` and `home_revision`) and the Claude model policy profiles are implemented and tested, and are kept for possible later use. They are not part of the production state. The prepared cutover plan and its hash are on hold and **not released for execution**. Resuming requires a fresh inventory, a newly created plan with re-verified hash against the then-current status, and explicit operator approval for that plan.

**Claude integration for OpenClaw: DEFERRED.** No Claude login, inference, credential, model, fallback or cron change belongs to this state.

Residual risks: the unmounted `/home/node` state exists only in the container layer of the running OpenClaw container. The deferred migration would have made it persistent. Existing cold backups cover the three mounted layers only.
