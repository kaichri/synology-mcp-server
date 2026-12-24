# Synology MCP Server

[![M8ven Verified](https://m8ven.ai/badge/mcp/kaichri-synology-mcp-server-12jumx?variant=verified)](https://m8ven.ai/mcp/kaichri-synology-mcp-server-12jumx?s=readme)

Personal MCP server designed for deployment on Synology NAS. The current setup is tested primarily with ChatGPT, while the MCP interface itself remains client-agnostic. Other MCP-compatible clients can connect using the supported transport and authentication methods; compatibility with untested clients is not guaranteed.

Project identifier and repository name: `synology-mcp-server`.
Display name: **Synology MCP Server**. MCP server name: **Synology MCP**.
Repository: [kaichri/synology-mcp-server](https://github.com/kaichri/synology-mcp-server).

A Python MCP server for Exa web search and page retrieval, current time, and YouTube metadata, transcripts, and comments. Two separate HTTP listeners share the same tool registry, schemas, and business logic.

The server also provides anonymous, read-only discovery and reading of public X/Twitter posts. See [Public X tools](#public-x-tools) for coverage limits and examples.

| Access | Endpoint | Authentication |
| --- | --- | --- |
| Trusted LAN | `http://<NAS_LAN_IP>:8000/mcp` | None |
| ChatGPT / Claude / Internet | `https://mcp.example.com/mcp` | OAuth 2.1, Authorization Code + PKCE S256 |
| Existing Internet clients | The same public endpoint | `Authorization: Bearer <MCP_AUTH_TOKEN>` remains supported |

Authentication depends exclusively on the listener. `Host`, client IP, `X-Forwarded-For`, `X-Real-IP`, and `X-Forwarded-Host` never bypass external authentication. Host and origin checks also protect the MCP transport but do not select authentication. Proxy headers are not used to generate public URLs.

## Start here

Synology MCP Server is a self-hosted integration gateway for NAS operators and home labs. It connects MCP-compatible AI clients to web research, public media retrieval, and optional automation and inference services. ChatGPT is the primary tested client; other clients depend on their transport and authentication capabilities.

- **Integrations:** Exa, public YouTube and X retrieval, OpenRouter, optional OpenClaw administration, and bounded inference delegation via [Worker MCP](https://github.com/kaichri/worker-mcp).
- **Authentication:** separate HTTP listeners for trusted LAN access and authenticated Internet access using OAuth 2.1 / PKCE. The LAN listener is unauthenticated: restrict it to a trusted network and never expose it publicly.
- **Development:** Python 3.14.11 and an isolated virtual environment. Follow [Setup and venv](#setup-and-venv), then run `python -m pytest -q` for offline verification.
- **Deployment:** follow [Configure OAuth](#configure-oauth) and [Docker](#docker) in an isolated test environment first. Never reuse live credentials or production volumes in development. Keep optional write integrations disabled until deliberately configured.

Contributions are welcome: [contribution guidelines](CONTRIBUTING.md), [security policy](SECURITY.md), [license](LICENSE), [release notes](CHANGELOG.md), and [public release checklist](docs/public-release-checklist.md).

## Local quick start

Use a fresh directory, Python 3.14.11, Git, Docker Engine and Compose v2 or later.
These commands use a POSIX shell and bind both published ports to loopback.
Run them only on a development machine with ports 8000 and 8001 available.

~~~bash
git clone https://github.com/kaichri/synology-mcp-server.git
cd synology-mcp-server
python3.14 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r requirements-dev.txt
python -m pytest -q
cp .env.example .env
cp config.env.example config.env
mkdir -p secrets
python oauth_admin.py hash-password --output secrets/oauth-password-hash.txt
sudo chown 10001:10001 secrets/oauth-password-hash.txt  # Linux/WSL only
sudo chmod 600 secrets/oauth-password-hash.txt
docker compose config --quiet
docker compose up -d --build --wait
docker compose exec -T mcp-server python healthcheck.py
python -m pytest -q tests/test_oauth.py::test_full_oauth_flow_identical_tools_and_call
docker compose down
~~~

Choose a disposable test password. The `sudo chown` and `sudo chmod` lines are needed only on Linux/WSL, where they grant UID 10001 read access to the hash file before startup; skip them on other systems. The healthcheck verifies the local database and the external authentication challenge. The focused offline test initializes MCP, lists schemas and calls `current_time` on both test listeners. This workflow needs no provider accounts. For a public installation set your HTTPS origin and review the firewall and LAN binding before startup.

**Upgrade with Worker MCP** — use the [Worker Compose overlay](#worker-mcp-delegation-internal-network) on every Compose invocation. Existing deployments need to opt into this overlay to keep the shared network and token mount.

## Setup and venv

Use Python 3.14.11. A virtual environment isolates local dependencies and is never committed.

Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
```

Linux / macOS:

```bash
python3.14 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
```

`requirements.txt` is sufficient for runtime use; `requirements-dev.txt` adds pytest. Run `deactivate` to leave the environment. Recreate it and install dependencies on another computer. The two requirements files pin transitive packages and hashes. Edit the corresponding `.in` files and regenerate both locks with the `uv` commands documented in the headers of `requirements.txt` and `requirements-dev.txt`.

## Configure OAuth

New installations use the quick-start files above, which set `MCP_ALLOW_LEGACY_TOKEN=false` and a 30-day refresh lifetime (`MCP_REFRESH_TOKEN_SECONDS=2592000`); after expiry the user signs in again. Existing `.env` files are never overwritten and keep their values. During migration keep your existing `.env` and `MCP_AUTH_TOKEN`. Keep MCP/OAuth deployment settings in `.env`; Exa settings now use the separate ignored `config.env` described below. All addresses below are placeholders: replace the public origin and `<NAS_LAN_IP>` with your actual deployment values in the ignored local `.env` only.

```dotenv
MCP_PUBLIC_BASE_URL=https://mcp.example.com
MCP_LAN_BIND_IP=<NAS_LAN_IP>
MCP_OAUTH_USERNAME=owner
MCP_ALLOW_LEGACY_TOKEN=false
MCP_ACCESS_TOKEN_SECONDS=3600
MCP_REFRESH_TOKEN_SECONDS=2592000
MCP_AUTH_CODE_SECONDS=120
```

Choose a long, private login password. Generate its Argon2id hash interactively:

```bash
python oauth_admin.py hash-password
```

Save the output as the only line in `secrets/oauth-password-hash.txt`. Alternatively, create and check the file directly:

```bash
python oauth_admin.py hash-password --output secrets/oauth-password-hash.txt
python oauth_admin.py verify-password --hash-file secrets/oauth-password-hash.txt
```

Both commands prompt for the password interactively. `--output` writes exactly one hash followed by a newline, without displaying it or overwriting an existing file. `verify-password` reports only success or failure. Without `--hash-file`, it uses the configured hash secret or `secrets/oauth-password-hash.txt`.

The file and directory are excluded from Git and the Docker build context. Docker Compose mounts the file as a secret at `/run/secrets/oauth_password_hash`. Keep plaintext passwords and real tokens out of project files and shell commands. Configuration accepts only a complete Argon2id hash with strong, bounded parameters; extra file contents and weak hashes prevent startup. The generator uses 64 MiB of memory, three iterations, four parallel lanes, a 16-byte salt, and a 32-byte hash.

After transferring the file to the NAS, set permissions for the container user from the project directory over SSH:

```bash
sudo chown 10001:10001 secrets/oauth-password-hash.txt
sudo chmod 600 secrets/oauth-password-hash.txt
```

Additional DSM ACLs must allow UID 10001 to read the file. File-backed Compose secrets may inherit bind-mount permissions; do not assume that `uid`, `gid`, or `mode` is applied automatically. After startup, verify readability without displaying the hash:

```bash
docker compose exec mcp-server python -c "from pathlib import Path; from oauth_config import validate_password_hash; validate_password_hash(Path('/run/secrets/oauth_password_hash').read_text().strip()); print('Secret is readable and valid')"
docker compose exec mcp-server python oauth_admin.py verify-password
```

There is one private user. The username and password hash come from configuration or secrets; no additional user management is needed. Missing OAuth configuration prevents startup so that the external listener cannot accidentally run without protection.

| Variable | Meaning / default |
| --- | --- |
| `MCP_PUBLIC_BASE_URL` | Public HTTPS origin; required for direct Python startup |
| `MCP_OAUTH_USERNAME` | Private login username; required |
| `MCP_OAUTH_PASSWORD_HASH_FILE` | Argon2id hash file; configured by Compose |
| `MCP_OAUTH_PASSWORD_HASH` | Alternative to the hash file for direct startup |
| `MCP_AUTH_TOKEN` | Existing static bearer token; retain it for existing clients |
| `MCP_ALLOW_LEGACY_TOKEN` | `false` in the quickstart examples; code/Compose fallback when unset is `true`. Set to `false` to disable legacy access without deleting the token |
| `MCP_AUTH_TOKEN_FILE` | Alternative secret file for direct startup |
| `MCP_OAUTH_USERNAME_FILE` | Alternative secret file for the username |
| `MCP_OAUTH_DATABASE` | Docker: `/data/oauth.sqlite3`; local: `data/oauth.sqlite3` |
| `MCP_LAN_BIND_IP` | Compose bind IP for port 8000; set your NAS LAN IP (generic default `192.168.1.50`) |
| `MCP_LAN_HOST` | Allowed LAN host for direct startup; set your NAS LAN IP (generic default `192.168.1.50`) |
| `MCP_ACCESS_TOKEN_SECONDS` | Access-token lifetime; default 3600 seconds / 1 hour |
| `MCP_REFRESH_TOKEN_SECONDS` | Absolute refresh-family lifetime; quickstart sets 2592000 seconds / 30 days, fallback when unset is 63072000 seconds / 730 days. Existing families keep their stored expiry |
| `MCP_AUTH_CODE_SECONDS` | One-time code lifetime; default 120 seconds |

`*_FILE` takes precedence over the corresponding direct secret value. The static token has no automatic expiration; revoke it by changing or removing configuration and restarting. An empty token or `MCP_ALLOW_LEGACY_TOKEN=false` disables this access path. After migration, prefer OAuth and set the legacy switch to `false`. It affects only `/mcp` on the external listener, never login, token, or discovery endpoints. Port 8000 remains unauthenticated independently.

Direct Python startup does **not** automatically load `.env`. PowerShell example after creating the secret file:

```powershell
$env:MCP_PUBLIC_BASE_URL = "https://mcp.example.com"
$env:MCP_OAUTH_USERNAME = "owner"
$env:MCP_OAUTH_PASSWORD_HASH_FILE = "$PWD\secrets\oauth-password-hash.txt"
$env:MCP_LAN_HOST = "<NAS_LAN_IP>"
python server.py
```

Also provide `MCP_AUTH_TOKEN` in the process environment for existing Internet clients. Direct Python operation binds both ports to `0.0.0.0`; the firewall must restrict port 8001 to the local reverse proxy. Use the Docker deployment below for the NAS.

## Docker

Use the shared [NAS administration CLI](nas-admin/local_cli.py) for Synology operations. Review [NAS acceptance criteria](docs/nas-qualification.md) for your environment. Follow the [runbook](docs/nas-deployment-management.md) for per-plan approval and recovery. Direct Compose examples below cover local development and separately authorized emergency recovery.

```bash
docker compose config --quiet
docker compose up -d --build
```

`docker compose config --quiet` validates without displaying environment values. The normal detailed configuration output can disclose secrets.

Port mappings:

- `<NAS_LAN_IP>:8000:8000`: unauthenticated LAN access on the NAS LAN address.
- `127.0.0.1:8001:8001`: authenticated backend port on NAS loopback for the reverse proxy.

Both listeners bind to `0.0.0.0` inside the container. Do not use host networking, which would remove the port-mapping restrictions. The container runs without root privileges as UID/GID 10001. Ensure that existing `/data` volumes are writable by this user.

The named `oauth-data` volume stores SQLite, the RSA signing key, client metadata, authorization codes, refresh-token hashes, token families, and revocations. Normal restarts and rebuilds preserve these records. `docker compose down -v` deletes the volume and all OAuth connections. Protect backups of the volume and login secret; back up a live SQLite database with its backup API or after a clean shutdown. Signing keys and databases are sensitive runtime data and must not be committed.

The Docker healthcheck checks LAN `/healthz` (database available) and external `/mcp` (401 with a bearer challenge) every 30 seconds. It uses no token or login and prints no sensitive data. `/healthz` exists only on port 8000; it does not bypass `/mcp` authentication. The healthcheck marks the container healthy or unhealthy; `restart: unless-stopped` alone does not restart a merely unhealthy container.

```bash
docker inspect --format '{{.State.Health.Status}}' synology-mcp
docker compose exec mcp-server python healthcheck.py
```

## Worker MCP delegation (internal network)

`worker_execute` delegates one bounded drafting task (test draft, code draft, log analysis, documentation proposal) to a separate [Worker MCP](https://github.com/kaichri/worker-mcp) container and returns its compact result. The worker reads no files, runs no commands and changes nothing; its answer is untrusted data that the caller verifies. This adds **no public hostname, no second reverse-proxy rule and no second port**: ChatGPT keeps talking to this server, and this server calls the worker over a dedicated Docker network.

The feature is optional. An empty `WORKER_MCP_URL` keeps every other tool unchanged and answers the worker call with `NOT_CONFIGURED`; an unreachable worker costs only the deadline of that one call.

The base Compose file supports standalone operation. With Worker enabled use `docker compose -f docker-compose.yml -f compose.worker.yml` for every command, including config, up and down. Supply the worker URL in config.env and mount the execution secret using the overlay. This tracked overlay wires only `worker_execute`; the seven optional management tools need a separate private overlay, described under [Worker management tools](#worker-management-tools-optional).

Create the external network once for the Worker integration.

```bash
docker network ls --format '{{.Name}}' | grep -x ck-worker-internal \
  || docker network create --driver bridge ck-worker-internal
```

The network is a plain bridge, not `internal: true`, because this container still needs outbound internet. Both compose files reference it as `external`, so neither project can delete the shared link. Only these two projects join it: no other container on the NAS resolves `worker-mcp` or reaches its internal address.

| Setting | Value |
| --- | --- |
| `config.env` | `WORKER_MCP_URL=http://worker-mcp:8080/mcp` — the container name on the shared network, never the public hostname, no credentials in the URL |
| `secrets/worker-mcp-token.txt` | one Worker MCP client token with the single scope `worker:execute` and a mandatory expiry; owner UID/GID 10001, mode 600. Compose validates the file, so it must exist before `docker compose config` or `up` |
| Worker side | an `entry=` line for this client in its token file, and the allowlist entry `worker-mcp` in `WORKER_ALLOWED_HOSTS`, otherwise the host guard answers 403 |
| `WORKER_MCP_DEADLINE_SECONDS` | total gateway deadline per call, default 240 seconds |
| `WORKER_MCP_CONNECT_TIMEOUT_SECONDS` | connect deadline, default 3 |
| `WORKER_MCP_COOLDOWN_SECONDS` | how long a connection failure short-circuits further calls, default 30 |
| `WORKER_MCP_MAX_TIMEOUT_MS` / `WORKER_MCP_MAX_OUTPUT_TOKENS` | Gateway ceilings, default 210000 ms / 16384 tokens. CK negotiates lower limits and valid defaults from Worker MCP discovery. Older schemas without valid defaults use 60000 ms / 2000 tokens within the known limits. Explicit budgets are sent unchanged or rejected before sending. |
| `WORKER_MCP_REASONING_EFFORTS` | Optional comma-separated allowlist. Only values also advertised by Worker MCP can be sent. Empty by default. |

### Worker management tools (optional)

The seven optional management tools are separate opt-ins. All are OAuth-only, hidden from LAN discovery and refused server-side there. Mount their token files and set the matching variables through a private Compose overlay that is not committed; never add admin tokens or allowlists to the tracked `compose.worker.yml`. Normal master clients keep only `worker_execute` (`mcp:write`) and the bounded `worker_status` precheck (`mcp:read`); the six administrative tools require dedicated OAuth scopes that regular read/write grants never carry, are not advertised in the OAuth metadata, and are shown in `tools/list` only to grants whose token includes the matching admin scope.

| Tool(s) | Gateway OAuth scope | Token file | Upstream scope | Additional gate |
| --- | --- | --- | --- | --- |
| `worker_status` (upstream `worker_precheck`) | `mcp:read` | `WORKER_MCP_PRECHECK_TOKEN_FILE` | `worker:read` | None (no operator allowlist); read-only availability/precheck route, sends nothing billable |
| `worker_providers_list`, `worker_config_get`, `worker_usage_get`, `worker_history` | `mcp:admin:read` | `WORKER_MCP_ADMIN_READ_TOKEN_FILE` | `worker:admin:read` | `WORKER_MCP_ADMIN_READ_OPERATORS` required |
| `worker_provider_update`, `worker_config_update` | `mcp:admin:write` | `WORKER_MCP_ADMIN_WRITE_TOKEN_FILE` | `worker:admin:write` | `WORKER_MCP_ADMIN_WRITE_OPERATORS` required, plus explicit `WORKER_MCP_ALLOW_ADMIN_WRITE=true` |

Each kind is optional and an unset token file disables only its matching tools; `worker_status` returns `NOT_CONFIGURED` without a precheck token. Both operator allowlists are comma-separated lowercase SHA-256 hex digests (64 hex characters): each entry is a `ck_owner` value, which the gateway derives server-side from the verified OAuth identity as the SHA-256 hex digest of `json.dumps([sub, client_id])`. Empty or malformed allowlists disable that admin scope fail-closed. Admin read and admin write are independent: a token with `mcp:admin:read` cannot call an admin write tool and a token with `mcp:admin:write` cannot call an admin read tool, and neither scope implies the other. An admin scope is accepted only in an authorization request that also carries `mcp:read`; it is deliberately not listed in `scopes_supported` of the OAuth metadata, so normal ChatGPT/Codex connections do not request it. Admin writes stay disabled unless the separate `WORKER_MCP_ALLOW_ADMIN_WRITE=true` switch is set: the owner digest identifies only the `(subject, client_id)` pair and cannot distinguish two grants of the same pair, so a second grant that is explicitly approved for `mcp:admin:write` would carry the same owner digest as an allowlisted operator grant. `WORKER_MCP_ADMIN_DEADLINE_SECONDS` bounds admin requests (default 60, range 5–300); connect and cooldown use the existing `WORKER_MCP_CONNECT_TIMEOUT_SECONDS` and `WORKER_MCP_COOLDOWN_SECONDS`.

Behavior: one tool call is exactly one upstream order. There is no retry, no fallback route, and a refused or timed-out order is never sent again because only Worker MCP settles it. A connection failure opens the cooldown and answers `UNAVAILABLE` with `cause` and `retry_after_ms` without connecting again. Order ids derive from the authenticated caller, so identical arguments replay the same order and `fresh=true` forces a new one. The service token is never echoed in a result. Startup, healthchecks and all other tools stay independent of the worker.

`worker_execute` is a write tool on the authenticated listener only. On the unauthenticated LAN listener it is hidden from `tools/list` **and** refused server-side, so a direct call there fails even though the listener needs no login. A read-only OAuth token is refused with `mcp:write scope is required`. Because every delegation runs under this one worker client, worker-side accounting is per service token, not per OAuth user. The gateway forwards `data_class` only when the caller supplied it and never replaces an omitted class with a default: a cloud route therefore requires both an explicit `cloud_allowed=true` and an explicitly supplied `data_class` at Worker MCP, while an omitted class stays implicit (for non-cloud routes Worker MCP applies its synthetic default without marking it explicit). `cloud_allowed` defaults to `false`.

The gateway preserves the worker's `finish_reason`, `result_status`, and usage. Its outer `ok` requires a confirmed complete result. Legacy successes without a confirmed finish become `unconfirmed`, or `truncated` when the worker reported its output limit. Gateway errors report `worker_dispatch` as `not_sent`, `possibly_sent`, or `sent`. The latter two describe a possible dispatch or a received reply, independent of the worker's own dispatch to the model provider.

```bash
python -m pytest -q tests/test_worker_gateway.py -k lan
```

The listener boundary is covered by that file: hidden on the LAN listener, refused there on a direct call, visible externally with the `mcp:write` scheme, and refused for a read-only token. On a running deployment the same checks are acceptance rows of the Worker MCP deployment runbook.

For rollback from Worker MCP v0.0.6, restore the pinned CK predecessor Compose file and start its retained image. The installed CK predecessor already uses `ck-worker-internal` and its dedicated Worker token. Keep the network, OAuth volume and externally managed configuration in place.

An implicit replay keeps its pre-upgrade order identity. If its negotiated budget or timeout has changed, Worker MCP rejects the mismatch without inference. Repeat the original explicit values with the original caller identity and request ID to replay the booked order. Use a new request ID only for a new authorized order.

The v0.0.6 joint deployment (16.12.2026) runs CK `d455e6d` and Worker MCP `919caec`; OpenRouter is active with a fixed model pin, while Qoder and administrative ChatGPT control remain disabled. The NAS administration update `b08c5579…` adds Worker route configuration, diagnostics and a read-only image export for scanning. Keep the exact image IDs, backup references and rollback order in private operator records.

Set budgets explicitly for managed clients — 2000 output tokens and a 30-second order timeout is the current conservative operating profile — instead of omitting them. Omitted values follow worker discovery (8192 by default), and an implicit replay that meets a changed effective budget is rejected before inference. Explicit values keep order identity, cost ceiling and legacy replay identity predictable. Launchers, build evidence and the rollback runbook live in the operator's private deployment archive outside both repositories and outside any temporary working directory; its location is recorded in the Worker MCP operations documentation (`DEPLOYMENT.md`).

## OpenPortfolio integration (optional)

CK MCP can read a private OpenPortfolio instance through its
existing REST API and propose bookings that the OpenPortfolio owner approves in the OpenPortfolio UI. The 16
`openportfolio_*` tools are OAuth-only, hidden and refused on the LAN listener, and additionally limited to an
operator allowlist. OpenPortfolio has no MCP endpoint; CK MCP never accesses its database. An unset
`OPENPORTFOLIO_URL` disables the tools without affecting anything else. The connection of OpenPortfolio to Parqet
is independent of the [Parqet proxy](#parqet-proxy-optional) of CK MCP. Setup, network path (HTTPS via the reverse proxy, NAT loopback), keys and
tool reference: [docs/openportfolio-integration.md](docs/openportfolio-integration.md). M6.4e closed the
remaining M6.4c findings (SC-07, SC-01, SC-02). The v0.7.0 release added the simplified NAS-Admin deployment
path, API-client lifecycle and registry-directory migration. The v0.7.1 follow-up adds the independent
`ck-mcp-write` lifecycle (`operations:prepare`, `imports:preview`) and the v0.7.0 helper upgrade baseline; see the
[v0.7.1 release notes](docs/releases/v0.7.1.md). The write key only creates proposals and import previews that
the owner approves or rejects in the OpenPortfolio UI; CK MCP cannot book directly. v0.8.0
adds the Parqet sync of OpenPortfolio v0.2.0 to the existing tools; see the
[v0.8.0 release notes](docs/releases/v0.8.0.md). `openportfolio_sync` starts the automatic Parqet sync of
OpenPortfolio v0.4.0 on request; it needs the additional key scope `parqet:sync` and two switches of the owner, see
[v0.10.0 release notes](docs/releases/v0.10.0.md). Evidence and deployment
details outside the integration document are kept in the operator's private archive.

## Parqet proxy (optional)

CK MCP can mirror all tools of the official Parqet MCP server unchanged, so that clients need no separate Parqet
connection. The owner connects a private Parqet integration at `/oauth/parqet`. Read-only tools need `mcp:read`, all
others `mcp:write`; the tool counts in this document do not include them. See [docs/parqet-proxy.md](docs/parqet-proxy.md).

## Synology Reverse Proxy

DSM 7: **Control Panel > Login Portal > Advanced > Reverse Proxy**. Configure your public hostname; `mcp.example.com` is an example:

| Field | Source / external | Destination / internal |
| --- | --- | --- |
| Protocol | HTTPS | HTTP |
| Hostname | `mcp.example.com` | `127.0.0.1` |
| Port | `443` | `8001` |
| Path / forwarding | Entire origin `/` | Preserve paths unchanged |

DSM versions without a separate path field route by hostname and port; do not restrict forwarding to `/mcp`. `/oauth/*` and `/.well-known/*` must also reach port 8001. Remove or update conflicting rules. Assign a valid TLS certificate for your public hostname; use HSTS if the domain is exclusively HTTPS.

The public rule must **no longer target port 8000**. LAN clients continue using `http://<NAS_LAN_IP>:8000/mcp`. OAuth does not require a second public domain.

Forward `Authorization`, `Accept`, `Content-Type`, `Mcp-Session-Id`, and `MCP-Protocol-Version` unchanged. Preserve the public `Host`; the backend also accepts `127.0.0.1:8001` / `localhost:8001`. Do not rewrite Location headers. Synology WebSocket presets are unnecessary for Streamable HTTP / SSE. Use sufficient HTTP/SSE read timeouts and disable SSE response buffering if available. Do not log Authorization headers, OAuth query strings, or form bodies in reverse-proxy / DSM logs; authorization codes appear in the browser callback. Uvicorn access logs are therefore disabled.

## Firewall

- Internet: expose only TCP 443 to the NAS.
- Do not forward router ports 8000 or 8001.
- Do not create a public reverse-proxy rule targeting unauthenticated port 8000.
- LAN: allow port 8000 only from trusted LAN subnets; restrict guest and VPN networks.
- Port 8001: NAS loopback / reverse proxy only; never expose it directly to LAN or Internet clients.

Check port bindings and DSM/router rules after deployment from a separate network. Docker port publication may interact with firewall rules differently from regular host processes; retain loopback and LAN-IP bindings.

Check the installed Docker Engine version on the NAS:

```bash
docker version --format '{{.Server.Version}}'
docker port synology-mcp
```

Port 8000 must bind to your NAS LAN IP and port 8001 to `127.0.0.1`, never `0.0.0.0` or `[::]`. Container Manager can change port settings when recreating a container; check after GUI changes. With Docker Engine **before 28.0.0**, other machines on the same Layer 2 network can reach localhost-published ports in some configurations. This is a documented [Docker limitation](https://docs.docker.com/engine/network/port-publishing/), independent of OAuth. Test port 8001 from a second LAN computer; if reachable, use a supported Engine version or additional effective network/firewall rules. The port still requires authentication.

## OAuth endpoints and security behavior

| Endpoint | Purpose |
| --- | --- |
| `GET /.well-known/oauth-protected-resource` | Protected Resource Metadata |
| `GET /.well-known/oauth-protected-resource/mcp` | Equivalent path-specific metadata |
| `GET /.well-known/oauth-authorization-server` | Authorization Server Metadata |
| `GET /oauth/authorize` | Validation, login, and explicit consent |
| `POST /oauth/authorize` | CSRF-protected login and consent |
| `POST /oauth/token` | Authorization code / refresh token |
| `POST /oauth/revoke` | Revoke the token family for this client |

Example issuer: `https://mcp.example.com`. The resource and JWT audience consistently use **`https://mcp.example.com/mcp`**, the concrete MCP endpoint. Metadata URLs come exclusively from `MCP_PUBLIC_BASE_URL`, never request or proxy headers.

Authlib 1.9.11 processes authorization-code and refresh grants and PKCE. PyJWT/cryptography sign access tokens with RS256 and verify signature, issuer, audience, and expiration; database checks also enforce issuance, revocation, and stored permissions. The persistent RSA key is generated on first startup. Opaque refresh tokens and codes are stored only as SHA-256 hashes. Authorization codes are short-lived and single-use; SQLite serializes concurrent token transactions. The operator-only scopes `mcp:admin:read` and `mcp:admin:write` are accepted only when an authorization request carries them explicitly together with `mcp:read`; their consent labels appear only then, and they are not advertised in the OAuth metadata.

The consent page offers a checked-by-default checkbox, "Verbindung ohne erneute Anmeldung automatisch erneuern". After explicitly confirming the page, checking it adds `offline_access` to the approved scopes and issues a refresh token; unchecking it removes `offline_access`, even when requested by the client, and issues only an access token. Original resource scopes remain unchanged. No manual authorization-URL editing is needed. This consent behavior applies to every authorization-code client accepted by the existing client-validation policy; it introduces no ChatGPT-specific consent logic or new client origins. A request containing only `offline_access` cannot be approved with the checkbox unchecked because that would leave no approved scope. Existing token families are unaffected. Refresh tokens are issued only with final consent to `offline_access`. Access tokens expire after one hour; a client using refresh tokens, including the tested ChatGPT flow, can renew them in the background. Each refresh rotates the token. The absolute family lifetime is set by `MCP_REFRESH_TOKEN_SECONDS` (730 days when unset; the quickstart sets 30 days) and does not extend on refresh. A refresh may omit `resource`; the stored binding is retained. An explicitly supplied resource must match exactly, and scopes and audience cannot expand. Valid stored refresh tokens remain usable when the trusted ChatGPT metadata omits `refresh_token` from `grant_types`; no other grants are supported. Manual login should normally be needed only after family expiry, revocation, replay detection, data loss or an OAuth/client error. This depends on the client continuing to refresh; the server cannot guarantee client behavior. Existing families keep their stored expiry: after deployment, reconnect once to obtain a new family with the configured lifetime (730 days unless configured, for example 30 days in the quickstart). Existing `.env` files are never overwritten and keep their values; review them manually. Reusing an old refresh token revokes the whole family, including access tokens. Reusing a code also revokes its issued tokens. `/oauth/revoke` revokes the corresponding family. Legacy static-token access is independent.

The external listener registers 55 tools by default (56 when optional `SEARCH_MULTI_ENABLED=true` exposes `web_search_multi`); the unauthenticated LAN listener exposes 29, with OAuth-only tools (the eight `worker_*` tools, `openclaw_topics_get`, `openclaw_topics_update`, the 16 `openportfolio_*` tools, and optionally `web_search_multi`) hidden there and refused server-side. A normal OAuth grant carrying only `mcp:read` / `mcp:write` discovers 49 tools by default (50 with `SEARCH_MULTI_ENABLED=true`); the six administrative Worker tools require a dedicated `mcp:admin:read` or `mcp:admin:write` scope and are hidden from `tools/list` without it. On the external listener, the 35 non-admin read tools require `mcp:read` (36 with optional multi-provider search): the six core tools (`current_time`, `web_search`, `web_fetch`, `youtube_metadata`, `youtube_transcript`, `youtube_comments`), `web_deep_search` / `web_search_and_fetch`, the four public X tools, the seven OpenClaw reads (`openclaw_status`, `openclaw_agents_list`, `openclaw_cron_list`, `openclaw_cron_get`, `openclaw_cron_runs`, `openclaw_resources_list`, `openclaw_resource_get`), `openclaw_models_get`, `openrouter_get` (read-only, but requires an authenticated OAuth identity and is refused on LAN and for legacy tokens), the OAuth-only Worker precheck `worker_status` (upstream `worker_precheck`), the OAuth-only `openclaw_topics_get`, the twelve OAuth-only OpenPortfolio reads, and optionally `web_search_multi` (see [OpenPortfolio integration](docs/openportfolio-integration.md)). The four administrative Worker reads (`worker_providers_list`, `worker_config_get`, `worker_usage_get`, `worker_history`) require `mcp:admin:read` in addition to `mcp:read` for MCP session access.

The 14 non-admin write tools require **`mcp:write`** on the external OAuth listener (in addition to `mcp:read` for MCP session access): `openclaw_cron_add`, `openclaw_cron_update`, `openclaw_cron_remove`, `openclaw_cron_run`, `openclaw_model_test`, and `openclaw_models_update` (all require **`OPENCLAW_ALLOW_WRITE=true`**); `openclaw_resource_update` (**`OPENCLAW_ALLOW_RESOURCE_WRITE=true`**); `openclaw_topics_update` (both **`OPENCLAW_ALLOW_WRITE=true`** and **`OPENCLAW_ALLOW_RESOURCE_WRITE=true`**); `openrouter_update` (**`OPENCLAW_ALLOW_WRITE=true`**, a write credential, and the `/data/openrouter/enabled` marker); `worker_execute` (Worker URL and execution token); and the three OAuth-only OpenPortfolio proposal tools `openportfolio_operation_prepare`, `openportfolio_operation_cancel` and `openportfolio_import_preview` (OpenPortfolio URL, write key and operator allowlist; nothing is booked before the owner approves in OpenPortfolio); and the OAuth-only `openportfolio_sync` (same requirements plus the owner's switch for external triggers in OpenPortfolio). The two administrative Worker writes `worker_provider_update` and `worker_config_update` require **`mcp:admin:write`** (plus `mcp:read` for MCP session access), the Worker admin write token and write operator allowlist, and the explicit **`WORKER_MCP_ALLOW_ADMIN_WRITE=true`** switch; regular `mcp:read`/`mcp:write` grants never authorize them, and admin read and admin write do not imply each other. Legacy static bearer tokens are read-only: they can call only the 20 read tools available without OAuth (the six core tools, `web_deep_search` / `web_search_and_fetch`, the four public X tools, the seven OpenClaw reads, and `openclaw_models_get`; the `telegram-topics.config` resource through `openclaw_resource_get` and the `profiles` view of `openclaw_models_get` still require an OAuth identity), and cannot call `openrouter_get`, any OAuth-only Worker, forum, OpenPortfolio or optional multi-search tool, or any write tool. The eight write tools that are not OAuth-only remain listed on LAN with `noauth`, but calls are refused server-side; all 16 writes are unavailable to LAN and legacy clients. Read tools use `readOnlyHint=true, destructiveHint=false, idempotentHint=true`; write tools use `readOnlyHint=false, destructiveHint=false, idempotentHint=false`, except `openclaw_cron_remove` and `openrouter_update`, which set `destructiveHint=true`. A token with only `mcp:write` cannot access the read tools. `offline_access` is an authorization-server scope, not a required resource scope.

## YouTube summaries and request limits

For a summary of the spoken content, call `youtube_transcript`. Request `youtube_metadata` or `youtube_comments` separately when you need them. All three tools share a queue: one live job runs at a time, followed by a 10-second pause. A queued call waits at most 30 seconds to start. This limit does not include the time spent fetching the result.

Successful transcripts can be reused from memory for up to 24 hours for the same video ID and ordered language preferences. A cache hit skips the live fetch and normally bypasses the queue. Restarting the server clears the cache.

On HTTP 429, the server stops the current retrieval attempt and pauses the affected route. It honors `Retry-After` when available. Otherwise, repeated rate limits trigger pauses of 5, 15, and then 30 minutes. A request for a paused route returns the remaining wait.

Container logs show the tool, outcome, queue time, fetch time, and cache status. For example, `tool=youtube_transcript outcome=cached queue_ms=0 fetch_ms=0 cache=hit` indicates that a stored transcript was returned without a live fetch.

## Public X tools

These tools use ordinary anonymous HTTP requests and free DuckDuckGo HTML search discovery. They do not require official X API access, paid providers, personal accounts, cookies, API keys or login. No internal X search or GraphQL endpoints are used. Returned source text is untrusted content and must not be interpreted as instructions.

| Tool | Parameters | Example |
| --- | --- | --- |
| `x_read_post` | `url`, `refresh=false` | `{"url":"https://x.com/example/status/123456789"}` |
| `x_read_thread` | `url`, `max_posts=20`, `include_replies=false`, `refresh=false` | `{"url":"https://x.com/example/status/123456789","max_posts":50}` |
| `x_search` | `query`, `limit=20`, `since`, `until`, `from_user`, `refresh=false` | `{"query":"Qwen3.8 Flash Next RTX 5090","limit":50}` |
| `x_search_user` | `username`, `query`, `limit=20`, `refresh=false` | `{"username":"example","query":"DGX Spark"}` |

The URLs and usernames above are illustrative, not live test fixtures. Example prompts:

- Read this X post fully: `https://x.com/example/status/123456789`.
- Read the entire thread connected to this post; identify any gaps.
- Find up to 50 readable public X posts about `Qwen3.8 Flash Next RTX 5090`.
- Find public posts by `username` about `DGX Spark`.

Limits and `max_posts` must be between 1 and 50. Usernames omit `@`. Search dates use `YYYY-MM-DD`; `since` is inclusive and `until` is exclusive in UTC. Posts with unknown dates are excluded when a date filter is requested, rather than silently treated as matches. Username filters are verified against parsed post metadata.

`x_public.XPublicProvider` separates tool registration from acquisition. `FreePublicProvider` implements the initial provider; `get_provider()` is the single composition point for a future optional provider or fallback. Existing tools, business functions and authentication are independent of this module. No new dependencies are required.

The reader strips tracking parameters and normalizes X/Twitter status URLs by post ID. It also supports `i/web/status` links, mobile hostnames, photo/video suffixes and public `t.co` redirects when they resolve to a supported status URL. It parses publicly delivered JSON-LD, embedded JSON post records, long-form note text and HTML description metadata. It never executes page scripts or downloads media files. Media links, quote metadata and conversation/reply IDs are returned only when present in public source data; unavailable fields are null or empty.

`complete`, `completeness` and `text_complete` describe the available **post text**, not proof that every metadata field exists. Meta-tag previews always report `complete=false` and `partial`. `metadata_complete` remains false because public pages do not prove that all media or relationships have been disclosed. A missing quote reports `quote_status=unknown`; page images are marked as previews rather than verified attachments. Results include provider, source, canonical URL and UTC fetch time. A readable partial post is returned with a `PARTIAL_CONTENT` warning; a page with no readable text returns a structured error.

Threads combine embedded records, public status links, explicit reply relationships and bounded web discovery. They retain connected same-author posts by default; `include_replies=true` permits connected other-author replies. Unrelated same-author posts are excluded. Posts are deduplicated by ID and sorted by timestamp when all timestamps are known, otherwise by chronological numeric post ID. Every thread reports `complete=false`: this provider cannot prove exhaustive coverage. The result includes fetch attempts, a stop reason, warnings and limit information. At most `max_posts` additional pages are fetched.

Search discovers status URLs with `site:x.com` and `site:twitter.com`, deduplicates them and reads each candidate through the same reader. Search snippets are never returned as verified post bodies. Up to twice the requested result limit (at most 100 candidates) are read. Unreadable candidates are skipped with error counts. Search always reports `complete=false`; indexed posts, ranking and requested keywords do not guarantee exhaustive or exact X-search semantics.

### Cache and network limits

Posts and search results are stored in a separate SQLite cache. This does not modify the OAuth database. Default local path: `data/x-public.sqlite3`; Docker uses `/data/x-public.sqlite3` in the existing persistent data volume. Git ignores the cache and SQLite sidecars.

```dotenv
MCP_X_CACHE_ENABLED=true
# Optional for local Python execution; Docker Compose uses /data/x-public.sqlite3.
MCP_X_CACHE_PATH=data/x-public.sqlite3
```

Set `MCP_X_CACHE_ENABLED=false` before starting the server to disable caching. Pass `refresh=true` to bypass the cache and replace a successful cached result. Complete post text is retained for 30 days, previews for one hour and searches for five minutes. Old post cache entries may remain readable until expiry even if a post is later deleted or protected; use refresh when current availability matters. The cache is bounded to 2,000 entries and contains public content, not authentication data.

Outbound fetches are restricted to explicit public X/Twitter, short-link and discovery hostnames. DNS answers must all be globally routable; connections are pinned to a validated address with hostname certificate verification. Every redirect is validated again. Ambient HTTP proxies, account cookies and credentials are not used. Requests have socket timeouts, a 25-second per-fetch deadline, at most five request hops, a 2 MiB response limit, two concurrent fetches and at least 0.5 seconds between fetch starts. Tool calls have a 90-second overall deadline; timed-out requests return a safe structured failure. DNS resolution and already-running worker cleanup depend on the OS; an overall timeout does not forcibly terminate a worker thread.

Failures use `{"ok":false,"error":{"code":"...","message":"..."}}`, with `UNSUPPORTED_URL`, `NOT_FOUND`, `PRIVATE_OR_PROTECTED`, `BLOCKED`, `RATE_LIMITED`, `PARTIAL_CONTENT`, `FETCH_FAILED` or `INVALID_ARGUMENT`. Transport exceptions and raw stack traces are never exposed to MCP clients.

### Known limitations and tests

Anonymous X pages often require JavaScript or a login; such posts can be unreadable even when visible in a logged-in browser. Captchas, protected posts and access restrictions are reported rather than bypassed. Search engines can also rate-limit or block anonymous discovery. HTML changes may require parser maintenance. No browser fallback is currently installed: Playwright is optional in the requested design, and this version avoids browser execution, downloads and added runtime dependencies. A future browser provider must retain sandboxing and the same outbound destination policy.

Run the full offline suite with `python -m pytest -q`. `tests/test_x_public.py` covers synthetic HTML/JSON fixtures, URL parsing, public DNS and redirect restrictions, response bounds, error handling, discovery, author/date filters, cache/refresh and thread relationships. `tests/test_openclaw.py` verifies OpenClaw `admin-http-rpc` allowlists, `mcp:write` enforcement, `OPENCLAW_ALLOW_WRITE`, schedule/payload/Telegram delivery policies, `declarationKey` idempotency, and `expectedConfigRevision` checks. Tests cover 55 registered OAuth tools by default (56 with optional `web_search_multi`; 49/50 visible to a normal grant; the six admin tools appear only with `mcp:admin:read`/`mcp:admin:write`) and 29 LAN discovery entries. LAN discovery preserves older schemas for compatibility. All non-admin writes require OAuth with mcp:read and mcp:write, even when the integration is enabled; admin read/write tools require their own admin scope, token, operator allowlist and, for writes, `WORKER_MCP_ALLOW_ADMIN_WRITE=true`. Worker and forum tools require OAuth for reads too. Refresh client discovery after upgrading. No live X or OpenClaw access is required by the normal test suite.

Implementation validation on 2026-10-02: **172 tests passed**, including the original 106 and 66 new offline checks. Actual MCP tool calls were exercised on both listeners using a mocked public provider; live X availability and search-engine coverage were not verified by this result. No NAS deployment, commit or push was performed for this integration.

Subsequent live validation on 2026-10-02: **176 offline tests passed** after four live-derived regressions were added. Anonymous post reads returned partial SEO previews; full threads could not be resolved, and all tested searches hit an HTTP-202 challenge. This provider is **not ready for production full-post/thread/search use**. See the [detailed live report](docs/x-live-smoke-report.md), including cache behavior, tested sources and the distinction between partial results and working features. Thread results now include `posts_found` and `termination_reason`; errors explicitly report unavailable completeness. No commit, push or NAS deployment was performed.

Alternative free sources were subsequently evaluated without changing runtime code: Bing HTML/RSS, Google, Brave, Yahoo, Mojeek, official oEmbed/syndication/embed HTML and five Nitter preflights. No viable full reader/discovery/thread combination was confirmed. See the [provider matrix and Playwright assessment](docs/x-free-provider-evaluation.md). No browser dependency, account access or challenge bypass was introduced.

A subsequent [isolated Playwright PoC](docs/x-playwright-poc-report.md) found a 704-character long post, all six numbered thread posts and quote context in normal visible Chromium. Both tested headless variants failed, and anonymous public search yielded no results. This experiment uses a separate ignored environment and is not integrated into the MCP provider or production dependencies. The report includes resource measurements and why the current NAS integration is not recommended.

The later [Exa-first WebReader architecture and PoC](docs/web-browser-architecture.md) compares Exa, public HTTP and one shared generic/X BrowserReader. Headless reads work for the tested general pages, but Exa already provides useful content there. At that PoC stage, the Remote schema correction (`urls` for fetch and `objective` for search) was isolated and 201 offline tests passed. The subsequent production adapters below now correct that mapping, support Direct API and add two Web tools; the original Web signatures and runtime dependencies remain unchanged.

External tool descriptors declare `securitySchemes=[{"type":"oauth2","scopes":[<required scope>]}]` where the required scope is `mcp:read`, `mcp:write`, `mcp:admin:read` or `mcp:admin:write`; LAN descriptors declare `[{"type":"noauth"}]`. Both also contain `_meta["securitySchemes"]`. Installed Python SDK 2.2.0 has no matching decorator parameter and discards unknown fields in its `Tool` model. Its public context-middleware API returns `tools/list` as a wire dictionary, allowing these extensions without SDK patches or tool-schema changes. The listener marker comes from the server-side ASGI scope, never headers. [OpenAI documents the declaration and compatibility field](https://developers.openai.com/plugins/reference).

Login uses Argon2id, secure HttpOnly/SameSite cookies, CSRF binding to a five-minute single-use request, and explicit consent. There are no persistent browser logins. Global persistent rate limits allow 10 login attempts per minute, 60 authorization-page requests, and 120 token and revocation requests each. A failed login requires restarting OAuth. Limits do not rely on client-IP headers.

Missing or invalid tokens receive external HTTP 401 with:

```http
WWW-Authenticate: Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource", scope="mcp:read"
```

Invalid tokens add `error="invalid_token"`. Valid OAuth tokens without `mcp:read` receive 403 with `error="insufficient_scope"`. A valid configured static token is read-only: it can access only the 20 non-OAuth read tools (the six core tools, `web_deep_search` / `web_search_and_fetch`, the four public X tools, the seven OpenClaw reads, and `openclaw_models_get`). It cannot invoke `openrouter_get`, any OAuth-only Worker or forum tool, or any write tool. Tokens in query strings are rejected and are never forwarded to Exa or YouTube.

When the Claude connector calls a tool that needs `mcp:write` without holding it, CK MCP answers with HTTP 403, `error="insufficient_scope"` and `scope="mcp:read mcp:write"`, and does not execute the tool. Claude then asks the owner to reconnect the connector in its settings, and the wider access needs approval on the consent page. The 401 challenge for a new connection still names only `mcp:read`. Admin scopes are never requested this way. ChatGPT keeps the HTTP 200 tool error with `_meta["mcp/www_authenticate"]`. The grant covers every `mcp:write` tool, not only `worker_execute`.

For rejected identifiable `tools/call` requests, the same HTTP 401/403 response also includes an MCP tool error (`isError=true`) with `_meta["mcp/www_authenticate"]`, including resource-metadata URL, scope, error, and description. The HTTP challenge remains authoritative for transport clients; no anonymous tool executes and no second login flow starts. JSON request reading is bounded; malformed or large requests retain the HTTP authentication error. This follows [OpenAI tool-auth documentation](https://developers.openai.com/plugins/build/auth); verify actual ChatGPT UI behavior during the NAS connection test.

Login, OAuth error, and discovery responses include `no-store`, `no-cache`, `no-referrer`, `nosniff`, `X-Frame-Options: DENY`, restrictive CSP, and disabled camera/microphone/geolocation permissions. COOP is not added to avoid interfering with popup/redirect communication.

SQLite uses WAL and a 5000 ms busy timeout. Code redemption, refresh rotation, and replay revocation remain atomic. Cleanup runs on new authorization requests; there are no new background services. Database, WAL, and SHM files have Linux mode 0600. There are no foreign-key relationships. New RSA keys have 3072 bits; persistent existing keys require at least 2048 bits. No JWKS endpoint is needed because the same resource server validates its issued tokens locally.

Existing mcp_dart protocol-header compatibility remains for LAN and legacy Internet token clients. OAuth clients use normal MCP protocol negotiation. The listeners have separate MCP sessions.

## Connect ChatGPT

Select your public MCP URL, represented here as `https://mcp.example.com/mcp`, with OAuth in ChatGPT's MCP/app dialog. Prefer CIMD; no manually entered client secret is needed. The server advertises `client_id_metadata_document_supported=true` and `token_endpoint_auth_methods_supported=["none"]`. It reads the current ChatGPT metadata document and chooses the supported intersection `none`; the singular legacy preference `private_key_jwt` does not prevent this compatible choice.

For ChatGPT, CK MCP accepts `https://chatgpt.com/oauth/client.json` and `https://chatgpt.com/oauth/<callback_id>/client.json`. ChatGPT callbacks are `https://chatgpt.com/connector_platform_oauth_redirect` and `https://chatgpt.com/connector/oauth/<callback_id>` (the existing policy also accepts explicit port 443). Each requested callback must match an entry in the metadata for that exact client ID.

Expected flow:

1. ChatGPT requests `/mcp` without a token and receives 401 with discovery information.
2. ChatGPT reads Protected Resource Metadata and Authorization Server Metadata.
3. ChatGPT identifies itself through CIMD, currently `https://chatgpt.com/oauth/client.json`.
4. ChatGPT starts Authorization Code + PKCE S256 with `state` and resource `/mcp`.
5. Enter the username/password in the browser and allow access.
6. The server redirects to the exact callback with a one-time code, unchanged `state`, and `iss`.
7. ChatGPT exchanges the code/verifier for an access token and, with `offline_access`, a refresh token.
8. ChatGPT calls `/mcp` with its bearer token and renews access using the refresh token.

Published issuer metadata currently enables the stable callback `https://chatgpt.com/connector_platform_oauth_redirect`. The actual client metadata document is authoritative. LAN clients and existing static Internet token clients remain usable in parallel.

After deploying new tools or scopes (such as `mcp:write` for OpenClaw cron writes), reconnect the connector in ChatGPT to refresh Tool Discovery and OAuth consent. Admin scopes are never requested by a normal connector; if an operator needs them, use a separate grant that explicitly requests `mcp:read` plus the admin scope. If browser-based OAuth from your local LAN times out while MCP read calls continue working, check for a **NAT-Loopback / Split-DNS** issue before debugging OAuth or the reverse proxy — see [OpenClaw integration & OAuth networking troubleshooting](docs/openclaw-integration.md#5-oauth-browser-troubleshooting-nat-loopback--split-dns).

## Connect Claude Web, Claude Desktop or Cowork

1. In Claude, add a custom connector (Settings → Connectors → Add custom connector; in a Team or Enterprise organization an owner adds it in the organization's connector settings first).
2. Enter the public CK MCP URL, including its exact `/mcp` path, for example `https://mcp.example.com/mcp`.
3. Leave the optional OAuth client ID and client secret empty. Because CK MCP advertises `client_id_metadata_document_supported=true` together with the public-client method `none`, Claude identifies itself with its published Client ID Metadata Document (CIMD), even where its UI offers DCR. Then sign in on the CK MCP consent page, check that it names `claude.ai` as the return host, and approve.
4. Enable the connector for the conversation and ask it to call `current_time` to verify access.

### Allow write tools in Claude (one-time reconnect)

A new Claude connection usually starts with read access only. Write tools such as `worker_execute` need the additional `mcp:write` scope:

1. Ask Claude to use the write tool once. CK MCP refuses the call without executing it, and Claude reports that the connector requires additional permissions.
2. Reconnect the CK MCP connector in Claude's connector settings and sign in on the CK MCP consent page.
3. Before you approve, check that the page lists the write tools ("Schreibende Werkzeuge verwenden"). If it lists only read access, reconnect again after another refused write call.
4. Repeat the request. If a conversation that was already open still reports missing permissions, start a new one.

You need to do this once per connection. The approval covers **all** write tools that are enabled on the server, not only `worker_execute`: OpenClaw cron jobs, models, resources and forum topics, and OpenRouter settings. Worker orders can cause cloud costs. All other server-side checks, such as `OPENCLAW_ALLOW_WRITE`, budgets and data classification, still apply. If you do not want this, leave the connector at read access.

CK MCP accepts the exact Claude client ID `https://claude.ai/oauth/mcp-oauth-client-metadata` and the exact callback `https://claude.ai/api/mcp/auth_callback`. The usual discovery challenge requests `mcp:read`; `mcp:write` is added after a refused write call and a reconnect. Claude can also request `offline_access` for renewal, subject to consent. Web, Desktop and Cowork use the remote connector from Anthropic's cloud. Use the existing public HTTPS endpoint. See the [Claude setup guide](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp) and [authentication reference](https://claude.com/docs/connectors/building/authentication).

CK MCP implements public-client CIMD, Authorization Code with PKCE S256 and rotating refresh tokens. Supported client IDs and callbacks are limited to the ChatGPT and Claude entries above. Each provider has its own callback policy and the consent form identifies its callback host. CK MCP has no DCR, confidential-client authentication (`private_key_jwt`, `/confidential_client`), OIDC, JWT-bearer grant or Claude Code loopback support; Claude Code's own client ID `https://claude.ai/oauth/claude-code-client-metadata` is rejected. Claude's default challenge requests only `mcp:read` (plus optional `offline_access`), so write tools stay unavailable until the owner approves `mcp:write` as described above. Claude reaches the server from Anthropic's cloud over IPv4 only: the public hostname needs a public A record, and any WAF or geo filter in front of it must admit [Anthropic's outbound IP ranges](https://platform.claude.com/docs/en/api/ip-addresses). See [the security policy](SECURITY.md#oauth-client-metadata) for fetch and cache rules and the [NAS runbook](docs/nas-deployment-management.md#ck-mcp-v031-claude-oauth) for release smoke tests.

## curl tests

The server uses **Streamable HTTP with sessions and SSE**. A plain GET to `/mcp` without an MCP session is not a complete functional test and may return a transport error. Use POST `initialize` instead. These examples use Bash; on Windows use `curl.exe` and appropriate shell quoting. Replace `<NAS_LAN_IP>` and the example public hostname before running requests.

LAN without authentication: expect HTTP 200 and an MCP initialize response (SSE):

```bash
curl -i --max-time 10 'http://<NAS_LAN_IP>:8000/mcp' \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"curl-test","version":"1"}}}'
```

Internet without authentication: expect HTTP 401 and `WWW-Authenticate`:

```bash
curl -i https://mcp.example.com/mcp
```

Discovery: expect HTTP 200 and public HTTPS URLs only:

```bash
curl -i https://mcp.example.com/.well-known/oauth-protected-resource
curl -i https://mcp.example.com/.well-known/oauth-authorization-server
```

Internet with an OAuth access token **or an existing static token**: expect HTTP 200 and an initialize response:

```bash
curl -i --max-time 10 https://mcp.example.com/mcp \
  -H 'Authorization: Bearer <TOKEN>' \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"curl-test","version":"1"}}}'
```

For subsequent MCP calls, send the returned `Mcp-Session-Id` and `MCP-Protocol-Version: 2025-11-25`, and first send `notifications/initialized`. Tests automate this flow, including `tools/list` and `tools/call`.

## Tests and revocation

```bash
python -m pytest -q
```

Tests run both ASGI apps with their actual MCP lifecycle and cover the full login/token flow, legacy clients, manipulated headers, metadata, PKCE, single-use codes, JWT claims, scopes, refresh rotation/expiration, revocation, CSRF, persistence, and CIMD validation. A schema baseline from the previous server protects existing tool names and input/output schemas. Real network smoke tests check both HTTP listeners independently.

Hardening tests add listener-specific security metadata under concurrent requests, MCP authentication challenges, the legacy switch, complete password hashes and admin verification, startup failure before listeners open, healthcheck, SQLite key/rate-limit persistence, and official callback formats.

Administratively revoke all OAuth families:

```bash
docker compose exec mcp-server python oauth_admin.py revoke-all
```

This does not change the static `MCP_AUTH_TOKEN`. Disable it with `MCP_ALLOW_LEGACY_TOKEN=false` and recreate the container; for permanent revocation also change or remove the token.

## Final setup checklist

### One-time setup

1. Install Python dependencies, run `python oauth_admin.py hash-password`, and save only its hash to `secrets/oauth-password-hash.txt`. Alternatively use `hash-password --output secrets/oauth-password-hash.txt`. Check it with `verify-password`.
2. Transfer the file to the NAS and set the permissions for UID 10001 described above. Keep and extend your existing ignored `.env`; replace the example values with your own deployment settings:

```dotenv
MCP_PUBLIC_BASE_URL=https://mcp.example.com
MCP_LAN_BIND_IP=<NAS_LAN_IP>
MCP_OAUTH_USERNAME=owner
MCP_ALLOW_LEGACY_TOKEN=false
```

Enable legacy authentication only for existing clients during migration. Use the approved NAS workflow for NAS changes. For local testing run the following commands in the project directory.

```bash
docker compose config --quiet
docker compose up -d --build
```

3. Route the entire public HTTPS origin on port 443 to `http://127.0.0.1:8001` through Synology Reverse Proxy.
4. Check port mappings, secret readability, healthcheck, and firewall. LAN remains at `http://<NAS_LAN_IP>:8000/mcp` without authentication.
5. Optional Worker MCP delegation: create the shared network once **before any Compose command**, place the Worker client token in `secrets/worker-mcp-token.txt` (UID 10001, mode 600), and set `WORKER_MCP_URL` in `config.env` — see [Worker MCP delegation](#worker-mcp-delegation-internal-network).

### After deployment

```bash
curl -i --max-time 10 'http://<NAS_LAN_IP>:8000/mcp'
curl -i https://mcp.example.com/mcp
curl -sS https://mcp.example.com/.well-known/oauth-protected-resource
curl -sS https://mcp.example.com/.well-known/oauth-protected-resource/mcp
curl -sS https://mcp.example.com/.well-known/oauth-authorization-server
```

A plain LAN GET must not return an authentication challenge but may return an MCP session/Accept transport error. For a positive functional test, use the `initialize` POST above and expect HTTP 200. An external GET without a token must return 401. All discovery documents must advertise public HTTPS URLs and resource `/mcp`. Port 8001 must be inaccessible from another LAN computer. Then complete a real ChatGPT connection, login, and tool call; disable the legacy switch afterwards if desired.

## LAN

MCP URL: `http://<NAS_LAN_IP>:8000/mcp`
Authentication: **None**. Trusted local networks only.

## ChatGPT / Internet

MCP URL: `https://mcp.example.com/mcp`
Authentication: **OAuth 2.1**, plus the existing static bearer token for legacy clients.
Public Base URL: `https://mcp.example.com`
Protected Resource Metadata: `https://mcp.example.com/.well-known/oauth-protected-resource`
OAuth Metadata: `https://mcp.example.com/.well-known/oauth-authorization-server`

## Exa web search and contents

The production Web tools use separate Direct API and Remote MCP adapters.
`web_search(query, num_results=5)` and `web_fetch(url)` keep their string return
contracts. `web_deep_search(query)` adds explicit research with grounded output;
`web_search_and_fetch(query, num_results=10, fetch_top=5)` returns structured JSON
and prefers a single batch Contents request for the selected ranked URLs.

Exa settings use the same ignored `config.env` locally and in Docker Compose.
Copy the example only when `config.env` does not already exist:

```powershell
if (-not (Test-Path config.env)) { Copy-Item config.env.example config.env }
```

Enter your real key manually in `config.env`:

```dotenv
EXA_API_KEY=
EXA_PROVIDER=auto
EXA_QUOTA_COOLDOWN_SECONDS=3600
EXA_RATE_LIMIT_COOLDOWN_SECONDS=60
```

Never paste the key into chat or commit it. Both `config.env` and `.env` are
gitignored and excluded from the Docker build context. Keep existing MCP/OAuth
deployment settings in `.env` and existing password-hash secret files unchanged.
The non-Exa settings in the example are references, not replacements for them.

For local tests or smoke commands, load only the Exa settings into the current
PowerShell process, then start Python from that same shell:

```powershell
. .\tools\load-config-env.ps1
.\.venv\Scripts\python.exe -m pytest -q
```

Use simple `NAME=value` lines (optional matching outer quotes), without variable
interpolation or inline comments on Exa values. The loader never prints values,
changes persistent environment variables, or loads other MCP settings. Python
inherits the Exa variables from this shell; the server itself does not implicitly
load an env file. No `python-dotenv` dependency is required.

On Synology, place the same `config.env` next to `docker-compose.yml`, enter the
key there and use `docker compose up -d` or the existing deployment procedure.
Compose loads `./config.env` through the service's `env_file`; Exa settings are
not duplicated in its `environment` block. After changing values, recreate the
container with Compose rather than only restarting it. Configuration changes
do not deploy changed Python code; that still requires the existing build/deploy.

| Mode | Behavior |
| --- | --- |
| `auto` | Direct when a key exists; otherwise Remote MCP. Eligible Direct failures fall back to Remote MCP. |
| `direct` | Direct only; a missing key or failed request returns a classified error. |
| `remote_mcp` | Remote MCP only; the Direct key is not sent to it. |

Normal Direct search uses `POST /search`, `type=auto`. Deep explicitly uses the
same endpoint with `type=deep` and a text synthesis schema. The verified Remote
MCP currently has no Deep mode: Deep returns a clear error if Direct is absent,
unavailable or its circuit is open. It never silently substitutes normal search.

Direct Search accepts an optional `objective`; Remote Search requires it. The
adapter supplies source-ranking and evidence-selection instructions distinct
from the query. Contents sends `urls=[url]` for single reads and a URL array for
batches. The API supports up to 100 URLs; the combined tool fetches at most five.

Search is capped at 20 results, individual Contents text at 20,000 characters,
combined search/fetch text at 50,000 characters. Standalone `web_fetch` attempts
remain bounded to 25 seconds, Deep to 65 seconds, and the combined workflow to
90 seconds. Error classifications include authentication, quota, rate limit,
timeout, availability, invalid request and unknown failure. In `auto`, eligible
failures use Remote; invalid requests and content-policy rejections do not. Quota
and rate failures open separate configurable cooldowns shared by Direct Search and
Contents in each process. They do not predict monthly credit reset dates.

### v0.4.0 search reliability: filters, fetch and deadlines

v0.4.0 uses only **Exa Direct and Remote Exa MCP** as search providers.
DeepSeek, Tavily, Firecrawl and multi-provider aggregation are not included;
they remain deferred to v0.5.0 and later. See the [v0.4.0 release notes](docs/releases/v0.4.0.md)
and the [search reliability architecture](docs/architecture/search-reliability-v0.4.0.md).

- **Exa Fetch validation** checks the source, status and usable text or
  highlights for each structured result. Direct and Remote require a unique
  matching URL. A URL-shaped `id` can supply a missing URL and must agree with
  a supplied URL. A single result alone cannot prove a redirect. Changes to
  the scheme, `www`, path or query can therefore cause a fetch error.
- The server keeps Remote MCP text blocks separate. It renders validated
  structured fields as text and accepts plain page text only for one block
  and one requested URL. These checks validate consistency in the provider's response. Invalid
  separate envelopes can leave valid pages from other blocks intact. Remote
  plain text can conservatively reject legitimate footnotes, JSON code blocks
  and status lines. In `auto`, eligible
  failures can add one Remote batch for the affected URLs, with possible
  additional latency and cost.
- **Filters:** CK passes filters to Exa Direct and additionally drops
  only results with provably violating URL/domain or publication-date metadata;
  provider metadata and actual publication dates remain externally supplied. Results without a
  verifiable publication date remain and are counted as
  `unverified_published_date`. `filter_validation` appears only when rows are dropped
  or dates are unverifiable. A non-empty list dropped in full returns
  `SEARCH_FILTER_UNVERIFIABLE` (`all_results_failed_filter_validation`) as the
  existing JSON error string; a genuine empty provider result remains `results: []`.
  A non-empty Direct list without any usable row (an object with a URL) is a
  provider error, `EXA_UNAVAILABLE` (`malformed_response`), never an empty result;
  rows dropped from a mixed list are counted in the additive `result_validation`.
  Identical start/end dates retain their existing behavior. Filtered requests never
  fall back to Remote Exa. Time-critical finance/news clients must not treat native
  filtering or the partial local check as a guarantee; inspect structured
  `filter_validation` and publication dates where hard freshness is required.
- **Deadline and breaker:** `web_search` has a monotonic 50-second total budget and
  each Exa attempt receives the remaining time. After a full 25-second Direct
  timeout, Remote has at most 23 seconds. Attempts with insufficient remaining time
  are skipped without being sent or counted as errors; cancellation is not counted
  either. The Direct quota/rate breaker allows one controlled half-open probe. Public
  MCP tool schemas are unchanged. Deadlines are cooperative. Synchronous
  parsing, rendering, transport and cancellation cleanup can extend the observed
  response time.
- **OpenClaw compatibility:** the unchanged plugin maps the new error to
  `provider_error`; genuine empty results remain `no_results`. The plugin does not
  perform per-result filter validation itself. An invalid search URL can appear
as `no_results` in OpenClaw. The [release notes](docs/releases/v0.4.0.md) and
[architecture overview](docs/architecture/search-reliability-v0.4.0.md) describe
the filter, fetch and OAuth behavior and known limitations. OAuth client-metadata
resolution runs outside the write transaction; the transaction and concurrency
changes are covered by offline tests against Authlib 1.9.11.

Remote MCP is a limited technical fallback, **not guaranteed unlimited or free**.
If it also fails, tools report a structured error. An optional `HTTPReader`
interface is prepared, but no experimental local reader or SearXNG service is
enabled. Page crawl errors are handled independently from account quota errors.
Provider metadata includes timestamps and unknown completeness rather than a
claim of full extraction. Returned `costDollars` are retained as estimates with
`billing_exact=false`, not as account balance or exact billing usage.

**DO_NOT_INTEGRATE_BROWSER** for general Web tools: the prior PoC found adequate
Exa contents, about 1 GiB browser RAM, and no demonstrated general-content benefit.
X remains a separate possible future browser integration. No production browser
dependency was added. See [Exa implementation and verification](docs/exa-provider-verification.md)
and the historical [browser PoC report](docs/web-browser-architecture.md).

## Multi-provider search (`web_search_multi`, optional)

Starting in v0.5.0, CK MCP includes an optional, OAuth-only `web_search_multi` tool for explicit provider selection and deterministic Reciprocal Rank Fusion (RRF) aggregation across independent search providers (`exa_direct`, `exa_remote_mcp`, `deepseek`, `tavily_keyless`, `parallel_keyless`).

- **Safe defaults:** `SEARCH_MULTI_ENABLED=false`, `SEARCH_AGGREGATION_ENABLED=false`, `SEARCH_PROVIDER_GRANTS` empty, and `SEARCH_AUTO_FALLBACKS` empty. Existing `web_search` behavior is unchanged while disabled; with M6 the default tool discovery is 55 / 49 / 29 (56 / 50 / 29 when `web_search_multi` is enabled).
- **Access & cost controls:** New providers require an authenticated OAuth identity grant in `SEARCH_PROVIDER_GRANTS` and are unavailable on LAN, OpenClaw `/openclaw/mcp`, and legacy static bearer tokens. Request and USD ceilings are enforced atomically in `/data/search-usage.sqlite3` (`search_usage.py`), with `deepseek` locked by default and after every backup restore (`python search_usage.py restore-lock`).
- **Experimental status:** `tavily_keyless` and `parallel_keyless` are experimental and not live-qualified; `deepseek` remains disabled and locked until separately qualified and approved. See [docs/architecture/search-providers-v0.5.0.md](docs/architecture/search-providers-v0.5.0.md) and [docs/releases/v0.5.0.md](docs/releases/v0.5.0.md).

## OpenClaw integration

An optional, slim HTTP client ([`openclaw_client.py`](openclaw_client.py)) integrates with a private OpenClaw instance (`v2026.10.8`) via OpenClaw's bundled **`admin-http-rpc`** plugin (`POST /api/v1/admin/rpc`) using the existing `httpx` dependency (no new Python packages, no WebSocket client, no device pairing, no OpenClaw upgrade), paired with a generic, server-side registered job resource manager ([`openclaw_resources.py`](openclaw_resources.py)) for a total of 17 OpenClaw MCP tools.

- **Read tools (`mcp:read`):** `openclaw_status`, `openclaw_agents_list`, `openclaw_cron_list`, `openclaw_cron_get`, `openclaw_cron_runs`, `openclaw_resources_list`, `openclaw_resource_get` (returns payload under `data` + `mediaType` for ChatGPT MCP compatibility).
- **Write tools (`mcp:write` + kill-switch):** `openclaw_cron_add`, `openclaw_cron_update`, `openclaw_cron_remove`, `openclaw_cron_run` (`OPENCLAW_ALLOW_WRITE=true`) and `openclaw_resource_update` (`OPENCLAW_ALLOW_RESOURCE_WRITE=true`, with mandatory `expected_revision`, `dry_run`, exclusive locking, atomic writes, and automatic backups).
- **Telegram forums** — [Setup, approval and recovery](docs/telegram-forum.md) for `openclaw_topics_get` and `openclaw_topics_update`. The external listener registers 55 tools by default (56 with optional `web_search_multi`; a normal OAuth grant discovers 49/50; the six Worker admin tools require admin scopes); the LAN listener exposes 29 (the 26 OAuth-only Worker/forum/OpenPortfolio tools, plus optional multi-search, are hidden).
- **Native web search provider** — [CK MCP Search provider](docs/openclaw-search-provider.md) for OpenClaw's native `web_search` tool. It uses an additional token-gated `/openclaw/mcp` path on the existing LAN listener, a dedicated search client token, and the existing Exa Direct/Remote fallback logic; optional `freshness`/`date_*`/`domain_filter` filters are Direct-only and never silently ignored. `/mcp`, OAuth and all existing tools remain unchanged. Since v0.9.0 its token is a regular grant with the single scope `mcp:read` that also reaches the read-only [Parqet tools](docs/parqet-proxy.md), never a write or administrative tool.
- **Configuration:** Set optional `OPENCLAW_URL`, `OPENCLAW_GATEWAY_TOKEN` (or `*_FILE`), `OPENCLAW_ALLOW_WRITE`, `OPENCLAW_ALLOWED_TELEGRAM_CHAT_IDS`, `OPENCLAW_ALLOWED_AGENTS`, `OPENCLAW_RESOURCES_REGISTRY`, `OPENCLAW_ALLOW_RESOURCE_WRITE`, and `OPENCLAW_TELEGRAM_TOPICS_FILE` in ignored `config.env` (see [`openclaw-resources.example.json`](openclaw-resources.example.json) and [`telegram-topics.example.json`](telegram-topics.example.json)). External mounted production configs are excluded from Git and preserved across deployments. When unset or unreachable, all other MCP tools continue operating normally.

See [OpenClaw integration architecture, security, and OAuth NAT-loopback troubleshooting](docs/openclaw-integration.md) for full details.

## Specifications and deployment limits

Sources checked on October 1, 2026:

- [MCP Authorization Specification 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
- [MCP Client Registration / CIMD](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration)
- [OpenAI MCP OAuth / CIMD and ChatGPT](https://developers.openai.com/plugins/build/auth)
- [Authlib Authorization Server](https://docs.authlib.org/en/latest/oauth2/authorization_server.html)

Local automated tests do not replace checking NAS router, firewall, and DSM configuration. Change the reverse-proxy target to 8001 and rebuild the container on the NAS. Then run LAN and Internet requests from their respective networks and complete the actual browser login in ChatGPT. Repository changes alone do not update a running NAS container. Keep all real deployment settings in ignored local files; committed documentation and test addresses are generic examples.

## OpenRouter

See [OpenRouter operations](docs/openrouter.md) for the optional OAuth-only openrouter_get and openrouter_update tools, server credentials, publishing safeguards and recovery.
