"""Resource policies shared by the read and change entry points."""
import base64
from collections import Counter
import contextlib
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import stat
import subprocess
import tarfile
from tempfile import NamedTemporaryFile, TemporaryDirectory
import time
from urllib.parse import urlsplit

import operations as ops

LIMITS = {
    "ck-mcp": {"WORKER_MCP_MAX_OUTPUT_TOKENS": 16384, "WORKER_MCP_MAX_TIMEOUT_MS": 210000,
               "WORKER_MCP_DEADLINE_SECONDS": 240, "WORKER_MCP_CONNECT_TIMEOUT_SECONDS": 30},
    "worker-mcp": {"WORKER_DEFAULT_OUTPUT_TOKENS": 16384, "WORKER_MAX_OUTPUT_TOKENS": 16384,
                   "WORKER_DEFAULT_TIMEOUT_MS": 210000, "WORKER_MAX_TIMEOUT_MS": 210000,
                   "WORKER_LOCAL_CALL_TIMEOUT_MS": 210000},
}
# The CK worker_status precheck token (Worker scope worker:read only). The file
# lives next to the execute token on the NAS and is mounted read-only at a fixed
# target. Its content is never read here; only metadata is checked and reported.
PRECHECK_ENV = "WORKER_MCP_PRECHECK_TOKEN_FILE"
PRECHECK_TARGET = "/run/secrets/worker_precheck_token"
EXECUTE_TARGET = "/run/secrets/worker_mcp_token"
PRECHECK_NAME = "worker_precheck_token"
DEEPSEEK_KEY_ENV = "DEEPSEEK_SEARCH_API_KEY_FILE"
DEEPSEEK_KEY_TARGET = ops.DEEPSEEK_KEY_TARGET
DEEPSEEK_KEY_NAME = "deepseek_search_api_key"
OPENPORTFOLIO_READ_ENV = "OPENPORTFOLIO_READ_TOKEN_FILE"
OPENPORTFOLIO_WRITE_ENV = "OPENPORTFOLIO_WRITE_TOKEN_FILE"
OPENPORTFOLIO_READ_TARGET = ops.OPENPORTFOLIO_READ_TARGET
OPENPORTFOLIO_WRITE_TARGET = ops.OPENPORTFOLIO_WRITE_TARGET
OPENPORTFOLIO_READ_NAME = "openportfolio_read_token"
OPENPORTFOLIO_WRITE_NAME = "openportfolio_write_token"
OPENPORTFOLIO_ENV_KEYS = (
    "OPENPORTFOLIO_URL", "OPENPORTFOLIO_OPERATORS", "OPENPORTFOLIO_TIMEOUT_SECONDS",
    OPENPORTFOLIO_READ_ENV, OPENPORTFOLIO_WRITE_ENV,
)
GEMINI_CIMD_ENV_KEYS = ("MCP_OAUTH_GEMINI_CLIENT_ID", "MCP_OAUTH_GEMINI_REDIRECT_URI")
GEMINI_ALLOW_WRITE_ENV = "MCP_OAUTH_GEMINI_ALLOW_WRITE"
GEMINI_CIMD_CLIENT_ID_RE = re.compile(
    r"https://accountlinking\.google\.com/clientidmetadata/user_bound_provider/(user_bound_custom-mcp-[A-Za-z0-9_-]{8,128})"
)
GEMINI_CIMD_REDIRECT_URI_RE = re.compile(
    r"https://oauth-redirect\.googleusercontent\.com/r/(user_bound_custom-mcp-[A-Za-z0-9_-]{8,128})"
)
OPENPORTFOLIO_UID = 10001
OPENPORTFOLIO_GID = 10001
DNS_HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*")
SEARCH_LEDGER_PROVIDERS = ("deepseek", "tavily_keyless", "parallel_keyless")
SEARCH_KEYLESS_PROVIDERS = ("tavily_keyless", "parallel_keyless")
TOKEN_FILE_SIZE = (16, 1024)
CLAW_MODEL_POLICY = {"approved": {
    model: {"runtime": "claude-cli", "tested": True, "costApproved": True}
    for model in ops.CLAW_MODELS
}}
SCOPED_PROFILES = {"openclaw": "claude_home", "ck-mcp": "claude_model_policy"}
# Worker route configuration for the approved MVP providers. Every accepted
# value is bound by the plan hash; no secret value is accepted here.
WORKER_ROUTE_NAMES = ("qwen", "glm", "openrouter")
WORKER_ROUTE_KINDS = {"qwen": "local", "glm": "local", "openrouter": "openrouter"}
WORKER_ROUTE_COMMON = {"KIND", "ENABLED", "POOL", "PRIORITY", "COST_RANK", "QUALITY"}
WORKER_LOCAL_KEYS = WORKER_ROUTE_COMMON | {
    "BASE_URL", "MODEL", "CONTEXT_TOKENS", "MAX_OUTPUT_TOKENS", "CALL_TIMEOUT_MS",
    "DIAL_TIMEOUT_MS", "STOP_SEMANTICS", "REASONING_EFFORT", "ALLOWED_REASONING_EFFORTS",
}
WORKER_OPENROUTER_KEYS = WORKER_ROUTE_COMMON | {
    "OR_BASE_URL", "OR_API_KEY_FILE", "OR_MODEL", "OR_SUBPROVIDER",
    "OR_PRICE_INPUT_NANO_PER_MTOK", "OR_PRICE_OUTPUT_NANO_PER_MTOK", "OR_PRICE_REQUEST_NANO",
    "OR_INPUT_OVERHEAD_TOKENS", "OR_CONTEXT_TOKENS", "OR_MAX_OUTPUT_TOKENS",
    "OR_CALL_TIMEOUT_MS", "OR_VERIFY_SUBPROVIDER", "OR_ALLOW_INSECURE",
}
MODEL_ID = re.compile(r"[\x21-\x7e](?:[\x20-\x7e]{0,126}[\x21-\x7e])?")
USD_LIMIT = re.compile(r"(?:0|[1-9][0-9]{0,6})(?:\.[0-9]{1,12})?")
SECRET_PATH = re.compile(r"/run/secrets(?:\.shared)?/[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
CONFIG_FILE_PATH = re.compile(r"/data/[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
READS = ("status", "diagnose", "backups", "profiles", "discover", "export-image", "home-inventory", "search-ledger")
CLAUDE_ACTIONS = ("claude-login", "claude-models", "claude-models-rollback")
SEARCH_LEDGER_ACTIONS = ("search-ledger-lock", "search-ledger-unlock")
# Technical API clients of OpenPortfolio that NAS administration may create for CK MCP.
# The read and write clients stay independent; the write client only holds the
# proposal, import-preview and sync-trigger scopes, never a direct booking scope.
API_CLIENT_ACTIONS = ("api-client-create", "api-client-rotate", "api-client-revoke")
API_CLIENTS = {
    "ck-mcp-read": {"kind": "read", "scopes": ["portfolio:read"]},
    "ck-mcp-write": {"kind": "write", "scopes": ["operations:prepare", "imports:preview", "parqet:sync"]},
}
# One route each client kind can call successfully while its key is valid. The
# allowlisted OpenPortfolio routes answer 403 for a missing scope and 401 for a
# revoked key, so the effect measurement must use a route of the client's own kind.
API_CLIENT_PROBES = {"read": "/api/v1/summary", "write": "/api/v1/operations"}
API_CLIENTS_ENV = "OPENPORTFOLIO_API_CLIENTS_FILE"
API_CLIENTS_FILE = "clients.json"
API_CLIENT_RELOAD_SECONDS = 5
# Limits of the OpenPortfolio parser. Beyond them it disables every client.
API_CLIENT_ENTRIES = 32
API_CLIENT_KEYS = 2
API_CLIENT_BYTES = 64 * 1024
API_CLIENT_FIELDS = {"id", "keyId", "tokenSha256", "scopes", "notBefore", "expiresAt"}
CHANGES = ("build", "deploy", "promote", "configure", "start", "stop", "restart",
           "backup", "restore", "rollback", "recover", "requalify", "enroll",
           "save-profile", "repair-permissions", "reconnect", "release", "accept", *CLAUDE_ACTIONS, *SEARCH_LEDGER_ACTIONS,
           *API_CLIENT_ACTIONS)


# One reviewed entry per managed service with persistent data. "rollback" says when a
# failed image change may return to the predecessor without the operator:
#   schema  only while every existing SQLite schema is provably unchanged
#   hold    never after the new image has started, its data changes cannot be verified
POLICY = {
    "ck-mcp": {"group": ("ck-mcp", "worker-mcp"), "rollback": "schema"},
    "worker-mcp": {"group": ("ck-mcp", "worker-mcp"), "rollback": "schema"},
    "openclaw": {"group": ("openclaw",), "rollback": "hold"},
    "openportfolio": {"group": ("openportfolio",), "rollback": "schema"},
}


def group(service):
    return list(POLICY[service]["group"]) if service in POLICY else [service]


def rollback_strategy(service, same_image):
    """A configuration change keeps the program, so its data stays readable for the predecessor."""
    return "automatic" if same_image else POLICY[service]["rollback"]


def validate_release(payload):
    """A bounded list of service changes. No commands, paths or Docker arguments."""
    ops.require(isinstance(payload, dict) and set(payload) == {"units"} and isinstance(payload["units"], list) and
                0 < len(payload["units"]) <= len(POLICY), "invalid release")
    seen = set()
    for unit in payload["units"]:
        ops.require(isinstance(unit, dict) and set(unit) == {"service", "source", "profile", "rollback"} and
                    isinstance(unit["service"], str) and unit["service"] in POLICY and
                    unit["service"] in ops.SERVICES and unit["service"] not in seen, "invalid release unit")
        service, source, profile = unit["service"], unit["source"], unit["profile"]
        seen.add(service)
        ops.require(source == "current" or (isinstance(source, dict) and len(source) == 1 and
                    set(source) <= {"build", "image"}), "invalid release source")
        if isinstance(source, dict) and (service == "openclaw" or "image" in source):
            value = next(iter(source.values()))
            ops.require(isinstance(value, str) and ops.DIGEST.fullmatch(value), "invalid release image")
        if profile is not None:
            ops.require(not scoped_profile(service, profile), "this profile needs its own reviewed action")
            validate_overlay(service, profile)
        ops.require(source != "current" or profile is not None, "release unit changes nothing")
        ops.require(unit["rollback"] in ("automatic", "schema", "hold"), "invalid rollback strategy")


def _schema(path):
    conn = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5)
    try:
        conn.execute("PRAGMA query_only = ON")
        objects = conn.execute("SELECT type, name, tbl_name, sql FROM sqlite_master "
                               "WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name").fetchall()
        versions = [conn.execute("PRAGMA user_version").fetchone()[0]]
        for table in ("schema_migrations", "schema_version"):
            if any(row[:2] == ("table", table) for row in objects):
                versions.append(conn.execute("SELECT version FROM %s ORDER BY version" % table).fetchall())
        return ops.digest(ops.encode([objects, versions]))
    finally:
        conn.close()


def schemas(item):
    """Schema fingerprint per SQLite database in the root of /data, or None if unverifiable.

    A stopped database is read from a private copy, so no root-owned WAL file is left behind.
    """
    mount = next((m for m in item["Mounts"] if m["Destination"] == "/data"), None)
    if mount is None:
        return {}
    try:
        result = {}
        for path in sorted(Path(mount["Source"]).iterdir()):
            if path.is_symlink() or not path.is_file():
                continue
            with path.open("rb") as stream:
                if stream.read(16) != b"SQLite format 3\0":
                    continue
            if item["State"]["Running"]:
                result[path.name] = _schema(path)
                continue
            with TemporaryDirectory(dir=str(ops.DATA), prefix=".schema-") as private:
                for suffix in ("", "-wal"):
                    source = path.with_name(path.name + suffix)
                    if source.is_file() and not source.is_symlink():
                        shutil.copyfile(str(source), str(Path(private) / source.name))
                result[path.name] = _schema(Path(private) / path.name)
        return result
    except (OSError, ValueError, sqlite3.Error):
        return None


def data_compatible(service, before, after, candidate):
    """True only if the predecessor can provably read what the candidate left behind."""
    if before is None or after is None:
        return False
    if all(after.get(name) == value for name, value in before.items()):
        return True
    # ops.rollback converts the ledger for this contract before the predecessor starts.
    return service == "worker-mcp" and (candidate["Config"].get("Labels") or {}).get(
        "worker-mcp.ledger-downgrade") == "3-to-2"


def accept(service, item):
    """Service-specific acceptance after the container healthcheck."""
    if service == "ck-mcp":
        ops.require(ck_probe() == [401, 200, 200], "OAuth acceptance failed")
    if service == "openportfolio":
        ops.require([portfolio_request(item, "/healthz"), portfolio_request(item, "/api/v1/summary")] == [200, 401],
                    "portfolio acceptance failed")
        if registry_mount(item) is not None:
            state = registry_state(item)
            ops.require(state["match"] is not False and registry_view(item) == state["identity"],
                        "container sees another API registry")


def portfolio_request(item, path, token=None):
    """One request over the internal bridge. Return only the status code."""
    env = environment(item)
    host, _, port = env.get("OPENPORTFOLIO_LISTEN_ADDR", "").rpartition(":")
    addresses = [ops.static_ipv4(info) for info in item["NetworkSettings"]["Networks"].values()]
    ops.require(port.isdigit() and host in [value for value in addresses if value], "portfolio address unavailable")
    connection = http.client.HTTPConnection(host, int(port), timeout=4)
    try:
        connection.request("GET", path, headers={"Authorization": "Bearer " + token} if token else {})
        return connection.getresponse().status
    except (OSError, http.client.HTTPException):
        return None
    finally:
        connection.close()


# ---------------------------------------------------------------- OpenPortfolio API client registry
#
# The private record lists every location that must carry the current registry and the digest of
# the content written here. During a cutover the old file and the new directory are both current,
# so a revocation always reaches whichever container is running. The record has its own lock and
# is never part of state.json, therefore a revocation works while a deployment is running.

def registry_mount(item):
    return next((m for m in item["Mounts"] if m["Destination"] == ops.OPENPORTFOLIO_API_CLIENTS_TARGET), None)


def registry_directory(source):
    """The fixed directory beside a registry file, or the directory itself."""
    path = Path(source)
    return str(path if path.suffix != ".json" else path.with_suffix(""))


@contextlib.contextmanager
def registry_lock():
    import fcntl

    fd = os.open(str(ops.DATA / "api-clients.lock"), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        for attempt in range(100):
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                ops.require(attempt < 99, "API client registry is busy")
                time.sleep(0.05)
        yield
    finally:
        os.close(fd)


def _check_registry(data):
    """Never publish or accept a registry that OpenPortfolio would reject as a whole."""
    ops.require(isinstance(data, dict) and set(data) == {"version", "clients"} and data["version"] == 1 and
                isinstance(data["clients"], list) and all(
                    isinstance(row, dict) and API_CLIENT_FIELDS <= set(row) <= API_CLIENT_FIELDS | {"revoked"}
                    for row in data["clients"]), "invalid API registry")
    rows = data["clients"]
    ops.require(len(rows) <= API_CLIENT_ENTRIES and len(ops.encode(data)) < API_CLIENT_BYTES,
                "API registry is full; remove an unused entry and review it with: nas plan accept openportfolio")
    ops.require(all(len({row[key] for row in rows}) == len(rows) for key in ("keyId", "tokenSha256")) and
                max(Counter(row["id"] for row in rows).values(), default=0) <= API_CLIENT_KEYS, "invalid API registry")


def _registry_file(location):
    path = Path(location)
    return path / API_CLIENTS_FILE if path.is_dir() else path


def _read_registry(location):
    path = _registry_file(location)
    ops.require(path.parent.resolve(strict=True) == path.parent, "redirected API registry")
    with os.fdopen(os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        ops.require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= 65536 and
                    (info.st_uid, info.st_gid) == (OPENPORTFOLIO_UID, OPENPORTFOLIO_GID) and
                    stat.S_IMODE(info.st_mode) == 0o600, "unsafe API registry file")
        data = json.loads(stream.read(65537))
    _check_registry(data)
    return data


def _write_registry(location, data):
    raw = ops.encode(data) + b"\n"
    path = Path(location)
    if path.is_dir():
        target = path / API_CLIENTS_FILE
        temporary = path / (".clients-" + secrets.token_hex(8))
        fd = os.open(str(temporary), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "wb") as stream:
                os.fchown(stream.fileno(), OPENPORTFOLIO_UID, OPENPORTFOLIO_GID)
                os.fchmod(stream.fileno(), 0o600)
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            temporary.replace(target)
        except BaseException:
            with contextlib.suppress(OSError):
                temporary.unlink()
            raise
        with ops.open_directory(path) as directory:
            os.fsync(directory)
        return
    _write_in_place(path, raw)


def _write_in_place(path, raw):
    """Keep the inode of a single-file bind. Trailing blanks replace a visible truncation."""
    fd = os.open(str(path), os.O_WRONLY | os.O_NOFOLLOW)
    try:
        raw = raw.rstrip(b"\n").ljust(os.fstat(fd).st_size - 1) + b"\n"
        ops.require(os.pwrite(fd, raw, 0) == len(raw), "incomplete secret write")
        os.fsync(fd)
    finally:
        os.close(fd)


def _registry_record(item=None):
    path = ops.DATA / "api-clients.json"
    if path.exists():
        return json.loads(path.read_bytes())
    mount = registry_mount(item) if item else None
    ops.require(mount is not None, "no API client registry configured")
    return {"locations": [mount["Source"]], "digest": None}


def _save_record(record):
    path = ops.DATA / "api-clients.json"
    temporary = path.with_suffix(".tmp")
    with temporary.open("wb") as stream:
        os.chmod(str(temporary), 0o600)
        stream.write(ops.encode(record))
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)


def _change_registry(change, item=None, trusted_only=False):
    """Apply one change to every current location. A foreign modification stays visible as drift."""
    with registry_lock():
        record = _registry_record(item)
        data = _read_registry(record["locations"][0])
        before = ops.digest(ops.encode(data))
        ops.require(record["digest"] == before or not trusted_only, "API registry changed outside")
        result = change(data)
        _check_registry(data)
        after = ops.digest(ops.encode(data))
        # Without a reviewed digest there is nothing to carry forward. The intended digest is
        # saved first, so an interrupted change can be repeated and is not mistaken for a foreign one.
        if record["digest"] in (before, after):
            record["digest"] = after
        _save_record(record)
        for location in record["locations"]:
            _write_registry(location, data)
        return result


def registry_state(item):
    """Clients and permissions without token digests. ``match`` detects foreign modifications."""
    mount = registry_mount(item)
    if mount is None:
        return None
    result = {"layout": "directory" if Path(mount["Source"]).is_dir() else "file", "safe": False, "match": False}
    try:
        data = _read_registry(mount["Source"])
        record = _registry_record(item)
        identity = ops.digest(ops.encode(data))
        result.update(safe=True, identity=identity, match=None if record["digest"] is None else
                      record["digest"] == identity and mount["Source"] in record["locations"],
                      clients=[{key: row.get(key, False) for key in
                                ("id", "keyId", "scopes", "notBefore", "expiresAt", "revoked")}
                               for row in data["clients"]])
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return result


def registry_view(item):
    """Digest of the registry as the running container sees it, whatever the host path shows."""
    pid = item["State"].get("Pid")
    path = environment(item).get(API_CLIENTS_ENV, "")
    ops.require(type(pid) is int and pid > 1 and path.startswith(ops.OPENPORTFOLIO_API_CLIENTS_TARGET),
                "container registry unavailable")
    with open("/proc/%d/root%s" % (pid, path), "rb") as stream:
        return ops.digest(ops.encode(json.loads(stream.read(65537))))


def adopt_registry(item, approved=None):
    """Trust the mounted content from now on. Operations pass the identity the operator approved."""
    with registry_lock():
        record = _registry_record(item)
        location = registry_mount(item)["Source"]
        digest = ops.digest(ops.encode(_read_registry(location)))
        ops.require(approved in (None, digest), "API registry changed since the approval")
        if location not in record["locations"]:
            record["locations"] = [location]
        record["digest"] = digest
        _save_record(record)


def registry_to_directory(item):
    """Plan the fixed directory bind. The files are prepared later by spread_registry."""
    mount = registry_mount(item)
    ops.require(mount is not None and mount["Type"] == "bind" and not mount["RW"], "no API client registry configured")
    source, target = mount["Source"], ops.OPENPORTFOLIO_API_CLIENTS_TARGET
    if Path(source).is_dir():
        return
    ops.require(source.endswith(".json"), "unsupported API registry path")
    directory = registry_directory(source)
    mount["Source"] = directory
    host = item["HostConfig"]
    for entry in host.get("Mounts") or []:
        if entry.get("Target") == target:
            entry["Source"] = directory
    host["Binds"] = [directory + entry[len(source):] if entry.startswith(source + ":" + target) else entry
                     for entry in host.get("Binds") or []] or host.get("Binds")
    env = environment(item)
    env[API_CLIENTS_ENV] = target + "/" + API_CLIENTS_FILE
    item["Config"]["Env"] = [key + "=" + value for key, value in env.items()]


def spread_registry(item):
    """Give the location mounted by ``item`` the current registry before its container starts."""
    location = registry_mount(item)["Source"]
    with registry_lock():
        record = _registry_record()
        if location in record["locations"]:
            return
        data = _read_registry(record["locations"][0])
        ops.require(record["digest"] == ops.digest(ops.encode(data)), "API registry changed outside")
        path = Path(location)
        if location == registry_directory(location) and not path.is_dir():
            path.mkdir(mode=0o750)
            os.chown(str(path), -1, OPENPORTFOLIO_GID)
            path.chmod(0o750)
        _write_registry(location, data)
        ops.require(_read_registry(location) == data, "API registry copy differs")
        record["locations"].append(location)
        _save_record(record)


def settle_registry(item):
    """Keep only the location of the accepted container. The other one grants no access any more."""
    location = registry_mount(item)["Source"]
    with registry_lock():
        record = _registry_record()
        if location not in record["locations"]:
            return
        for other in record["locations"]:
            if other == location:
                continue
            if Path(other).is_dir():
                (Path(other) / API_CLIENTS_FILE).unlink()
            else:
                # The retained predecessor still mounts this inode. Empty it instead of replacing it.
                _write_registry(other, {"version": 1, "clients": []})
        record["locations"] = [location]
        _save_record(record)


def validate_api_client(action, payload):
    fields = {"client"} if action == "api-client-revoke" else {"client", "days"}
    ops.require(isinstance(payload, dict) and set(payload) == fields, "invalid API client request")
    ops.require(isinstance(payload["client"], str) and payload["client"] in API_CLIENTS, "unknown API client")
    if "days" in fields:
        ops.require(type(payload["days"]) is int and 1 <= payload["days"] <= 400, "invalid API key lifetime")


def _stamp(seconds):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))


def _active(row):
    # Fixed-width UTC timestamps from this module and the OpenPortfolio CLI compare as text.
    return not row.get("revoked", False) and row["expiresAt"] > _stamp(time.time())


def _token_path(ck):
    execute = next((m for m in ck["Mounts"] if m["Destination"] == EXECUTE_TARGET), None)
    ops.require(execute is not None, "execute token mount missing")
    return Path(execute["Source"]).parent


def _install_token(ck, client, token):
    """Rewrite an existing token on its inode, because the running CK container has it mounted."""
    kind = API_CLIENTS[client]["kind"]
    path = _token_path(ck) / _openportfolio_spec(kind)[2]
    raw = token.encode() + b"\n"
    if os.path.lexists(str(path)):
        ops.require(openportfolio_token_safe(openportfolio_token_file(ck, kind)), "openportfolio token file unsafe")
        _write_in_place(path, raw)
        return
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        os.fchown(stream.fileno(), OPENPORTFOLIO_UID, OPENPORTFOLIO_GID)
        os.fchmod(stream.fileno(), 0o600)
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    ops.require(openportfolio_token_safe(openportfolio_token_file(ck, kind)), "openportfolio token file unsafe")


def _current_token(ck, client):
    """The token stays in memory and is sent only over the internal bridge."""
    kind = API_CLIENTS[client]["kind"]
    if not openportfolio_token_safe(openportfolio_token_file(ck, kind)):
        return None
    return (_token_path(ck) / _openportfolio_spec(kind)[2]).read_text().strip()


def _revoke_keys(item, matches):
    def change(data):
        keys = [row["keyId"] for row in data["clients"] if matches(row)]
        for row in data["clients"]:
            if matches(row):
                row["revoked"] = True
        return keys
    return _change_registry(change, item)


def issue_api_client(portfolio, ck, client, days, rotate):
    """Create or rotate one key without restarting a container."""
    ops.require(Path(registry_mount(portfolio)["Source"]).is_dir(),
                "move the API registry to its directory with a release first")
    token = "opk_" + secrets.token_urlsafe(32)
    now = time.time()
    key = "%s-%s-%s" % (client, time.strftime("%Y%m%d", time.gmtime(now)), secrets.token_hex(3))
    entry = {"id": client, "keyId": key, "tokenSha256": ops.digest(token.encode()),
             "scopes": list(API_CLIENTS[client]["scopes"]), "notBefore": _stamp(now),
             "expiresAt": _stamp(now + days * 86400)}

    def add(data):
        active = [row["keyId"] for row in data["clients"] if row["id"] == client and _active(row)]
        ops.require(bool(active) == rotate, "no active API key to rotate" if rotate else
                    "an active API key exists; rotate or revoke it")
        ops.require(len(active) < 2, "a rotation is incomplete; revoke the client first")
        data["clients"] = [row for row in data["clients"] if row["id"] != client or _active(row)] + [entry]
        return active

    old = _change_registry(add, portfolio, trusted_only=True)
    previous = _current_token(ck, client)
    probe = API_CLIENT_PROBES[API_CLIENTS[client]["kind"]]
    try:
        # Few attempts only: OpenPortfolio limits failed authentications per address.
        for _ in range(3):
            time.sleep(API_CLIENT_RELOAD_SECONDS + 0.5)
            if portfolio_request(portfolio, probe, token) == 200:
                break
        else:
            raise ops.Rejected("new API key was not accepted")
        _install_token(ck, client, token)
        # A revocation during the rotation also covers the new key and must win.
        ops.require(portfolio_request(portfolio, probe, token) == 200, "new API key was revoked")
    except BaseException:
        def drop(data):
            data["clients"] = [row for row in data["clients"] if row["keyId"] != key]
        _change_registry(drop, portfolio)
        if previous is not None:
            _install_token(ck, client, previous)
        raise
    if old:
        _revoke_keys(portfolio, lambda row: row["keyId"] in old)
    return {"client": client, "key": key, "scopes": entry["scopes"], "expiresAt": entry["expiresAt"], "revoked": old}


def client_keys(clients, client):
    """The identity a revocation is approved for: every key of the client, revoked or not."""
    return sorted(row["keyId"] for row in clients if row["id"] == client)


def _unrecorded_portfolio():
    """Only needed until a release or a reviewed change has created the private record."""
    if (ops.DATA / "api-clients.json").exists():
        return None
    names = [name for name in ("openportfolio-openportfolio-1", "openportfolio") if name in ops.names()]
    ops.require(names, "no API client registry configured")
    return ops.inspect(names[0])


def current_keys(client):
    with registry_lock():
        record = _registry_record(_unrecorded_portfolio())
        return client_keys(_read_registry(record["locations"][0])["clients"], client)


def revoke_api_client(client, check):
    """Independent of deployments, qualification and drift. Never needs a restart.

    ``check`` receives the present keys under the registry lock. Repeating an interrupted
    revocation is harmless, but a key issued after the approval can never be affected.
    """
    def change(data):
        check(client_keys(data["clients"], client))
        revoked = [row["keyId"] for row in data["clients"] if row["id"] == client and not row.get("revoked", False)]
        for row in data["clients"]:
            if row["id"] == client:
                row["revoked"] = True
        return revoked

    keys = _change_registry(change, _unrecorded_portfolio())
    written = time.monotonic()
    result = {"client": client, "revoked": keys, "effective_after_seconds": None}
    # Everything below only measures the effect. The registry is already authoritative.
    with contextlib.suppress(OSError, ValueError, LookupError, subprocess.SubprocessError):
        state = json.loads((ops.DATA / "state.json").read_bytes())
        portfolio = ops.inspect(state["enrolled"]["openportfolio"]["name"])
        token = _current_token(ops.inspect(ops.SERVICES["ck-mcp"]), client)
        probe = API_CLIENT_PROBES[API_CLIENTS[client]["kind"]]
        while token and portfolio["State"]["Running"] and time.monotonic() - written < API_CLIENT_RELOAD_SECONDS + 3:
            code = portfolio_request(portfolio, probe, token)
            if code == 401:
                result["effective_after_seconds"] = round(time.monotonic() - written, 2)
                break
            time.sleep(0.25)
    return result


def verified_backup(service, backup_id, launcher):
    ops.require(any(row["id"] == backup_id for row in backups(service)), "backup not found")
    folder = ops.DATA / backup_id
    archives = json.loads((folder / "verified.json").read_bytes())["archives"]
    for name, expected in archives.items():
        ops.require(re.fullmatch(r"[A-Za-z0-9_.-]+\.tar", name) and not (folder / name).is_symlink() and
                    launcher.digest(folder / name) == expected, "backup digest mismatch")
    return folder


def additional(service):
    return bool(re.fullmatch(r"nas-app-[a-z0-9][a-z0-9-]{0,38}", service))


def discover(include_network=False):
    """Only explicitly eligible containers, never a general Docker inventory."""
    candidates = []
    for name in sorted(ops.names()):
        if name in ops.SERVICES.values() or name.endswith(("-nas-previous", "-nas-failed")):
            continue
        if name in ("openportfolio", "openportfolio-openportfolio-1"):
            service = "openportfolio"
        elif additional(name):
            service = name
        else:
            continue
        item = ops.inspect(name)
        try:
            enrollment(service, item["Id"])
        except ops.Rejected:
            continue
        candidate = {"service": service, "id": item["Id"]}
        if include_network:
            candidate["network"] = ops.network_identity(item)
        candidates.append(candidate)
    return candidates


def enrollment(service, resource_id):
    """An independent Docker administrator explicitly opts a container in by label."""
    ops.require((additional(service) or service == "openportfolio") and service not in ops.SERVICES,
                "invalid new service")
    item = ops.inspect(resource_id)
    config = item["Config"]
    if service == "openportfolio":
        labels = config.get("Labels") or {}
        ops.require(item["Name"] in ("/openportfolio", "/openportfolio-openportfolio-1") and
                    labels.get("com.docker.compose.project") == service and
                    labels.get("com.docker.compose.service") == service and
                    "ALL" in (item["HostConfig"]["CapDrop"] or []) and
                    item["State"]["Running"] and config.get("Healthcheck"), "wrong portfolio project")
        ops.recipe(service, item)
        return item
    ops.require(item["Name"] == "/" + service and
                config["Labels"].get("io.ck.nas-ops") == "managed" and
                config.get("Healthcheck") and item["State"]["Running"] and
                not item["Mounts"] and "ALL" in (item["HostConfig"]["CapDrop"] or []),
                "only opt-in stateless services are eligible")
    ops.recipe(service, item)
    return item


def environment(item):
    return dict(value.split("=", 1) for value in item["Config"].get("Env") or [] if "=" in value)


def _lstat(path):
    return os.lstat(str(path))


def precheck_file(item):
    """Metadata of the only permitted precheck token source. Never reads its content."""
    execute = next((m for m in item.get("Mounts") or [] if m.get("Destination") == EXECUTE_TARGET), None)
    if (not execute or execute.get("Type") != "bind" or execute.get("RW") or not execute.get("Source")
            or not Path(execute["Source"]).is_absolute()):
        return None
    token = Path(execute["Source"])
    source = token.parent / PRECHECK_NAME
    mounted = [m for m in item.get("Mounts") or [] if m.get("Destination") == PRECHECK_TARGET]
    result = {"configured": environment(item).get(PRECHECK_ENV) == PRECHECK_TARGET,
              "mounted": bool(mounted), "present": False}
    try:
        info = _lstat(source)
        reference = _lstat(token)
    except OSError:
        return result
    mode = stat.S_IMODE(info.st_mode)
    result.update(
        present=True, regular=stat.S_ISREG(info.st_mode), mode=oct(mode),
        private=mode & 0o077 == 0 and mode & 0o400 == 0o400,
        owner=info.st_uid == reference.st_uid and info.st_gid == reference.st_gid,
        separate=(info.st_dev, info.st_ino) != (reference.st_dev, reference.st_ino),
        # A second link could alias another secret (admin or read token) under this name.
        single_link=info.st_nlink == 1,
        size=TOKEN_FILE_SIZE[0] <= info.st_size <= TOKEN_FILE_SIZE[1],
        # Binds the approved plan to this exact file without exposing its content.
        identity=ops.digest(ops.encode([info.st_dev, info.st_ino, info.st_mode, info.st_uid,
                                        info.st_gid, info.st_size, info.st_mtime_ns,
                                        info.st_ctime_ns, info.st_nlink])))
    return result


def precheck_safe(report):
    return bool(report and report["present"] and all(
        report[key] for key in ("regular", "private", "owner", "separate", "single_link", "size")))


def precheck_mount(service, item):
    """Add the read-only precheck token mount to a ck-mcp spec that requests it.

    Only the fixed source next to the execute token, the fixed target and a
    read-only bind are possible. The caller passes the already overlaid item.
    """
    if service != "ck-mcp" or PRECHECK_ENV not in environment(item):
        return None
    ops.require(environment(item)[PRECHECK_ENV] == PRECHECK_TARGET, "invalid precheck token path")
    report = precheck_file(item)
    ops.require(report is not None, "execute token mount missing")
    source = str(Path(next(m["Source"] for m in item["Mounts"]
                           if m["Destination"] == EXECUTE_TARGET)).parent / PRECHECK_NAME)
    ops.require(precheck_safe(report), "precheck token file unsafe or missing")
    path = Path(source)
    ops.require(path.resolve(strict=True) == path, "redirected precheck token")
    existing = [m for m in item["Mounts"] if m["Destination"] == PRECHECK_TARGET]
    if existing:
        ops.require(len(existing) == 1 and existing[0]["Type"] == "bind" and
                    existing[0]["Source"] == source and not existing[0]["RW"],
                    "unexpected precheck token mount")
        return None
    item["Mounts"].append({"Type": "bind", "Source": source, "Destination": PRECHECK_TARGET,
                           "Mode": "ro", "RW": False, "Propagation": "rprivate"})
    host = item["HostConfig"]
    host["Mounts"] = list(host.get("Mounts") or []) + [
        {"Type": "bind", "Source": source, "Target": PRECHECK_TARGET, "ReadOnly": True}]
    return PRECHECK_TARGET


def deepseek_key_file(item):
    """Metadata of the only permitted DeepSeek API key source. Never reads its content."""
    execute = next((m for m in item.get("Mounts") or [] if m.get("Destination") == EXECUTE_TARGET), None)
    if (not execute or execute.get("Type") != "bind" or execute.get("RW") or not execute.get("Source")
            or not Path(execute["Source"]).is_absolute()):
        return None
    token = Path(execute["Source"])
    source = token.parent / DEEPSEEK_KEY_NAME
    mounted = [m for m in item.get("Mounts") or [] if m.get("Destination") == DEEPSEEK_KEY_TARGET]
    result = {"configured": environment(item).get(DEEPSEEK_KEY_ENV) == DEEPSEEK_KEY_TARGET,
              "mounted": bool(mounted), "present": False}
    try:
        info = _lstat(source)
        reference = _lstat(token)
    except OSError:
        return result
    mode = stat.S_IMODE(info.st_mode)
    result.update(
        present=True, regular=stat.S_ISREG(info.st_mode), mode=oct(mode),
        private=mode & 0o077 == 0 and mode & 0o400 == 0o400,
        owner=info.st_uid == reference.st_uid and info.st_gid == reference.st_gid,
        separate=(info.st_dev, info.st_ino) != (reference.st_dev, reference.st_ino),
        single_link=info.st_nlink == 1,
        size=TOKEN_FILE_SIZE[0] <= info.st_size <= TOKEN_FILE_SIZE[1],
        identity=ops.digest(ops.encode([info.st_dev, info.st_ino, info.st_mode, info.st_uid,
                                        info.st_gid, info.st_size, info.st_mtime_ns,
                                        info.st_ctime_ns, info.st_nlink])))
    return result


def deepseek_key_safe(report):
    return precheck_safe(report)


def deepseek_key_mount(service, item):
    """Add the read-only DeepSeek key mount to a ck-mcp spec that requests it."""
    if service != "ck-mcp" or DEEPSEEK_KEY_ENV not in environment(item):
        return None
    ops.require(environment(item)[DEEPSEEK_KEY_ENV] == DEEPSEEK_KEY_TARGET, "invalid deepseek key path")
    report = deepseek_key_file(item)
    ops.require(report is not None, "execute token mount missing")
    source = str(Path(next(m["Source"] for m in item["Mounts"]
                           if m["Destination"] == EXECUTE_TARGET)).parent / DEEPSEEK_KEY_NAME)
    ops.require(deepseek_key_safe(report), "deepseek key file unsafe or missing")
    path = Path(source)
    ops.require(path.resolve(strict=True) == path, "redirected deepseek key")
    existing = [m for m in item["Mounts"] if m["Destination"] == DEEPSEEK_KEY_TARGET]
    if existing:
        ops.require(len(existing) == 1 and existing[0]["Type"] == "bind" and
                    existing[0]["Source"] == source and not existing[0]["RW"],
                    "unexpected deepseek key mount")
        return None
    item["Mounts"].append({"Type": "bind", "Source": source, "Destination": DEEPSEEK_KEY_TARGET,
                           "Mode": "ro", "RW": False, "Propagation": "rprivate"})
    host = item["HostConfig"]
    host["Mounts"] = list(host.get("Mounts") or []) + [
        {"Type": "bind", "Source": source, "Target": DEEPSEEK_KEY_TARGET, "ReadOnly": True}]
    return DEEPSEEK_KEY_TARGET


def _openportfolio_base_url(value):
    """Mirror openportfolio_client._base_url: bare HTTPS origin, no credentials/path/query/fragment."""
    if type(value) is not str or not value:
        raise ops.Rejected("invalid openportfolio url")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7f for ch in value) or "?" in value or "#" in value:
        raise ops.Rejected("invalid openportfolio url")
    try:
        parts = urlsplit(value)
        hostname = parts.hostname
        port = parts.port
    except ValueError:
        raise ops.Rejected("invalid openportfolio url")
    ops.require(parts.scheme == "https" and bool(hostname) and "@" not in parts.netloc and
                not parts.username and not parts.password and parts.path in ("", "/") and
                (port is None or 1 <= port <= 65535), "invalid openportfolio url")
    return hostname


def _validate_openportfolio_operators(value):
    ops.require(type(value) is str and bool(value), "invalid openportfolio operators")
    seen = set()
    for entry in value.split(","):
        ops.require(bool(re.fullmatch(r"[0-9a-f]{64}", entry)) and entry not in seen,
                    "invalid openportfolio operators")
        seen.add(entry)


def _validate_openportfolio_timeout(value):
    if type(value) is bool:
        raise ops.Rejected("invalid openportfolio timeout")
    raw = str(value) if type(value) is int else value
    ops.require(type(raw) is str and bool(re.fullmatch(r"[1-9][0-9]?", raw)) and 1 <= int(raw) <= 60,
                "invalid openportfolio timeout")


def _validate_openportfolio_extra_hosts(extra_hosts, expected_host):
    ops.require(isinstance(extra_hosts, list) and len(extra_hosts) == 1 and
                type(extra_hosts[0]) is str and expected_host, "invalid extra_hosts")
    host, sep, target = extra_hosts[0].partition(":")
    ops.require(sep == ":" and target == "host-gateway" and host == expected_host and
                bool(DNS_HOST.fullmatch(host)), "invalid extra_hosts")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return
    raise ops.Rejected("extra_hosts requires a DNS hostname")


def validate_openportfolio_trusted_proxies(value):
    """S-11: Require 1-2 explicit single-host proxy IPs/CIDRs (/32 or /128), never broad ranges."""
    ops.require(type(value) is str and bool(value.strip()), "missing or empty trusted proxies")
    entries = value.split(",")
    ops.require(1 <= len(entries) <= 2, "too many trusted proxies")
    seen = set()
    for raw in entries:
        ops.require(raw == raw.strip() and bool(raw) and not any(ch.isspace() for ch in raw),
                    "invalid trusted proxy")
        try:
            if "/" in raw:
                net = ipaddress.ip_network(raw, strict=True)
                ops.require(net.prefixlen == net.max_prefixlen, "broad trusted proxy CIDR rejected")
                addr = net.network_address
            else:
                addr = ipaddress.ip_address(raw)
        except ValueError:
            raise ops.Rejected("invalid trusted proxy")
        ops.require(not addr.is_unspecified and not addr.is_multicast, "unsafe trusted proxy address")
        key = str(addr)
        ops.require(key not in seen, "duplicate trusted proxy")
        seen.add(key)


def _openportfolio_spec(kind):
    if kind == "read":
        return OPENPORTFOLIO_READ_ENV, OPENPORTFOLIO_READ_TARGET, OPENPORTFOLIO_READ_NAME
    return OPENPORTFOLIO_WRITE_ENV, OPENPORTFOLIO_WRITE_TARGET, OPENPORTFOLIO_WRITE_NAME


def openportfolio_token_file(item, kind):
    """S-13: Metadata of one fixed OpenPortfolio token file (10001:10001, 0600). Never reads content."""
    env_key, target, name = _openportfolio_spec(kind)
    execute = next((m for m in item.get("Mounts") or [] if m.get("Destination") == EXECUTE_TARGET), None)
    if (not execute or execute.get("Type") != "bind" or execute.get("RW") or not execute.get("Source")
            or not Path(execute["Source"]).is_absolute()):
        return None
    token = Path(execute["Source"])
    source = token.parent / name
    mounted = [m for m in item.get("Mounts") or [] if m.get("Destination") == target]
    result = {"configured": environment(item).get(env_key) == target,
              "mounted": bool(mounted), "present": False}
    try:
        info = _lstat(source)
        reference = _lstat(token)
    except OSError:
        return result
    mode = stat.S_IMODE(info.st_mode)
    result.update(
        present=True, regular=stat.S_ISREG(info.st_mode), mode=oct(mode),
        strict_mode=mode == 0o600,
        owner=info.st_uid == OPENPORTFOLIO_UID and info.st_gid == OPENPORTFOLIO_GID,
        separate=(info.st_dev, info.st_ino) != (reference.st_dev, reference.st_ino),
        single_link=info.st_nlink == 1,
        size=TOKEN_FILE_SIZE[0] <= info.st_size <= TOKEN_FILE_SIZE[1],
        identity=ops.digest(ops.encode([info.st_dev, info.st_ino, info.st_mode, info.st_uid,
                                        info.st_gid, info.st_size, info.st_mtime_ns,
                                        info.st_ctime_ns, info.st_nlink])))
    return result


def openportfolio_token_safe(report):
    return bool(report and report["present"] and all(
        report[key] for key in ("regular", "strict_mode", "owner", "separate", "single_link", "size")))


def openportfolio_token_mounts(service, item):
    """S-13: Add read-only OpenPortfolio token mounts to a ck-mcp spec that requests them."""
    if service != "ck-mcp":
        return []
    env = environment(item)
    requested = [kind for kind in ("read", "write") if _openportfolio_spec(kind)[0] in env]
    if not requested:
        return []
    execute = next((m for m in item.get("Mounts") or [] if m.get("Destination") == EXECUTE_TARGET), None)
    ops.require(execute is not None and execute.get("Type") == "bind" and not execute.get("RW")
                and bool(execute.get("Source")), "execute token mount missing")
    parent = Path(execute["Source"]).parent
    inodes = {}
    added = []
    for kind in requested:
        env_key, target, name = _openportfolio_spec(kind)
        ops.require(env[env_key] == target, "invalid openportfolio token path")
        report = openportfolio_token_file(item, kind)
        ops.require(openportfolio_token_safe(report), "openportfolio token file unsafe or missing")
        source = str(parent / name)
        path = Path(source)
        ops.require(path.resolve(strict=True) == path, "redirected openportfolio token")
        info = _lstat(source)
        inodes[kind] = (info.st_dev, info.st_ino)
        existing = [m for m in item["Mounts"] if m["Destination"] == target]
        if existing:
            ops.require(len(existing) == 1 and existing[0]["Type"] == "bind" and
                        existing[0]["Source"] == source and not existing[0]["RW"],
                        "unexpected openportfolio token mount")
            continue
        item["Mounts"].append({"Type": "bind", "Source": source, "Destination": target,
                               "Mode": "ro", "RW": False, "Propagation": "rprivate"})
        host = item["HostConfig"]
        host["Mounts"] = list(host.get("Mounts") or []) + [
            {"Type": "bind", "Source": source, "Target": target, "ReadOnly": True}]
        added.append(kind)
    if "read" in inodes and "write" in inodes:
        ops.require(inodes["read"] != inodes["write"], "openportfolio read and write tokens share inode")
    return added


def openportfolio_write_unmount(service, item):
    """Remove the fixed write-token bind when the effective environment has no write key."""
    if (service != "ck-mcp" or environment(item).get(OPENPORTFOLIO_WRITE_ENV) == OPENPORTFOLIO_WRITE_TARGET):
        return False
    target = OPENPORTFOLIO_WRITE_TARGET
    removed = False
    mounts = item.get("Mounts") or []
    kept = [m for m in mounts if m.get("Destination") != target]
    if len(kept) != len(mounts):
        item["Mounts"] = kept
        removed = True
    host = item["HostConfig"]
    host_mounts = host.get("Mounts")
    if host_mounts is not None:
        kept = [m for m in host_mounts if m.get("Target") != target]
        if len(kept) != len(host_mounts):
            host["Mounts"] = kept
            removed = True
    binds = host.get("Binds")
    if binds is not None:
        kept = [b for b in binds if not (isinstance(b, str) and target in b.split(":"))]
        if len(kept) != len(binds):
            host["Binds"] = kept
            removed = True
    return removed


def _validate_ck_search_setting(key, value):
    """Validate bounded v0.5.0 multi-provider search settings (Architecture §11)."""
    def bad():
        raise ops.Rejected("unsupported search setting")
    if key in ("SEARCH_MULTI_ENABLED", "SEARCH_AGGREGATION_ENABLED"):
        if type(value) is not str or value not in ("true", "false"):
            bad()
        return
    if key == "SEARCH_PROVIDER_GRANTS":
        if type(value) is not str:
            bad()
        if value == "":
            return
        seen = set()
        for entry in value.split(","):
            if not re.fullmatch(r"(deepseek|tavily_keyless|parallel_keyless):[0-9a-f]{64}", entry) or entry in seen:
                bad()
            seen.add(entry)
        return
    if key == "SEARCH_AUTO_FALLBACKS":
        if type(value) is not str or (value != "" and value not in SEARCH_KEYLESS_PROVIDERS):
            bad()
        return
    if key == DEEPSEEK_KEY_ENV:
        if type(value) is not str or value != DEEPSEEK_KEY_TARGET:
            bad()
        return
    if key == "DEEPSEEK_SEARCH_DAILY_LIMIT":
        raw = str(value) if type(value) is int else value
        if type(raw) is not str or not re.fullmatch(r"[1-9][0-9]{0,2}", raw) or not 1 <= int(raw) <= 100:
            bad()
        return
    if key == "DEEPSEEK_SEARCH_MONTHLY_LIMIT":
        raw = str(value) if type(value) is int else value
        if type(raw) is not str or not re.fullmatch(r"[1-9][0-9]{0,3}", raw) or not 1 <= int(raw) <= 3000:
            bad()
        return
    if key == "SEARCH_PAID_MONTHLY_LIMIT_USD":
        if type(value) is not str or not USD_LIMIT.fullmatch(value) or not 0 < float(value) <= 2.25:
            bad()
        return
    if key == "SEARCH_USAGE_DATABASE":
        if type(value) is not str or value != "/data/search-usage.sqlite3":
            bad()
        return
    bad()


def validate_search_ledger_payload(action, payload):
    """Validate bounded operator payload for search-ledger-lock and search-ledger-unlock."""
    ops.require(isinstance(payload, dict), "invalid search ledger payload")
    if action == "search-ledger-lock":
        mode = payload.get("mode", "lock")
        if mode == "restore-lock":
            providers = payload.get("providers", ["deepseek"])
            ops.require(set(payload) <= {"mode", "providers"} and isinstance(providers, list) and
                        bool(providers) and len(providers) <= len(SEARCH_LEDGER_PROVIDERS) and
                        all(isinstance(p, str) and p in SEARCH_LEDGER_PROVIDERS for p in providers) and
                        len(set(providers)) == len(providers), "invalid restore-lock providers")
            return
        ops.require(set(payload) <= {"mode", "provider"} and mode == "lock" and
                    payload.get("provider") in SEARCH_LEDGER_PROVIDERS, "invalid lock provider")
        return
    if action == "search-ledger-unlock":
        count = payload.get("month_count")
        ops.require(set(payload) == {"provider", "month_count"} and
                    payload.get("provider") in SEARCH_LEDGER_PROVIDERS and
                    type(count) is int and 0 <= count <= 1000000, "invalid unlock payload")
        return
    raise ops.Rejected("unsupported ledger action")


def ck_search_ledger_status(item):
    """Read-only aggregate status of /data/search-usage.sqlite3 (never creates or writes as root)."""
    try:
        env = environment(item)
        raw = env.get("SEARCH_USAGE_DATABASE", "/data/search-usage.sqlite3").strip()
        if not raw.startswith("/data/"):
            return {"available": False}
        relative = raw[len("/data/"):]
        if not relative or ".." in Path(relative).parts:
            return {"available": False}
        mount = next((m for m in item.get("Mounts") or []
                      if m.get("Destination") == "/data" and m.get("Source")), None)
        if not mount:
            return {"available": False}
        target = Path(mount["Source"]) / relative
        if target.is_symlink() or not target.is_file():
            return {"available": False, "present": False}
        conn = sqlite3.connect("file:" + target.as_posix() + "?mode=ro", uri=True, timeout=2)
        try:
            conn.execute("PRAGMA query_only = ON")
            tables = {row[0] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'")}
            if not {"state", "usage"} <= tables:
                return {"available": False, "present": True}
            states = {str(r[0]): {"locked": bool(r[1]), "last_reserved_at": int(r[2])}
                      for r in conn.execute("SELECT provider, locked, last_reserved_at FROM state")}
            usage = {}
            for prov, per, cnt, cost in conn.execute(
                    "SELECT provider, period, count, cost_microusd FROM usage"):
                usage.setdefault(str(prov), {})[str(per)] = {"count": int(cnt), "cost_microusd": int(cost)}
            return {"available": True, "present": True, "state": states, "usage": usage}
        finally:
            conn.close()
    except (OSError, ValueError, sqlite3.Error):
        return {"available": False}


def _lock_restored_ck_ledger(ledger_path):
    """Enforce R1-R3 on an extracted CK search ledger before marking restore complete."""
    base = str(ledger_path)
    sidecars = (ledger_path, Path(base + "-wal"), Path(base + "-shm"))
    for path in sidecars:
        ops.require(not path.is_symlink(), "restored search ledger symlink rejected")
    if not ledger_path.exists():
        return "absent"
    conn = None
    try:
        conn = sqlite3.connect(str(ledger_path), timeout=2, isolation_level=None)
        conn.execute("PRAGMA busy_timeout = 2000")
        conn.execute("PRAGMA synchronous = FULL")
        conn.execute("BEGIN IMMEDIATE")
        check = conn.execute("PRAGMA quick_check").fetchall()
        if check != [("ok",)]:
            raise sqlite3.DatabaseError("quick_check_failed")
        conn.execute("CREATE TABLE IF NOT EXISTS state (provider TEXT PRIMARY KEY, "
                     "locked INTEGER NOT NULL, last_reserved_at INTEGER NOT NULL)")
        conn.execute("INSERT INTO state(provider, locked, last_reserved_at) VALUES ('deepseek', 1, 0) "
                     "ON CONFLICT(provider) DO UPDATE SET locked = 1")
        conn.execute("COMMIT")
        try:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.Error:
            pass
        row = conn.execute("SELECT locked FROM state WHERE provider = 'deepseek'").fetchone()
        if not row or int(row[0]) != 1:
            raise sqlite3.DatabaseError("lock_verification_failed")
        return "locked"
    except (sqlite3.Error, OSError):
        if conn is not None:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            try:
                conn.close()
            except sqlite3.Error:
                pass
            conn = None
        for path in sidecars:
            if path.exists():
                target = path.with_name(path.name + ".quarantine-restore")
                try:
                    os.replace(path, target)
                except OSError:
                    raise ops.Rejected("restored search ledger lock failed")
        ops.require(not any(p.exists() for p in sidecars), "restored search ledger lock failed")
        return "quarantined"
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass


def claude_policy_file(create=False):
    """Only these generated, immutable, non-secret bytes can enter the CK mount."""
    path = ops.DATA / "claude-model-policy.json"
    expected = ops.encode(CLAW_MODEL_POLICY)
    if create and not path.exists():
        with NamedTemporaryFile(dir=ops.DATA, prefix=".claude-policy-", delete=False) as stream:
            stream.write(expected)
            os.fchmod(stream.fileno(), 0o444)
            stream.flush()
            os.fsync(stream.fileno())
        Path(stream.name).replace(path)
        fd = os.open(str(ops.DATA), os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    require_file = path.resolve(strict=True) == path
    with os.fdopen(os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        ops.require(require_file and stat.S_ISREG(info.st_mode) and info.st_uid == 0 and
                    info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o444 and
                    stream.read(len(expected) + 1) == expected, "unsafe Claude model policy file")
    return path


def claude_policy_mount(item):
    path = claude_policy_file(create=True)
    ops.require(not any(m["Destination"] == ops.CLAW_POLICY_TARGET for m in item["Mounts"]),
                "Claude model policy already mounted")
    item["Mounts"].append({"Type": "bind", "Source": str(path), "Destination": ops.CLAW_POLICY_TARGET,
                           "Mode": "ro", "RW": False, "Propagation": "rprivate"})
    host = item["HostConfig"]
    host["Mounts"] = list(host.get("Mounts") or []) + [
        {"Type": "bind", "Source": str(path), "Target": ops.CLAW_POLICY_TARGET, "ReadOnly": True}]


def scoped_profile(service, changes):
    key = SCOPED_PROFILES.get(service)
    if not key or not isinstance(changes, dict) or changes.get(key) is not True:
        return False
    if set(changes) == {key}:
        return True
    return bool(service == "openclaw" and set(changes) == {key, "home_revision"} and
                isinstance(changes["home_revision"], str) and re.fullmatch(r"[a-f0-9]{64}", changes["home_revision"]))


def _catalog_probe(base_url, model):
    """Query one configured LAN model catalog without redirect, credentials or inference."""
    try:
        url = urlsplit(base_url)
        if url.username or url.password or url.query or url.fragment:
            return "unsupported"
        address = ipaddress.IPv4Address(url.hostname)
        if not (url.scheme == "http" and url.path.rstrip("/") == "/v1" and
                any(address in ipaddress.ip_network(cidr) for cidr in
                    ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))):
            return "unsupported"
        conn = http.client.HTTPConnection(str(address), url.port or 80, timeout=5)
        try:
            conn.request("GET", "/v1/models")
            response = conn.getresponse()
            if response.status != 200:
                return "unavailable"
            catalog = json.loads(response.read(1048576))
        finally:
            conn.close()
        models = catalog.get("data") or catalog.get("models") or []
        return "available" if any(m.get("id") == model
                                  for m in models) else "missing"
    except (OSError, ValueError, KeyError, TypeError, AttributeError, http.client.HTTPException):
        return "unavailable"


def _route_names(env):
    raw = env.get("WORKER_ROUTES", "").strip()
    return [part.strip().lower() for part in raw.split(",") if part.strip()] if raw else []


def _enabled(value, default=True):
    raw = str(value).strip().lower()
    if raw == "":
        return default
    return raw in ("1", "true", "yes", "on")


def model_statuses(env):
    """Probe all enabled local routes of a worker in routes mode."""
    names = _route_names(env)
    if not names:
        return None
    statuses = {}
    for name in names:
        prefix = "WORKER_ROUTE_" + name.upper().replace("-", "_").replace(".", "_") + "_"
        if env.get(prefix + "KIND", "local").strip().lower() != "local":
            continue
        if not _enabled(env.get(prefix + "ENABLED", "true")):
            continue
        statuses[name] = _catalog_probe(env.get(prefix + "BASE_URL", ""),
                                        env.get(prefix + "MODEL", ""))
    return statuses


def model_probe(env):
    """Query only the configured LAN model catalogs. No redirect, credentials or inference."""
    statuses = model_statuses(env)
    if statuses is not None:
        if any(result == "available" for result in statuses.values()):
            return "available"
        return next(iter(statuses.values()), "unavailable")
    return _catalog_probe(env.get("WORKER_LOCAL_BASE_URL", ""),
                          env.get("WORKER_LOCAL_MODEL", ""))


def _validate_worker_setting(key, value):
    """Accept only the bounded route settings required by the MVP deployment."""
    def bad():
        raise ops.Rejected("unsupported setting")
    if type(value) is not str:
        bad()
    if key == "WORKER_ROUTES":
        names = [part.strip().lower() for part in value.split(",") if part.strip()]
        if not names or len(set(names)) != len(names) or any(n not in WORKER_ROUTE_NAMES for n in names):
            bad()
        return
    if key == "WORKER_CONFIG_FILE":
        if not CONFIG_FILE_PATH.fullmatch(value):
            bad()
        return
    if key == "WORKER_PROFILE_QUALITY":
        # Route mode rejects a non-empty profile quality; clearing it is the
        # only value accepted here.
        if value != "":
            bad()
        return
    if key in ("WORKER_REQUEST_LIMIT_USD", "WORKER_MONTH_LIMIT_USD"):
        if not USD_LIMIT.fullmatch(value) or not 0 < float(value) <= 1000:
            bad()
        return
    match = re.fullmatch(r"WORKER_ROUTE_(QWEN|GLM|OPENROUTER)_(.+)", key)
    if not match:
        bad()
    name, setting = match.groups()
    route = name.lower()
    allowed = WORKER_OPENROUTER_KEYS if route == "openrouter" else WORKER_LOCAL_KEYS
    if setting not in allowed:
        bad()
    if setting == "KIND":
        if value != WORKER_ROUTE_KINDS[route]:
            bad()
        return
    if setting in ("ENABLED", "POOL", "OR_VERIFY_SUBPROVIDER"):
        if value not in ("true", "false"):
            bad()
        return
    if setting in ("PRIORITY", "COST_RANK"):
        if not re.fullmatch(r"(?:0|[1-9][0-9]{0,3})", value) or int(value) > 1000:
            bad()
        return
    if setting == "QUALITY":
        if value not in ("low", "standard", "high"):
            bad()
        return
    if setting in ("MODEL", "OR_MODEL"):
        if not MODEL_ID.fullmatch(value):
            bad()
        return
    if setting == "OR_ALLOW_INSECURE":
        if value != "false":
            bad()
        return
    if setting == "OR_SUBPROVIDER":
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,63}", value):
            bad()
        return
    if setting == "OR_API_KEY_FILE":
        if not SECRET_PATH.fullmatch(value):
            bad()
        return
    if setting == "OR_BASE_URL":
        if value != "https://openrouter.ai/api/v1":
            bad()
        return
    if setting == "BASE_URL":
        try:
            url = urlsplit(value)
            address = ipaddress.IPv4Address(url.hostname)
            if (url.scheme != "http" or url.username or url.password or url.query or
                    url.fragment or url.path.rstrip("/") != "/v1" or
                    not any(address in ipaddress.ip_network(cidr) for cidr in
                            ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))):
                bad()
        except (ValueError, TypeError, AttributeError):
            bad()
        return
    if setting in ("CONTEXT_TOKENS", "OR_CONTEXT_TOKENS"):
        if not re.fullmatch(r"[1-9][0-9]{0,6}", value) or not 1 <= int(value) <= 2000000:
            bad()
        return
    if setting in ("MAX_OUTPUT_TOKENS", "OR_MAX_OUTPUT_TOKENS"):
        if not re.fullmatch(r"[1-9][0-9]{0,5}", value) or not 1 <= int(value) <= 16384:
            bad()
        return
    if setting in ("CALL_TIMEOUT_MS", "DIAL_TIMEOUT_MS", "OR_CALL_TIMEOUT_MS"):
        if not re.fullmatch(r"[1-9][0-9]{0,5}", value) or not 1 <= int(value) <= 210000:
            bad()
        return
    if setting == "STOP_SEMANTICS":
        # "distinct" would trust the stop of chat completions, which Basalt also sends
        # for a cancelled run. "responses" uses the completion proof instead.
        if value not in ("responses", "ambiguous"):
            bad()
        return
    if setting == "REASONING_EFFORT":
        if value not in ("none", "minimal", "low", "medium", "high", "max"):
            bad()
        return
    if setting == "ALLOWED_REASONING_EFFORTS":
        if not value or any(level.strip() not in ("none", "minimal", "low", "medium", "high", "max")
                            for level in value.split(",")):
            bad()
        return
    if setting in ("OR_PRICE_INPUT_NANO_PER_MTOK", "OR_PRICE_OUTPUT_NANO_PER_MTOK"):
        if not re.fullmatch(r"[1-9][0-9]{0,11}", value) or not 1 <= int(value) <= 100000000000:
            bad()
        return
    if setting == "OR_PRICE_REQUEST_NANO":
        if not re.fullmatch(r"(?:0|[1-9][0-9]{0,11})", value) or int(value) > 100000000000:
            bad()
        return
    if setting == "OR_INPUT_OVERHEAD_TOKENS":
        if not re.fullmatch(r"[1-9][0-9]{0,3}", value) or not 64 <= int(value) <= 4096:
            bad()
        return
    bad()


def worker_configuration(env):
    """Return a non-secret summary of the configured worker routes and budgets."""
    routes = []
    for name in _route_names(env):
        prefix = "WORKER_ROUTE_" + name.upper() + "_"
        routes.append({
            "name": name,
            "kind": env.get(prefix + "KIND", "local"),
            "enabled": _enabled(env.get(prefix + "ENABLED", "true")),
            "pool": _enabled(env.get(prefix + "POOL", "true")),
            "priority": env.get(prefix + "PRIORITY"),
            "model": env.get(prefix + "MODEL") or env.get(prefix + "OR_MODEL"),
        })
    budgets = {key: env.get(key) for key in ("WORKER_REQUEST_LIMIT_USD", "WORKER_MONTH_LIMIT_USD")
               if env.get(key)}
    legacy_local = {key: env.get("WORKER_LOCAL_" + key) for key in (
        "BASE_URL", "MODEL", "CONTEXT_TOKENS", "MAX_OUTPUT_TOKENS", "CALL_TIMEOUT_MS",
        "DIAL_TIMEOUT_MS", "STOP_SEMANTICS", "REASONING_EFFORT", "ALLOWED_REASONING_EFFORTS",
        "ALLOWED_NETS") if env.get("WORKER_LOCAL_" + key)}
    return {"mode": "routes" if routes else "single", "routes": routes, "budgets": budgets,
            "config_file": env.get("WORKER_CONFIG_FILE") or None,
            "profile_quality": env.get("WORKER_PROFILE_QUALITY") or None,
            "legacy_provider": env.get("WORKER_PROVIDER") or None,
            "legacy_local": legacy_local}


def secret_status(env, item):
    """Report metadata of the OpenRouter key file without reading its content."""
    path = env.get("WORKER_ROUTE_OPENROUTER_OR_API_KEY_FILE") or env.get("WORKER_OR_API_KEY_FILE")
    if not path:
        return None
    result = {"file": path, "present": False}
    if not SECRET_PATH.fullmatch(path):
        return result
    mount = next((m for m in item.get("Mounts") or []
                  if m.get("Destination") and path.startswith(m["Destination"].rstrip("/") + "/")), None)
    if not mount or not mount.get("Source"):
        return result
    relative = path[len(mount["Destination"].rstrip("/")) + 1:]
    target = Path(mount["Source"]) / relative
    try:
        info = target.lstat()
    except OSError:
        return result
    result.update(present=True, regular=stat.S_ISREG(info.st_mode),
                  uid=info.st_uid, gid=info.st_gid, mode=oct(stat.S_IMODE(info.st_mode)))
    return result


def worker_ledger(item, env):
    """Return only aggregate ledger state for preflight and rollback checks."""
    try:
        raw = env.get("WORKER_DB_PATH", "/data/worker.sqlite3").strip()
        if not raw.startswith("/data/"):
            return {"available": False}
        relative = raw[len("/data/"):]
        if not relative or ".." in Path(relative).parts:
            return {"available": False}
        mount = next((m for m in item.get("Mounts") or []
                      if m.get("Destination") == "/data" and m.get("Source")), None)
        if not mount:
            return {"available": False}
        target = Path(mount["Source"]) / relative
        if target.is_symlink() or not target.is_file():
            return {"available": False}
        conn = sqlite3.connect("file:" + target.as_posix() + "?mode=ro", uri=True, timeout=2)
        try:
            conn.execute("PRAGMA query_only = ON")
            tables = {row[0] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'")}
            if not {"requests", "attempts", "reservations"} <= tables:
                return {"available": False}
            result = {"available": True}
            if "schema_version" in tables:
                result["schema"] = conn.execute(
                    "SELECT COALESCE(MAX(version), 0) FROM schema_version").fetchone()[0]
            for table, column, label in (("requests", "status", "requests"),
                                         ("attempts", "state", "attempts"),
                                         ("reservations", "state", "reservations")):
                result[label] = {str(state): int(count) for state, count in conn.execute(
                    "SELECT %s, COUNT(*) FROM %s GROUP BY %s" % (column, table, column))}
            if "route_blocks" in tables:
                result["active_blocks"] = int(conn.execute(
                    "SELECT COUNT(*) FROM route_blocks WHERE active = 1").fetchone()[0])
            if "events" in tables:
                result["events"] = {str(kind): int(count) for kind, count in conn.execute(
                    "SELECT kind, COUNT(*) FROM events GROUP BY kind")}
            return result
        finally:
            conn.close()
    except (OSError, ValueError, sqlite3.Error):
        return {"available": False}


def image_export(service, status):
    """Export the prepared (or current) managed image for local scan/SBOM and label proof."""
    ops.require(service in ("worker-mcp", "ck-mcp"), "unsupported service")
    prepared = (status.get("builds") or {}).get(service)
    current = ((status.get("services") or {}).get(service) or {}).get("current") or {}
    image = prepared or current.get("image")
    ops.require(isinstance(image, str) and ops.DIGEST.fullmatch(image), "no prepared image")
    archive = subprocess.run([ops.DOCKER, "save", image], stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, check=True, timeout=600).stdout
    ops.require(archive, "empty image archive")
    metadata = json.loads(ops.docker("image", "inspect", image))[0]
    labels = metadata.get("Config", {}).get("Labels") or {}
    return {
        "service": service,
        "image": image,
        "source": "prepared" if prepared else "current",
        "archive_sha256": ops.digest(archive),
        "archive_bytes": len(archive),
        "metadata": {
            "id": metadata.get("Id"),
            "created": metadata.get("Created"),
            "architecture": metadata.get("Architecture"),
            "os": metadata.get("Os"),
            "size": metadata.get("Size"),
            "labels": {key: value for key, value in labels.items()
                       if key.startswith("org.opencontainers.image.") or
                       key == "worker-mcp.ledger-downgrade"},
        },
        "archive_base64": base64.b64encode(archive).decode(),
    }


def ck_probe():
    codes = []
    for path in ("/mcp", "/.well-known/oauth-protected-resource",
                 "/.well-known/oauth-authorization-server"):
        conn = http.client.HTTPConnection("127.0.0.1", 8001, timeout=4)
        try:
            conn.request("GET", path)
            codes.append(conn.getresponse().status)
        except (OSError, http.client.HTTPException):
            codes.append(None)
        finally:
            conn.close()
    return codes


def log_summary(raw):
    counts = Counter()
    fingerprints = Counter()
    for line in raw.splitlines():
        terms = re.findall(rb"\b(?:error|exception|denied|timeout|refused|failed|oom|warning|"
                           rb"mismatch|invalid|unavailable|database|locked|expired|tls|permission|"
                           rb"traceback|panic|retry|unauthorized|forbidden|missing)\b", line.lower())
        counts.update(t.decode() for t in terms)
        if terms:
            fingerprints[hashlib.sha256(re.sub(rb"\d+", b"#", line)).hexdigest()[:16]] += 1
    return {"terms": dict(counts), "patterns": fingerprints.most_common(10)}


def diagnose(service, item):
    host = item["HostConfig"]
    env = environment(item)
    logs = subprocess.run([ops.DOCKER, "logs", "--tail", "200", "--since", "2h", item["Id"]],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=15)
    mounts = []
    for mount in item["Mounts"]:
        report = {"type": mount["Type"], "target": mount["Destination"], "rw": mount["RW"]}
        if mount["Type"] in ("bind", "volume"):
            try:
                meta = Path(mount["Source"]).lstat()
                report.update(uid=meta.st_uid, gid=meta.st_gid, mode=oct(stat.S_IMODE(meta.st_mode)))
            except OSError:
                report["missing"] = True
        mounts.append(report)
    details = {
        "mounts": mounts, "disk_free": shutil.disk_usage(ops.DATA).free,
        "isolation": ops.isolation(item),
        "networks": sorted(item["NetworkSettings"]["Networks"]),
        "ports": {key: [v["HostIp"] in ("", "0.0.0.0", "::") for v in group or []]
                  for key, group in (host["PortBindings"] or {}).items()},
        "memory": host["Memory"], "cpu_shares": host["CpuShares"],
        "limits": {key: int(env[key]) for key in LIMITS.get(service, {})
                   if re.fullmatch("[0-9]{1,9}", env.get(key, ""))},
        "compose": ops.docker("compose", "version", "--short"),
        "compose_files": len([name for name in (item["Config"].get("Labels") or {}).get(
            "com.docker.compose.project.config_files", "").split(",") if name]),
        "logs": log_summary(logs.stdout) if not logs.returncode else "unavailable",
    }
    if service == "worker-mcp":
        statuses = model_statuses(env)
        if statuses is None:
            details["model"] = model_probe(env)
        else:
            details["local_models"] = statuses
            details["model"] = ("available" if any(result == "available" for result in statuses.values())
                                else next(iter(statuses.values()), "unavailable"))
        details["configuration"] = worker_configuration(env)
        details["openrouter_key"] = secret_status(env, item)
        details["ledger"] = worker_ledger(item, env)
    if service == "openportfolio":
        details["api_clients"] = registry_state(item)
        details["http_status"] = [portfolio_request(item, "/healthz"), portfolio_request(item, "/api/v1/summary")]
    if service == "ck-mcp":
        details["oauth_status"] = ck_probe()
        precheck = precheck_file(item)
        details["precheck_token"] = precheck and {k: v for k, v in precheck.items() if k != "identity"}
        ds_key = deepseek_key_file(item)
        details["deepseek_key"] = ds_key and {k: v for k, v in ds_key.items() if k != "identity"}
        op_read = openportfolio_token_file(item, "read")
        op_write = openportfolio_token_file(item, "write")
        details["openportfolio_read_token"] = op_read and {k: v for k, v in op_read.items() if k != "identity"}
        details["openportfolio_write_token"] = op_write and {k: v for k, v in op_write.items() if k != "identity"}
        details["extra_hosts"] = list(host.get("ExtraHosts") or [])
        details["search_ledger"] = ck_search_ledger_status(item)
    return details


def _validate_openportfolio_ck_env(patch, extra_hosts=None):
    present = [k for k in patch if k.startswith("OPENPORTFOLIO_")]
    if not present and extra_hosts is None:
        return
    for key in present:
        ops.require(key in OPENPORTFOLIO_ENV_KEYS, "unsupported openportfolio setting")
    ops.require("OPENPORTFOLIO_URL" in patch and "OPENPORTFOLIO_OPERATORS" in patch and
                OPENPORTFOLIO_READ_ENV in patch, "incomplete openportfolio configuration")
    hostname = _openportfolio_base_url(patch["OPENPORTFOLIO_URL"])
    _validate_openportfolio_operators(patch["OPENPORTFOLIO_OPERATORS"])
    ops.require(patch[OPENPORTFOLIO_READ_ENV] == OPENPORTFOLIO_READ_TARGET,
                "invalid openportfolio read token path")
    if OPENPORTFOLIO_WRITE_ENV in patch:
        ops.require(patch[OPENPORTFOLIO_WRITE_ENV] == OPENPORTFOLIO_WRITE_TARGET,
                    "invalid openportfolio write token path")
    if "OPENPORTFOLIO_TIMEOUT_SECONDS" in patch:
        _validate_openportfolio_timeout(patch["OPENPORTFOLIO_TIMEOUT_SECONDS"])
    if extra_hosts is not None:
        _validate_openportfolio_extra_hosts(extra_hosts, hostname)


def _validate_gemini_cimd_ck_env(patch):
    if GEMINI_ALLOW_WRITE_ENV in patch:
        allow_write = patch[GEMINI_ALLOW_WRITE_ENV]
        ops.require(type(allow_write) is str and allow_write in ("true", "false"),
                    "invalid gemini allow write setting")
    present = [k for k in GEMINI_CIMD_ENV_KEYS if k in patch]
    if not present:
        return
    ops.require(len(present) == len(GEMINI_CIMD_ENV_KEYS), "incomplete gemini cimd configuration")
    client_id = patch["MCP_OAUTH_GEMINI_CLIENT_ID"]
    redirect_uri = patch["MCP_OAUTH_GEMINI_REDIRECT_URI"]
    ops.require(type(client_id) is str and type(redirect_uri) is str, "invalid gemini cimd setting")
    if client_id == "" and redirect_uri == "":
        ops.require(patch.get(GEMINI_ALLOW_WRITE_ENV) != "true",
                    "gemini write requires active gemini cimd configuration")
        return
    ops.require(len(client_id) <= 512 and len(redirect_uri) <= 512, "invalid gemini cimd setting")
    client_match = GEMINI_CIMD_CLIENT_ID_RE.fullmatch(client_id)
    redirect_match = GEMINI_CIMD_REDIRECT_URI_RE.fullmatch(redirect_uri)
    ops.require(bool(client_match) and bool(redirect_match) and client_match.group(1) == redirect_match.group(1),
                "invalid gemini cimd setting")


def validate_overlay(service, changes):
    if scoped_profile(service, changes):
        return
    allowed_fields = {"environment", "cpu_shares", "mem_limit"}
    if service == "ck-mcp":
        allowed_fields = allowed_fields | {"extra_hosts"}
    if service == "openportfolio":
        allowed_fields = allowed_fields | {"api_clients_directory"}
    ops.require(isinstance(changes, dict) and changes and
                set(changes) <= allowed_fields, "unsupported Compose field")
    ops.require(changes.get("api_clients_directory", True) is True, "invalid API registry layout")
    patch = changes.get("environment", {})
    ops.require(isinstance(patch, dict), "invalid environment")
    if service == "ck-mcp":
        _validate_openportfolio_ck_env(patch, changes.get("extra_hosts"))
        _validate_gemini_cimd_ck_env(patch)
    for key, value in patch.items():
        if service == "worker-mcp" and key.startswith(("WORKER_ROUTE_", "WORKER_ROUTES")):
            _validate_worker_setting(key, value)
            continue
        if service == "worker-mcp" and key in (
                "WORKER_REQUEST_LIMIT_USD", "WORKER_MONTH_LIMIT_USD", "WORKER_CONFIG_FILE",
                "WORKER_PROFILE_QUALITY"):
            _validate_worker_setting(key, value)
            continue
        if service == "ck-mcp" and key == PRECHECK_ENV:
            ops.require(value == PRECHECK_TARGET, "invalid precheck token path")
            continue
        if service == "ck-mcp" and key in OPENPORTFOLIO_ENV_KEYS:
            continue
        if service == "ck-mcp" and key in (*GEMINI_CIMD_ENV_KEYS, GEMINI_ALLOW_WRITE_ENV):
            continue
        if service == "ck-mcp" and key in (
                "SEARCH_MULTI_ENABLED", "SEARCH_AGGREGATION_ENABLED", "SEARCH_PROVIDER_GRANTS",
                "SEARCH_AUTO_FALLBACKS", DEEPSEEK_KEY_ENV, "DEEPSEEK_SEARCH_DAILY_LIMIT",
                "DEEPSEEK_SEARCH_MONTHLY_LIMIT", "SEARCH_PAID_MONTHLY_LIMIT_USD",
                "SEARCH_USAGE_DATABASE"):
            _validate_ck_search_setting(key, value)
            continue
        if service == "openportfolio" and key == "OPENPORTFOLIO_TRUSTED_PROXIES":
            validate_openportfolio_trusted_proxies(value)
            continue
        if service == "worker-mcp" and key == "WORKER_LOCAL_MODEL":
            ops.require(isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,126}", value),
                        "invalid model identifier")
            continue
        maximum = LIMITS.get(service, {}).get(key, 0)
        ops.require(type(value) is int and 0 < value <= maximum, "unsupported setting")
    mem_max = ops.OPENPORTFOLIO_MEM_LIMIT if service == "openportfolio" else 2147483648
    for key, low, high in (("cpu_shares", 2, 2048), ("mem_limit", 134217728, mem_max)):
        if key in changes:
            ops.require(type(changes[key]) is int and low <= changes[key] <= high, "unsafe resource limit")


def overlay(service, item, changes):
    """Translate a constrained Compose service overlay to the existing Engine spec."""
    validate_overlay(service, changes)
    if scoped_profile(service, changes):
        return
    env = environment(item)
    if service == "ck-mcp":
        ops.require("OPENPORTFOLIO_CA_FILE" not in env, "OPENPORTFOLIO_CA_FILE not permitted")
        if any(key.startswith("OPENPORTFOLIO_") for key in changes.get("environment", {})):
            # An OpenPortfolio profile is complete: omitted values are removed, not inherited.
            env = {key: value for key, value in env.items() if not key.startswith("OPENPORTFOLIO_")}
    env.update({key: str(value) for key, value in changes.get("environment", {}).items()})
    if service == "ck-mcp":
        if changes.get("environment", {}).get("MCP_OAUTH_GEMINI_CLIENT_ID") == "":
            for key in (*GEMINI_CIMD_ENV_KEYS, GEMINI_ALLOW_WRITE_ENV):
                env.pop(key, None)
        if env.get(GEMINI_ALLOW_WRITE_ENV) == "true":
            cid = env.get("MCP_OAUTH_GEMINI_CLIENT_ID", "")
            redir = env.get("MCP_OAUTH_GEMINI_REDIRECT_URI", "")
            ops.require(bool(cid) and bool(redir), "gemini write requires active gemini cimd configuration")
            _validate_gemini_cimd_ck_env({
                "MCP_OAUTH_GEMINI_CLIENT_ID": cid,
                "MCP_OAUTH_GEMINI_REDIRECT_URI": redir,
                GEMINI_ALLOW_WRITE_ENV: "true",
            })
    for unit in ("OUTPUT_TOKENS", "TIMEOUT_MS"):
        default = int(env.get("WORKER_DEFAULT_" + unit, "0"))
        maximum = int(env.get("WORKER_MAX_" + unit, str(default)))
        ops.require(default <= maximum, "default exceeds maximum")
    item["Config"]["Env"] = [key + "=" + value for key, value in env.items()]
    for key, field in (("cpu_shares", "CpuShares"), ("mem_limit", "Memory")):
        if key in changes:
            item["HostConfig"][field] = changes[key]
    if service == "ck-mcp" and "extra_hosts" in changes:
        existing_hosts = list(item["HostConfig"].get("ExtraHosts") or [])
        for entry in changes["extra_hosts"]:
            if entry not in existing_hosts:
                existing_hosts.append(entry)
        item["HostConfig"]["ExtraHosts"] = existing_hosts
    if "api_clients_directory" in changes:
        registry_to_directory(item)
        changes = {key: value for key, value in changes.items() if key != "api_clients_directory"}
    # Feed only validated primitive fields to Compose, in an empty project context.
    model = {"services": {service: dict(changes, image="nas-validation:local")}}
    rendered = json.loads(ops.docker("compose", "-p", "nas-validation",
                                     "-f", "-", "config", "--format", "json", data=ops.encode(model)))
    ops.require(list(rendered["services"]) == [service], "unexpected Compose graph")


def profiles(service):
    directory = ops.DATA / "profiles" / service
    result = {}
    for path in directory.glob("*.json"):
        data = json.loads(path.read_bytes())
        validate_overlay(service, data)
        ops.require(ops.digest(ops.encode(data)) == path.stem, "profile integrity error")
        result[path.stem] = data
    return result


def save_profile(service, data):
    validate_overlay(service, data)
    directory = ops.DATA / "profiles" / service
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    raw = ops.encode(data)
    target = directory / (ops.digest(raw) + ".json")
    temporary = directory / "candidate.tmp"
    with temporary.open("wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(target)


def repair_permissions(service):
    """Confined to immutable profiles and verified archives inside the private vault."""
    for path in [ops.DATA / "profiles" / service, *(ops.DATA / row["id"] for row in backups(service))]:
        if not path.exists():
            continue
        ops.require(path.lstat().st_uid == 0 and not path.is_symlink(), "unsafe directory")
        path.chmod(0o700)
        for file in path.iterdir():
            info = file.lstat()
            ops.require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1,
                        "unsafe vault entry")
            file.chmod(0o600)


def backups(service):
    result = []
    for folder in ops.DATA.iterdir():
        if re.fullmatch("[a-f0-9]{64}", folder.name) and (folder / "verified.json").is_file():
            report = json.loads((folder / "verified.json").read_bytes())
            if report["services"] == group(service):
                result.append({"id": folder.name, "created": int(folder.stat().st_mtime),
                               "files": len(report["archives"])})
    return sorted(result, key=lambda x: x["created"], reverse=True)


def restore(service, source_id, operation, launcher):
    """Verified, private recovery tree. Never extract into an existing live mount."""
    ops.require(any(row["id"] == source_id for row in backups(service)), "backup not found")
    folder = ops.DATA / source_id
    manifest = json.loads((folder / "verified.json").read_bytes())
    archives = manifest["archives"]
    targets = manifest.get("targets")
    if targets is not None:
        expected = {"data-%d.tar" % index: target for index, target in enumerate(ops.CLAW_DATA)}
        if "data-3.tar" in targets:
            expected["data-3.tar"] = ops.CLAW_HOME
        ops.require(service == "openclaw" and targets == expected and set(targets) == set(archives),
                    "invalid OpenClaw restore inventory")
    for name, expected in archives.items():
        ops.require(re.fullmatch(r"[a-z0-9_-]+\.tar", name) and not (folder / name).is_symlink() and
                    launcher.digest(folder / name) == expected, "backup digest mismatch")
    destination = ops.DATA / ("restore-" + operation)
    destination.mkdir(mode=0o700)
    if targets:
        with (destination / "targets.json").open("xb") as stream:
            stream.write(ops.encode(targets))
    for name in archives:
        root = destination / name[:-4]
        root.mkdir(mode=0o700)
        seen = set()
        links = []
        with tarfile.open(str(folder / name), "r:") as archive:
            for entry in archive:
                ops.archive_member(entry, links=targets is not None)
                ops.require(entry.name not in seen and (not targets or entry.name.split("/")[0] ==
                            targets[name].rsplit("/", 1)[-1]), "unexpected restore member")
                seen.add(entry.name)
                target = root.joinpath(*entry.name.split("/"))
                if entry.isdir():
                    target.mkdir(mode=0o700, parents=True, exist_ok=True)
                elif entry.issym():
                    links.append((target, entry.linkname))
                else:
                    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    with archive.extractfile(entry) as src, target.open("xb") as dst:
                        os.chmod(target, 0o600)
                        shutil.copyfileobj(src, dst)
                        dst.flush()
                        os.fsync(dst.fileno())
                # Retain owner and mode metadata separately, not privileged bits on restored files.
                with (destination / "metadata.jsonl").open("ab") as log:
                    log.write(ops.encode([name, entry.name, entry.uid, entry.gid, entry.mode]) + b"\n")
        ops.require(seen, "empty restore archive")
        link_paths = {target for target, _ in links}
        ops.require(not any(link_paths.intersection(root.joinpath(*name.split("/")).parents) for name in seen),
                    "archive member descends through a symlink")
        for target, link in links:
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            target.symlink_to(link)
    if "ck-mcp" in group(service):
        for candidate in destination.rglob("search-usage.sqlite3"):
            _lock_restored_ck_ledger(candidate)
    if hasattr(os, "O_DIRECTORY"):
        for path in (destination / "metadata.jsonl", destination / "targets.json"):
            if path.exists():
                with path.open("rb") as stream:
                    os.fsync(stream.fileno())
        for parent, _, _ in os.walk(destination, topdown=False):
            fd = os.open(parent, os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    with (destination / "complete").open("xb") as stream:
        os.fsync(stream.fileno())
    if hasattr(os, "O_DIRECTORY"):
        for directory in (destination, destination.parent):
            fd = os.open(str(directory), os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
