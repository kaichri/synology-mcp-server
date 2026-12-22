"""Fixed NAS operations. DSM Python 3.8, standard library only."""
import base64
import contextlib
import hashlib
import http.client
import ipaddress
import io
import json
import math
import os
from pathlib import Path
import posixpath
import re
import shutil
import socket
import stat
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.request

BASE = Path("/usr/local/lib/nas-ops")
DATA = Path("/volume1/@nas-ops")
DOCKER = "/var/packages/ContainerManager/target/usr/bin/docker"
SERVICES = {"ck-mcp": "synology-mcp", "worker-mcp": "worker-mcp",
            "openclaw": "openclaw-gateway"}
CLAW = "ghcr.io/openclaw/openclaw@"
CLAW_DATA = ("/home/node/.openclaw", "/home/node/.openclaw/workspace",
             "/home/node/.config/openclaw")
MAX_REQUEST = 8 * 1024 * 1024
CLAW_HOME = "/home/node"
CLAW_VOLUME = "openclaw-home"
CLAW_VOLUME_LABEL = "io.ck.nas-ops.openclaw-home"
CLAW_VERSION = "2.1.345"
# Linux x64 bytes from the verified Anthropic release manifest.
CLAW_BINARY_HASH = "ae700e8ead0ca546017716bb07d708b13647de63e0cb9218eed14f3ec59139d6"
CLAW_BINARY_SIZE = 303960936
CLAW_BINARY = CLAW_HOME + "/.local/bin/claude"
CLAW_HOME_ARCHIVE = "data-3.tar"
CLAW_HOME_FILE_LIMIT = 25000
CLAW_HOME_BYTES_LIMIT = 2 * 1024**3
CLAW_EXPORT_BYTES_LIMIT = 24 * 1024**3
CLAW_EXPORT_TIMEOUT = 240
CLAW_POLICY_TARGET = "/run/config/model-policy.json"
CLAW_MODELS = ("anthropic/claude-sonnet-5-5", "anthropic/claude-opus-5-5")
CLAW_MODEL_ENTRY = {"agentRuntime": {"id": "claude-cli"}, "params": {"fastMode": False}}
CLAW_AUTH_ENV = ("ANTHROPIC_", "OPENCLAW_LIVE_ANTHROPIC_KEY", "CLAUDE_CODE_USE_", "CLAUDE_CODE_OAUTH_TOKEN",
                 "CLAUDE_CONFIG_DIR", "CLAUDE_SECURESTORAGE_CONFIG_DIR")
CUTOVER_LABEL = "io.ck.nas-ops.cutover"
DEEPSEEK_KEY_TARGET = "/run/secrets/deepseek_search_api_key"
OPENPORTFOLIO_READ_TARGET = "/run/secrets/openportfolio_read_token"
OPENPORTFOLIO_WRITE_TARGET = "/run/secrets/openportfolio_write_token"
OPENPORTFOLIO_OWNER_HASH_TARGET = "/run/secrets/openportfolio_owner_password_hash"
OPENPORTFOLIO_API_CLIENTS_TARGET = "/run/secrets/openportfolio_api_clients"
OPENPORTFOLIO_MEM_LIMIT = 256 * 1024 * 1024
ADDABLE_BINDS = {"ck-mcp": {
    "/run/secrets/worker_precheck_token",
    DEEPSEEK_KEY_TARGET,
    CLAW_POLICY_TARGET,
    OPENPORTFOLIO_READ_TARGET,
    OPENPORTFOLIO_WRITE_TARGET,
}}
REMOVABLE_BINDS = {"ck-mcp": {OPENPORTFOLIO_WRITE_TARGET}}
# The only bind whose source may change: registry file to its fixed sibling directory.
REPLACEABLE_BINDS = {"openportfolio": {OPENPORTFOLIO_API_CLIENTS_TARGET}}
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
BACKUP_ID = re.compile(r"[0-9a-f]{64}")
SOURCE = {
    "ck-mcp": re.compile(r"(?:[a-z][a-z0-9_]*\.py|requirements\.txt)"),
    "worker-mcp": re.compile(r"(?:go\.(?:mod|sum)|(?:cmd|internal)/(?:[\w-]+/)*[\w-]+\.go)", re.ASCII),
    "openportfolio": re.compile(r"(?:go\.(?:mod|sum)|web/embed\.go|(?:cmd|internal|frontend)/"
                                r"(?:[\w-]+/)*[\w.-]+\.(?:go|sql|tsx?|js|json|css|html|svg))", re.ASCII),
}


class Rejected(ValueError):
    """Only static, non-sensitive reasons may be returned to the caller."""


def require(ok, message):
    if not ok:
        raise Rejected(message)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(value).hexdigest()


def docker(*args, timeout=30, data=b""):
    result = subprocess.run([DOCKER, *args], input=data, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=timeout, check=True)
    return result.stdout.decode().strip()


def inspect(name):
    return json.loads(docker("container", "inspect", name))[0]


def names():
    return set(docker("ps", "-a", "--format", "{{.Names}}").splitlines())


def home_path(installation=None):
    """Resolve only the managed local Docker volume with no driver mount options."""
    volumes = docker("volume", "ls", "--format", "{{.Name}}").splitlines()
    if CLAW_VOLUME not in volumes:
        return None
    volume, = json.loads(docker("volume", "inspect", CLAW_VOLUME))
    require(volume["Name"] == CLAW_VOLUME and volume["Driver"] == "local" and
            volume["Scope"] == "local" and not volume.get("Options"), "unsafe OpenClaw home volume")
    owner = (volume.get("Labels") or {}).get(CLAW_VOLUME_LABEL)
    require(bool(owner) and (installation is None or owner == installation), "foreign OpenClaw home volume")
    root = Path(docker("info", "--format", "{{.DockerRootDir}}"))
    path = Path(volume["Mountpoint"])
    require(root.is_absolute() and path == root / "volumes" / CLAW_VOLUME / "_data" and
            path.resolve(strict=True) == path and path.is_dir(), "invalid OpenClaw home mountpoint")
    return path


def home_users():
    return set(docker("ps", "-a", "--no-trunc", "-q", "--filter", "volume=" + CLAW_VOLUME).splitlines())


def valid_home_mount(mount, path):
    return (path is not None and mount.get("Type") == "volume" and mount.get("Name") == CLAW_VOLUME and
            mount.get("Driver") == "local" and mount.get("Source") == str(path) and mount.get("RW") is True)


def home_state(installation):
    """Only identity and attachment metadata enter a plan, never the home contents."""
    try:
        path = home_path(installation)
        if path is None:
            return {"present": False}
        info = path.stat()
        return {"present": True, "identity": digest(encode([info.st_dev, info.st_ino, info.st_uid,
                                                            info.st_gid, info.st_mode])),
                "users": sorted(home_users())}
    except (OSError, ValueError, subprocess.SubprocessError):
        return {"present": True, "unsafe": True}


def subscription_environment(config):
    env = dict(row.split("=", 1) for row in config.get("Env") or [])
    require(env.get("HOME") == CLAW_HOME and CLAW_HOME + "/.local/bin" in env.get("PATH", "").split(":"),
            "OpenClaw home or Claude PATH incompatible")
    require(not any(value for name, value in env.items() if name.startswith(CLAW_AUTH_ENV + ("DISABLE_UPDATES",))),
        "Anthropic authentication overrides present")
    return env


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise Rejected("Claude release download redirected")


def download_claude(target):
    url = "https://downloads.claude.ai/claude-code-releases/" + CLAW_VERSION + "/linux-x64/claude"
    opener = urllib.request.build_opener(NoRedirect())
    with opener.open(url, timeout=30) as response:
        hash_ = hashlib.sha256()
        size = 0
        while True:
            block = response.read(1024 * 1024)
            if not block:
                break
            size += len(block)
            require(size <= CLAW_BINARY_SIZE, "Claude release size mismatch")
            hash_.update(block)
            target.write(block)
        require(size == CLAW_BINARY_SIZE and hash_.hexdigest() == CLAW_BINARY_HASH,
                "Claude release digest mismatch")


@contextlib.contextmanager
def open_directory(path):
    """Open every directory component without following a symlink."""
    require(path.is_absolute() and ".." not in path.parts, "invalid directory path")
    flags = os.O_DIRECTORY | os.O_NOFOLLOW
    with contextlib.ExitStack() as stack:
        fd = os.open(path.anchor, flags)
        stack.callback(os.close, fd)
        for component in path.parts[1:]:
            fd = os.open(component, flags, dir_fd=fd)
            stack.callback(os.close, fd)
        yield fd


def verify_binary(fd):
    meta = os.fstat(fd)
    require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and meta.st_uid == 0 and
            stat.S_IMODE(meta.st_mode) == 0o555 and meta.st_size == CLAW_BINARY_SIZE, "unsafe Claude binary")
    with os.fdopen(os.dup(fd), "rb") as stream:
        checksum = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            checksum.update(block)
    require(checksum.hexdigest() == CLAW_BINARY_HASH, "Claude binary changed")


def home_stage(path, installation):
    """The only resumable partial state is a private tree created by this operation."""
    import shutil
    from tempfile import TemporaryFile

    with open_directory(path) as home:
        pinned = os.fstat(home)
        require(pinned.st_uid in (0, 1000) and not pinned.st_mode & 0o022 and
                set(os.listdir(home)) <= {".local", ".claude"}, "OpenClaw home is not a trusted staging volume")
        with contextlib.ExitStack() as stack:
            parent = home
            for name in (".local", "bin"):
                allowed = {name, ".claude"} if parent == home else {name}
                require(set(os.listdir(parent)) <= allowed, "unexpected OpenClaw staging path")
                if name not in os.listdir(parent):
                    os.mkdir(name, 0o755, dir_fd=parent)
                parent = os.open(name, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                stack.callback(os.close, parent)
                info = os.fstat(parent)
                require(info.st_uid == 0 and not info.st_mode & 0o022, "unsafe Claude binary directory")
                os.fchmod(parent, 0o755)
            require(set(os.listdir(parent)) <= {"claude", ".claude-part"}, "unexpected Claude binary files")
            if ".claude-part" in os.listdir(parent):
                partial = os.stat(".claude-part", dir_fd=parent, follow_symlinks=False)
                require(stat.S_ISREG(partial.st_mode) and partial.st_uid == 0 and partial.st_nlink == 1,
                        "unsafe interrupted Claude staging file")
                os.unlink(".claude-part", dir_fd=parent)
            if "claude" not in os.listdir(parent):
                with TemporaryFile(dir=DATA) as stage:
                    download_claude(stage)
                    stage.seek(0)
                    require(not home_users() and home_path(installation) == path and
                            os.path.samestat(pinned, path.stat()) and not os.listdir(parent),
                            "OpenClaw home changed during download")
                    fd = os.open(".claude-part", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                 0o600, dir_fd=parent)
                    with os.fdopen(fd, "wb") as target:
                        shutil.copyfileobj(stage, target)
                        target.flush()
                        os.fchmod(target.fileno(), 0o555)
                        os.fsync(target.fileno())
                    os.rename(".claude-part", "claude", src_dir_fd=parent, dst_dir_fd=parent)
            binary = os.open("claude", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            stack.callback(os.close, binary)
            verify_binary(binary)
            if ".claude" not in os.listdir(home):
                os.mkdir(".claude", 0o700, dir_fd=home)
            auth = os.open(".claude", os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=home)
            stack.callback(os.close, auth)
            require(os.fstat(auth).st_uid in (0, 1000) and not os.fstat(auth).st_mode & 0o077 and
                    not os.listdir(auth), "Claude login directory already populated or unsafe")
            os.fchown(auth, 1000, 1000)
            os.fchmod(home, 0o700)
            os.fchown(home, 1000, 1000)
            os.fsync(parent)
            os.fsync(auth)
            os.fsync(home)


def prepare_home(item, installation, migration=None):
    """Initialize an empty volume, before stopping the gateway. Never seed secrets as root."""
    config = item["Config"]
    require(config.get("User") in ("node", "1000", "1000:1000", "node:node"), "unexpected gateway user")
    subscription_environment(config)
    require(not any(m["Destination"] == CLAW_HOME for m in item["Mounts"]), "OpenClaw home already mounted")
    if migration is None:
        changes = home_changes(item["Id"])
        require(not changes, "unmanaged state exists in the container home")
    else:
        require(migration["container"] == item["Id"] and migration["image"] == item["Image"] and migration["ready"],
                "OpenClaw home inventory is not approved for this container")
    path = home_path(installation)
    if path is None:
        docker("volume", "create", "--driver", "local", "--label",
               CLAW_VOLUME_LABEL + "=" + installation, CLAW_VOLUME)
        path = home_path(installation)
    require(path is not None and not home_users(), "OpenClaw home in use")
    home_stage(path, installation)
    item["Mounts"].append({"Type": "volume", "Name": CLAW_VOLUME, "Source": str(path),
                           "Destination": CLAW_HOME, "Driver": "local", "RW": True})
    host = item["HostConfig"]
    host["Mounts"] = list(host.get("Mounts") or []) + [
        {"Type": "volume", "Source": CLAW_VOLUME, "Target": CLAW_HOME,
         "ReadOnly": False, "VolumeOptions": {"NoCopy": True}}]
    env = subscription_environment(config)
    env.update(DISABLE_AUTOUPDATER="1")
    config["Env"] = [name + "=" + value for name, value in env.items()]


def home_path_in_scope(path):
    return (path == CLAW_HOME or path.startswith(CLAW_HOME + "/")) and not any(
        path == mount or path.startswith(mount + "/") for mount in CLAW_DATA
    )


def home_changes(container_id):
    """Use Engine's structured diff so a filename cannot masquerade as another row."""
    require(re.fullmatch(r"[a-f0-9]{64}", container_id), "invalid OpenClaw container ID")
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(30)
        sock.connect("/var/run/docker.sock")
        connection = http.client.HTTPConnection("localhost")
        connection.sock = sock
        connection.request("GET", "/v1.43/containers/" + container_id + "/changes")
        response = connection.getresponse()
        require(response.status == 200, "OpenClaw container changes unavailable")
        raw = response.read(MAX_REQUEST + 1)
    require(len(raw) <= MAX_REQUEST, "OpenClaw container changes too large")
    changes = {}
    for row in json.loads(raw) or []:
        if home_path_in_scope(row["Path"]):
            require(row["Kind"] in (0, 1, 2) and row["Path"] not in changes, "invalid OpenClaw diff")
            changes[row["Path"]] = ("changed", "added", "deleted")[row["Kind"]]
    return changes


class BoundedHomeExport:
    def __init__(self, stream):
        self.stream = stream
        self.remaining = CLAW_EXPORT_BYTES_LIMIT

    def read(self, size):
        chunk = self.stream.read(min(size, self.remaining + 1))
        self.remaining -= len(chunk)
        require(self.remaining >= 0, "OpenClaw export exceeds review limit")
        return chunk


def home_classification(path, delta):
    if path == CLAW_HOME:
        return "image" if not delta else "state", "home-directory"
    relative = path[len(CLAW_HOME) + 1:]
    first = relative.split("/", 1)[0]
    if first == ".codex":
        if relative in (".codex/auth.json", ".codex/credentials.json"):
            return "state", "codex-local-authentication"
        return "state", "codex-configuration-or-local-state"
    if first in (".claude", ".claude.json") or path.startswith(CLAW_HOME + "/.config/anthropic"):
        return "state", "preexisting-claude-configuration-or-credentials"
    if first in (".cache", ".npm"):
        return "cache", "application-or-package-cache"
    if first in ("tmp", ".tmp"):
        return "temporary", "temporary-path-by-name"
    if first in (".openai", ".openrouter") or relative.startswith((".config/openai/", ".config/openrouter/")):
        return "state", "provider-configuration-or-credentials"
    if not delta:
        return "image", "existing-image-home"
    if first in (".config", ".local"):
        return "state", "per-user-configuration-or-installed-tools"
    return "state", "unclassified-preserve"


def home_member(raw):
    name = raw.name[2:] if raw.name.startswith("./") else raw.name
    path = "/" + name.rstrip("/")
    if not home_path_in_scope(path):
        return None
    require(len(path) <= 1024 and all(part not in ("", ".", "..") for part in path[1:].split("/")) and
            "\\" not in path and ":" not in path and not any(ord(ch) < 32 or ord(ch) == 127 for ch in path),
            "unsupported OpenClaw home path")
    return path


def home_public_path(path):
    def safe(component):
        if (len(component) > 40 or "@" in component or any(ord(ch) < 32 or ord(ch) == 127 for ch in component)
                or re.match(r"(?i)(sk-|gh[pousr]_|eyJ|bearer[ =]|token[=:])", component)):
            return "[redacted-" + digest(component.encode("utf-8", "surrogateescape"))[:12] + "]"
        return component

    return "/".join(safe(part) for part in path.split("/"))


def analyze_home(stream, changes, archive=None):
    """Fingerprint scoped Home entries privately, optionally archiving the same bytes."""
    rows = {}
    blockers = {}
    contents = {}
    total = 0
    with tarfile.open(fileobj=stream, mode="r|") as export:
        for member in export:
            path = home_member(member)
            if path is None:
                continue
            require(path not in rows and len(rows) < CLAW_HOME_FILE_LIMIT, "duplicate or oversized OpenClaw home")
            total += member.size
            require(0 <= member.size and total <= CLAW_HOME_BYTES_LIMIT, "OpenClaw home exceeds migration limit")
            kind = ("directory" if member.isdir() else "file" if member.isfile() else
                    "symlink" if member.issym() else "hardlink" if member.islnk() else "special")
            category, role = home_classification(path, changes.get(path))
            row = {"path": path, "type": kind, "size": member.size, "uid": member.uid, "gid": member.gid,
                   "mode": member.mode, "mtime": member.mtime, "origin": changes.get(path, "image"),
                   "category": category, "role": role}
            rows[path] = row
            if member.issym():
                row["link_fingerprint"] = digest(member.linkname.encode("utf-8", "surrogateescape"))
            reason = None
            if not (0 <= member.uid < 65535 and 0 <= member.gid < 65535 and math.isfinite(member.mtime) and
                    not member.mode & ~0o777 and kind in ("file", "directory", "symlink") and
                    (kind == "file" or member.size == 0) and (kind != "symlink" or member.mode == 0o777) and
                    not member.issparse()):
                reason = "unsupported-type-owner-or-mode"
            elif any(key not in {"path", "linkpath", "size", "mtime", "atime", "ctime", "uid", "gid", "uname", "gname"}
                     for key in member.pax_headers):
                reason = "unsupported-extended-metadata"
            elif role == "preexisting-claude-configuration-or-credentials" or path == CLAW_BINARY:
                reason = "preexisting-claude-path"
            selected = tarfile.TarInfo(path[len("/home/"):])
            selected.type = member.type
            selected.mode, selected.uid, selected.gid = member.mode, member.uid, member.gid
            selected.size, selected.mtime, selected.linkname = member.size, member.mtime, member.linkname
            if not reason:
                try:
                    archive_member(selected, links=True)
                except Rejected:
                    reason = "unsafe-symlink-or-entry"
            if reason:
                blockers[path] = reason
                continue
            if member.isfile():
                source = export.extractfile(member)
                checksum = hashlib.sha256()

                class DigestReader:
                    def read(self, size):
                        block = source.read(size)
                        checksum.update(block)
                        return block

                reader = DigestReader()
                if archive is None:
                    for _ in iter(lambda: reader.read(1024 * 1024), b""):
                        pass
                else:
                    archive.addfile(selected, reader)
                contents[path] = checksum.hexdigest()
            else:
                if archive is not None:
                    archive.addfile(selected)
                if member.issym():
                    contents[path] = member.linkname
    require(rows.get(CLAW_HOME, {}).get("type") == "directory", "OpenClaw home root missing from export")
    protective_dirs = {posixpath.dirname(x) for x in (*CLAW_DATA, CLAW_BINARY)}
    protective_dirs.add(CLAW_HOME + "/.local")
    for path in rows:
        parent = posixpath.dirname(path)
        if path != CLAW_HOME and rows.get(parent, {}).get("type") != "directory":
            blockers[path] = "missing-or-nondirectory-parent"
        if path in protective_dirs and rows[path]["type"] != "directory":
            blockers[path] = "unsafe-mount-or-cli-ancestor"
        if path in protective_dirs and rows[path]["type"] == "directory":
            row = rows[path]
            execute = 0o100 if row["uid"] == 1000 else 0o010 if row["gid"] == 1000 else 0o001
            if not row["mode"] & execute:
                blockers[path] = "gateway-cannot-traverse-directory"
    require(not any(delta != "deleted" and path not in rows for path, delta in changes.items()),
            "OpenClaw home changed during export")
    return rows, blockers, contents


def snapshot_home(item, archive=None):
    """Export a daemon-managed rootfs without reading contents of Docker mounts."""
    container_id = item["Id"]
    require(re.fullmatch(r"[a-f0-9]{64}", container_id), "invalid OpenClaw container ID")
    mounts = mount_identity(item)
    require(not any(home_path_in_scope(m["Destination"]) for m in item["Mounts"]),
            "unexpected mount inside OpenClaw home")
    changes = home_changes(container_id)
    export = subprocess.Popen([DOCKER, "container", "export", container_id], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    deadline = threading.Timer(CLAW_EXPORT_TIMEOUT, export.kill)
    deadline.start()
    try:
        with export.stdout:
            stream = BoundedHomeExport(export.stdout)
            rows, blockers, contents = analyze_home(stream, changes, archive)
            while stream.read(1024 * 1024):
                pass
        require(export.wait(timeout=15) == 0, "OpenClaw home export failed")
    finally:
        deadline.cancel()
        if export.poll() is None:
            export.kill()
            export.wait(timeout=15)
    actual = inspect(SERVICES["openclaw"])
    require(actual["Id"] == container_id and actual["Image"] == item["Image"] and
            actual["State"]["Running"] == item["State"]["Running"] and
            mount_identity(actual) == mounts and home_changes(container_id) == changes,
            "OpenClaw source changed during inventory")
    revision = digest(encode([container_id, item["Image"], mounts, rows, changes, contents]))
    return revision, rows, blockers, contents, changes


def openclaw_home_inventory(item):
    started = time.monotonic()
    revision, rows, blockers, _, changes = snapshot_home(item)
    if {m["Destination"] for m in item["Mounts"]} != set(CLAW_DATA):
        blockers[CLAW_HOME] = "unexpected-container-mount-inventory"
    try:
        require(item["Config"]["User"] in ("node", "1000", "1000:1000", "node:node"), "unexpected gateway user")
        subscription_environment(item["Config"])
    except Rejected:
        blockers.setdefault(CLAW_HOME, "gateway-user-home-path-or-auth-environment-incompatible")
    entries = []
    for path, record in sorted(rows.items()):
        row = dict(record, path=home_public_path(path), migration="blocked" if path in blockers else "copy")
        row["mode"] = format(row["mode"], "04o")
        row.pop("link_fingerprint", None)
        if path == CLAW_HOME and path not in blockers:
            row["migration"] = "new-private-root"
        if path in blockers:
            row["blocker"] = blockers[path]
        entries.append(row)
    inventory = {"revision": revision, "container": item["Id"], "image": item["Image"],
                 "excludedMounts": list(CLAW_DATA), "ready": not blockers, "entries": entries,
                 "copyBytes": sum(row["size"] for row in rows.values() if row["type"] == "file"),
                 "scanSeconds": round(time.monotonic() - started, 2),
                 "deleted": sorted(home_public_path(path) for path, delta in changes.items() if delta == "deleted")}
    require(len(encode(inventory)) <= MAX_REQUEST, "OpenClaw home inventory exceeds report limit")
    return inventory


@contextlib.contextmanager
def child_directory(root_fd, relative):
    with contextlib.ExitStack() as stack:
        parent = root_fd
        for component in relative.strip("/").split("/") if relative else ():
            parent = os.open(component, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            stack.callback(os.close, parent)
        yield parent


def home_relative(path):
    return path[len(CLAW_HOME):].lstrip("/")


def original_home_metadata(fd, row):
    os.fchown(fd, row["uid"], row["gid"])
    os.fchmod(fd, row["mode"])
    timestamp = int(row["mtime"] * 10**9)
    os.utime(fd, ns=(timestamp, timestamp))
    os.fsync(fd)


def migrate_home_archive(path, home, rows, proof, pinned_home):
    """Copy the cold, filtered archive into an unmounted, fixed managed volume."""
    expected_additions = {".local", ".local/bin", ".local/bin/claude", ".claude"}
    directories = sorted(
        (path for path, row in rows.items() if row["type"] == "directory" and path != CLAW_HOME),
        key=lambda name: (name.count("/"), name)
    )
    with open_directory(home) as root_fd, tarfile.open(str(path), "r:") as archive:
        info = os.fstat(root_fd)
        require(os.path.samestat(pinned_home, info) and info.st_uid == info.st_gid == 1000 and
                stat.S_IMODE(info.st_mode) == 0o700, "OpenClaw staging volume identity changed")
        require(set(os.listdir(root_fd)) == {".local", ".claude"}, "unexpected staged OpenClaw home entries")
        for name in directories:
            relative = home_relative(name)
            if relative in expected_additions:
                continue
            parent, child = posixpath.split(relative)
            with child_directory(root_fd, parent) as parent_fd:
                os.mkdir(child, 0o700, dir_fd=parent_fd)
        for member in archive:
            require(member.name == "node" or member.name.startswith("node/"), "unexpected home archive prefix")
            source_name = "/home/" + member.name.rstrip("/")
            row = rows.get(source_name)
            require(row is not None, "unexpected home archive entry")
            if member.isdir():
                continue
            parent, child = posixpath.split(home_relative(source_name))
            with child_directory(root_fd, parent) as parent_fd:
                if member.issym():
                    require(member.linkname == proof[source_name], "home symlink changed in archive")
                    os.symlink(member.linkname, child, dir_fd=parent_fd)
                    os.chown(child, row["uid"], row["gid"], dir_fd=parent_fd, follow_symlinks=False)
                    timestamp = int(row["mtime"] * 10**9)
                    os.utime(child, ns=(timestamp, timestamp), dir_fd=parent_fd, follow_symlinks=False)
                else:
                    require(member.isfile() and member.size == row["size"], "home file changed in archive")
                    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                    target = os.open(child, flags, 0o600, dir_fd=parent_fd)
                    with archive.extractfile(member) as source, os.fdopen(target, "wb") as stream:
                        shutil.copyfileobj(source, stream, length=1024 * 1024)
                        stream.flush()
                        original_home_metadata(stream.fileno(), row)
                os.fsync(parent_fd)
        for name in reversed(directories):
            with child_directory(root_fd, home_relative(name)) as directory:
                original_home_metadata(directory, rows[name])

        children = {"": set()}
        for relative in expected_additions | {home_relative(p) for p in rows if p != CLAW_HOME}:
            parent, child = posixpath.split(relative)
            children.setdefault(parent, set()).add(child)
        for relative in ["", ".claude", ".local", ".local/bin", *(home_relative(p) for p in directories)]:
            with child_directory(root_fd, relative) as directory:
                require(set(os.listdir(directory)) == children.get(relative, set()), "OpenClaw home copy is incomplete")
        for name, row in rows.items():
            if name == CLAW_HOME:
                continue
            parent, child = posixpath.split(home_relative(name))
            with child_directory(root_fd, parent) as parent_fd:
                info = os.stat(child, dir_fd=parent_fd, follow_symlinks=False)
                require((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) ==
                        (row["uid"], row["gid"], row["mode"]), "copied OpenClaw home metadata changed")
                if row["type"] == "symlink":
                    require(os.readlink(child, dir_fd=parent_fd) == proof[name], "copied home symlink changed")
                elif row["type"] == "file":
                    fd = os.open(child, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
                    with os.fdopen(fd, "rb") as stream:
                        value = hashlib.sha256()
                        for block in iter(lambda: stream.read(1024 * 1024), b""):
                            value.update(block)
                    require(info.st_size == row["size"] and value.hexdigest() == proof[name],
                            "copied OpenClaw home file changed")
        os.fsync(root_fd)


def copy_stopped_openclaw_home(item, plan, folder, pinned_home, roots):
    """Archive the stopped source before copying it. Do not mount a partial destination."""
    import backup

    require(not item["State"]["Running"] and not home_users() and item["Id"] == plan["container"],
            "OpenClaw source not stopped or home volume in use")
    home = home_path(plan["installation"])
    require(home is not None, "OpenClaw home volume is missing")
    folder.mkdir(mode=0o700)
    # All four layers are captured while the same original container stays stopped.
    verify_backup(folder, "openclaw", backup, roots)
    path = folder / CLAW_HOME_ARCHIVE
    with path.open("xb") as target:
        os.fchmod(target.fileno(), 0o600)
        with tarfile.open(fileobj=target, mode="w") as archive:
            revision, rows, blockers, proof, _ = snapshot_home(item, archive)
        target.flush()
        os.fsync(target.fileno())
    require(revision == plan["revision"] and not blockers, "OpenClaw home changed before the cold copy")
    manifest_path = folder / "verified.json"
    manifest = json.loads(manifest_path.read_bytes())
    require(manifest["services"] == ["openclaw"] and set(manifest["targets"].values()) == set(CLAW_DATA),
            "OpenClaw cold backup missing original mount inventory")
    manifest["archives"][CLAW_HOME_ARCHIVE] = backup.digest(path)
    manifest["targets"][CLAW_HOME_ARCHIVE] = CLAW_HOME
    temporary = folder / ".home-verified.tmp"
    with temporary.open("xb") as stream:
        stream.write(encode(manifest))
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(manifest_path)
    with open_directory(folder) as directory:
        os.fsync(directory)
    require(home_path(plan["installation"]) == home and not home_users() and
            not inspect(item["Id"])["State"]["Running"], "OpenClaw source or staging volume changed")
    migrate_home_archive(path, home, rows, proof, pinned_home)


def claude_config_revision(item):
    """Return only the live Gateway baseHash for an approved model patch."""
    try:
        state = claw_rpc(item, "config.get")
        revision = state.get("hash")
        return revision if state.get("valid") and isinstance(revision, str) and re.fullmatch(
            r"hmac-sha256:v1:[A-Za-z0-9_-]{43}", revision
        ) else None
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def claude_preflight(item, installation):
    path = home_path(installation)
    mount = next((m for m in item["Mounts"] if m["Destination"] == CLAW_HOME), {})
    require(valid_home_mount(mount, path) and
            item["Config"]["User"] in ("node", "1000", "1000:1000", "node:node"), "unqualified Claude gateway")
    subscription_environment(item["Config"])
    with open_directory(path / ".local" / "bin") as parent:
        fd = os.open("claude", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        try:
            verify_binary(fd)
        finally:
            os.close(fd)


def claw_exec(item, *args, data=b"", timeout=30):
    require(re.fullmatch("[0-9a-f]{64}", item["Id"]), "invalid OpenClaw container ID")
    return docker("exec", "--interactive", "--user", "1000:1000", "--workdir", CLAW_HOME, item["Id"], *args,
                  data=data, timeout=timeout)


def claw_rpc(item, method, params=None):
    require(method in ("config.get", "config.schema.lookup", "config.patch", "models.list", "models.authStatus",
                       "cron.list"),
            "unsupported Claude Gateway operation")
    options = ["--params", encode(params).decode()] if params is not None else []
    return json.loads(claw_exec(item, "/usr/local/bin/openclaw", "gateway", "call", method, "--json",
                               *options, timeout=30))


def claude_version(item):
    require(claw_exec(item, CLAW_BINARY, "--version") == CLAW_VERSION + " (Claude Code)",
            "unexpected Claude binary version")


def claude_login(item):
    """Attach the published subscription command only to the operator's private tty."""
    require(re.fullmatch("[0-9a-f]{64}", item["Id"]), "invalid OpenClaw container ID")
    import termios
    with open("/dev/tty", "r+b", buffering=0) as tty:
        original = termios.tcgetattr(tty)
        private = list(original)
        private[3] &= ~termios.ECHO
        termios.tcsetattr(tty, termios.TCSANOW, private)
        try:
            subprocess.run([DOCKER, "exec", "--interactive", "--tty", "--user", "1000:1000",
                            "--workdir", CLAW_HOME, item["Id"], CLAW_BINARY, "auth", "login", "--claudeai"],
                           stdin=tty, stdout=tty, stderr=tty, check=True, timeout=600)
        finally:
            termios.tcsetattr(tty, termios.TCSANOW, original)


def claude_auth(item):
    report = json.loads(claw_exec(item, CLAW_BINARY, "auth", "status", "--json"))
    require(report.get("loggedIn") is True and report.get("authMethod") == "claude.ai" and
            report.get("apiProvider") == "firstParty" and report.get("configDirectory") == CLAW_HOME + "/.claude" and
            not report.get("apiKeySource") and
            str(report.get("subscriptionType", "")).lower() in {"pro", "max", "ultra", "team", "enterprise"},
            "Claude subscription login not confirmed")
    with open_directory(home_path() / ".claude") as directory:
        meta = os.stat(".credentials.json", dir_fd=directory, follow_symlinks=False)
        require(os.fstat(directory).st_uid == 1000 and stat.S_IMODE(os.fstat(directory).st_mode) & 0o077 == 0 and
                stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and meta.st_uid == 1000 and
                stat.S_IMODE(meta.st_mode) == 0o600, "Claude credentials are not private")


def claude_models(item, before=None, check_only=False, undo=False):
    state = claw_rpc(item, "config.get")
    require(state.get("valid") and not state.get("includedPaths"), "OpenClaw config unavailable")
    if not check_only:
        require(before and state["hash"] == before, "OpenClaw config changed since approval")
    config = state["sourceConfig"]
    agents = config["agents"]["defaults"]
    current = agents.get("models", {})
    require(isinstance(current, dict), "OpenClaw model map unavailable")
    env = config.get("env", {})
    auth_profiles = config.get("auth", {}).get("profiles", {})
    require(undo or (not any(k.startswith(CLAW_AUTH_ENV)
                    for k in set(env) | set(env.get("vars", {}))) and
            not any(row.get("provider") == "anthropic" for row in auth_profiles.values()) and
            "anthropic" not in config.get("models", {}).get("providers", {})),
            "OpenClaw Anthropic credential or provider override present")
    if not undo:
        status = claw_rpc(item, "models.authStatus")
        require(not status.get("unavailable"), "OpenClaw model authentication status unavailable")
        for provider in status["providers"]:
            if provider.get("provider") in ("anthropic", "claude-cli") or provider.get("authProvider") == "anthropic":
                require(not provider.get("apiKey") and all(profile.get("type") == "oauth" and
                        profile.get("source") == "external" and profile.get("externallyManaged") is True
                        for profile in provider.get("profiles", [])), "OpenClaw contains a separate Anthropic credential")
    found = {model: current[model] for model in CLAW_MODELS if model in current}
    expected = dict.fromkeys(CLAW_MODELS, CLAW_MODEL_ENTRY)
    require(not found or found == expected, "conflicting Claude model entries")
    if check_only:
        require(found == expected, "Claude model entries not qualified")
        require(state.get("configRevisionHash") and state["configRevisionHash"] == state.get("appliedConfigHash"),
                "OpenClaw Claude configuration is not active")
        rows = claw_rpc(item, "models.list")["models"]
        ready = {row["provider"] + "/" + row["id"] for row in rows
                 if row.get("available") is True and (row.get("agentRuntime") or {}).get("id") == "claude-cli"}
        require(set(CLAW_MODELS) <= ready, "Claude model runtime is not ready")
        return
    schema = claw_rpc(item, "config.schema.lookup", {"path": "agents.defaults.models"})
    require(schema.get("reloadKind") == "hot", "Claude model patch would require a Gateway restart")
    if undo:
        require(found == expected, "expected Claude model entries missing")
        jobs = claw_rpc(item, "cron.list", {"includeDisabled": True, "limit": 100})
        require(not jobs.get("hasMore"), "cron inventory incomplete")
        references = [agents.get("model"), config["agents"].get("entries", {}),
                      config.get("channels", {}).get("modelByChannel", {}),
                      [job.get("payload", {}).get("model") for job in jobs["jobs"]],
                      [job.get("payload", {}).get("fallbacks") for job in jobs["jobs"]]]
        require(not any(model in encode(references).decode() for model in CLAW_MODELS),
                "Claude model is referenced by current configuration")
    else:
        require(not found, "Claude model entries already exist")
    patch = {"agents": {"defaults": {"models": dict.fromkeys(CLAW_MODELS) if undo else expected}}}
    claw_rpc(item, "config.patch", {"baseHash": before, "raw": encode(patch).decode()})
    after = claw_rpc(item, "config.get")
    entries = after["sourceConfig"]["agents"]["defaults"].get("models", {})
    require(all(entries.get(model) == (None if undo else expected[model]) for model in CLAW_MODELS),
            "Claude model patch requires verification")


def summary(item):
    state = item["State"]
    health = state.get("Health", {})
    return dict(id=item["Id"], image=item["Image"], status=state["Status"],
                health=health.get("Status", "none"), failing_streak=health.get("FailingStreak", 0),
                probe_exit_codes=[entry["ExitCode"] for entry in health.get("Log", [])[-5:]],
                restarts=item["RestartCount"], oom=state["OOMKilled"],
                exit_code=state["ExitCode"])


def endpoint_ipam(info):
    """Expose static IPAM metadata for plan and drift checks without inventing defaults."""
    ipam = info.get("IPAMConfig")
    if ipam in (None, {}):
        return None
    if isinstance(ipam, dict):
        return dict(sorted(ipam.items()))
    return {"unsupported": str(ipam)}


def network_identity(item):
    """Stable network and IPAM identity for plan binding, drift and candidate checks."""
    networks = (item.get("NetworkSettings") or {}).get("Networks") or {}
    return {name: {"network_id": info.get("NetworkID") or "", "ipam": endpoint_ipam(info)}
            for name, info in sorted(networks.items())}


def network_config(item):
    """Network names and IPAM configuration available before a created container starts."""
    networks = (item.get("NetworkSettings") or {}).get("Networks") or {}
    return {name: endpoint_ipam(info) for name, info in sorted(networks.items())}


def isolation(item):
    host = item["HostConfig"]
    networks = item["NetworkSettings"]["Networks"]
    mode = host["NetworkMode"]
    primary = next((name for name, info in networks.items()
                    if mode == name or (mode and mode == info.get("NetworkID"))), None)
    if mode in ("host", "none") or primary in ("host", "none"):
        primary = None
    ipc = host.get("IpcMode")
    return {
        "primary": primary,
        "ipc": ipc if ipc in ("private", "shareable", "none", "") else "unsupported",
        "no_new_privileges": any(option in ("no-new-privileges", "no-new-privileges:true",
                                             "no-new-privileges=true")
                                 for option in host.get("SecurityOpt") or []),
        "networks": network_identity(item),
    }


def static_ipv4(info):
    """Return a validated static IPv4 address, or None for a dynamic endpoint."""
    ipam = info.get("IPAMConfig")
    if ipam in (None, {}):
        return None
    require(isinstance(ipam, dict) and set(ipam) == {"IPv4Address"} and
            isinstance(ipam.get("IPv4Address"), str), "static network settings unsupported")
    value = ipam["IPv4Address"]
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        raise Rejected("static network settings unsupported")
    require(str(address) == value and not (
        address.is_unspecified or address.is_loopback or address.is_link_local or
        address.is_multicast or address.is_reserved), "static network settings unsupported")
    return value


def recipe(service, item):
    """Reuse the running container's effective configuration, never project files."""
    host = item["HostConfig"]
    config = item["Config"]
    require(not any(host.get(k) for k in (
        "Privileged", "Devices", "DeviceRequests", "CapAdd", "VolumesFrom",
        "ContainerIDFile", "Links", "PidMode", "UTSMode", "CgroupParent"
    )), "unsupported host access")
    limits = isolation(item)
    require(limits["primary"], "unknown primary network")
    require(limits["ipc"] != "unsupported", "unsupported IPC namespace")
    require(limits["no_new_privileges"], "missing no-new-privileges")
    host = dict(host, NetworkMode=limits["primary"])
    require(config.get("User", "").split(":")[0] not in ("", "root", "0"),
            "container must run unprivileged")
    require(host["RestartPolicy"]["Name"] in ("unless-stopped", "no"),
            "unsafe restart policy")
    mounts = {}
    for mount in item["Mounts"]:
        if mount["Type"] == "tmpfs":
            continue
        target = mount["Destination"]
        require(mount["Type"] in ("bind", "volume") and target not in mounts,
                "unexpected mount")
        if mount["Type"] == "bind":
            path = Path(mount["Source"])
            require(path.is_absolute() and path.resolve(strict=True) == path and
                    (path.is_dir() or path.is_file()) and
                    (not mount["RW"] or (service == "openclaw" and target in CLAW_DATA)
                     or (service == "ck-mcp" and target == "/openclaw-job-configs")),
                    "unsafe bind mount")
        mounts[target] = mount["Source"]
    if service == "openclaw":
        require(set(CLAW_DATA) <= set(mounts), "OpenClaw data mounts missing")
        if CLAW_HOME in mounts:
            home = next(m for m in item["Mounts"] if m["Destination"] == CLAW_HOME)
            require(valid_home_mount(home, home_path()), "invalid OpenClaw home attachment")
    elif service == "openportfolio":
        import resources
        require(config.get("User") in ("10001", "10001:10001") and host["ReadonlyRootfs"] and
                "ALL" in (host.get("CapDrop") or []) and
                0 < (host.get("Memory") or 0) <= OPENPORTFOLIO_MEM_LIMIT,
                "unsafe portfolio hardening or memory limit")
        for group in (host.get("PortBindings") or {}).values():
            for entry in group or []:
                require(entry.get("HostIp") == "127.0.0.1", "portfolio port must bind loopback only")
        allowed_volumes = {"/data", "/backups"}
        allowed_secrets = {OPENPORTFOLIO_OWNER_HASH_TARGET, OPENPORTFOLIO_API_CLIENTS_TARGET}
        require("/data" in mounts and set(mounts) <= (allowed_volumes | allowed_secrets),
                "unexpected portfolio storage")
        for mount in item["Mounts"]:
            if mount["Type"] == "tmpfs":
                continue
            target = mount["Destination"]
            if target in allowed_volumes:
                require(mount["Type"] == "volume", "portfolio data/backup mount must be a named volume")
            elif target in allowed_secrets:
                require(mount["Type"] == "bind" and not mount["RW"], "portfolio secret must be a read-only bind")
            else:
                raise Rejected("unexpected portfolio storage")
        env = dict(entry.split("=", 1) for entry in config.get("Env") or [] if "=" in entry)
        resources.validate_openportfolio_trusted_proxies(env.get("OPENPORTFOLIO_TRUSTED_PROXIES"))
    elif service in SOURCE:
        require("ck-worker-internal" in item["NetworkSettings"]["Networks"] and
                "/data" in mounts, "missing network or data volume")
        if service == "ck-mcp" and CLAW_POLICY_TARGET in mounts:
            import resources
            policy = next(m for m in item["Mounts"] if m["Destination"] == CLAW_POLICY_TARGET)
            require(policy["Type"] == "bind" and not policy["RW"] and
                    policy["Source"] == str(resources.claude_policy_file()), "invalid Claude policy attachment")
    endpoints = {}
    for network, info in item["NetworkSettings"]["Networks"].items():
        require(not info.get("Links") and not info.get("DriverOpts"),
                "static network settings unsupported")
        static = static_ipv4(info)
        require(static is None or (service == "openportfolio" and network == limits["primary"]),
                "static network settings unsupported")
        aliases = [a for a in info.get("Aliases") or [] if a != item["Id"][:12]]
        endpoint = {"Aliases": aliases}
        if static is not None:
            endpoint["IPAMConfig"] = {"IPv4Address": static}
        endpoints[network] = endpoint
    spec = dict(config, HostConfig=host, NetworkingConfig={"EndpointsConfig": endpoints})
    spec.pop("Image")
    if spec["Hostname"] == item["Id"][:12]:
        spec["Hostname"] = ""
    # Compose stores the image ID in a generated label.
    spec["Labels"] = dict(spec.get("Labels") or {})
    spec["Labels"].pop("com.docker.compose.image", None)
    return spec


def mount_identity(item):
    """Pin endpoints including bind inodes. Never read credentials into a plan."""
    mounts = {}
    for mount in item["Mounts"]:
        entry = [mount["Type"], mount["Source"], mount["RW"]]
        if mount["Type"] == "bind" or (mount["Type"] == "volume" and mount.get("Name") == CLAW_VOLUME):
            path = Path(mount["Source"])
            require(path.resolve(strict=True) == path, "redirected bind")
            info = path.lstat()
            entry.extend([info.st_dev, info.st_ino])
        mounts[mount["Destination"]] = entry
    return digest(encode(mounts))


def context(service, payload):
    """Rebuild a small regular-file-only Docker context. No uploaded archive extraction."""
    require(set(payload) == {"revision", "files"} and
            re.fullmatch("[0-9a-f]{40}", payload["revision"]), "invalid source revision")
    files = payload["files"]
    require(isinstance(files, dict) and 0 < len(files) <= 512, "invalid source inventory")
    required = {"ck-mcp": {"requirements.txt", "server.py", "search_usage.py",
                           "search_providers.py", "search_router.py", "search_merge.py",
                           "openportfolio_client.py"},
                "worker-mcp": {"go.mod", "go.sum", "cmd/worker-mcp/main.go"},
                "openportfolio": {"go.mod", "go.sum", "web/embed.go", "frontend/package.json"}}[service]
    require(required <= set(files), "incomplete source")
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as archive:
        for name, value in files.items():
            require(len(name) <= 160 and SOURCE[service].fullmatch(name), "unsupported source")
            content = base64.b64decode(value, validate=True)
            require(not name.endswith(".go") or b"\r\n" not in content, "CRLF Go source rejected")
            entry = tarfile.TarInfo(name)
            entry.size = len(content)
            archive.addfile(entry, io.BytesIO(content))
        archive.add(str(BASE / (service + ".Dockerfile")), arcname="Dockerfile")
    return output.getvalue()


def candidate(service, payload, build_context):
    if service == "openclaw":
        reference = CLAW + payload
        docker("pull", reference, timeout=900)
    else:
        revision = payload["revision"]
        reference = "nas-ops-" + service + ":" + revision
        options = []
        if service in ("ck-mcp", "worker-mcp"):
            options = ["--build-arg", "SOURCE_SHA=" + revision,
                       "--build-arg", "VERSION=git-" + revision[:12]]
        elif service == "openportfolio":
            options = ["--build-arg", "OPENPORTFOLIO_REVISION=" + revision,
                       "--build-arg", "OPENPORTFOLIO_VERSION=git-" + revision[:12]]
        docker("build", "-q", "-t", reference, *options, "-", data=build_context, timeout=1800)
    image = json.loads(docker("image", "inspect", reference))[0]
    require(DIGEST.fullmatch(image["Id"]) and not image["Config"].get("Volumes"),
            "unsupported candidate volumes or id")
    return image["Id"]


def engine_create(name, body):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(90)
        sock.connect("/var/run/docker.sock")
        conn = http.client.HTTPConnection("localhost")
        conn.sock = sock
        conn.request("POST", "/v1.43/containers/create?name=" + name,
                     body=encode(body), headers={"Content-Type": "application/json"})
        response = conn.getresponse()
        require(response.status == 201, "container create failed")
        return json.load(response)["Id"]


def create(name, spec, image, checkpoint):
    """Engine 24 accepts only one endpoint at create time."""
    primary = spec["HostConfig"]["NetworkMode"]
    networks = spec["NetworkingConfig"]["EndpointsConfig"]
    body = dict(spec, Image=image, NetworkingConfig={"EndpointsConfig": {primary: networks[primary]}})
    body["Labels"]["com.docker.compose.image"] = image
    created = engine_create(name, body)
    checkpoint(created)
    for network, info in networks.items():
        if network != primary:
            aliases = []
            for alias in info["Aliases"]:
                aliases.extend(["--alias", alias])
            docker("network", "connect", *aliases, "--", network, created)
    return created


def archive_member(member, links=False):
    """Portable relative archive paths; never extract through a link."""
    parts = member.name.split("/")
    require(parts and all(part not in ("", ".", "..") for part in parts) and
            "\\" not in member.name and ":" not in member.name, "invalid archive member path")
    if links and member.issym():
        target = member.linkname
        resolved = posixpath.normpath(posixpath.join(posixpath.dirname(member.name), target))
        require(bool(target) and not target.startswith("/") and "\\" not in target and ":" not in target and
                ".." not in target.split("/") and
                resolved.split("/")[0] == parts[0], "unsafe backup symlink")
    else:
        require(member.isfile() or member.isdir(), "unsupported archive member")


def archive_tree(source, path, excluded, root_name, pinned=None):
    """Archive one stopped, pinned layer. Skip mount targets owned by other archives."""
    require(source.is_absolute() and source.resolve(strict=True) == source and source.is_dir(),
            "backup source is not a regular directory")

    def add(archive, parent, entry, name, relative):
        if relative in excluded:
            return
        before = os.stat(entry, dir_fd=parent, follow_symlinks=False)
        if root_name == "node" and relative == (".claude", ".credentials.json"):
            require(stat.S_ISREG(before.st_mode) and before.st_uid == 1000 and
                    stat.S_IMODE(before.st_mode) == 0o600, "Claude backup credentials not private")
        member = tarfile.TarInfo(name)
        member.mode = stat.S_IMODE(before.st_mode)
        member.uid, member.gid, member.mtime = before.st_uid, before.st_gid, before.st_mtime
        if stat.S_ISDIR(before.st_mode):
            fd = os.open(entry, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            try:
                require(os.path.samestat(before, os.fstat(fd)), "backup directory changed")
                member.type = tarfile.DIRTYPE
                archive_member(member)
                archive.addfile(member)
                for child in sorted(os.listdir(fd)):
                    add(archive, fd, child, name + "/" + child, relative + (child,))
                require(before.st_mtime_ns == os.fstat(fd).st_mtime_ns, "backup directory changed while reading")
            finally:
                os.close(fd)
        elif stat.S_ISLNK(before.st_mode):
            member.type = tarfile.SYMTYPE
            member.linkname = os.readlink(entry, dir_fd=parent)
            archive_member(member, links=True)
            archive.addfile(member)
        else:
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "unsafe backup regular file")
            member.size = before.st_size
            archive_member(member)
            fd = os.open(entry, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            with os.fdopen(fd, "rb") as stream:
                opened = os.fstat(stream.fileno())
                require(os.path.samestat(before, opened) and opened.st_size == member.size,
                        "backup file changed")
                archive.addfile(member, stream)
                after = os.fstat(stream.fileno())
                require(opened.st_mtime_ns == after.st_mtime_ns and opened.st_ctime_ns == after.st_ctime_ns,
                        "backup file changed while reading")

    with open_directory(source) as source_fd, path.open("xb") as stream:
        require(pinned is None or os.path.samestat(pinned, os.fstat(source_fd)), "backup root changed")
        os.chmod(path, 0o600)
        with tarfile.open(fileobj=stream, mode="w") as archive:
            add(archive, source_fd, ".", root_name, ())
        stream.flush()
        os.fsync(stream.fileno())


def openclaw_archives(folder, item, roots):
    require(not item["State"]["Running"], "OpenClaw must be stopped before archiving")
    mounts = {m["Destination"]: m for m in item["Mounts"]}
    paths = (*CLAW_DATA, CLAW_HOME) if CLAW_HOME in mounts else CLAW_DATA
    require(set(paths) <= set(mounts) and not (set(mounts) - set(paths)),
            "unaccounted OpenClaw mount in backup")
    if CLAW_HOME in mounts:
        home = home_path()
        require(valid_home_mount(mounts[CLAW_HOME], home) and
                not docker("ps", "-q", "--filter", "volume=" + CLAW_VOLUME),
                "OpenClaw home is still in use or unsafe")
        require(home.stat().st_uid == 1000 and not home.stat().st_mode & 0o077,
                "OpenClaw home is not private")
    result = {}
    for index, target in enumerate(paths):
        source = Path(mounts[target]["Source"])
        excluded = {tuple(other[len(target) + 1:].split("/")) for other in paths if other.startswith(target + "/")}
        name = "data-%d.tar" % index
        archive_tree(source, folder / name, excluded, target.rsplit("/", 1)[-1], roots[target])
        result[name] = target
    return result


def verify_backup(folder, service, launcher, roots=None):
    import resources

    targets = None
    paths = ("/data",) if service == "openportfolio" else None
    if service == "openclaw":
        targets = openclaw_archives(folder, inspect(SERVICES[service]), roots)
    elif paths:
        for index, target in enumerate(paths):
            path = folder / ("data-%d.tar" % index)
            with path.open("xb") as stream:
                subprocess.run([DOCKER, "cp", "-a", SERVICES[service] + ":" + target, "-"],
                               stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.DEVNULL,
                               check=True, timeout=1200)
                os.fsync(stream.fileno())
            with tarfile.open(str(path), "r:") as archive:
                require(archive.next() is not None, "empty data archive")
                for member in archive:
                    require(not member.isdev() and not member.name.startswith("/") and
                            ".." not in Path(member.name).parts, "invalid archive")
    else:
        for source, volume, database, oauth in launcher.locate(DOCKER):
            launcher.snapshot(source, folder, volume, database, oauth)
    report = {p.name: launcher.digest(p) for p in folder.glob("*.tar")}
    require(len(report) == (len(targets or paths) if targets or paths else 2), "missing archives")
    manifest = {"archives": report, "services": resources.group(service)}
    if targets:
        manifest["targets"] = targets
    with (folder / ".verified.tmp").open("xb") as stream:
        stream.write(encode(manifest))
        stream.flush()
        os.fsync(stream.fileno())
    (folder / ".verified.tmp").replace(folder / "verified.json")
    for directory in (folder, folder.parent):
        fd = os.open(str(directory), os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def backup(service, op, launcher, release):
    import resources

    group = resources.group(service)
    folder = DATA / op
    folder.mkdir(mode=0o700)
    running = {s: inspect(SERVICES[s]) for s in group}
    roots = None
    if service == "openclaw":
        mounts = running[service]["Mounts"]
        roots = {m["Destination"]: Path(m["Source"]).lstat() for m in mounts}
        pinned_mounts = mount_identity(running[service])
    try:
        for key, item in running.items():
            if item["State"]["Running"]:
                docker("stop", "--time", "30", item["Id"], timeout=90)
        if service == "openclaw":
            stopped = inspect(SERVICES[service])
            require(stopped["Id"] == running[service]["Id"] and mount_identity(stopped) == pinned_mounts,
                    "OpenClaw backup mounts changed")
            verify_backup(folder, service, launcher, roots)
        else:
            verify_backup(folder, service, launcher)
    finally:
        failed = []
        for key, item in reversed(list(running.items())):
            if item["State"]["Running"]:
                try:
                    docker("start", item["Id"], timeout=90)
                    release.healthy({"container": SERVICES[key]}, item["Image"], wait=125)
                except Exception:
                    failed.append(key)
        require(not failed, "restart after backup failed")


def switch(service, image, old, release, checkpoint, home_migration=None, backup_folder=None):
    name = SERVICES[service]
    profile = {"container": name}
    bindings = release.runtime(profile)
    spec = recipe(service, old)
    running = inspect(name)
    require(running["Id"] == old["Id"] and
            network_identity(running) == network_identity(old), "container changed")
    # A configure can only add the two fixed CK binds or the fixed OpenClaw named volume.
    before = {m["Destination"]: m for m in running["Mounts"]}
    planned = {m["Destination"]: m for m in old["Mounts"]}
    replaced = {d for d in set(before) & set(planned) if before[d] != planned[d]}
    added = (set(planned) - set(before)) | replaced
    removed = (set(before) - set(planned)) | replaced
    def allowed(destination, mount):
        if service == "openclaw" and destination == CLAW_HOME:
            return valid_home_mount(mount, home_path())
        if destination in REPLACEABLE_BINDS.get(service, set()):
            import resources
            return (mount["Type"] == "bind" and not mount["RW"] and
                    mount["Source"] == resources.registry_directory(before[destination]["Source"]))
        return (destination in ADDABLE_BINDS.get(service, set()) and mount["Type"] == "bind" and not mount["RW"])

    require(replaced <= REPLACEABLE_BINDS.get(service, set()) and
            removed - replaced <= REMOVABLE_BINDS.get(service, set()) and
            all(planned.get(d) == m for d, m in before.items() if d not in removed) and
            all(allowed(d, planned[d]) for d in added),
            "unexpected mount change")
    expected_mounts = mount_identity(old)
    if home_migration is not None:
        require(service == "openclaw" and added == {CLAW_HOME} and backup_folder is not None,
                "OpenClaw cold migration outside approved scope")
        planned_home = home_path(home_migration["installation"])
        require(valid_home_mount(planned[CLAW_HOME], planned_home) and not home_users(),
                "OpenClaw staging home is not isolated")
        pinned_home = planned_home.stat()
        roots = {m["Destination"]: Path(m["Source"]).lstat() for m in running["Mounts"]}
    docker("stop", "--time", "30", old["Id"], timeout=90)
    if home_migration is not None:
        # Inspect the original container without the planned Home attachment.
        original = inspect(name)
        require(original["Id"] == running["Id"] and mount_identity(original) == mount_identity(running),
                "OpenClaw changed after stopping")
        copy_stopped_openclaw_home(original, home_migration, backup_folder, pinned_home, roots)
    docker("rename", old["Id"], name + "-nas-previous")
    created = create(name, spec, image, checkpoint)
    check = inspect(created)
    require(check["Image"] == image and check["HostConfig"]["PortBindings"] ==
            old["HostConfig"]["PortBindings"] and check["HostConfig"].get("ExtraHosts") ==
            old["HostConfig"].get("ExtraHosts") and check["Config"]["User"] ==
            old["Config"]["User"] and mount_identity(check) == expected_mounts and
            network_config(check) == network_config(old),
            "candidate mismatch")
    if spec["Labels"].get(CUTOVER_LABEL):
        require((check["Config"].get("Labels") or {}).get(CUTOVER_LABEL) == spec["Labels"][CUTOVER_LABEL] and
            all(check["HostConfig"].get(key) == old["HostConfig"].get(key) for key in (
            "IpcMode", "SecurityOpt", "Privileged", "ReadonlyRootfs", "CapAdd", "CapDrop", "Devices",
            "DeviceRequests", "PidMode", "UTSMode", "RestartPolicy", "Dns", "Binds", "Tmpfs")) and
            all(check["Config"].get(key) == spec.get(key) for key in (
                "Env", "Entrypoint", "Cmd", "Healthcheck", "WorkingDir", "User")),
            "candidate security or process settings changed")
    recipe(service, check)
    docker("start", created, timeout=90)
    release.healthy(profile, image, wait=125)
    started = inspect(name)
    require(network_identity(started) == network_identity(old), "candidate network mismatch")
    after = release.runtime(profile)
    extra = [m for m in after["mounts"] if m["Destination"] in added]
    after["mounts"] = [m for m in after["mounts"] if m["Destination"] not in added]
    bindings["mounts"] = [m for m in bindings["mounts"] if m["Destination"] not in removed]
    require(after == bindings and len(extra) == len(added) and
            all(allowed(m["Destination"], m) and m["Source"] == planned[m["Destination"]]["Source"]
                for m in extra), "runtime bindings changed")
    require(mount_identity(inspect(name)) == expected_mounts, "runtime mount pin changed")


def downgrade_worker_ledger(current, previous):
    """Convert a v0.0.6 schema 3 ledger back to schema 2 before an older image
    starts. Images without the contract label never wrote schema 3. A current
    image without it needs no conversion. A predecessor with the same contract
    reads schema 3 itself, so the ledger stays as it is; the conversion would
    also refuse an unresolved order and leave the Worker stopped. Failure stops
    the rollback before the old container is renamed or started."""
    key = "worker-mcp.ledger-downgrade"
    support = (current["Config"].get("Labels") or {}).get(key)
    if support is None or (previous["Config"].get("Labels") or {}).get(key) == support == "3-to-2":
        return None
    require(support == "3-to-2", "unsupported ledger downgrade contract")
    data = next((m for m in current["Mounts"]
                 if m["Destination"] == "/data" and m["Type"] == "volume"), None)
    require(data and data.get("Source"), "worker data volume missing")
    env = dict(entry.split("=", 1) for entry in current["Config"].get("Env") or []
               if "=" in entry)
    database = env.get("WORKER_DB_PATH", "/data/worker.sqlite3")
    require(database == "/data/worker.sqlite3" or
            (database.startswith("/data/") and ".." not in Path(database).parts),
            "unsupported worker database path")
    user = current["Config"].get("User", "")
    require(user and user.split(":")[0] not in ("", "root", "0"),
            "worker container must run unprivileged")
    return docker("run", "--rm", "--network", "none", "--read-only",
                  "--security-opt", "no-new-privileges", "--user", user,
                  "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m",
                  "--volume", data["Source"] + ":/data",
                  current["Image"], "downgrade", database, timeout=300)


def ck_search_ledger(item, subcommand, *extra_args):
    """Run one bounded search_usage.py command as unprivileged UID 10001 without network."""
    require(subcommand in ("status", "lock", "restore-lock", "unlock"), "unsupported ledger command")
    data = next((m for m in item["Mounts"]
                 if m["Destination"] == "/data" and m["Type"] == "volume"), None)
    require(data and data.get("Source"), "ck-mcp data volume missing")
    env = dict(entry.split("=", 1) for entry in item["Config"].get("Env") or []
               if "=" in entry)
    database = env.get("SEARCH_USAGE_DATABASE", "/data/search-usage.sqlite3")
    require(database == "/data/search-usage.sqlite3" or
            (database.startswith("/data/") and ".." not in Path(database).parts),
            "unsupported search ledger path")
    user = item["Config"].get("User", "")
    require(user and user.split(":")[0] not in ("", "root", "0"),
            "ck-mcp container must run unprivileged")
    raw = docker("run", "--rm", "--network", "none", "--read-only",
                 "--security-opt", "no-new-privileges", "--user", user,
                 "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m",
                 "--volume", data["Source"] + ":/data",
                 item["Image"], "python", "search_usage.py", "--db", database,
                 subcommand, *extra_args, timeout=120)
    return json.loads(raw) if raw else {}


def rollback(service, previous, current, release, checkpoint):
    name = SERVICES[service]
    if current:
        require(current["Id"] != previous["Id"], "invalid predecessor")
        docker("stop", "--time", "30", current["Id"], timeout=90)
        if service == "worker-mcp":
            downgrade_worker_ledger(current, previous)
        docker("rename", current["Id"], name + "-nas-failed")
    docker("rename", previous["Id"], name)
    checkpoint(previous["Id"])
    docker("start", previous["Id"], timeout=90)
    release.healthy({"container": name}, previous["Image"], wait=125)


def replace_data(service, item, folder, operation):
    """Put the verified backup into the stopped data volume. The replaced data stays beside it."""
    import resources

    mount = next((m for m in item["Mounts"] if m["Destination"] == "/data"), {})
    require(mount.get("Type") == "volume" and mount.get("Name"), "service has no restorable data volume")
    source = Path(mount["Source"])
    require(not docker("ps", "-q", "--filter", "volume=" + mount["Name"]), "data volume is still in use")
    if not source.exists():
        # A crash between the two renames left only the retired copy. Undo it and start over.
        retired = sorted(source.parent.glob("nas-retired-*"), key=lambda path: path.stat().st_ctime_ns)
        require(retired, "data volume is missing")
        retired[-1].rename(source)
    require(source.resolve(strict=True) == source and source.is_dir(), "invalid data volume")
    archive_path = next((folder / name for name in (mount["Name"] + ".tar", "data-0.tar")
                         if (folder / name).is_file()), None)
    require(archive_path is not None, "backup has no archive for this volume")
    staging = source.with_name("nas-restore-" + operation[:12])
    retired = source.with_name("nas-retired-" + operation[:12])
    require(not os.path.lexists(str(staging)) and not os.path.lexists(str(retired)), "restore staging exists")
    staging.mkdir(mode=0o700)
    directories = []
    with tarfile.open(str(archive_path), "r:") as archive:
        for member in archive:
            archive_member(member)
            target = staging.joinpath(*member.name.split("/")[1:])
            if member.isdir():
                target.mkdir(mode=0o700, exist_ok=target == staging)
                directories.append((target, member))
                continue
            require(target != staging, "unexpected backup root")
            with archive.extractfile(member) as stream, target.open("xb") as output:
                shutil.copyfileobj(stream, output, length=1024 * 1024)
                output.flush()
                os.fchown(output.fileno(), member.uid, member.gid)
                os.fchmod(output.fileno(), member.mode & 0o777)
                os.fsync(output.fileno())
    require(directories and directories[0][0] == staging, "backup root missing")
    if service == "ck-mcp":
        resources._lock_restored_ck_ledger(staging / "search-usage.sqlite3")
    for target, member in reversed(directories):
        os.chown(str(target), member.uid, member.gid)
        target.chmod(member.mode & 0o777)
    source.rename(retired)
    try:
        staging.rename(source)
    except OSError:
        retired.rename(source)
        raise
    with open_directory(source.parent) as directory:
        os.fsync(directory)
    return retired.name
