"""One-shot, hash-approved update of the installed NAS administration.

The script runs from an in-memory bundle through the existing interactive
bootstrap console. It replaces only root-owned helper files and pinned recipes,
updates the integrity baseline, and restores a root-private backup on failure.
It installs no new sudo rule, listener, account or persistent update helper.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
import time

BASE = Path("/usr/local/lib/nas-ops")
DATA = Path("/volume1/@nas-ops")
POLICY = Path("/etc/sudoers.d/nas-ops")
SUDO = "/usr/bin/sudo"
NAME = re.compile(r"[A-Za-z0-9_.-]+")


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def is_root():
    return getattr(os, "geteuid", lambda: 1)() == 0


def account(user):
    import pwd
    return pwd.getpwnam(user)


def fsync_dir(path):
    if not hasattr(os, "O_DIRECTORY"):
        return
    fd = os.open(str(path), os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_atomic(path, value, mode):
    temporary = path.with_name("." + path.name + ".update-" + secrets.token_hex(4))
    with temporary.open("xb") as stream:
        stream.write(value)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(temporary, mode)
    os.replace(temporary, path)


def inventory(base):
    result = {}
    for path in sorted(base.iterdir()):
        if path.name == "baseline.json":
            continue
        check(path.is_file() and not path.is_symlink(), "non-regular installed entry " + path.name)
        result[path.name] = digest(path.read_bytes())
    return result


def demote(user, account):
    def drop():
        os.initgroups(user, account.pw_gid)
        os.setgid(account.pw_gid)
        os.setuid(account.pw_uid)
    return drop


def read_status(user):
    entry = account(user)
    result = subprocess.run([SUDO, "-n", "-k", "--", str(BASE / "read")],
                            input=b'{"action":"status"}', stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, preexec_fn=demote(user, entry),
                            timeout=60)
    check(result.returncode == 0, "noninteractive status self-test failed")
    return json.loads(result.stdout)


def write_selftest(user):
    entry = account(user)
    result = subprocess.run([SUDO, "-n", "-k", "--", str(BASE / "write")],
                            input=b"", stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            preexec_fn=demote(user, entry), timeout=60)
    check(result.returncode == 1 and json.loads(result.stdout).get("error") == "JSONDecodeError",
          "invalid write self-test failed")


def prepare_environment():
    os.umask(0o077)
    os.chdir("/")
    os.environ.clear()
    os.environ.update(PATH="/usr/bin:/bin:/usr/local/bin", HOME=str(BASE),
                      DOCKER_HOST="unix:///var/run/docker.sock", LC_ALL="C")


def verify_status(status, baseline):
    check(status.get("qualified") and status.get("integrity"), "administration is not qualified")
    check(status.get("pending") is None, "open operation blocks the update")
    check(status.get("installation") == baseline["installation"], "installation changed")
    for service in baseline["containers"]:
        info = status["services"].get(service) or {}
        current = info.get("current") or {}
        # baseline["containers"] records the install-time IDs. A deploy or
        # rollback legitimately replaces a container and moves state.current;
        # "managed" is the authoritative comparison against state.current.
        check(info.get("managed") and info.get("mounts_match") and
              current.get("status") == "running" and
              isinstance(current.get("id"), str) and
              re.fullmatch("[0-9a-f]{64}", current["id"]),
              "managed service changed: " + service)


def acquire_locks():
    import fcntl

    handles = []
    try:
        for path in (DATA / "lock", "/tmp/worker-install.lock", "/tmp/ck-gateway.lock"):
            fd = os.open(str(path), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            handles.append(fd)
            check(os.fstat(fd).st_uid == 0, "foreign lock")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return handles
    except BaseException:
        for fd in handles:
            os.close(fd)
        raise


def make_backup(base, data):
    target = data / ("admin-update-" + time.strftime("%Y%m%d-%H%M%S", time.gmtime())
                     + "-" + secrets.token_hex(4))
    target.mkdir(mode=0o700)
    for path in sorted(base.iterdir()):
        check(path.is_file() and not path.is_symlink(), "unsafe installed entry " + path.name)
        destination = target / path.name
        with path.open("rb") as source, destination.open("xb") as stream:
            shutil.copyfileobj(source, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(destination, stat.S_IMODE(path.lstat().st_mode))
    fsync_dir(target)
    return target


def restore(base, backup):
    keep = {path.name for path in backup.iterdir()}
    for path in base.iterdir():
        if path.name not in keep:
            check(path.is_file() and not path.is_symlink(), "unexpected installed entry " + path.name)
            path.unlink()
    for name in sorted(keep):
        source = backup / name
        write_atomic(base / name, source.read_bytes(), stat.S_IMODE(source.lstat().st_mode))
    fsync_dir(base)


def audit(**record):
    record["time"] = int(time.time())
    with (DATA / "audit.jsonl").open("ab") as stream:
        stream.write(encode(record) + b"\n")
        stream.flush()
        os.fsync(stream.fileno())


def update(payload):
    check(is_root(), "root required")
    user = os.environ.get("SUDO_USER", "")
    check(re.fullmatch("[a-z_][a-z0-9_-]{0,31}", user), "use named administrative account")
    entry = account(user)
    check(entry.pw_uid != 0, "use a non-root administrative account")
    prepare_environment()
    files = payload.get("files", {})
    old = payload.get("old", {})
    new = payload.get("new", {})
    check(isinstance(files, dict) and isinstance(old, dict) and isinstance(new, dict) and
          set(files) == set(old) == set(new) and files, "invalid update inventory")
    expected_old = {}
    expected_new = {}
    decoded = {}
    for name, value in files.items():
        check(isinstance(name, str) and NAME.fullmatch(name), "invalid installed name")
        check(isinstance(value, str) and isinstance(new.get(name), str), "invalid file encoding")
        content = base64.b64decode(value, validate=True)
        check(digest(content) == new[name], "new file hash mismatch")
        decoded[name] = content
        expected_old[name] = old[name]
        expected_new[name] = new[name]
    check(BASE.is_dir() and DATA.is_dir() and POLICY.is_file(), "incomplete installation")
    policy = POLICY.read_text()
    for action in ("read", "write"):
        check('%s ALL=(root) NOPASSWD: NOSETENV: %s ""' % (user, BASE / action) in policy.splitlines(),
              "sudo policy does not match")
    handles = acquire_locks()
    try:
        before = read_status(user)
        baseline_path = BASE / "baseline.json"
        baseline = json.loads(baseline_path.read_bytes())
        verify_status(before, baseline)
        if "binding" in payload:
            binding = {name: before.get(name) for name in ("generation", "installation", "platform", "pending")}
            binding["containers"] = {name: (row.get("current") or {}).get("id")
                                     for name, row in before["services"].items()}
            check(binding == payload["binding"], "NAS update status changed since approval")
        for name, expected in expected_old.items():
            path = BASE / name
            check(path.is_file() and not path.is_symlink() and path.lstat().st_uid == 0,
                  "unsafe installed file " + name)
            check(digest(path.read_bytes()) == expected, "unexpected installed file " + name)
        backup = make_backup(BASE, DATA)
        audit(action="admin-update", result="started", backup=backup.name,
              files=expected_new, installation=baseline["installation"])
        try:
            staged = []
            for name in sorted(decoded):
                old_path = BASE / name
                mode = stat.S_IMODE(old_path.lstat().st_mode) & 0o777
                temporary = BASE / ("." + name + ".update-" + secrets.token_hex(4))
                with temporary.open("xb") as stream:
                    stream.write(decoded[name])
                    stream.flush()
                    os.fsync(stream.fileno())
                os.chmod(temporary, mode)
                staged.append((temporary, old_path))
            for temporary, target in staged:
                os.replace(temporary, target)
            fsync_dir(BASE)
            baseline = json.loads(baseline_path.read_bytes())
            baseline["files"] = inventory(BASE)
            for name, expected in expected_new.items():
                check(baseline["files"].get(name) == expected, "new inventory mismatch: " + name)
            write_atomic(baseline_path, encode(baseline), stat.S_IMODE(baseline_path.lstat().st_mode) & 0o777)
            fsync_dir(BASE)
            after = read_status(user)
            verify_status(after, baseline)
            artifacts = after.get("artifacts") or {}
            for name, expected in expected_new.items():
                check(artifacts.get(name) == expected, "installed artifact mismatch: " + name)
            write_selftest(user)
            audit(action="admin-update", result="ok", backup=backup.name,
                  files=expected_new, installation=baseline["installation"])
            print("NAS_OPS_UPDATED", backup.name, flush=True)
        except BaseException:
            try:
                restore(BASE, backup)
                old_status = read_status(user)
                old_baseline = json.loads((backup / "baseline.json").read_bytes())
                verify_status(old_status, old_baseline)
                write_selftest(user)
                audit(action="admin-update", result="rolled-back", backup=backup.name)
                print("NAS_OPS_UPDATE_ROLLED_BACK", backup.name, flush=True)
            except BaseException as rollback_error:
                audit(action="admin-update", result="rollback-failed", backup=backup.name)
                print("NAS_OPS_UPDATE_ROLLBACK_FAILED", backup.name,
                      type(rollback_error).__name__, flush=True)
            raise
    finally:
        for fd in handles:
            os.close(fd)
