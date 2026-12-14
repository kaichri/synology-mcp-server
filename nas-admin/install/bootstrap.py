"""One-time root bootstrap, executed from a hash-checked in-memory bundle."""
import base64
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import subprocess
import sys
import time

BASE = Path("/usr/local/lib/nas-ops")
DATA = Path("/volume1/@nas-ops")
POLICY = Path("/etc/sudoers.d/nas-ops")
SUDO = "/usr/bin/sudo"


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def private_parent(path):
    for folder in (path, *path.parents):
        info = folder.lstat()
        check(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
              "untrusted installation directory")
        if folder in (Path("/"), Path("/volume1")):
            break
        acl = subprocess.run(["/usr/syno/bin/synoacltool", "-get", str(folder)],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        check(b"Linux mode" in acl.stdout or (acl.returncode == 0 and b":allow:" not in acl.stdout),
              "review inherited DSM ACLs")


def verify(user, action):
    account = pwd.getpwnam(user)

    def demote():
        os.initgroups(user, account.pw_gid)
        os.setgid(account.pw_gid)
        os.setuid(account.pw_uid)
        if (os.access(BASE, os.W_OK) or os.access(DATA, os.R_OK) or os.access(DATA, os.X_OK)
                or os.access(POLICY, os.W_OK) or os.access("/var/run/docker.sock", os.W_OK)):
            os._exit(90)

    command = [SUDO, "-n", "-k", "--", str(BASE / action)]
    result = subprocess.run(command, input=b'{"action":"status"}' if action == "read" else b"", stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, preexec_fn=demote, timeout=60)
    if action == "read":
        check(result.returncode == 0 and json.loads(result.stdout)["qualified"],
              "noninteractive status self-test failed")
    else:
        check(result.returncode == 1 and json.loads(result.stdout).get("error") == "JSONDecodeError",
              "invalid write self-test failed")


def install(files):
    user = os.environ.get("SUDO_USER", "")
    check(os.geteuid() == 0 and re.fullmatch("[a-z_][a-z0-9_-]{0,31}", user)
          and pwd.getpwnam(user).pw_uid != 0, "use named administrative account")
    os.umask(0o077)
    os.chdir("/")
    os.environ.clear()
    os.environ.update(PATH="/usr/bin:/bin:/usr/local/bin", HOME=str(BASE),
                      DOCKER_HOST="unix:///var/run/docker.sock", LC_ALL="C")
    for path in (BASE, DATA, POLICY):
        private_parent(path.parent)
        check(not os.path.lexists(str(path)), "existing installation or conflicting file")
    check(re.search(r'(?m)^\s*[@#]includedir\s+"?/etc/sudoers\.d"?\s*$',
                    Path("/etc/sudoers").read_text()), "missing sudoers include")
    check('productversion="7.4.1"' in Path("/etc/VERSION").read_text()
          and 'buildnumber="90080"' in Path("/etc/VERSION").read_text()
          and 'smallfixnumber="2"' in Path("/etc/VERSION").read_text(), "DSM needs qualification")
    temporary = POLICY.with_suffix(".tmp")
    check(not os.path.lexists(str(temporary)), "policy staging collision")
    BASE.mkdir(mode=0o755)
    try:
        DATA.mkdir(mode=0o700)
    except BaseException:
        BASE.rmdir()
        raise
    activated = False
    try:
        BASE.chmod(0o755)
        private_parent(BASE)
        private_parent(DATA)
        for name, encoded in files.items():
            check(re.fullmatch(r"[a-z_-]+\.py|(?:ck-mcp|worker-mcp|openportfolio)\.Dockerfile", name),
                  "invalid bundle path")
            (BASE / name).write_bytes(base64.b64decode(encoded, validate=True))
        sys.path.insert(0, str(BASE))
        import control
        import operations
        check(operations.docker("version", "--format", "{{.Server.Version}}") == "24.0.2",
              "Docker Engine needs qualification")
        rules = []
        for action in ("read", "write"):
            entry = BASE / action
            entry.write_text('#!/bin/sh\n[ "$#" -eq 0 ] || exit 2\n'
                             'exec /usr/bin/python3 -ISB ' + str(BASE / "control.py") +
                             " " + action + "\n")
            entry.chmod(0o755)
            rules.append('%s ALL=(root) NOPASSWD: NOSETENV: %s ""\n' % (user, entry))
        (BASE / "policy").write_text("".join(rules))
        initial = control.baseline()
        (BASE / "baseline.json").write_bytes(operations.encode(initial))
        control.save(dict(generation=0, pending=None, current=initial["containers"],
                          previous={}, failed={}))
        temporary.write_bytes((BASE / "policy").read_bytes())
        temporary.chmod(0o440)
        visudo = shutil.which("visudo", path="/usr/sbin:/usr/bin:/sbin")
        if visudo:
            subprocess.run([visudo, "-cf", str(temporary)], check=True)
        # DSM lacks visudo. An independent guard removes just our inode on lost SSH.
        inode = temporary.stat().st_ino
        guard = os.fork()
        if guard == 0:
            os.setsid()
            null = os.open("/dev/null", os.O_RDWR)
            for fd in (0, 1, 2):
                os.dup2(null, fd)
            time.sleep(150)
            if POLICY.exists() and POLICY.lstat().st_ino == inode and not (DATA / "installed").exists():
                POLICY.unlink()
            os._exit(0)
        temporary.rename(POLICY)
        activated = True
        if visudo:
            subprocess.run([visudo, "-c"], check=True)
        verify(user, "read")
        verify(user, "write")
        check(POLICY.lstat().st_ino == inode, "policy verification timeout")
        (DATA / "installed").touch()
        print("NAS_OPS_INSTALLED", flush=True)
    except BaseException:
        if (DATA / "installed").exists():
            raise
        if activated and POLICY.exists() and POLICY.lstat().st_ino == inode:
            POLICY.unlink()
        temporary.unlink(missing_ok=True)
        shutil.rmtree(BASE)
        shutil.rmtree(DATA)
        raise
