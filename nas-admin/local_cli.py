"""Agent CLI. Only install uses a console and interactive sudo."""
import argparse
import base64
import io
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time
import zipfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "nas_side"))
import control
import operations as ops
import resources

LAUNCHERS = {
    "backup.py": "0ad4d1d6677cd3b546b8457b301ea5bb9c527888bf387da331415bca41a31b11",
    "release.py": "08053864061241086fbfb73d31df34d12728c7d1b29f090fc804f5ee3b4ff28a",
}
RECIPES = {
    "ck-mcp": "ca112d199cdff4a6821a2cf3f4d1468fb136b17d05c2e30a7cdd3f130195ca04",
    "worker-mcp": "05ea2026e0b17603250af37b0634e5c3c86c345c822cefd9751db8e2573e3bf8",
    "openportfolio": "430f80fcb4d9674b0e0edf84b7f3ed6657d197f1e6e9cdc39d48ef4cdad5e0ea",
}
# OpenPortfolio is pinned to the qualified release commit (v0.2.0, S-15).
RECIPE_REVISIONS = {"openportfolio": "5cce0d669952b94b1fa9a04608ff8d58b80b3745"}
# Archived v0.0.5 recipes remain bound to the release archives used by
# `nas qualify`; they are never accepted for a new build.
ARCHIVED_RECIPES = {
    "ck-mcp": "299da8b6dd80edbe914048327913bb192f24c7a1d5c99b00b4c1df2d01be3db4",
    "worker-mcp": "2244e4499e2e3c7d96c81940802f95f0c26c31ef6b128d32bd44e06364eaa2c9",
}
# Exact artifact hashes the next administration update expects to replace.
# `nas update` refuses any other installed state; review before each update.
# The baseline pins what `nas update` installed with v0.9.0: the unchanged v0.7.1
# helpers (682539f) and the CK MCP recipe of v0.9.0. They are versioned apart from
# the containers.
INSTALLED_ARTIFACTS = {
    "control.py": "9936c632435067595b052782a1d5c65abf727ca42071eff4bc8b01f6b90290f5",
    "operations.py": "c91f0a44e81ab204fb8e69833725de6830de9987fd8a49c88a3c5f73f72c001c",
    "resources.py": "3b6dac70f0b225b47a8eeb134f66b74136d4bfb049c919ecd88531963004d876",
    "backup.py": LAUNCHERS["backup.py"],
    "release.py": LAUNCHERS["release.py"],
    "ck-mcp.Dockerfile": "ca112d199cdff4a6821a2cf3f4d1468fb136b17d05c2e30a7cdd3f130195ca04",
    "worker-mcp.Dockerfile": RECIPES["worker-mcp"],
    "openportfolio.Dockerfile": "430f80fcb4d9674b0e0edf84b7f3ed6657d197f1e6e9cdc39d48ef4cdad5e0ea",
}


def config():
    values = {}
    for line in (HERE / "local/local.env").read_text(encoding="utf-8-sig").splitlines():
        if line.strip() and not line.startswith("#"):
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip()
    for key in ["SSH_KEY", "KNOWN_HOSTS"]:
        ops.require(Path(values[key]).is_file(), "missing " + key)
    ops.require(re.fullmatch(r"[a-zA-Z0-9._:][a-zA-Z0-9.:_-]*", values["NAS_HOST"])
                and values["NAS_HOST"] != "nas.example.com", "invalid NAS host")
    return values


def ssh(settings, command, tty=False):
    return ["ssh", "-F", "none", "-tt" if tty else "-T", "-i", settings["SSH_KEY"],
            "-p", settings["NAS_PORT"], "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
            "-o", 'UserKnownHostsFile="' + settings["KNOWN_HOSTS"].replace("\\", "/") + '"',
            "-o", "GlobalKnownHostsFile=none", "-o", "ForwardAgent=no",
            "-o", "ClearAllForwardings=yes", "-o", "ConnectTimeout=12",
            "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=8",
            "-l", settings["ADMIN_USER"], settings["NAS_HOST"], command]


class ConnectionLost(RuntimeError):
    """The NAS sent no answer. The operation may still be running there."""


def invoke(settings, action, data=b""):
    ops.require(action in control.ACTIONS and len(data) <= ops.MAX_REQUEST, "invalid action or size")
    role = "read" if action in resources.READS else "write"
    command = "/usr/bin/sudo -k -n -- /usr/local/lib/nas-ops/" + role
    data = ops.encode(dict(json.loads(data or b"{}"), action=action))
    ops.require(len(data) <= ops.MAX_REQUEST, "oversize request")
    timeout = 900 if action == "export-image" else (330 if action == "home-inventory" else (
        150 if role == "read" else 7200))
    result = subprocess.run(ssh(settings, command), input=data, stdout=subprocess.PIPE,
                            timeout=timeout)
    if result.returncode:
        message = "NAS call failed. Check status before any further action. "
        if not result.stdout:
            raise ConnectionLost(message)
        raise RuntimeError(message + json.loads(result.stdout).get("error", ""))
    return json.loads(result.stdout)


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args])


def repository(settings, service):
    if service == "ck-mcp":
        return HERE.parent
    if service == "openportfolio":
        return Path(settings.get("PORTFOLIO_REPO", HERE.parents[1] / "open-portfolio"))
    return Path(settings.get("WORKER_REPO", HERE.parents[1] / "worker-mcp"))


def source(settings, service, revision, recipes=RECIPES):
    repo = repository(settings, service)
    ops.require(revision == "HEAD" or re.fullmatch("[0-9a-f]{40}", revision), "use a commit ID")
    commit = git(repo, "rev-parse", "--verify", revision + "^{commit}").decode().strip()
    pinned = RECIPE_REVISIONS.get(service) if recipes is RECIPES else None
    ops.require(pinned is None or commit == pinned, "source is not the qualified recipe revision")
    ops.require(ops.digest(git(repo, "show", commit + ":Dockerfile")) == recipes[service],
                "Dockerfile changed, review before upgrading the installed recipe")
    files = {}
    for entry in git(repo, "ls-tree", "-r", "-z", commit).split(b"\0"):
        if not entry:
            continue
        meta, name = entry.decode().split("\t", 1)
        if ops.SOURCE[service].fullmatch(name):
            ops.require(meta.startswith("100"), "source must be a regular file")
            blob = git(repo, "cat-file", "blob", meta.split()[2])
            ops.require(b"\r\n" not in blob, "CRLF source rejected")
            files[name] = base64.b64encode(blob).decode()
    payload = {"revision": commit, "files": files}
    ops.require(len(ops.encode(payload)) < ops.MAX_REQUEST - 256, "source too large")
    return payload


def release_files(settings):
    location = Path(settings.get("LAUNCHERS", HERE.parents[1] /
                    "worker-ck-deployment/v0.0.5/launchers/continuation-c2-c3"))
    files = {name: (HERE / "nas_side" / name).read_bytes()
             for name in ("control.py", "operations.py", "resources.py")}
    for name, expected in LAUNCHERS.items():
        data = (location / name).read_bytes()
        ops.require(ops.digest(data) == expected, "unqualified launcher " + name)
        files[name] = data
    for service, expected in RECIPES.items():
        data = git(repository(settings, service), "show",
                   RECIPE_REVISIONS.get(service, "HEAD") + ":Dockerfile")
        ops.require(ops.digest(data) == expected, "unqualified Dockerfile")
        files[service + ".Dockerfile"] = data
    return files


def bundle(settings):
    files = release_files(settings)
    boot = (HERE / "install/bootstrap.py").read_bytes()
    encoded = {name: base64.b64encode(value).decode() for name, value in files.items()}
    return boot + b"\ninstall(" + ops.encode(encoded) + b")\n"


def update_bundle(settings, binding=None):
    files = release_files(settings)
    new = {name: ops.digest(value) for name, value in files.items()}
    ops.require(set(files) == set(INSTALLED_ARTIFACTS), "unexpected update inventory")
    payload = {"files": {name: base64.b64encode(value).decode() for name, value in files.items()},
               "old": INSTALLED_ARTIFACTS, "new": new}
    if binding is not None:
        payload["binding"] = binding
    script = (HERE / "install/update.py").read_bytes()
    return script + f"\nupdate(json.loads({ops.encode(payload)!r}))\n".encode("ascii")


def expected_artifacts(settings):
    location = Path(settings.get("LAUNCHERS", HERE.parents[1] /
                    "worker-ck-deployment/v0.0.5/launchers/continuation-c2-c3"))
    expected = {name: ops.digest((HERE / "nas_side" / name).read_bytes())
                for name in ("control.py", "operations.py", "resources.py")}
    for name, digest in LAUNCHERS.items():
        ops.require(ops.digest((location / name).read_bytes()) == digest, "unqualified launcher " + name)
        expected[name] = digest
    expected.update({service + ".Dockerfile": digest for service, digest in RECIPES.items()})
    return expected


def artifact_warnings(settings, status):
    installed = status.get("artifacts")
    if not installed:
        return ["installed NAS artifacts are not verifiable; prepare and approve the NAS update first"]
    expected = expected_artifacts(settings)
    mismatched = sorted(name for name, digest in expected.items()
                        if installed.get(name) != digest)
    return ["installed NAS artifacts differ: " + ",".join(mismatched)] if mismatched else []


def qualify(settings):
    """Reproduce the Windows staging regression using both local release collections."""
    location = Path(settings.get("LAUNCHERS", HERE.parents[1] /
                    "worker-ck-deployment/v0.0.5/launchers/continuation-c2-c3"))
    reports = {}
    for service, revision in {
        "ck-mcp": "55fccc74ed4ae0ea1fb96e24e602e1c962f967f5",
        "worker-mcp": "07063f38059fdd129d372abb58de49ff8057222a",
    }.items():
        files = source(settings, service, revision, ARCHIVED_RECIPES)["files"]
        report = {"files": len(files)}
        for folder in ("launchers/canonical-release", "packages/abschluss-c1"):
            archive = location.parents[1] / folder / ("v005-" + service + "-deployment.zip")
            with zipfile.ZipFile(archive) as outer:
                nested = io.BytesIO(outer.read("source.zip"))
            with zipfile.ZipFile(nested) as inner:
                expected = {name for name in inner.namelist() if ops.SOURCE[service].fullmatch(name)}
                ops.require(expected == set(files), "release inventory mismatch")
                different = [name for name, value in files.items()
                             if inner.read(name) != base64.b64decode(value)]
                report[folder] = {"different": len(different), "crlf_only": sum(
                    inner.read(name).replace(b"\r\n", b"\n") == base64.b64decode(files[name])
                    for name in different)}
                if folder == "launchers/canonical-release":
                    ops.require(not different, "canonical source mismatch")
        reports[service] = report
    return reports


def install_command(path, data):
    # Keep sudo's terminal entirely separate from the machine-readable result.
    # Only the verified bootstrap can emit a diagnostic. Never log terminal I/O.
    verify = f"""import hashlib, os, sys, traceback
fd = os.open({path!r}, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
data = os.fdopen(fd, 'rb').read({len(data) + 1})
if hashlib.sha256(data).hexdigest() != {ops.digest(data)!r}:
    sys.exit(2)
try:
    exec(compile(data, '<nas-ops>', 'exec'))
except Exception as failure:
    frames = traceback.extract_tb(failure.__traceback__)
    trace = ','.join(f'{{frame.name}}@{{frame.lineno}}' for frame in frames[-5:])
    print('NAS_ERROR', type(failure).__name__, trace, flush=True)
    sys.exit(1)
"""
    return "/usr/bin/sudo -k -- /usr/bin/python3 -ISB -c " + shlex.quote(verify)


def _run_privileged(settings, data):
    # Stage inert bytes unprivileged. The root process hashes and executes the same bytes.
    staging = ("import os,sys,tempfile,hashlib; data=sys.stdin.buffer.read(); "
               "fd,path=tempfile.mkstemp(prefix='nasops-',dir='/tmp'); "
               "f=os.fdopen(fd,'wb'); f.write(data); f.close(); "
               "out,report=tempfile.mkstemp(prefix='nasops-',dir='/tmp'); os.close(out); "
               "print(path,report,hashlib.sha256(data).hexdigest())")
    output = subprocess.check_output(ssh(settings, "/usr/bin/python3 -ISB -c " + shlex.quote(staging)),
                                     input=data, timeout=60)
    path, report, staged = output.decode().split()
    ops.require(all(re.fullmatch("/tmp/nasops-[a-z0-9_]+", p) for p in (path, report)),
                "invalid staging response")
    command = install_command(path, data) + " >" + report
    try:
        ops.require(staged == ops.digest(data), "transfer integrity failed before sudo")
        if sys.platform == "win32":
            process = subprocess.Popen(ssh(settings, command, True),
                                       creationflags=subprocess.CREATE_NEW_CONSOLE)
            code = process.wait()
        else:
            code = subprocess.run(ssh(settings, command, True)).returncode
        if code:
            response = subprocess.check_output(ssh(settings, "tail -c 512 " + report), timeout=30)
            match = re.search(rb"NAS_ERROR [A-Za-z0-9_]+ [A-Za-z0-9_@,<>]+", response)
            reason = match.group().decode() if match else "no bootstrap result"
            raise RuntimeError(f"privileged step exited {code}: {reason}")
    finally:
        subprocess.run(ssh(settings, "/bin/rm -f " + path + " " + report), timeout=30)


def install(settings, data):
    _run_privileged(settings, data)
    return invoke(settings, "status")


def update_binding(status):
    binding = {name: status.get(name) for name in ("generation", "installation", "platform", "pending")}
    binding["containers"] = {name: (row.get("current") or {}).get("id") for name, row in status["services"].items()}
    return binding


def update_manifest(settings, data, status=None):
    new = {name: ops.digest(value) for name, value in release_files(settings).items()}
    if status is None:
        status = invoke(settings, "status")
    return {
        "update": ops.digest(data), "bytes": len(data),
        # False means the NAS does not carry the files this update was bound to;
        # the installer would refuse it.
        "old_matches_installed": status.get("artifacts") == INSTALLED_ARTIFACTS,
        "old": INSTALLED_ARTIFACTS, "new": new,
        "installer": ops.digest(bundle(settings)),
        "status_snapshot": {key: status.get(key) for key in
                            ("generation", "installation", "platform", "integrity", "qualified", "pending")},
        "installed_artifacts": status.get("artifacts"),
        "warnings": artifact_warnings(settings, status),
    }


def update(settings, data):
    _run_privileged(settings, data)
    return invoke(settings, "status")


def claude_login_terminal(settings, packet):
    # The only interpolation is a validated nonsecret plan digest in fixed JSON.
    # The operator's TTY is independent of the request pipe.
    command = "printf '%s' " + shlex.quote(packet.decode()) + " | /usr/bin/sudo -k -n -- /usr/local/lib/nas-ops/write"
    if sys.platform != "win32":
        ops.require(sys.stdin.isatty() and sys.stdout.isatty(), "Claude login needs a private operator terminal")
    options = {"creationflags": subprocess.CREATE_NEW_CONSOLE} if sys.platform == "win32" else {}
    result = subprocess.run(ssh(settings, command, True), **options)
    ops.require(result.returncode == 0, "Claude login did not complete; read NAS status")
    return invoke(settings, "status")


ROLLBACK_TEXT = {
    "automatic": "returns to the predecessor automatically, the data is not affected by this change",
    "schema": "returns to the predecessor automatically only while every SQLite schema is unchanged",
    "hold": "never returns automatically once the new image has started",
}


def release_payload(settings, manifest, status):
    """Resolve a small manifest into the exact, hash-bound inputs of one release."""
    ops.require(isinstance(manifest, dict) and set(manifest) == {"units"} and isinstance(manifest["units"], list),
                "invalid release manifest")
    units = []
    for entry in manifest["units"]:
        ops.require(isinstance(entry, dict) and set(entry) <= {"service", "revision", "image", "profile", "rollback"} and
                    entry.get("service") in status["services"] and
                    ("revision" in entry) != ("image" in entry), "invalid release manifest unit")
        service = entry["service"]
        current = (status["services"][service].get("current") or {}).get("image")
        if "revision" in entry:
            source_ = {"build": entry["revision"] if service == "openclaw" else
                       source(settings, service, entry["revision"])}
            same = False
        elif entry["image"] == "current":
            source_, same = "current", True
        else:
            source_, same = {"image": entry["image"]}, entry["image"] == current
        ops.require(service in resources.POLICY, "no release policy for this service")
        units.append({"service": service, "source": source_, "profile": entry.get("profile"),
                      "rollback": entry.get("rollback", resources.rollback_strategy(service, same))})
    payload = {"units": units}
    # The NAS knows its enrolled services; validate against those here.
    for service in status["services"]:
        ops.SERVICES.setdefault(service, service)
    resources.validate_release(payload)
    ops.require(len(ops.encode(payload)) < ops.MAX_REQUEST - 1024, "release too large")
    return payload


def describe_release(status, payload, approved, expires, warnings):
    """What the operator approves, without source contents."""
    units = []
    for unit in payload["units"]:
        service, source_ = unit["service"], unit["source"]
        row = status["services"][service]["current"]
        target = source_ if source_ == "current" else next(iter(source_.values()))
        backup = control.backup_id(approved, service)
        back = {"strategy": unit["rollback"], "meaning": ROLLBACK_TEXT[unit["rollback"]], "verified_backup": backup}
        if unit["rollback"] != "automatic":
            back["if_not_returned"] = (
                "service stays stopped, nothing is deleted; repair with a new release or return with: "
                "nas plan rollback " + service + (" --target " + backup if service != "openclaw" else ""))
        units.append({
            "service": service, "container": row["id"], "image": row["image"], "health": row["health"],
            "networks": sorted(row["isolation"]["networks"]),
            "target": target.get("revision") if isinstance(target, dict) else target,
            "profile": unit["profile"], "interrupts": resources.group(service), "rollback": back})
    return {"plan": "%s.%d" % (approved, expires), "action": "release",
            "expires": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(expires)),
            "steps": ["build", "backup", "cutover", "healthcheck", "acceptance", "return or hold on failure"],
            "units": units, "generation": status["generation"], "warnings": warnings}


def follow_release(settings, operation, generation):
    """Only read the status until the running operation has reported. Never send it again."""
    absent = failures = 0
    while True:
        try:
            status = invoke(settings, "status")
            failures = 0
        except (RuntimeError, ValueError, subprocess.SubprocessError):
            failures += 1
            ops.require(failures < 60, "NAS unreachable; the release may still be running, read status later")
            time.sleep(15)
            continue
        result = status.get("release") or {}
        if result.get("operation") == operation and result.get("generation", 0) > generation:
            return result
        absent = 0 if (status.get("pending") or {}).get("operation") == operation else absent + 1
        ops.require(absent < 4, "the NAS did not start this release; its approval is still unused")
        time.sleep(10)


def release_command(settings, args):
    ops.require(args.target and not args.service, "provide a release manifest JSON file")
    status = invoke(settings, "status")
    ops.require("touched" in status, "NAS administration outdated; prepare and approve the NAS update first")
    payload = release_payload(settings, json.loads(Path(args.target).read_bytes()), status)
    warnings = artifact_warnings(settings, status)
    ops.require(status["qualified"] and not status["pending"], "NAS administration is busy or not qualified")
    control.require_pinned(status, control.scope("release", "*", payload))
    if args.command == "plan":
        expires = status["time"] + control.APPROVAL_TTL
        return describe_release(status, payload, control.approval(status, "release", "*", payload, expires),
                                expires, warnings)
    approved, expires = split_approval(args.approved)
    ops.require(approved == control.approval(status, "release", "*", payload, expires),
                "approval missing or plan changed")
    ops.require(not warnings, "NAS administration or recipes outdated; prepare and approve the NAS update first: "
                + "; ".join(warnings))
    packet = dict(service="*", approval=approved, payload=payload, expires=expires)
    try:
        return invoke(settings, "release", ops.encode(packet))
    except (ConnectionLost, subprocess.TimeoutExpired):
        return follow_release(settings, approved, status["generation"])


def revoke_command(settings, args):
    """No status round trip before the write: a revocation must not wait for anything."""
    payload = {"client": args.target}
    ops.require(args.service == "openportfolio", "API client action is OpenPortfolio only")
    resources.validate_api_client(args.action, payload)
    if args.command == "plan":
        status = invoke(settings, "status")
        ops.require("time" in status, "NAS administration outdated; prepare and approve the NAS update first")
        expires = status["time"] + control.APPROVAL_TTL
        registry = (status["services"].get("openportfolio") or {}).get("registry") or {}
        keys = resources.client_keys(registry.get("clients") or [], args.target)
        ops.require(keys, "this client has no key")
        return {"plan": "%s.%d" % (control.revocation(status["installation"], payload, expires, keys), expires),
                "service": args.service, "action": args.action, "target": args.target, "keys": keys, "maintenance": [],
                "effect": "every key of this client is refused at the latest 5 seconds after the registry is written"}
    approved, expires = split_approval(args.approved)
    return invoke(settings, args.action, ops.encode(dict(
        service=args.service, approval=approved, payload=payload, expires=expires)))


def split_approval(value):
    match = re.fullmatch(r"([0-9a-f]{64})\.([0-9]{10})", value or "")
    ops.require(match, "approval missing or plan changed")
    return match.group(1), int(match.group(2))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["check", "qualify", "install", "update", "plan", "apply",
                                            *resources.READS])
    parser.add_argument("action", nargs="?")
    parser.add_argument("service", nargs="?")
    parser.add_argument("--target")
    parser.add_argument("--approved")
    parser.add_argument("--days", type=int, default=90)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    settings = config()
    if args.command == "qualify":
        return qualify(settings)
    if args.command in ("check", "install"):
        data = bundle(settings)
        if args.command == "check":
            return {"installer": ops.digest(data), "bytes": len(data)}
        ops.require(args.approved == ops.digest(data), "review and approve installer digest first")
        return install(settings, data)
    if args.command == "update":
        status = invoke(settings, "status")
        data = update_bundle(settings, update_binding(status))
        if args.check:
            return update_manifest(settings, data, status)
        ops.require(status.get("artifacts") == INSTALLED_ARTIFACTS and status["qualified"] and
                    status["pending"] is None, "NAS update baseline changed")
        ops.require(args.approved == ops.digest(data), "review and approve update digest first")
        return update(settings, data)
    if args.command == "export-image":
        ops.require(args.action and not args.service and args.target,
                    "provide service and local target")
        ops.require(args.action in ("worker-mcp", "ck-mcp"), "unsupported service")
        result = invoke(settings, "export-image", ops.encode({"service": args.action}))
        archive = base64.b64decode(result.pop("archive_base64"), validate=True)
        ops.require(ops.digest(archive) == result.get("archive_sha256") and
                    len(archive) == result.get("archive_bytes"), "image archive integrity")
        target = Path(args.target)
        target.write_bytes(archive)
        result["archive_path"] = str(target)
        return result
    if args.command in ("status", "discover"):
        return invoke(settings, args.command)
    if args.command in resources.READS:
        ops.require(args.action and not args.service, "provide one service")
        return invoke(settings, args.command, ops.encode({"service": args.action}))
    if args.action == "release":
        return release_command(settings, args)
    if args.action == "api-client-revoke":
        return revoke_command(settings, args)
    ops.require(args.action in resources.CHANGES and args.service, "action and service required")
    ops.require(args.service in ops.SERVICES or resources.additional(args.service)
                or args.service == "openportfolio", "unknown service")
    payload = None
    if args.action in ("deploy", "build"):
        if args.service == "openclaw":
            ops.require(args.target and ops.DIGEST.fullmatch(args.target), "provide official image digest")
            payload = args.target
        else:
            ops.require(args.service in RECIPES, "no approved build profile")
            payload = source(settings, args.service,
                             args.target or RECIPE_REVISIONS.get(args.service, "HEAD"))
    elif args.action in ("configure", "save-profile"):
        ops.require(args.target, "provide a Compose service overlay JSON file")
        if re.fullmatch("[0-9a-f]{64}", args.target):
            payload = invoke(settings, "profiles", ops.encode({"service": args.service})).get(args.target)
        else:
            payload = json.loads(Path(args.target).read_bytes())
        resources.validate_overlay(args.service, payload)
    elif args.action in resources.SEARCH_LEDGER_ACTIONS:
        ops.require(args.target, "provide a search ledger payload JSON file")
        payload = json.loads(Path(args.target).read_bytes())
        resources.validate_search_ledger_payload(args.action, payload)
    elif args.action in resources.API_CLIENT_ACTIONS:
        ops.require(args.service == "openportfolio", "API client action is OpenPortfolio only")
        payload = {"client": args.target, "days": args.days}
        resources.validate_api_client(args.action, payload)
    elif args.action in ("restore", "enroll") or (args.action == "rollback" and args.target):
        ops.require(args.target and re.fullmatch("[0-9a-f]{64}", args.target), "provide resource id")
        payload = args.target
    else:
        ops.require(not args.target, "target not applicable")
    if args.action in resources.CLAUDE_ACTIONS:
        ops.require(args.service == "openclaw", "Claude action is OpenClaw only")
    if args.action in resources.SEARCH_LEDGER_ACTIONS:
        ops.require(args.service == "ck-mcp", "search ledger action is CK MCP only")
    status = invoke(settings, "status")
    ops.require(args.action == "enroll" or args.service in status["services"], "service not enrolled")
    if args.action == "enroll":
        ops.require(any(row.get("service") == args.service and row.get("id") == args.target
                        for row in status.get("candidates") or []),
                    "target is not eligible for enrollment")
    warnings = artifact_warnings(settings, status)
    scoped = args.action == "configure" and resources.scoped_profile(args.service, payload)
    if args.command == "apply" and (scoped or args.action in resources.CLAUDE_ACTIONS or
                                    args.action in resources.SEARCH_LEDGER_ACTIONS or
                                    args.action in ("build", "deploy", "promote", "rollback",
                                                    "api-client-create", "api-client-rotate")):
        ops.require(not warnings, "NAS administration or recipes outdated; prepare and approve the NAS update first: "
                    + "; ".join(warnings))
    if args.command == "apply":
        approved, expires = split_approval(args.approved)
        ops.require(approved == control.approval(status, args.action, args.service, payload, expires),
                    "approval missing or plan changed")
    else:
        ops.require("time" in status, "NAS administration outdated; prepare and approve the NAS update first")
        expires = status["time"] + control.APPROVAL_TTL
        approved = control.approval(status, args.action, args.service, payload, expires)
    ops.require(status["qualified"] or args.action == "requalify", "platform requires qualification")
    if status["pending"]:
        ops.require(status["pending"]["service"] == args.service and args.action in ("recover", "rollback"),
                    "unresolved operation")
    if args.action == "rollback":
        row = status["services"][args.service]
        ops.require(row["previous"], "no retained predecessor")
        ops.require(args.target or row["rollback"]["ready"], control.unproven(row["rollback"]))
    if args.action == "promote":
        ops.require(args.service in status["builds"], "no prepared image")
    if args.action == "accept":
        ops.require(control.drift(status["services"][args.service]), "nothing to accept")
    if args.command == "plan":
        if scoped and args.service == "openclaw" and "home_revision" in payload:
            ops.require(not warnings, "install the inventory-capable NAS management release first")
            ops.require(status["services"]["openclaw"]["claude_home"] == {"present": False},
                        "a prior OpenClaw home volume must be reviewed")
            inventory = invoke(settings, "home-inventory", ops.encode({"service": "openclaw"}))
            gateway = status["services"]["openclaw"]["current"]
            ops.require(inventory["ready"] and inventory["revision"] == payload["home_revision"] and
                        inventory["container"] == gateway["id"] and inventory["image"] == gateway["image"],
                        "OpenClaw home does not match the reviewed inventory")
        return {"plan": "%s.%d" % (approved, expires), "service": args.service, "action": args.action,
                "target": payload.get("revision", payload) if isinstance(payload, dict) else payload,
                "maintenance": resources.group(args.service) if args.action in
                ("backup", "deploy", "promote", "configure", "recover") else
                [args.service] if args.action in ("start", "stop", "restart", "rollback") else [],
                **({"accepts": control.drift(status["services"][args.service])} if args.action == "accept" else {}),
                "includes_backup": args.action in ("backup", "deploy", "promote", "configure"),
                "warnings": warnings,
                "status": status}
    packet = dict(service=args.service, approval=approved, payload=payload, expires=expires)
    if args.action == "claude-login":
        return claude_login_terminal(settings, ops.encode(dict(packet, action=args.action)))
    return invoke(settings, args.action, ops.encode(packet))


if __name__ == "__main__":
    try:
        outcome = main()
        print(json.dumps(outcome, indent=2))
        if isinstance(outcome, dict) and outcome.get("action") == "release" and "plan" not in outcome and \
                outcome["status"] != "completed":
            sys.exit(3)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(str(error) if isinstance(error, (ValueError, RuntimeError)) else type(error).__name__)
