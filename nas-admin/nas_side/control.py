"""Invoked only by the installed, argument-free sudo entry points."""
import contextlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, "/usr/local/lib/nas-ops")

import operations as ops
import resources

ACTIONS = resources.READS + resources.CHANGES
POLICY = Path("/etc/sudoers.d/nas-ops")
ARTIFACTS = ("control.py", "operations.py", "resources.py", "backup.py", "release.py",
             "ck-mcp.Dockerfile", "worker-mcp.Dockerfile", "openportfolio.Dockerfile")
APPROVAL_TTL = 4 * 3600
BUILD_ATTEMPTS = 3
# These change with every regular probe and never describe a configuration.
PROBE_FIELDS = ("probe_exit_codes", "failing_streak", "health")
SERVICE_STATE = ("current", "previous", "previous_mounts", "previous_networks", "mounts",
                 "rollback_data", "attention")
NEVER_STARTED = "0001-01-01T00:00:00Z"


def platform_id():
    return ops.digest(ops.encode([
        Path("/etc/VERSION").read_text(), sys.version,
        ops.docker("version", "--format", "{{.Server.Version}}"),
        ops.docker("--version"), ops.docker("compose", "version"),
        Path("/var/packages/ContainerManager/INFO").read_text(),
    ]))


def inventory():
    return {path.name: ops.digest(path.read_bytes()) for path in ops.BASE.iterdir()
            if path.name != "baseline.json"}


def baseline():
    result = {"platform": platform_id(), "files": inventory(), "containers": {}, "mounts": {},
              "installation": os.urandom(16).hex()}
    present = ops.names()
    for service, name in ops.SERVICES.items():
        ops.require(name in present and name + "-nas-previous" not in present,
                    "missing service or conflicting rollback container")
        item = ops.inspect(name)
        ops.require(item["State"]["Running"] and item["Config"].get("Healthcheck"),
                    "missing running container or healthcheck")
        if service in ("worker-mcp", "ck-mcp"):
            network = item["NetworkSettings"]["Networks"].get("ck-worker-internal", {})
            if network.get("NetworkID"):
                result["shared_network"] = network["NetworkID"]
        result["mounts"][service] = ops.mount_identity(item)
        result["containers"][service] = item["Id"]
    return result


def event(**record):
    with (ops.DATA / "audit.jsonl").open("ab") as stream:
        stream.write(ops.encode(dict(record, time=int(time.time()))) + b"\n")
        stream.flush()
        os.fsync(stream.fileno())


def save(value):
    path = ops.DATA / "state.json"
    with path.with_suffix(".tmp").open("wb") as stream:
        stream.write(ops.encode(value))
        stream.flush()
        os.fsync(stream.fileno())
    path.with_suffix(".tmp").replace(path)
    fd = os.open(str(ops.DATA), os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read_status():
    installation = json.loads((ops.BASE / "baseline.json").read_bytes())
    state = json.loads((ops.DATA / "state.json").read_bytes())
    enrolled = state.get("enrolled", {})
    network_pins = {service: entry.get("network") for service, entry in enrolled.items()}
    for service, entry in enrolled.items():
        ops.require(resources.additional(service) or service == "openportfolio", "invalid enrollment")
        ops.SERVICES[service] = entry["name"]
        installation["mounts"][service] = entry["mounts"]
    # Approved mount changes (configure) re-pin the managed container's mounts.
    installation["mounts"].update(state.get("mounts", {}))
    present = ops.names()
    services = {}
    for service, name in ops.SERVICES.items():
        item = ops.inspect(name) if name in present else None
        info = ops.summary(item) if item else None
        try:
            mounts = ops.mount_identity(item) if item else None
        except (ValueError, OSError):
            mounts = None
        pinned = mounts is not None and mounts == installation["mounts"][service]
        network_pin = network_pins.get(service)
        network_match = network_pin is None or (item is not None and
                                                ops.network_identity(item) == network_pin)
        restriction = None
        if item:
            info["isolation"] = ops.isolation(item)
            try:
                ops.recipe(service, item)
            except ops.Rejected as error:
                restriction = str(error)
            except OSError:
                restriction = "mount inaccessible"
        previous = name + "-nas-previous"
        saved = ops.inspect(previous) if previous in present else None
        services[service] = {"current": info, "previous": ops.summary(saved) if saved else None,
                             "mounts": mounts, "mounts_match": pinned, "restriction": restriction,
                             "network_match": network_match,
                             "managed": bool(info and info["id"] == state["current"][service]),
                             "rollback": saved and {
                                 "ready": returnable(service, state, saved, item),
                                 "backup": (state.get("rollback_data", {}).get(service) or {}).get("backup")},
                             "attention": state.get("attention", {}).get(service)}
        if service == "ck-mcp" and item:
            # Metadata only; binds a plan to the exact token file without reading it.
            services[service]["precheck_token"] = resources.precheck_file(item)
            services[service]["deepseek_key"] = resources.deepseek_key_file(item)
            services[service]["openportfolio_read_token"] = resources.openportfolio_token_file(item, "read")
            services[service]["openportfolio_write_token"] = resources.openportfolio_token_file(item, "write")
        if service == "openportfolio" and item:
            services[service]["registry"] = resources.registry_state(item)
        if service == "openclaw" and item:
            services[service]["claude_home"] = ops.home_state(installation["installation"])
            if pinned and item["State"]["Running"] and services[service]["managed"] and (
                state.get("claude_models") or any(m["Destination"] == ops.CLAW_HOME for m in item["Mounts"])
            ):
                services[service]["claude_config"] = ops.claude_config_revision(item)
    valid = installation["files"] == inventory() and POLICY.read_bytes() == (ops.BASE / "policy").read_bytes()
    platform = platform_id()
    artifacts = {name: installation["files"].get(name) for name in ARTIFACTS}
    try:
        candidates = resources.discover(include_network=True)
    except (ops.Rejected, OSError, ValueError, KeyError, subprocess.SubprocessError):
        candidates = []
    return dict(services=services, pending=state["pending"], generation=state["generation"],
                installation=installation["installation"],
                platform=platform, integrity=valid, builds=state.get("builds", {}),
                last=state.get("last"), release=state.get("release"), touched=state.get("touched", {}), time=int(time.time()),
                artifacts=artifacts, qualified=valid and
                state.get("platform", installation["platform"]) == platform,
                candidates=candidates), state


def request(action, raw, status):
    ops.require(len(raw) <= ops.MAX_REQUEST and action in resources.CHANGES, "invalid request")
    data = json.loads(raw)
    ops.require(set(data) == {"service", "approval", "payload", "expires"}, "invalid fields")
    service = data["service"]
    expires = data["expires"]
    ops.require(type(expires) is int and 0 <= expires - status["time"] <= APPROVAL_TTL + 60, "approval expired")
    if action in resources.CLAUDE_ACTIONS:
        ops.require(service == "openclaw", "Claude action is OpenClaw only")
    if action in resources.SEARCH_LEDGER_ACTIONS:
        ops.require(service == "ck-mcp", "search ledger action is CK MCP only")
    if action == "release":
        ops.require(service == "*" and status["qualified"], "unqualified request")
        resources.validate_release(data["payload"])
    elif action == "enroll":
        ops.require((resources.additional(service) or service == "openportfolio") and status["qualified"],
                    "unqualified enrollment")
    else:
        ops.require(service in ops.SERVICES and (status["qualified"] or
                    (action == "requalify" and status["integrity"])), "unqualified request")
    if resources.additional(service):
        ops.require(action in ("enroll", "start", "stop", "restart", "recover"), "stateless scope")
    ops.require(data["approval"] == approval(status, action, service, data["payload"], expires),
                "missing approval or stale plan")
    pending = status["pending"]
    if pending:
        ops.require(pending["service"] == service and action in ("rollback", "recover"),
                    "unresolved operation")
    if action == "recover":
        ops.require(pending, "no pending operation")
    payload = data["payload"]
    build = None
    if action in ("restore", "enroll"):
        ops.require(isinstance(payload, str) and len(payload) == 64 and
                    all(c in "0123456789abcdef" for c in payload), "invalid resource id")
    elif action == "release":
        build = check_release(payload, status)
    elif action == "rollback" and payload is not None:
        ops.require(isinstance(payload, str) and ops.BACKUP_ID.fullmatch(payload), "invalid backup id")
    elif action in resources.API_CLIENT_ACTIONS:
        ops.require(service == "openportfolio", "API client action is OpenPortfolio only")
        resources.validate_api_client(action, payload)
    elif action in ("configure", "save-profile"):
        resources.validate_overlay(service, payload)
        ops.require("api_clients_directory" not in payload, "the API registry moves only with a release")
    elif action in resources.SEARCH_LEDGER_ACTIONS:
        resources.validate_search_ledger_payload(action, payload)
    elif action not in ("deploy", "build"):
        ops.require(payload is None, "unexpected payload")
    elif service == "openclaw":
        ops.require(isinstance(payload, str) and ops.DIGEST.fullmatch(payload),
                    "OpenClaw digest required")
    else:
        build = ops.context(service, payload)
    return service, payload, build


def stable(info):
    """Container facts that change only through an operation or real drift."""
    if info is None:
        return None
    return dict({key: value for key, value in info.items() if key not in PROBE_FIELDS},
                unhealthy=info.get("health") == "unhealthy")


def scope(action, service, payload):
    """Services whose state an approval depends on. Others cannot invalidate it."""
    if action == "release":
        members = []
        for unit in payload["units"]:
            members.extend(member for member in resources.group(unit["service"]) if member not in members)
        return members
    if action in resources.API_CLIENT_ACTIONS:
        return ["openportfolio", "ck-mcp"]
    members = list(resources.group(service))
    if service == "ck-mcp" and action == "configure" and resources.scoped_profile(service, payload):
        members.append("openclaw")
    return members


def binding(status, action, service, payload):
    """Everything an approved change relies on, without monitoring noise or unrelated services."""
    members = sorted(status["services"]) if action == "requalify" else scope(action, service, payload)
    services = {}
    for member in members:
        row = status["services"].get(member)
        services[member] = row and dict(row, current=stable(row.get("current")), previous=stable(row.get("previous")))
        if row and action != "rollback":
            # An application may extend its own schema at any time. Only a rollback depends on it.
            services[member].pop("rollback", None)
        registry = (row or {}).get("registry")
        if registry and registry["match"]:
            # Content written here is trusted, so a revocation never blocks an approved release.
            services[member]["registry"] = {"layout": registry["layout"], "safe": registry["safe"]}
    result = {key: status.get(key) for key in
              ("installation", "platform", "integrity", "qualified", "artifacts", "pending")}
    # The generation of the last operation per service prevents replays.
    touched = status.get("touched") or {}
    result.update(services=services, touched={member: touched.get(member, 0) for member in members})
    if action == "promote":
        result["image"] = (status.get("builds") or {}).get(service)
    if action == "release":
        result["images"] = {unit["service"]: (status.get("builds") or {}).get(unit["service"])
                            for unit in payload["units"] if "image" in unit["source"]}
    if action == "enroll":
        result["candidate"] = [row for row in status.get("candidates") or [] if row.get("id") == payload]
    return result


def approval(status, action, service, payload, expires):
    return ops.digest(ops.encode([binding(status, action, service, payload), action, service, payload, expires]))


def drift(info):
    """Name the deviating property. Never include values."""
    return [label for label, ok in (("container", info["managed"]), ("mounts", info["mounts_match"]),
                                    ("network", info.get("network_match", True)),
                                    ("registry", not info.get("registry") or (
                                        info["registry"]["safe"] and info["registry"]["match"] is not False)))
            if not ok]


def revocation(installation, payload, expires, keys=None):
    """A revocation depends on the exact keys of the client, not on services or deployments."""
    if keys is None:
        keys = resources.current_keys(payload["client"])
    return ops.digest(ops.encode([installation, "api-client-revoke", payload, keys, expires]))


def run_revocation(raw):
    data = json.loads(raw)
    ops.require(isinstance(data, dict) and set(data) == {"service", "approval", "payload", "expires"} and
                data["service"] == "openportfolio", "invalid fields")
    payload, expires, now = data["payload"], data["expires"], int(time.time())
    resources.validate_api_client("api-client-revoke", payload)
    installation = json.loads((ops.BASE / "baseline.json").read_bytes())["installation"]
    ops.require(type(expires) is int and 0 <= expires - now <= APPROVAL_TTL + 60, "approval expired")

    def check(keys):
        ops.require(data["approval"] == revocation(installation, payload, expires, keys),
                    "missing approval or the client's keys changed since the plan; create a new revocation plan")
        event(action="api-client-revoke", operation=data["approval"], result="started", client=payload["client"])

    result = resources.revoke_api_client(payload["client"], check)
    event(action="api-client-revoke", operation=data["approval"], result="ok", keys=result["revoked"])
    return {"operation": data["approval"], "result": result}


def run_api_client(action, operation, payload, status, state):
    require_pinned(status, ["openportfolio", "ck-mcp"])
    portfolio = ops.inspect(ops.SERVICES["openportfolio"])
    ck = ops.inspect(ops.SERVICES["ck-mcp"])
    ops.recipe("openportfolio", portfolio)
    event(action=action, operation=operation, result="started", client=payload["client"])
    state["generation"] += 1
    for member in ("openportfolio", "ck-mcp"):
        state.setdefault("touched", {})[member] = state["generation"]
    save(state)
    result = resources.issue_api_client(portfolio, ck, payload["client"], payload["days"],
                                        action == "api-client-rotate")
    state["last"] = dict(operation=operation, action=action, service="openportfolio")
    save(state)
    event(action=action, operation=operation, result="ok", key=result.get("key"), revoked=result.get("revoked"))
    return {"operation": operation, "result": result}


def require_pinned(status, members, message="service drift"):
    for member in members:
        found = drift(status["services"][member])
        ops.require(not found, message + ": " + member + " (" + ",".join(found) + "); undo the external change or "
                    "review and accept it with: nas plan accept " + member)


def build_image(service, payload, build):
    """A build changes no service. Repeat transient failures with the identical approved input."""
    for attempt in range(1, BUILD_ATTEMPTS + 1):
        try:
            return ops.candidate(service, payload, build)
        except subprocess.SubprocessError as error:
            event(action="build-attempt", service=service, attempt=attempt, result=type(error).__name__)
            if attempt == BUILD_ATTEMPTS:
                raise
            time.sleep(10 * attempt)


def decode_request(role, raw):
    ops.require(len(raw) <= ops.MAX_REQUEST, "oversize request")
    data = json.loads(raw)
    ops.require(isinstance(data, dict), "invalid request")
    action = data.pop("action", None)
    allowed = resources.READS if role == "read" else resources.CHANGES
    ops.require(action in allowed, "wrong role")
    return action, ops.encode(data)


def archive(name, suffix, expected):
    target = name + suffix
    if target in ops.names():
        item = ops.inspect(target)
        ops.require(item["Id"] == expected and not item["State"]["Running"],
                    "unexpected retained container")
        ops.docker("rename", expected, target + "-" + expected[:12])


def is_scoped_replacement(current, pending):
    return bool(current and pending.get("cutover") and
                (current["Config"].get("Labels") or {}).get(ops.CUTOVER_LABEL) == pending["cutover"] and
                current["Image"] == pending.get("candidate") and
                ops.mount_identity(current) == pending.get("candidate_mounts"))


def secrets_unchanged(service, current, profile, keys):
    """The approved secret files must still be the same right before and after the cutover."""
    readers = {
        "precheck_token": (resources.precheck_file, resources.precheck_safe),
        "deepseek_key": (resources.deepseek_key_file, resources.deepseek_key_safe),
        "openportfolio_read_token": (lambda item: resources.openportfolio_token_file(item, "read"),
                                     resources.openportfolio_token_safe),
        "openportfolio_write_token": (lambda item: resources.openportfolio_token_file(item, "write"),
                                      resources.openportfolio_token_safe),
    }
    for key in keys:
        read, safe = readers[key]
        report = read(current)
        ops.require(report and report.get("identity") == (profile.get(key) or {}).get("identity") and safe(report),
                    key.replace("_", " ") + " file changed")


def apply_profile(service, current, payload):
    """Overlay an approved profile. Return the secrets that receive a new mount."""
    resources.overlay(service, current, payload)
    keys = []
    if resources.precheck_mount(service, current):
        keys.append("precheck_token")
    if resources.deepseek_key_mount(service, current):
        keys.append("deepseek_key")
    resources.openportfolio_write_unmount(service, current)
    keys.extend("openportfolio_" + kind + "_token"
                for kind in resources.openportfolio_token_mounts(service, current))
    return keys


def remember_data(state, service, original, schemas, backup_id):
    """Record before any other image can start what the predecessor is known to read."""
    state.setdefault("rollback_data", {})[service] = {
        "container": original["Id"], "schemas": schemas, "backup": backup_id}


def returnable(service, state, saved, current):
    """Positive proof that the predecessor can read the data as it is now. Unknown means no."""
    if current and current["Image"] == saved["Image"]:
        return True
    record = state.get("rollback_data", {}).get(service) or {}
    data = current or saved
    return record.get("container") == saved["Id"] and resources.data_compatible(
        service, record["schemas"], resources.schemas(data), data)


def unproven(rollback):
    """Say why a plain rollback is refused and which way is open."""
    return "the predecessor is not proven to read the current data; " + (
        "return with its backup: --target " + rollback["backup"] if rollback and rollback["backup"] else
        "no matching backup is recorded, deploy the wanted version with a release")


def reinstate(state, service, saved):
    for key, value in saved.items():
        state.setdefault(key, {}).pop(service, None)
        if value is not None:
            state[key][service] = value


def exchange(service, image, current, profile, keys, state, backup_id, release, mode):
    """Replace one container after its verified backup and return the outcome.

    ``current`` carries the approved configuration. Only the container this call created
    and its recorded predecessor are touched. A failure returns to the predecessor when
    its data is provably readable, otherwise the service is held with its backup.
    """
    name = ops.SERVICES[service]
    original = ops.inspect(name)
    start = approved(profile)
    ops.require(original["Id"] == start["container"], "service drift: " + service + " (container)")
    saved = {key: state.get(key, {}).get(service) for key in SERVICE_STATE}
    pins = start["mounts"], start["network"]
    planned = dict(start, image=image, state=True, mounts=ops.mount_identity(current))
    before = resources.schemas(original)
    created = []

    def checkpoint(container_id):
        created.append(container_id)
        state["pending"]["replacement"] = container_id
        save(state)

    try:
        archive(name, "-nas-previous", state["previous"].get(service))
        state["previous"][service] = original["Id"]
        state.setdefault("previous_mounts", {})[service] = pins[0]
        state.setdefault("previous_networks", {})[service] = pins[1]
        state["pending"].update(candidate=image, original=original["Id"])
        remember_data(state, service, original, before, backup_id)
        save(state)
        secrets_unchanged(service, current, profile, keys)
        ops.switch(service, image, current, release, checkpoint)
        secrets_unchanged(service, current, profile, keys)
        candidate = ops.inspect(name)
        ops.require([candidate["Id"]] == created, "unexpected replacement")
        resources.accept(service, candidate)
        # Commit exactly the approved transition. A difference still returns to the predecessor.
        planned["container"] = candidate["Id"]
        found = deviation(service, planned, observe(service))
        ops.require(not found, "service drift: " + service + " (" + ",".join(found) + ")")
    except Exception as error:
        reason = failure_reason(error)
        event(action="exchange", service=service, result="failed", reason=reason)
        outcome = revert(service, original, pins, created, before, saved, state, backup_id, release, mode)
        return dict(outcome, reason=reason)
    state["current"][service] = candidate["Id"]
    state.setdefault("mounts", {})[service] = planned["mounts"]
    state.setdefault("attention", {}).pop(service, None)
    save(state)
    return {"status": "done", "container": candidate["Id"], "expected": planned,
            "data_changed": not resources.data_compatible(service, before, resources.schemas(candidate), candidate)}


def revert(service, original, pins, created, before, saved, state, backup_id, release, mode):
    name = ops.SERVICES[service]
    present = ops.names()
    current = ops.inspect(name) if name in present else None
    older = saved["previous"]

    def restore_state():
        archived = older and name + "-nas-previous-" + older[:12]
        if archived and archived in ops.names():
            ops.docker("rename", older, name + "-nas-previous")
        reinstate(state, service, saved)
        save(state)

    if current and current["Id"] == original["Id"]:
        if not current["State"]["Running"]:
            ops.docker("start", current["Id"], timeout=90)
        release.healthy({"container": name}, current["Image"], wait=125)
        restore_state()
        return {"status": "unchanged"}
    previous = ops.inspect(name + "-nas-previous")
    ops.require(previous["Id"] == original["Id"] and
                (ops.mount_identity(previous), ops.network_identity(previous)) == pins, "predecessor drift")
    ops.require(current is None or [current["Id"]] == created, "unexpected replacement")
    if current and current["State"].get("StartedAt") != NEVER_STARTED:
        ops.docker("stop", "--time", "30", current["Id"], timeout=90)
        current = ops.inspect(name)
        readable = mode == "automatic" or resources.data_compatible(
            service, before, resources.schemas(current), current)
        if mode == "hold" or not readable:
            # Never start an older image against data it may not understand.
            state["current"][service] = current["Id"]
            state.setdefault("mounts", {})[service] = ops.mount_identity(current)
            state.setdefault("attention", {})[service] = "held"
            save(state)
            return {"status": "held", "container": current["Id"], "backup": backup_id}
    archive(name, "-nas-failed", state["failed"].get(service))
    if current:
        state["failed"][service] = current["Id"]
    save(state)
    ops.rollback(service, previous, current, release, lambda container_id: None)
    resources.accept(service, ops.inspect(name))
    restore_state()
    return {"status": "rolled-back", "container": original["Id"]}


def backup_id(operation, service):
    """Known before the approval, so a plan can name the exact way back."""
    return ops.digest((operation + ":" + service).encode())


def check_release(payload, status):
    """Compare the approved sources and rollback strategies with the reviewed policy."""
    builds = {}
    for unit in payload["units"]:
        service, source = unit["service"], unit["source"]
        current = status["services"][service]["current"]
        ops.require(current is not None, "missing service container: " + service)
        image = source.get("image") if isinstance(source, dict) else current["image"]
        if image is not None and source != "current":
            ops.require(image == status["builds"].get(service), "image was not prepared here: " + service)
        expected = resources.rollback_strategy(service, image == current["image"])
        ops.require(unit["rollback"] in (expected, "hold"), "rollback strategy does not match the policy: " + service)
        if isinstance(source, dict) and "build" in source:
            builds[service] = None if service == "openclaw" else ops.context(service, source["build"])
    return builds


def approved(row):
    """The state the operator approved. Only transitions verified by an operation may change it."""
    current = row["current"]
    result = {"container": current["id"], "image": current["image"],
              "state": current["status"] not in ("created", "exited", "dead"),
              "mounts": row["mounts"], "network": current["isolation"]["networks"]}
    if row.get("registry"):
        result["registry"] = True
    return result


def observe(service, item=None):
    item = item or ops.inspect(ops.SERVICES[service])
    result = {"container": item["Id"], "image": item["Image"], "state": item["State"]["Running"],
              "mounts": ops.mount_identity(item), "network": ops.network_identity(item)}
    if service == "openportfolio" and resources.registry_mount(item) is not None:
        result["registry"] = resources.registry_state(item)["match"] is not False
    return result


def deviation(service, before, now):
    return [key for key in before if now.get(key) != before[key]]


def require_expected(expected):
    """Only transitions made and verified by this operation were written to ``expected``."""
    installation = json.loads((ops.BASE / "baseline.json").read_bytes())
    ops.require(installation["files"] == inventory() and
                POLICY.read_bytes() == (ops.BASE / "policy").read_bytes(), "administration changed during the release")
    for service, before in expected.items():
        try:
            now = observe(service)
        except (OSError, ValueError, StopIteration, subprocess.SubprocessError):
            now = {}
        found = deviation(service, before, now)
        ops.require(not found, "service drift: " + service + " (" + ",".join(found) + ")")


def run_release(operation, payload, builds, status, state):
    """Execute one approved bundle: preflight, builds, then backup and cutover per service."""
    import backup
    import release

    members = scope("release", "*", payload)
    units = payload["units"]
    targets = [unit["service"] for unit in units]
    require_pinned(status, members)
    broken = set()
    for member in members:
        item = ops.inspect(ops.SERVICES[member])
        ops.recipe(member, item)
        row = status["services"][member]
        try:
            release.healthy({"container": ops.SERVICES[member]}, item["Image"],
                            wait=125 if row["current"]["health"] == "starting" else 0)
        except Exception:
            # A repair may replace a service that the approved plan already showed as broken.
            ops.require(member in targets and (row["current"]["health"] == "unhealthy" or
                                               not item["State"]["Running"]), "service is not healthy: " + member)
            broken.add(member)
        if member in targets and member not in broken:
            # A probe that cannot pass now would turn every cutover into a failed one.
            resources.accept(member, item)
    for unit in units:
        service = unit["service"]
        rehearsal = ops.inspect(ops.SERVICES[service])
        if unit["profile"] is not None:
            apply_profile(service, rehearsal, unit["profile"])
        if isinstance(unit["source"], dict) and "image" in unit["source"]:
            ops.require(release.image_id(unit["source"]["image"]) == unit["source"]["image"], "prepared image missing")
        if service == "worker-mcp":
            ops.require(resources.model_probe(resources.environment(rehearsal)) == "available",
                        "worker model unavailable")
    registry = (status["services"].get("openportfolio") or {}).get("registry")
    if "openportfolio" in members and registry and registry["match"] is None:
        resources.adopt_registry(ops.inspect(ops.SERVICES["openportfolio"]), registry["identity"])
    # Compare with the approved status, never with a fresh observation of a changed system.
    expected = {member: approved(status["services"][member]) for member in members}
    require_expected(expected)

    event(action="release", operation=operation, result="started", services=targets)
    state["generation"] += 1
    generation = state["generation"]
    report = {"operation": operation, "action": "release", "generation": generation, "units": []}

    def progress(step, service):
        state["pending"] = dict(state["pending"] or {}, service=service, action="release",
                                operation=operation, step=step)
        save(state)

    def finish(result, reason=None, resolved=True):
        report["status"] = result
        if reason:
            report["reason"] = reason
        event(action="release", operation=operation, result=result, reason=reason, units=report["units"])
        state["release"] = report
        state["last"] = dict(operation=operation, action="release", service="*")
        if resolved:
            state["pending"] = None
        save(state)
        return report

    # Phase 1: images. No service changes, so a failure keeps the approval usable.
    images = {}
    for unit in units:
        service = unit["service"]
        if service not in builds:
            images[service] = expected[service]["image"] if unit["source"] == "current" else unit["source"]["image"]
            continue
        progress("build", service)
        try:
            images[service] = build_image(service, unit["source"]["build"], builds[service])
        except Exception as error:
            return finish("not-applied", failure_reason(error))
        state.setdefault("builds", {})[service] = images[service]

    # Phase 2: services. From here on the approval is consumed.
    for member in members:
        state.setdefault("touched", {})[member] = generation
    for unit in units:
        service = unit["service"]
        name = ops.SERVICES[service]
        started = time.monotonic()
        entry = {"service": service, "from": expected[service]["image"], "to": images[service]}
        report["units"].append(entry)
        if images[service] == expected[service]["image"] and unit["profile"] is None:
            entry["status"] = "already-current"
            continue
        entry["backup"] = backup_id(operation, service)
        progress("backup", service)
        try:
            require_expected(expected)
            if service in broken and expected[service]["state"]:
                # A broken service cannot pass the health gate after the backup. Keep it stopped.
                ops.docker("stop", "--time", "30", expected[service]["container"], timeout=90)
                expected[service]["state"] = False
            # The replacement is built from this inspection, so it must be the approved one itself.
            current = ops.inspect(name)
            found = deviation(service, expected[service], observe(service, current))
            ops.require(not found, "service drift: " + service + " (" + ",".join(found) + ")")
            keys = apply_profile(service, current, unit["profile"]) if unit["profile"] is not None else []
            ops.backup(service, entry["backup"], backup, release)
            require_expected(expected)
            moved = "api_clients_directory" in (unit["profile"] or {})
            if moved:
                resources.spread_registry(current)
        except Exception as error:
            entry["status"] = "unchanged"
            reason = failure_reason(error)
            running = clean = False
            with contextlib.suppress(Exception):
                if service in broken and status["services"][service]["current"]["status"] == "running":
                    ops.docker("start", expected[service]["container"], timeout=90)
                    expected[service]["state"] = True
                for member in resources.group(service):
                    if expected[member]["state"] and member not in broken:
                        release.healthy({"container": ops.SERVICES[member]}, expected[member]["image"], wait=125)
                running = True
                require_expected(expected)
                clean = True
            if clean:
                return finish("stopped" if len(report["units"]) > 1 else "not-applied", reason)
            # Nothing was replaced. Without an interrupted service there is nothing to recover.
            return finish("operator-required", reason, resolved=running)
        progress("cutover", service)
        try:
            outcome = exchange(service, images[service], current, status["services"][service], keys, state,
                               entry["backup"], release, unit["rollback"])
        except Exception as error:
            entry["status"] = "operator-required"
            return finish("operator-required", failure_reason(error), resolved=False)
        if outcome["status"] == "done":
            expected[service] = outcome.pop("expected")
        entry.update(outcome, seconds=round(time.monotonic() - started, 1))
        if moved and outcome["status"] != "held":
            # While a service is held, both locations stay current for either way forward.
            resources.settle_registry(ops.inspect(name))
        if outcome["status"] != "done":
            return finish(outcome["status"], outcome["reason"])
        if unit["profile"] is not None:
            resources.save_profile(service, unit["profile"])
    try:
        require_expected(expected)
    except Exception as error:
        return finish("operator-required", failure_reason(error))
    return finish("completed")


def failure_reason(error):
    """Never forward Docker stderr, environment, paths or untrusted payloads."""
    if isinstance(error, ops.Rejected):
        return str(error)
    if isinstance(error, subprocess.CalledProcessError):
        return "docker-" + str(error.cmd[1]) + "-failed"
    return type(error).__name__


def run(action, raw):
    if action == "api-client-revoke":
        return run_revocation(raw)
    import backup
    import release

    status, state = read_status()
    if action in resources.READS:
        result = status
        if action == "discover":
            result = resources.discover()
        elif action == "export-image":
            service = json.loads(raw)["service"]
            ops.require(service in ("worker-mcp", "ck-mcp"), "unknown service")
            result = resources.image_export(service, status)
        elif action == "home-inventory":
            ops.require(json.loads(raw) == {"service": "openclaw"} and status["qualified"] and
                        status["pending"] is None, "OpenClaw inventory requires qualified idle management")
            profile = status["services"]["openclaw"]
            ops.require(profile["managed"] and profile["mounts_match"] and profile["current"]["status"] == "running",
                        "OpenClaw inventory requires the pinned running container")
            current = ops.inspect(ops.SERVICES["openclaw"])
            ops.require(current["Id"] == profile["current"]["id"], "OpenClaw changed since status")
            ops.recipe("openclaw", current)
            result = ops.openclaw_home_inventory(current)
        elif action != "status":
            service = json.loads(raw)["service"]
            ops.require(service in ops.SERVICES, "unknown service")
            if action == "diagnose":
                ops.require(status["services"][service]["managed"], "unmanaged container")
                result = resources.diagnose(service, ops.inspect(ops.SERVICES[service]))
            elif action == "search-ledger":
                ops.require(service == "ck-mcp" and status["services"][service]["managed"], "unmanaged container")
                result = resources.ck_search_ledger_status(ops.inspect(ops.SERVICES[service]))
            elif action == "profiles":
                result = resources.profiles(service)
            else:
                result = resources.backups(service)
        event(action=action, result="ok")
        return result
    service, payload, build = request(action, raw, status)
    ops.require((ops.DATA / "installed").exists(), "activation incomplete")
    if action == "release":
        return run_release(json.loads(raw)["approval"], payload, build, status, state)
    if action in resources.API_CLIENT_ACTIONS:
        return run_api_client(action, json.loads(raw)["approval"], payload, status, state)
    name = ops.SERVICES.get(service, service)
    profile = status["services"].get(service, {"current": None})
    previous = state["previous"].get(service)
    current = ops.inspect(name) if profile["current"] else None
    pending = state["pending"] or {}
    group = resources.group(service)
    scoped = action == "configure" and resources.scoped_profile(service, payload)
    home_migration = None
    scope_recovery = action == "recover" and current and pending.get("return_id") == current["Id"] and (
        ops.mount_identity(current) == pending.get("return_mounts"))
    secret_keys = []
    if current:
        observed = dict(ops.summary(current), isolation=ops.isolation(current))
        ops.require(stable(observed) == stable(profile["current"]), "changed during preflight")
    if action == "enroll":
        current = resources.enrollment(service, payload)
        candidate = next((row for row in status["candidates"]
                          if row.get("service") == service and row.get("id") == payload), None)
        ops.require(candidate is not None and
                    candidate["network"] == ops.network_identity(current),
                    "changed during preflight")
        name = current["Name"].lstrip("/")
        ops.require(current["Id"] == payload, "wrong enrollment ID")
    elif action == "reconnect":
        ops.require(service in ("ck-mcp", "worker-mcp") and profile["managed"] and profile["mounts_match"],
                    "unmanaged network")
        shared = json.loads((ops.BASE / "baseline.json").read_bytes()).get("shared_network")
        ops.require(shared and "ck-worker-internal" not in current["NetworkSettings"]["Networks"] and
                    ops.docker("network", "inspect", "--format", "{{.Id}}", "ck-worker-internal") == shared,
                    "network already connected or changed")
    elif action == "accept":
        ops.require(current is not None, "service container is missing")
        ops.require(drift(profile), "nothing to accept")
        ops.recipe(service, current)
        ops.require(ops.mount_identity(current) == profile["mounts"], "changed during preflight")
    elif action == "requalify":
        ops.require(sys.version_info[:2] == (3, 8) and
                    ops.docker("version", "--format", "{{.Server.Version}}").startswith("24.0.") and
                    'productversion="7.4.1"' in Path("/etc/VERSION").read_text(),
                    "major or minor upgrade needs review")
        require_pinned(status, status["services"], "container drift")
        for key in status["services"]:
            ops.recipe(key, ops.inspect(ops.SERVICES[key]))
    elif action in ("backup", "deploy", "configure", "promote"):
        for member in group:
            require_pinned(status, [member], "unmanaged or stopped container")
            # A held service stays stopped until a repaired release or a rollback with its backup.
            ops.require(status["services"][member]["current"]["status"] == "running" or
                        status["services"][member]["attention"] == "held",
                        "unmanaged or stopped container: " + member)
            ops.recipe(member, ops.inspect(ops.SERVICES[member]))
        if action == "configure":
            if scoped and service == "openclaw" and "home_revision" in payload:
                # This runs before the generation or service state is changed.
                ops.require(profile["claude_home"] == {"present": False}, "a prior OpenClaw home volume must be reviewed")
                home_migration = ops.openclaw_home_inventory(current)
                ops.require(home_migration["ready"] and home_migration["revision"] == payload["home_revision"],
                            "OpenClaw home does not match the approved migration inventory")
                home_migration["installation"] = status["installation"]
            elif not scoped:
                secret_keys = apply_profile(service, current, payload)
        if action == "promote":
            ops.require(service in status["builds"], "no prepared image")
        if service == "worker-mcp" and action != "backup":
            ops.require(resources.model_probe(resources.environment(current)) == "available",
                        "worker model unavailable")
    elif action in resources.CLAUDE_ACTIONS:
        ops.require(profile["managed"] and profile["mounts_match"] and
                    profile["current"]["health"] == "healthy", "OpenClaw is not ready")
        ops.require(profile.get("claude_config"), "OpenClaw Claude home not ready")
        if action != "claude-models-rollback":
            ops.claude_preflight(current, status["installation"])
        if action == "claude-login":
            ops.require(os.isatty(1), "Claude login needs a private operator terminal")
        elif action == "claude-models":
            ops.claude_auth(current)
    elif action in resources.SEARCH_LEDGER_ACTIONS:
        ops.require(profile["managed"] and profile["mounts_match"], "service drift")
        ops.recipe(service, current)
    elif action in ("start", "stop", "restart", "build", "restore", "save-profile", "repair-permissions"):
        if action in ("start", "stop", "restart", "build"):
            require_pinned(status, [service])
            ops.recipe(service, current)
        elif action == "restore":
            ops.require(any(row["id"] == payload for row in resources.backups(service)), "backup not found")
    elif action == "rollback":
        saved = ops.inspect(name + "-nas-previous")
        ops.require(saved["Id"] == previous and not saved["State"]["Running"],
                    "unmanaged predecessor")
        record = state.get("rollback_data", {}).get(service) or {}
        if payload is None:
            ops.require(returnable(service, state, saved, current), unproven(profile["rollback"]))
        else:
            ops.require(record.get("container") == saved["Id"] and record["backup"] == payload,
                        "backup does not belong to this predecessor")
            restore_folder = resources.verified_backup(service, payload, backup)
        ops.require("registry" not in drift(profile), "API registry changed outside; review it with: "
                    "nas plan accept " + service)
        ops.recipe(service, saved)
        installation = json.loads((ops.BASE / "baseline.json").read_bytes())
        pinned = (state.get("previous_mounts", {}).get(service) or installation["mounts"].get(service)
                  or state["enrolled"][service]["mounts"])
        ops.require(ops.mount_identity(saved) == pinned, "predecessor mount drift")
        pinned_network = state.get("previous_networks", {}).get(service)
        ops.require(pinned_network is None or ops.network_identity(saved) == pinned_network,
                    "predecessor network drift")
        ops.require(not current or profile["managed"] or pending.get("replacement") == current["Id"] or
                    is_scoped_replacement(current, pending),
                    "unexpected replacement")
    elif not scope_recovery:
        # Only resume known containers, never accept a new deployment baseline.
        for member in group:
            info = status["services"][member]
            ops.require(info["managed"] and info["mounts_match"], "rollback required")
            ops.recipe(member, ops.inspect(ops.SERVICES[member]))

    operation = json.loads(raw)["approval"]
    event(action=action, service=service, operation=operation, result="started",
          before=profile["current"], target=payload if isinstance(payload, str)
          else (payload or {}).get("revision"))
    state["generation"] += 1

    def consume():
        for member in group:
            state.setdefault("touched", {})[member] = state["generation"]

    if action != "build":
        # A failed build changes nothing, so its approval stays usable until it expires.
        consume()
    state["pending"] = dict(pending, service=service, action=action, operation=operation)
    if action == "rollback" and service in ("ck-mcp", "openclaw"):
        state["pending"].update(return_id=saved["Id"], return_mounts=pinned)
    if action == "claude-models":
        state["claude_models"] = True
    save(state)

    def checkpoint(container_id):
        if action == "rollback":
            state["current"][service] = container_id
            state["previous"].pop(service, None)
            # Pin the predecessor in the same write, so a failed start stays recoverable.
            state.setdefault("mounts", {})[service] = pinned
            state.get("previous_mounts", {}).pop(service, None)
            state.get("previous_networks", {}).pop(service, None)
        else:
            state["pending"]["replacement"] = container_id
        save(state)

    if action == "enroll":
        state.setdefault("enrolled", {})[service] = dict(
            name=name, mounts=ops.mount_identity(current), network=ops.network_identity(current))
        state.get("mounts", {}).pop(service, None)
    elif action == "reconnect":
        ops.docker("network", "connect", "--alias", name, shared, current["Id"])
        ops.recipe(service, ops.inspect(name))
    elif action == "accept":
        if profile.get("registry"):
            resources.adopt_registry(current, profile["registry"].get("identity"))
        state["current"][service] = current["Id"]
        state.setdefault("mounts", {})[service] = profile["mounts"]
        if service in state.get("enrolled", {}):
            state["enrolled"][service]["network"] = profile["current"]["isolation"]["networks"]
    elif action == "save-profile":
        resources.save_profile(service, payload)
    elif action == "repair-permissions":
        resources.repair_permissions(service)
    elif action == "requalify":
        state["platform"] = status["platform"]
    elif action == "restore":
        resources.restore(service, payload, operation, backup)
    elif action == "search-ledger-lock":
        if payload.get("mode") == "restore-lock":
            ops.ck_search_ledger(current, "restore-lock", *payload.get("providers", ["deepseek"]))
        else:
            ops.ck_search_ledger(current, "lock", payload["provider"])
    elif action == "search-ledger-unlock":
        ops.ck_search_ledger(current, "unlock", payload["provider"], "--month-count", str(payload["month_count"]))
    elif action == "build":
        try:
            image = build_image(service, payload, build)
        except Exception:
            state["pending"] = None
            save(state)
            raise
        consume()
        state.setdefault("builds", {})[service] = image
    elif action in ("start", "stop", "restart"):
        ops.docker(action, current["Id"], timeout=120)
        if action != "stop":
            release.healthy({"container": name}, current["Image"], wait=125)
    elif action == "backup":
        ops.backup(service, operation, backup, release)
    elif action == "claude-login":
        ops.claude_login(current)
        ops.claude_auth(current)
    elif action in ("claude-models", "claude-models-rollback"):
        ops.claude_models(current, before=profile["claude_config"], undo=action == "claude-models-rollback")
        if action == "claude-models-rollback":
            state.pop("claude_models", None)
    elif action in ("deploy", "promote", "configure"):
        if action == "configure":
            image = current["Image"]
        elif action == "promote":
            image = status["builds"][service]
            ops.require(release.image_id(image) == image, "prepared image missing")
        else:
            try:
                image = build_image(service, payload, build)
            except Exception:
                state["pending"] = None
                save(state)
                raise
        ops.require(action == "configure" or image != current["Image"], "already deployed")
        if scoped:
            if service == "openclaw":
                ops.require(ops.home_state(status["installation"]) == profile["claude_home"],
                            "OpenClaw home plan changed")
                ops.prepare_home(current, status["installation"], home_migration)
            else:
                claw = status["services"]["openclaw"]
                ops.require(claw["managed"] and claw["mounts_match"] and claw.get("claude_config"),
                            "OpenClaw Claude home is not qualified")
                gateway = ops.inspect(ops.SERVICES["openclaw"])
                ops.claude_preflight(gateway, status["installation"])
                ops.claude_auth(gateway)
                ops.claude_models(gateway, check_only=True)
                resources.claude_policy_mount(current)
            labels = dict(current["Config"].get("Labels") or {})
            labels[ops.CUTOVER_LABEL] = operation
            current["Config"]["Labels"] = labels
        if home_migration is None:
            ops.backup(service, operation, backup, release)
        if scoped and previous:
            state["pending"]["retired"] = previous
            state["pending"]["retired_mounts"] = state.get("previous_mounts", {}).get(service)
            save(state)
        planned_mounts = ops.mount_identity(current)
        require_expected({member: approved(status["services"][member]) for member in group})
        original = ops.inspect(name)
        remember_data(state, service, original, resources.schemas(original), operation)
        archive(name, "-nas-previous", previous)
        state["previous"][service] = current["Id"]
        state.setdefault("previous_mounts", {})[service] = profile["mounts"]
        state.setdefault("previous_networks", {})[service] = profile["current"]["isolation"]["networks"]
        state["pending"]["candidate"] = image
        if scoped:
            state["pending"].update(cutover=operation, candidate_mounts=ops.mount_identity(current),
                                    original=current["Id"])
        save(state)
        secrets_unchanged(service, current, profile, secret_keys)
        if home_migration is None:
            ops.switch(service, image, current, release, checkpoint)
        else:
            ops.switch(service, image, current, release, checkpoint, home_migration, ops.DATA / operation)
        if scoped:
            replacement = ops.inspect(name)
            if service == "openclaw":
                ops.claude_preflight(replacement, status["installation"])
                ops.claude_version(replacement)
            else:
                resources.claude_policy_file()
        secrets_unchanged(service, current, profile, secret_keys)
        if service == "ck-mcp":
            ops.require(resources.ck_probe() == [401, 200, 200], "OAuth acceptance failed")
        if action == "configure":
            resources.save_profile(service, payload)
    elif action == "rollback":
        archive(name, "-nas-failed", state["failed"].get(service))
        if current:
            state["failed"][service] = current["Id"]
        save(state)
        if payload is not None:
            if current and current["State"]["Running"]:
                ops.docker("stop", "--time", "30", current["Id"], timeout=90)
            retired = ops.replace_data(service, saved, restore_folder, operation)
            event(action="replace-data", service=service, operation=operation, result="ok", retained=retired)
        moved = service == "openportfolio" and (ops.DATA / "api-clients.json").exists() and \
            resources.registry_mount(saved) is not None
        if moved:
            # The predecessor receives today's clients and revocations, not those of its own time.
            resources.spread_registry(saved)
        ops.rollback(service, saved, current, release, checkpoint)
        if moved:
            resources.settle_registry(ops.inspect(name))
    else:
        retired = pending.get("retired")
        if retired and not scope_recovery:
            retained = profile.get("previous")
            if retained:
                ops.require(retained["id"] == retired, "unrecognized retained predecessor")
            else:
                archived = name + "-nas-previous-" + retired[:12]
                old = ops.inspect(archived)
                ops.require(old["Id"] == retired and not old["State"]["Running"], "unrecognized archived predecessor")
                ops.docker("rename", retired, name + "-nas-previous")
            state["previous"][service] = retired
            state.setdefault("previous_mounts", {})[service] = pending.get("retired_mounts")
        if not retired and current and pending.get("original") == previous == current["Id"]:
            state["previous"].pop(service, None)
            state.get("previous_mounts", {}).pop(service, None)
        if scope_recovery:
            # The rename completed before state checkpointing. Trust only the saved predecessor ID and pin.
            state["current"][service] = current["Id"]
            state.setdefault("mounts", {})[service] = pending["return_mounts"]
            state["previous"].pop(service, None)
            state.get("previous_mounts", {}).pop(service, None)
            save(state)
        for member in reversed(group):
            target = ops.SERVICES[member]
            item = ops.inspect(target)
            if not item["State"]["Running"]:
                ops.docker("start", item["Id"], timeout=90)
            release.healthy({"container": target}, item["Image"], wait=125)
    result = ops.summary(ops.inspect(name)) if current or action == "rollback" else None
    if action in ("deploy", "configure", "promote", "enroll", "rollback"):
        state["current"][service] = result["id"]
    if action in ("deploy", "configure", "promote"):
        state.setdefault("mounts", {})[service] = planned_mounts
    if action in ("deploy", "configure", "promote", "rollback"):
        state.setdefault("attention", {}).pop(service, None)
    if action == "rollback":
        state.setdefault("rollback_data", {}).pop(service, None)
    state["last"] = dict(operation=operation, action=action, service=service)
    event(action=action, service=service, operation=operation, result="ok", after=result)
    state["pending"] = None
    save(state)
    return {"operation": operation, "result": result}


def main():
    import fcntl

    os.umask(0o077)
    os.environ.clear()
    # Docker clients may keep build state in HOME. The program directory is integrity-checked.
    os.environ.update(PATH="/usr/bin:/bin:/usr/local/bin", HOME=str(ops.DATA),
                      DOCKER_HOST="unix:///var/run/docker.sock", LC_ALL="C")
    os.chdir(ops.BASE)
    if len(sys.argv) != 2 or sys.argv[1] not in ("read", "write") or os.geteuid() != 0:
        return 2
    action = sys.argv[1]
    try:
        signal.alarm(45)
        request_bytes = sys.stdin.buffer.read(ops.MAX_REQUEST + 1)
        signal.alarm(0)
        action, raw = decode_request(action, request_bytes)
        with contextlib.ExitStack() as stack:
            if action in resources.CHANGES and action != "api-client-revoke":
                signal.signal(signal.SIGHUP, signal.SIG_IGN)
                for path in [ops.DATA / "lock", "/tmp/worker-install.lock", "/tmp/ck-gateway.lock"]:
                    fd = os.open(str(path), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
                    stack.callback(os.close, fd)
                    ops.require(os.fstat(fd).st_uid == 0, "foreign lock")
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = run(action, raw)
    except Exception as error:
        reason = failure_reason(error)
        event(action=action, result="rejected-or-failed", reason=reason)
        print(json.dumps({"error": reason}))
        return 1
    try:
        print(json.dumps(result), flush=True)
    except BrokenPipeError:
        # A lost connection never turns a finished operation into a failed one.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    return 0


if __name__ == "__main__":
    sys.exit(main())
