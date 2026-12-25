"""Isolated tests for nas-admin ck-mcp Gemini CIMD overlay (WP3 / M-03)."""
import copy
import json
import sys
from types import SimpleNamespace

import pytest

from test_nas_deployment import cli, control, ops, packet, system  # noqa: F401

resources = cli.resources
CK = "synology-mcp"

TEST_PROVIDER_ID = "user_bound_custom-mcp-00000000000000000000test"
GEMINI_CLIENT_ID = f"https://accountlinking.google.com/clientidmetadata/user_bound_provider/{TEST_PROVIDER_ID}"
GEMINI_REDIRECT = f"https://oauth-redirect.googleusercontent.com/r/{TEST_PROVIDER_ID}"

ENABLE_PROFILE = {
    "environment": {
        "MCP_OAUTH_GEMINI_CLIENT_ID": GEMINI_CLIENT_ID,
        "MCP_OAUTH_GEMINI_REDIRECT_URI": GEMINI_REDIRECT,
    }
}
DISABLE_PROFILE = {
    "environment": {
        "MCP_OAUTH_GEMINI_CLIENT_ID": "",
        "MCP_OAUTH_GEMINI_REDIRECT_URI": "",
    }
}


@pytest.fixture
def ck(system):
    system[CK]["Config"]["Env"].append("MCP_PUBLIC_BASE_URL=https://mcp.example.com")
    baseline = control.baseline()
    (ops.BASE / "baseline.json").write_bytes(ops.encode(baseline))
    state = json.loads((ops.DATA / "state.json").read_bytes())
    state["current"] = baseline["containers"]
    control.save(state)
    return SimpleNamespace(items=system)


def engine(ck, monkeypatch, calls):
    def docker(*argv, **kwargs):
        calls.append(argv[:2])
        if argv[0] == "compose":
            return json.dumps({"services": {"ck-mcp": {}}})
        if argv[0] == "rename":
            ck.items[argv[2]] = ck.items.pop(next(k for k, v in ck.items.items() if v["Id"] == argv[1]))
        if argv[0] in ("stop", "start"):
            target = argv[-1]
            for value in ck.items.values():
                if value["Id"] == target:
                    value["State"]["Running"] = argv[0] == "start"
        return ""

    def inspect(name):
        found = ck.items.get(name) or next(v for v in ck.items.values() if v["Id"] == name)
        return copy.deepcopy(found)

    def engine_create(name, body):
        running = ck.items[name + "-nas-previous"]
        created = copy.deepcopy(running)
        created.update(Id="new-%d-%s" % (len(calls), name), Image=body["Image"])
        created["Config"]["Env"] = body["Env"]
        ck.items[name] = created
        return created["Id"]

    def runtime(profile):
        mounts = [dict(m, Mode="ro" if not m["RW"] else "rw") for m in ck.items[profile["container"]]["Mounts"]]
        return {"mounts": sorted(mounts, key=lambda m: m["Destination"]), "ports": {}, "networks": []}

    monkeypatch.setattr(ops, "docker", docker)
    monkeypatch.setattr(ops, "inspect", inspect)
    monkeypatch.setattr(ops, "engine_create", engine_create)
    monkeypatch.setattr(ops, "backup", lambda *args: calls.append(("backup",)))
    monkeypatch.setattr(resources, "ck_probe", lambda: [401, 200, 200])
    monkeypatch.setitem(sys.modules, "release", SimpleNamespace(
        healthy=lambda *a, **k: None, runtime=runtime))


def test_gemini_overlay_atomic_enable_disable_and_rollback(ck, monkeypatch):
    calls = []
    engine(ck, monkeypatch, calls)
    mounts_before = copy.deepcopy(ck.items[CK]["Mounts"])

    # Activate both variables atomically without touching mounts or other env vars
    control.run("configure", packet("configure", "ck-mcp", ENABLE_PROFILE))
    item = ck.items[CK]
    env = dict(e.split("=", 1) for e in item["Config"]["Env"] if "=" in e)
    assert env["MCP_OAUTH_GEMINI_CLIENT_ID"] == GEMINI_CLIENT_ID
    assert env["MCP_OAUTH_GEMINI_REDIRECT_URI"] == GEMINI_REDIRECT
    assert env["MCP_PUBLIC_BASE_URL"] == "https://mcp.example.com"
    assert item["Mounts"] == mounts_before

    status = control.run("status", b"")
    assert status["services"]["ck-mcp"]["managed"] is True
    assert status["services"]["ck-mcp"]["mounts_match"] is True

    # Deactivate both variables atomically
    control.run("configure", packet("configure", "ck-mcp", DISABLE_PROFILE))
    item = ck.items[CK]
    env = dict(e.split("=", 1) for e in item["Config"]["Env"] if "=" in e)
    assert "MCP_OAUTH_GEMINI_CLIENT_ID" not in env
    assert "MCP_OAUTH_GEMINI_REDIRECT_URI" not in env
    assert env["MCP_PUBLIC_BASE_URL"] == "https://mcp.example.com"
    assert item["Mounts"] == mounts_before

    # Rollback returns cleanly to the enabled predecessor
    control.run("rollback", packet("rollback"))
    env = dict(e.split("=", 1) for e in ck.items[CK]["Config"]["Env"] if "=" in e)
    assert env["MCP_OAUTH_GEMINI_CLIENT_ID"] == GEMINI_CLIENT_ID
    assert env["MCP_OAUTH_GEMINI_REDIRECT_URI"] == GEMINI_REDIRECT


@pytest.mark.parametrize("bad_env", [
    {"MCP_OAUTH_GEMINI_CLIENT_ID": GEMINI_CLIENT_ID},
    {"MCP_OAUTH_GEMINI_REDIRECT_URI": GEMINI_REDIRECT},
    {"MCP_OAUTH_GEMINI_CLIENT_ID": GEMINI_CLIENT_ID, "MCP_OAUTH_GEMINI_REDIRECT_URI": ""},
    {"MCP_OAUTH_GEMINI_CLIENT_ID": "", "MCP_OAUTH_GEMINI_REDIRECT_URI": GEMINI_REDIRECT},
    {"MCP_OAUTH_GEMINI_CLIENT_ID": GEMINI_CLIENT_ID, "MCP_OAUTH_GEMINI_REDIRECT_URI": "https://oauth-redirect.googleusercontent.com/r/*"},
    {"MCP_OAUTH_GEMINI_CLIENT_ID": GEMINI_CLIENT_ID, "MCP_OAUTH_GEMINI_REDIRECT_URI": f"https://oauth-redirect-sandbox.googleusercontent.com/r/{TEST_PROVIDER_ID}"},
    {"MCP_OAUTH_GEMINI_CLIENT_ID": GEMINI_CLIENT_ID, "MCP_OAUTH_GEMINI_REDIRECT_URI": f"https://oauth-redirect.googleusercontent.com/a/{TEST_PROVIDER_ID}"},
    {"MCP_OAUTH_GEMINI_CLIENT_ID": GEMINI_CLIENT_ID, "MCP_OAUTH_GEMINI_REDIRECT_URI": "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-99999999999999999999other"},
    {"MCP_OAUTH_GEMINI_CLIENT_ID": 123, "MCP_OAUTH_GEMINI_REDIRECT_URI": GEMINI_REDIRECT},
    {"MCP_OAUTH_GEMINI_CLIENT_ID": GEMINI_CLIENT_ID, "MCP_OAUTH_GEMINI_REDIRECT_URI": GEMINI_REDIRECT, "MCP_OAUTH_ARBITRARY": "1"},
])
def test_gemini_overlay_rejects_partial_mismatched_and_arbitrary_env(bad_env):
    with pytest.raises(ops.Rejected):
        resources.validate_overlay("ck-mcp", {"environment": bad_env})


def test_gemini_overlay_rejected_on_other_services():
    with pytest.raises(ops.Rejected):
        resources.validate_overlay("worker-mcp", ENABLE_PROFILE)


def test_gemini_allow_write_overlay_lifecycle_and_fail_closed(ck, monkeypatch):
    calls = []
    engine(ck, monkeypatch, calls)

    # Cannot enable MCP_OAUTH_GEMINI_ALLOW_WRITE=true without active Gemini CIMD
    with pytest.raises(ops.Rejected):
        resources.overlay("ck-mcp", copy.deepcopy(ck.items[CK]), {"environment": {"MCP_OAUTH_GEMINI_ALLOW_WRITE": "true"}})
    with pytest.raises(ops.Rejected):
        resources.validate_overlay("ck-mcp", {"environment": {
            "MCP_OAUTH_GEMINI_CLIENT_ID": "",
            "MCP_OAUTH_GEMINI_REDIRECT_URI": "",
            "MCP_OAUTH_GEMINI_ALLOW_WRITE": "true",
        }})
    for bad_val in ("yes", "1", "", True, False, 1):
        with pytest.raises(ops.Rejected):
            resources.validate_overlay("ck-mcp", {"environment": {"MCP_OAUTH_GEMINI_ALLOW_WRITE": bad_val}})

    # Enable Gemini CIMD + allow_write=true together
    control.run("configure", packet("configure", "ck-mcp", {"environment": {
        "MCP_OAUTH_GEMINI_CLIENT_ID": GEMINI_CLIENT_ID,
        "MCP_OAUTH_GEMINI_REDIRECT_URI": GEMINI_REDIRECT,
        "MCP_OAUTH_GEMINI_ALLOW_WRITE": "true",
    }}))
    env = dict(e.split("=", 1) for e in ck.items[CK]["Config"]["Env"] if "=" in e)
    assert env["MCP_OAUTH_GEMINI_ALLOW_WRITE"] == "true"

    # Reset allow_write back to false while keeping Gemini CIMD active
    control.run("configure", packet("configure", "ck-mcp", {"environment": {"MCP_OAUTH_GEMINI_ALLOW_WRITE": "false"}}))
    env = dict(e.split("=", 1) for e in ck.items[CK]["Config"]["Env"] if "=" in e)
    assert env["MCP_OAUTH_GEMINI_ALLOW_WRITE"] == "false"
    assert env["MCP_OAUTH_GEMINI_CLIENT_ID"] == GEMINI_CLIENT_ID

    # Rollback restores allow_write=true predecessor
    control.run("rollback", packet("rollback"))
    env = dict(e.split("=", 1) for e in ck.items[CK]["Config"]["Env"] if "=" in e)
    assert env["MCP_OAUTH_GEMINI_ALLOW_WRITE"] == "true"

    # Disabling Gemini CIMD automatically clears MCP_OAUTH_GEMINI_ALLOW_WRITE too
    control.run("configure", packet("configure", "ck-mcp", DISABLE_PROFILE))
    env = dict(e.split("=", 1) for e in ck.items[CK]["Config"]["Env"] if "=" in e)
    assert "MCP_OAUTH_GEMINI_CLIENT_ID" not in env
    assert "MCP_OAUTH_GEMINI_REDIRECT_URI" not in env
    assert "MCP_OAUTH_GEMINI_ALLOW_WRITE" not in env
