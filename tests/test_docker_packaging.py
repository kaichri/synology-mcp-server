"""Production-image packaging checks for the OpenPortfolio M6 integration (F-01).

The static test always runs and catches a runtime module that is present in the checkout
but absent from the production Docker build context. The image smoke test is opt-in so the
offline pytest suite stays offline; qualification sets ``M6_DOCKER_IMAGE`` to a built
production image.
"""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]


def dockerfile_copy_sources():
    sources = set()
    for line in (ROOT / "Dockerfile").read_text(encoding="utf-8").splitlines():
        match = re.match(r"^\s*COPY\s+(.+?)\s+\./?\s*$", line)
        if match:
            sources.update(match.group(1).split())
    return sources


def dockerignore_whitelist():
    return {
        line.strip()[1:].strip()
        for line in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
        if line.strip().startswith("!")
    }


def test_dockerfile_and_context_include_every_runtime_module():
    runtime_modules = {path.name for path in ROOT.glob("*.py")}
    assert "openportfolio_client.py" in runtime_modules
    assert runtime_modules <= dockerfile_copy_sources(), sorted(runtime_modules - dockerfile_copy_sources())
    assert runtime_modules <= dockerignore_whitelist(), sorted(runtime_modules - dockerignore_whitelist())


_IMAGE_SMOKE = r"""
import asyncio
import base64
import hashlib
import os
import pathlib
import sys
import tempfile

import httpx2

sys.path.insert(0, "/app")
import openportfolio_client as op
from openclaw_models import actor
import server


def main():
    work = pathlib.Path(tempfile.mkdtemp(prefix="m6-smoke-"))

    def secret(name, value):
        path = work / name
        path.write_text(value + "\n", encoding="utf-8")
        os.chmod(path, 0o600)
        return str(path)

    owner = hashlib.sha256(b"smoke-owner").hexdigest()
    actor.set(owner)
    os.environ.update({
        "OPENPORTFOLIO_URL": "https://openportfolio.example.test",
        "OPENPORTFOLIO_READ_TOKEN_FILE": secret("read.token", "opk_" + "R" * 43),
        "OPENPORTFOLIO_WRITE_TOKEN_FILE": secret("write.token", "opk_" + "W" * 43),
        "OPENPORTFOLIO_OPERATORS": owner,
    })

    def responder(request):
        path = request.url.path
        if path == "/api/v1/accounts":
            return httpx2.Response(200, json={"items": []})
        if path == "/api/v1/operations" and request.method == "POST":
            return httpx2.Response(201, json={
                "id": "op_1", "status": "PENDING", "approvalPath": "/approvals?operation=op_1",
            })
        if path.endswith("/cancel"):
            return httpx2.Response(200, json={"id": "op_1", "status": "CANCELLED"})
        if path == "/api/v1/imports" and request.method == "POST":
            return httpx2.Response(202, json={"id": "batch_1", "status": "PREVIEW"})
        if path == "/api/v1/integrations/parqet/trigger":
            return httpx2.Response(200, json={"status": "UNCHANGED"})
        if path == "/api/v1/operations":
            return httpx2.Response(200, json={"items": [], "total": 0, "hasMore": False})
        return httpx2.Response(200, json={"ok": True, "items": []})

    op._transport = httpx2.MockTransport(responder)
    calls = [
        ("openportfolio_overview", ("all", None, None), {}),
        ("openportfolio_master_data", ("accounts", None), {}),
        ("openportfolio_positions", ("all", None, None, 50, 0), {}),
        ("openportfolio_transactions", (None, "all", None, None, None, None, 50, 0), {}),
        ("openportfolio_performance", ("costs", "all", None, None, None, "acc1"), {}),
        ("openportfolio_income", ("all", None), {}),
        ("openportfolio_cash", (None,), {}),
        ("openportfolio_credit", ("overview", "all", None, None, None, None), {}),
        ("openportfolio_collateral", ("collateral", None, None), {}),
        ("openportfolio_credit_simulation", ("stress", {"globalDropPct": "10"}), {}),
        ("openportfolio_imports", ("batches", None), {}),
        ("openportfolio_operations", (None, None, 20, 0), {}),
        ("openportfolio_operation_prepare", ("account.create", "smoke-request-0001",
                                             {"name": "Synthetic"}, None, None), {}),
        ("openportfolio_operation_cancel", ("op_1",), {}),
        ("openportfolio_import_preview", ("FLATEX_PDF", "acc1", "smoke.pdf",
                                          base64.b64encode(b"synthetic").decode(), None, None), {}),
        ("openportfolio_sync", (), {}),
    ]
    failed = []
    for name, args, kwargs in calls:
        tool = getattr(server, name, None)
        if not callable(tool):
            failed.append(name + ":missing")
            continue
        try:
            result = asyncio.run(tool(*args, **kwargs))
        except Exception as exc:
            failed.append("%s: %s: %s" % (name, type(exc).__name__, exc))
            continue
        if not isinstance(result, dict) or result.get("ok") is not True:
            failed.append("%s: %r" % (name, result))
    if failed:
        print("FAILED:", failed)
        return 1
    print("M6_DOCKER_SMOKE_OK", len(calls))
    return 0


sys.exit(main())
"""


@pytest.mark.skipif(not os.environ.get("M6_DOCKER_IMAGE"),
                    reason="set M6_DOCKER_IMAGE to a built production image to run the image smoke test")
def test_production_image_imports_and_dispatches_all_16_tools():
    image = os.environ["M6_DOCKER_IMAGE"]
    result = subprocess.run(
        ["docker", "run", "--rm", "-i", image, "python", "-"],
        input=_IMAGE_SMOKE, text=True, capture_output=True, timeout=180,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "M6_DOCKER_SMOKE_OK 16" in result.stdout
