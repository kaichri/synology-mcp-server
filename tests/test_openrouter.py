# ruff: noqa: F811
import asyncio
import datetime as dt
import json
import secrets
from copy import deepcopy
import httpx
import pytest
import openrouter as r
import server
from test_oauth import apps, config, password_hash, rpc_response, tokens, tools_list  # noqa: F401

A = "example/alpha"
B = "example/beta"
P = "preset:sample"
CHANGE = {"models": [B, A]}


def run(coro):
    return asyncio.run(coro)


def get(view, **kwargs):
    return run(server.openrouter_get(view, **kwargs))


def update(rev, plan=None, changes=None, target=P):
    return run(server.openrouter_update(target, changes or CHANGE, rev, plan is None, plan))


@pytest.fixture
def upstream(tmp_path, monkeypatch):
    monkeypatch.setattr(r, "ROOT", tmp_path)
    monkeypatch.setattr(r, "LOCK", asyncio.Lock())
    monkeypatch.setenv("OPENCLAW_ALLOW_WRITE", "true")
    (tmp_path / "enabled").touch()
    value = secrets.token_urlsafe(27)
    monkeypatch.setattr(r, "credential", lambda write=False: value)
    marker = r.actor.set("test-owner")
    initial = {
        "version": 1,
        "config": {
            "models": [A],
            "temperature": 0.5,
            "provider": {"only": ["sample"], "zdr": True, "data_collection": "deny"},
        },
    }
    x = dict(
        id="id",
        slug="sample",
        name="demo",
        status="active",
        created_at="2026-01-01T00:00:00Z",
        updated_at="2026-01-03T00:00:00Z",
        designated_version=deepcopy(initial),
        designated_version_id="v1",
    )
    x["designated_version"].update(created_at="2026-01-02T00:00:00Z", updated_at="2026-01-02T01:00:00Z")
    state = dict(x=x, writes=0, requests=[])

    def handle(req):
        assert req.url.host == "openrouter.ai" and req.url.scheme == "https"
        path = req.url.path.removeprefix("/api/v1/")
        state["requests"].append(path)
        if path.startswith(("models", "providers")):
            assert "Authorization" not in req.headers
        else:
            assert req.headers["Authorization"] == "Bearer " + value
        if state.get("timeout"):
            raise httpx.ReadTimeout(value)
        if path.endswith("/chat/completions"):
            assert req.method == "POST"
            state["writes"] += 1
            cfg = json.loads(req.content)
            assert cfg.pop("messages") == [{"role": "user", "content": "."}]
            x["designated_version"] = dict(
                version=x["designated_version"]["version"] + 1,
                config=cfg,
                created_at="2026-01-04T00:00:00Z",
                updated_at="2026-01-04T00:00:01Z",
            )
            x["designated_version_id"] = "v2"
            if state.get("lost"):
                raise httpx.ReadTimeout(value)
            if state.get("dropped"):
                cfg.pop("provider")
        if path == "presets/new" and not state["writes"]:
            return httpx.Response(404)
        if path == "presets/new":
            x.update(slug="new")
        data = {
            "presets": [x],
            "presets/sample/versions": [initial],
            "presets/sample/versions/1": initial,
            "providers": [dict(name="Example", slug="sample")],
            "models": [
                dict(
                    id=i,
                    name=i,
                    architecture=dict(input_modalities=["text"]),
                    pricing={"prompt": "0", "completion": "0"},
                    top_provider={},
                    supported_parameters=["tools"] if i == A else [],
                    context_length=16000,
                )
                for i in [A, B]
            ],
            "models/example/alpha/endpoints": {"endpoints": [{"tag": "sample", "provider_name": "Example"}]},
            "credits": dict(total_credits=10, total_usage=3),
            "activity": [
                dict(
                    date=str(dt.datetime.now(dt.UTC).date() - dt.timedelta(days=1)),
                    model=A,
                    provider_name="Example",
                    requests=1,
                    usage=2,
                    cached_tokens=4,
                )
            ],
            "keys": [dict(hash=value, usage_daily=2, usage_monthly=7)],
            "key": dict(limit=9, is_management_key=True),
            "generation": dict(total_cost=1, external_user=value),
        }.get(path, x)
        raw = b"?" if state.get("bad") else json.dumps(dict(data=data, error=value)).encode()
        return httpx.Response(state.get("code", 200), stream=httpx.ByteStream(raw))

    client = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: client(transport=httpx.MockTransport(handle), **kw))
    yield state
    r.actor.reset(marker)


@pytest.mark.parametrize(
    ("view", "params", "key", "expected"),
    [
        ("status", {}, "authenticated", True),
        ("presets", {}, "offset", 0),
        ("preset", {"preset": "sample"}, "order", [A]),
        ("preset-versions", {"preset": "sample"}, "limit", 20),
        ("preset-version", {"preset": "sample", "version": 1}, "version", 1),
        ("providers", {}, "total", 1),
        ("models", {"filters": {"tools": True, "free": True, "min_context": 8000}, "provider": "sample"}, "total", 1),
        ("models", {"offset": 2}, "data", []),
        ("endpoints", {"model": A}, "total", 1),
        ("credits", {}, "remaining", 7),
        ("usage", {}, "usage", 2),
        ("activity", {}, "total", 1),
        ("key", {}, "limit", 9),
        ("keys", {}, "offset", 0),
        ("generation", {"generation": "gen-0000"}, "total_cost", 1),
    ],
)
def test_reads(upstream, view, params, key, expected):
    result = get(view, **params)
    assert result["ok"] and result[key] == expected
    assert r.credential() not in json.dumps(result)


@pytest.mark.parametrize(
    ("opts", "error"),
    [
        ({"code": 401}, "AUTH"),
        ({"code": 403}, "PERMISSION"),
        ({"code": 429}, "RATE_LIMIT"),
        ({"code": 302}, "UPSTREAM"),
        ({"bad": True}, "RESPONSE"),
        ({"timeout": True}, "TIMEOUT"),
    ],
)
def test_failures(upstream, opts, error):
    upstream.update(opts)
    assert get("credits") == dict(ok=False, error=dict(code=error))


def test_missing(upstream, monkeypatch):
    monkeypatch.setattr(r, "credential", lambda write=False: None)
    assert not get("status")["configured"]
    assert not get("presets")["ok"]
    assert not upstream["requests"]


def test_redaction(upstream):
    x = upstream["x"]
    x.update(description=r.credential(), name="bearer " + r.credential())
    x["designated_version"].update(system_prompt=r.credential())
    result = get("preset", preset="sample")
    assert result["ok"] and r.credential() not in json.dumps(result)
    assert not update(result["revision"])["ok"]


@pytest.mark.parametrize(
    "changes",
    [
        {"models": [A, A]},
        {"model": "broken"},
        {"models": ["vendor/gone"]},
        {"provider": {"order": ["other"]}},
        {"provider": {"ignore": ["sample"]}},
        {"provider": {"sort": "oops"}},
        {"provider": {"zdr": "false"}},
        {"provider": {"max_price": {"prompt": "-1"}}},
        {"url": "https://example.invalid"},
        {"slug": "new"},
        {"delete": True},
        {"reasoning": {"effort": "high", "max_tokens": 3}},
        {"temperature": 3},
    ],
)
def test_rejected(upstream, changes):
    assert not update(r.digest(upstream["x"]), changes=changes)["ok"]
    assert not upstream["writes"]


@pytest.mark.parametrize("mode", ["replay", "tamper", "timeout", "actor", "conflict", "disabled", "altered"])
def test_plans(upstream, mode, monkeypatch):
    rev = get("preset", preset="sample")["revision"]
    preview = update(rev)
    assert preview["ok"], preview
    plan = preview["plan_id"]
    assert not upstream["writes"] and not (r.ROOT / "history").exists()
    if mode == "replay":
        old = deepcopy(upstream["x"])
        assert update(rev, plan)["ok"]
        upstream["x"].update(old)
    if mode == "timeout":
        monkeypatch.setattr(r.time, "time", lambda: 10**12)
    if mode == "actor":
        r.actor.set("other")
    if mode == "disabled":
        monkeypatch.setenv("OPENCLAW_ALLOW_WRITE", "false")
    if mode == "conflict":
        upstream["x"]["name"] = "changed"
    assert not update(rev, plan + "x" if mode == "tamper" else plan, {"model": A} if mode == "altered" else CHANGE)[
        "ok"
    ]
    assert upstream["writes"] == int(mode == "replay")


@pytest.mark.parametrize("mode", ["ok", "lost", "dropped"])
def test_apply_restore(upstream, mode):
    upstream[mode] = True
    rev = r.digest(upstream["x"])
    result = update(rev, update(rev)["plan_id"])
    assert upstream["writes"] == 1 and (r.ROOT / "history" / rev).is_file()
    if mode == "dropped":
        assert result["error"]["code"] == "VERIFY_REQUIRED"
        return
    assert result["config"]["provider"] == dict(only=["sample"], zdr=True, data_collection="deny")
    assert result["config"]["temperature"] == 0.5
    assert result["reconciled"] == (mode == "lost")
    rollback = dict(changes=dict(version=1), target=P + ":rollback")
    new = result["revision"]
    assert update(new, update(new, **rollback)["plan_id"], **rollback)["order"] == [A]


def test_concurrent(upstream):
    rev = r.digest(upstream["x"])
    plans = [update(rev)["plan_id"] for _ in range(2)]

    async def apply():
        return await asyncio.gather(*(server.openrouter_update(P, CHANGE, rev, False, p) for p in plans))

    assert sum(x["ok"] for x in run(apply())) == 1
    assert upstream["writes"] == 1


def test_create(upstream):
    target = "preset:new:create"
    assert update("absent", update("absent", target=target)["plan_id"], target=target)["slug"] == "new"
    assert not update("absent", target=P + ":create")["ok"]


def test_paths(upstream):
    for name in ("..", "https://example.invalid", "abc?x", "a/b", "a%2fb"):
        assert not get("preset", preset=name)["ok"]
        assert not get("endpoints", model=name + "/test")["ok"]
    assert not upstream["requests"]


def test_oauth(apps):
    public = apps[1]
    _, headers = tools_list(public, tokens(public, scope="mcp:read")["access_token"])
    result = rpc_response(
        public.post(
            "/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "openrouter_update",
                    "arguments": {"target": P, "changes": CHANGE, "expected_revision": "r"},
                },
            },
        )
    )["result"]
    assert result["isError"]


@pytest.mark.parametrize("field", ["created_at", "updated_at"])
def test_distinct_preset_and_designated_version_dates(upstream, field):
    source = upstream["x"]
    result = get("preset", preset="sample")
    assert result[field] == source[field]
    assert result["version_" + field] == source["designated_version"][field]
    assert result["revision"] == r.digest(source)
    rev = result["revision"]
    plan = update(rev)
    assert plan["ok"] and not upstream["writes"]
    after = update(rev, plan["plan_id"])
    assert after["ok"] and upstream["writes"] == 1
    assert after[field] == source[field]
    assert after["version_" + field] == source["designated_version"][field]
    assert after["revision"] == r.digest(source)
