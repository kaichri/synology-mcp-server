"""Typed model operations. Never serialize upstream config, identity, errors or routing data."""

import hashlib
import ipaddress
import json
import math
import os
import re
from pathlib import Path

from openclaw_client import OpenClawClient, OpenClawConfig, OpenClawError

KEY = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
REF = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}/[A-Za-z0-9@~][A-Za-z0-9_@.+:/-]{0,190}")
LEVELS = {"off", "minimal", "low", "medium", "high", "xhigh", "adaptive", "max", "ultra"}
AUTH = {"static", "ok", "expired", "missing", "expiring", "error", "unknown"}
BLOCK = {"constructor", "prototype", "__proto__"}


def require(condition, code="INVALID"):
    if not condition:
        raise OpenClawError("MODEL_" + code, "Model operation blocked. Check revision, approval and compatibility.")


def key(value):
    return isinstance(value, str) and KEY.fullmatch(value) and value not in BLOCK


def ref(value):
    return isinstance(value, str) and REF.fullmatch(value) and ".." not in value and "//" not in value


def number(value):
    return value if type(value) in (float, int) and math.isfinite(value) and value >= 0 else None


BACKUPS = Path("/data")


def policy():
    # Outside all MCP-writable resource mounts. No API credentials here.
    path = Path("/run/config/model-policy.json")
    return json.loads(path.read_text()) if path.is_file() else {}


def fields(row, names):
    return {k: number(row.get(k)) for k in names.split()}


def model_row(row):
    name = row.get("name")
    runtime = (row.get("agentRuntime") or {}).get("id")
    return dict(
        name=name if isinstance(name, str) and re.fullmatch(r"[\w .:/@()+-]{1,120}", name) else None,
        runtime=runtime if key(runtime) else None,
        levels=[x["id"] for x in row.get("thinkingLevels", []) if x.get("id") in LEVELS] or None,
        **fields(row, "contextWindow maxTokens"),
        **{
            k: row[k] if type(row.get(k)) is bool else None
            for k in (
                "available",
                "recommended",
                "reasoning",
                "supportsTools",
                "supportsVision",
                "supportsStructuredOutput",
                "deprecated",
            )
        },
    )


async def catalog(client, agent=None, refresh=False):
    params = {"agentId": agent} if agent else {}
    if refresh:
        params["refresh"] = True
    data = await client._model_rpc("models.list", params)
    outcomes = {p["provider"]: p.get("status") for p in data.get("providerOutcomes", [])}
    rows = {
        r["provider"] + "/" + r["id"]: model_row(r)
        for r in data["models"]
        if key(r.get("provider")) and ref(r["provider"] + "/" + r["id"])
    }
    auth = {}
    for p in (await client._model_rpc("models.authStatus"))["providers"]:
        if key(p.get("provider")):
            auth[p["provider"]] = dict(
                catalogReady=outcomes[p["provider"]] == "ready" if p["provider"] in outcomes else None,
                status=p.get("status") if p.get("status") in AUTH else "unknown",
                profiles=[
                    dict(
                        type=x.get("type") if x.get("type") in ("oauth", "api_key", "token") else None,
                        status=x.get("status") if x.get("status") in AUTH else "unknown",
                    )
                    for x in p.get("profiles", [])
                ],
            )
    return rows, auth


def route(entry):
    m = entry.get("model", {})
    if isinstance(m, str):
        m = {"primary": m}
    return dict(
        primary=m.get("primary") if ref(m.get("primary")) else None,
        fallbacks=[x for x in m["fallbacks"] if ref(x)] if "fallbacks" in m else None,
        thinking=entry.get("thinkingDefault") if entry.get("thinkingDefault") in LEVELS else None,
    )


def topic_map(client):
    return {
        slug: t.canonical_to
        for slug, t in client.config.telegram_topics.by_id.items()
        if key(slug) and t.enabled and t.chat_id in client.config.allowed_telegram_chat_ids
    }


def allow_agent(client, agent):
    require(key(agent) and (not client.config.allowed_agents or agent in client.config.allowed_agents), "AGENT")


def project(client, cfg):
    a = cfg["agents"]
    d = a["defaults"]
    topics = cfg.get("channels", {}).get("modelByChannel", {}).get("telegram", {})
    return dict(
        defaults=route(d),
        agents={
            k: route(v)
            for k, v in a.get("entries", {}).items()
            if key(k) and (not client.config.allowed_agents or k in client.config.allowed_agents)
        },
        configured={
            k: v.get("alias") if key(v.get("alias")) else None for k, v in d.get("models", {}).items() if ref(k)
        },
        allow=[x for x in d.get("modelPolicy", {}).get("allow", []) if ref(x.rstrip("*") + "x")],
        topics={slug: topics[k] if ref(topics.get(k)) else None for slug, k in topic_map(client).items()},
    )


async def inventory(client, view, provider, model, agent_id, offset, limit, refresh, job_id):
    require(0 <= offset and 1 <= limit <= 100)
    if agent_id:
        allow_agent(client, agent_id)
    if view == "usage":
        costs = await client._model_rpc("usage.cost")
        quota = await client._model_rpc("usage.status")
        return dict(
            days=number(costs.get("days")),
            totals=fields(
                costs["totals"], "input output cacheRead cacheWrite totalTokens totalCost missingCostEntries"
            ),
            costBasis="estimate only; zero may mean missing data",
            billed=None,
            windows={
                p["provider"]: [fields(w, "usedPercent resetAt") for w in p.get("windows", [])]
                for p in quota["providers"]
                if key(p.get("provider"))
            },
        )
    if view == "job":
        job = (await client.cron_get(job_id))["job"]
        agent = job.get("agentId") or (await client._model_rpc("agents.list"))["defaultId"]
        allow_agent(client, agent)
        a = next(a for a in (await client._model_rpc("agents.list"))["agents"] if a["id"] == agent)
        p = job["payload"]
        runs = (await client.cron_runs(job_id=job_id, limit=limit, offset=offset))["result"]["entries"]
        return dict(
            agent=agent,
            agentTurn=p["kind"] == "agentTurn",
            inherited=not p.get("model"),
            configured=route(a),
            expected=(p.get("model") if ref(p.get("model")) else route(a)["primary"])
            if p["kind"] == "agentTurn"
            else None,
            thinking=p.get("thinking") if p.get("thinking") in LEVELS else route(a)["thinking"],
            runs=[
                dict(
                    model=r.get("model") if isinstance(r.get("model"), str) and ref("p/" + r["model"]) else None,
                    provider=r.get("provider") if key(r.get("provider")) else None,
                    status=r.get("status") if r.get("status") in ("ok", "error", "skipped") else None,
                    ts=number(r.get("ts")),
                    usage=fields(
                        r.get("usage") or {},
                        "input_tokens output_tokens total_tokens cache_read_tokens cache_write_tokens reasoning_tokens",
                    ),
                )
                for r in runs
            ],
        )
    rows, auth = await catalog(client, agent_id, refresh)
    if view == "catalog":
        approved = policy().get("approved", {})
        matches = [
            dict(
                id=k,
                **v,
                auth=auth.get(k.split("/")[0], {}).get("status"),
                lastTest=number(approved.get(k, {}).get("testedAt")),
            )
            for k, v in sorted(rows.items())
            if (not provider or k.split("/")[0] == provider) and (not model or k == model)
        ]
        return dict(total=len(matches), models=matches[offset : offset + limit], evidence="gateway catalog only")
    require(view == "config")
    snap = await client._model_rpc("config.get")
    cfg = snap["sourceConfig"]
    data = project(client, cfg)
    providers = cfg.get("models", {}).get("providers", {})
    for k in set(auth) | {k.split("/")[0] for k in rows} | {k for k in providers if key(k)}:
        auth.setdefault(k, {"status": "unknown"}).update(
            catalogCount=sum(x.startswith(k + "/") for x in rows),
            custom=k in providers,
            referenced=any(x.startswith(k + "/") for x in data["configured"]),
        )
    effective = {}
    for agent in (await client._model_rpc("agents.list"))["agents"]:
        if agent["id"] in data["agents"]:
            runtime = (agent.get("agentRuntime") or {}).get("id")
            effective[agent["id"]] = dict(**route(agent), runtime=runtime if key(runtime) else None)
    return dict(
        effective=effective,
        **data,
        providers=auth,
        endpoints=[k for k in policy().get("endpoints", {}) if key(k)],
        revision=snap["hash"],
        valid=snap["valid"],
        active=bool(snap.get("configRevisionHash") and snap["configRevisionHash"] == snap.get("appliedConfigHash")),
        missingFromCatalog=sorted(set(data["configured"]) - rows.keys()),
        approved=sorted(k for k in policy().get("approved", {}) if ref(k)),
    )


def validate_route(primary, fallbacks, thinking, rows, auth, approved, allow=(), apply=True):
    require(ref(primary) and type(fallbacks) is list and len(fallbacks) <= 10)
    chain = [primary, *fallbacks]
    require(all(ref(k) for k in chain) and len(set(chain)) == len(chain))
    for k in chain:
        row = rows.get(k)
        require(row and row["available"] is True and not row["deprecated"], "UNAVAILABLE")
        require(not allow or any(k == a or a.endswith("*") and k.startswith(a[:-1]) for a in allow), "POLICY")
        require(auth.get(k.split("/")[0], {}).get("status") in ("ok", "static"), "AUTH")
        require(auth[k.split("/")[0]].get("catalogReady") is not False, "OFFLINE")
        if thinking is not None:
            require(thinking in LEVELS and thinking in (row["levels"] or []), "THINKING")
        if apply:
            require(row.get("supportsTools") is not False, "TOOLS")
            rule = approved.get(k, {})
            require(
                rule.get("tested") is True
                and rule.get("runtime") == (row["runtime"] or "unreported")
                and rule.get("costApproved") is True,
                "APPROVAL",
            )


async def cron_guard(client, payload, agent):
    if not {"model", "fallbacks", "thinking"}.intersection(payload):
        return
    agents = await client._model_rpc("agents.list")
    agent = agent or agents["defaultId"]
    allow_agent(client, agent)
    a = next((a for a in agents["agents"] if a["id"] == agent), None)
    require(a, "AGENT")
    inherited = route(a)
    rows, auth = await catalog(client, agent)
    primary = payload.get("model") or inherited["primary"]
    fallback = payload.get("fallbacks", [x for x in inherited["fallbacks"] or [] if x != primary])
    cfg = (await client._model_rpc("config.get"))["sourceConfig"]["agents"]
    allow = cfg["entries"][agent].get("modelPolicy", cfg["defaults"].get("modelPolicy", {})).get("allow", [])
    require(fallback, "FALLBACK")
    validate_route(
        primary,
        fallback,
        payload.get("thinking") or inherited["thinking"],
        rows,
        auth,
        policy().get("approved", {}),
        allow,
        apply=bool(payload.get("model") or "fallbacks" in payload),
    )


def local_provider(slug, rule):
    # Only operator-pinned, dedicated RFC1918 addresses with enforced egress restrictions.
    require(
        key(slug)
        and slug.startswith("local-")
        and rule.get("egressLocked") is True
        and rule.get("redirectsBlocked") is True,
        "ENDPOINT",
    )
    host = ipaddress.IPv4Address(rule["ip"])
    port = rule["port"]
    require(
        any(host in ipaddress.ip_network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
        and type(port) is int
        and 1024 <= port <= 65535
        and port not in {2375, 2376, 5000, 5001, 8000, 8001, 9000, 9443, 18789, 18790}
        and str(host) not in rule.get("managementHosts", []),
        "ENDPOINT",
    )
    require(
        rule["api"] in ("openai-completions", "openai-responses")
        and 1 <= rule["timeoutSeconds"] <= 300
        and rule["models"],
        "ENDPOINT",
    )
    models = []
    for m in rule["models"]:
        require(ref(slug + "/" + m["id"]) and 0 < m["maxTokens"] <= m["contextWindow"] <= 10_000_000)
        models.append(dict(id=m["id"], name=m["id"], maxTokens=m["maxTokens"], contextWindow=m["contextWindow"]))
    provider = dict(
        baseUrl=f"https://{host}:{port}/v1", api=rule["api"], models=models, timeoutSeconds=rule["timeoutSeconds"]
    )
    if "envRef" in rule:
        require(re.fullmatch(r"LOCAL_LLM_[A-Z0-9_]+", rule["envRef"]))
        provider["apiKey"] = dict(source="env", provider="default", id=rule["envRef"])
    return provider


def merge(base, patch):
    if not isinstance(patch, dict):
        return patch
    out = dict(base) if isinstance(base, dict) else {}
    for k, v in patch.items():
        if v is None:
            out.pop(k, None)
        else:
            out[k] = merge(out.get(k), v)
    return out


def nested(path, leaf):
    for k in reversed(path):
        leaf = {k: leaf}
    return leaf


def inverse(base, patch):
    return {
        k: (inverse(base[k], v) if isinstance(base.get(k), dict) and isinstance(v, dict) else base.get(k))
        for k, v in patch.items()
    }


def build(client, cfg, target, changes, rules):
    kind, _, slug = target.partition(":")
    require(changes and type(changes) is dict)
    if kind == "endpoint":
        require(changes == {"register": True} and slug not in cfg.get("models", {}).get("providers", {}))
        return ["models", "providers"], {slug: local_provider(slug, rules.get("endpoints", {}).get(slug, {}))}
    if kind == "topic":
        topics = topic_map(client)
        require(
            slug in topics and set(changes) == {"primary"} and (changes["primary"] is None or ref(changes["primary"]))
        )
        return ["channels", "modelByChannel"], {"telegram": {topics[slug]: changes["primary"]}}
    if kind == "alias":
        require(
            ref(slug)
            and slug in cfg["agents"]["defaults"].get("models", {})
            and set(changes) == {"alias"}
            and (changes["alias"] is None or key(changes["alias"]))
        )
        return ["agents", "defaults", "models"], {slug: changes}
    if target == "allowlist":
        # Explicit restriction only. Neither clear nor widen existing policy.
        prior = cfg["agents"]["defaults"].get("modelPolicy", {}).get("allow", [])
        values = changes.get("allow")
        require(
            set(changes) == {"allow"}
            and isinstance(values, list)
            and 0 < len(values) <= 100
            and all(ref(v) for v in values)
            and len(set(values)) == len(values)
            and (not prior or set(values) <= set(prior)),
            "POLICY",
        )
        return ["agents", "defaults", "modelPolicy"], changes
    if target == "defaults":
        path = ["agents", "defaults"]
    else:
        require(kind == "agent" and slug in cfg["agents"]["entries"])
        allow_agent(client, slug)
        path = ["agents", "entries", slug]
    require(set(changes) <= {"primary", "fallbacks", "thinking"})
    patch = {}
    if "thinking" in changes:
        require(changes["thinking"] in LEVELS)
        patch["thinkingDefault"] = changes["thinking"]
    if "primary" in changes or "fallbacks" in changes:
        parent = cfg
        for part in path:
            parent = parent[part]
        require(not isinstance(parent.get("model"), str), "LEGACY")
        patch["model"] = {k: v for k, v in changes.items() if k != "thinking"}
        if "primary" in changes:
            require(ref(changes["primary"]))
        if "fallbacks" in changes:
            require(isinstance(changes["fallbacks"], list) and changes["fallbacks"])
    return path, patch


async def validate(client, cfg, target, changes, rules, apply):
    agents = cfg["agents"]
    defaults = agents["defaults"]
    require(agents["entries"])
    aliases = [v["alias"].casefold() for v in defaults.get("models", {}).values() if v.get("alias")]
    require(len(aliases) == len(set(aliases)), "ALIAS")
    for agent, entry in agents["entries"].items():
        allow_agent(client, agent)
        rows, auth = await catalog(client, agent)
        d = route(defaults)
        overrides = route(entry)
        custom = {k: v for k, v in overrides.items() if v is not None}
        allow = entry.get("modelPolicy", defaults.get("modelPolicy", {})).get("allow", [])
        for effective in (d, d | custom):
            require(effective["fallbacks"], "FALLBACK")
            validate_route(
                **effective, rows=rows, auth=auth, approved=rules.get("approved", {}), allow=allow, apply=apply
            )
        if target.startswith("topic:") and changes["primary"]:
            validate_route(
                changes["primary"], [], (d | custom)["thinking"], rows, auth, rules.get("approved", {}), allow, apply
            )
        if target == "allowlist":
            require(all(not e.get("modelPolicy") for e in agents["entries"].values()), "POLICY")
            for k in changes["allow"]:
                validate_route(k, [], None, rows, auth, rules.get("approved", {}), allow, apply)
            for value in cfg.get("channels", {}).get("modelByChannel", {}).values():
                require(all(x in changes["allow"] for x in value.values()), "POLICY")
            jobs = await client.rpc("cron.list", {"includeDisabled": True, "limit": 100})
            require(not jobs.get("hasMore"), "POLICY")
            for job in jobs["jobs"]:
                payload = job.get("payload", {})
                require(
                    all(x in changes["allow"] for x in [payload.get("model"), *(payload.get("fallbacks") or [])] if x),
                    "POLICY",
                )
        if target.startswith("alias:"):
            validate_route(target[6:], [], None, rows, auth, rules.get("approved", {}), allow, apply)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


async def update(client, revision, changes, target, dry_run, plan_id):
    client._require_write_enabled()
    snap = await client._model_rpc("config.get")
    require(revision and snap["hash"] == revision, "CONFLICT")
    require(
        snap["valid"]
        and not snap.get("includedPaths")
        and snap.get("configRevisionHash")
        and snap["configRevisionHash"] == snap.get("appliedConfigHash"),
        "INACTIVE",
    )
    rules = policy()
    cfg = snap["sourceConfig"]
    path, leaf = build(client, cfg, target, changes, rules)
    patch = nested(path, leaf)
    if target.startswith("endpoint:"):
        rows, auth = await catalog(client)
        require(target[9:] not in auth and not any(k.startswith(target[9:] + "/") for k in rows), "ENDPOINT")
    after = merge(cfg, patch)
    schemas = (
        [".".join(path + [k]) for k in leaf]
        if target == "defaults" or target.startswith("agent:")
        else [".".join(path)]
    )
    if target == "allowlist":
        schemas = ["agents.defaults.modelPolicy.allow"]
    for name in schemas:
        schema = await client._model_rpc("config.schema.lookup", {"path": name})
        require(schema.get("reloadKind") == "hot", "RESTART")
    plan = digest([revision, target, patch])
    await validate(client, after, target, changes, rules, not dry_run)
    if target.startswith("endpoint:"):
        require(rules["endpoints"][target[9:]].get("testedFromGateway") is True or dry_run, "ENDPOINT")
    result = dict(
        before=project(client, cfg),
        after=project(client, after),
        planId=plan,
        target=target,
        dryRun=dry_run,
        wouldChange=cfg != after,
        approved=plan in rules.get("plans", []),
    )
    if dry_run or cfg == after:
        return result
    require(plan == plan_id and result["approved"], "APPROVAL")
    # Exclusive durable recovery record. Only generated model keys, never full config.
    backup = BACKUPS / ("model-" + plan + ".json")
    undo = inverse(cfg, patch)
    replace = [".".join(path + ["model", "fallbacks"])] if "fallbacks" in changes else []
    if target == "allowlist":
        replace = ["agents.defaults.modelPolicy.allow"]
    with os.fdopen(os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as f:
        json.dump(dict(baseHash=revision, inverse=undo, replacePaths=replace), f)
        f.flush()
        os.fsync(f.fileno())
    try:
        ack = await client._model_rpc(
            "config.patch",
            {"baseHash": revision, "raw": json.dumps(patch), **({"replacePaths": replace} if replace else {})},
        )
        current = await client._model_rpc("config.get")
        require(
            ack.get("hash")
            and current["hash"] == ack["hash"]
            and current["valid"]
            and current["sourceConfig"] == after
            and current.get("configRevisionHash")
            and current["configRevisionHash"] == current.get("appliedConfigHash")
            and (await client.rpc("health")).get("ok"),
            "VERIFY",
        )
        return dict(**result, revision=current["hash"], healthy=True)
    except Exception:
        # Never replay a possibly committed write or overwrite an intervening edit.
        raise OpenClawError(
            "MODEL_VERIFY_REQUIRED", "Read state and health before recovery. No write retried."
        ) from None


async def dispatch(operation, *args):
    try:
        return {"ok": True, **await operation(OpenClawClient(OpenClawConfig.from_env()), *args)}
    except OpenClawError as exc:
        return {"ok": False, "error": {"code": exc.code}}
    except Exception:
        return {"ok": False, "error": {"code": "MODEL_INVALID_OR_UNAVAILABLE"}}
