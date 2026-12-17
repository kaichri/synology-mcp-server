"""Typed model operations. Never serialize upstream config, identity, errors or routing data."""

import hashlib
import ipaddress
import json
import math
import os
import re
from pathlib import Path

from openclaw_client import OpenClawClient, OpenClawConfig, OpenClawError

from contextvars import ContextVar
import secrets
import time
import logging
import httpx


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
    if view == "profiles":
        result, _ = await profiles(client, provider)
        return dict(profiles=result, revision=(await client._model_rpc("config.get"))["hash"])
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
        eligibleRoutes=sorted(k for k in route_policy(cfg, policy(), rows) if ref(k)),
        approvalMode="oauth-plan",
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
        if k.startswith("openai/") and row["runtime"] == "codex":
            require(any(p["type"] == "oauth" and p["status"] == "ok" for p in auth["openai"]["profiles"]), "AUTH")
        if thinking is not None:
            require(thinking in LEVELS and thinking in (row["levels"] or []), "THINKING")
        if apply:
            require(row.get("supportsTools") is not False, "TOOLS")
            rule = approved.get(k, {})
            require(
                (rule.get("existingRoute") or rule.get("tested") is True)
                and rule.get("runtime") == (row["runtime"] or "unreported")
                and (rule.get("existingRoute") or rule.get("costApproved") is True),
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
    explicit_fallbacks = payload.get("fallbacks") is not None
    fallback = (
        payload["fallbacks"]
        if explicit_fallbacks
        else [x for x in inherited["fallbacks"] or [] if x != primary]
    )
    source = (await client._model_rpc("config.get"))["sourceConfig"]
    cfg = source["agents"]
    entries = cfg.get("entries", {})
    defaults = cfg.get("defaults", {})
    allow = entries.get(agent, {}).get("modelPolicy", defaults.get("modelPolicy", {})).get("allow", [])
    # A job-level model override owns its candidate chain. When it selects the
    # inherited fallback as primary, that inherited entry is no longer a distinct
    # fallback; OpenClaw allows the resulting single-candidate chain. Updates
    # without a model override keep requiring a non-empty fallback chain.
    if not payload.get("model"):
        require(fallback, "FALLBACK")
    validate_route(
        primary,
        fallback,
        payload.get("thinking") or inherited["thinking"],
        rows,
        auth,
        route_policy(source, policy(), rows),
        allow,
        apply=bool(payload.get("model") or explicit_fallbacks),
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
        require(changes["thinking"] is None or changes["thinking"] in LEVELS)
        patch["thinkingDefault"] = changes["thinking"]
    if "primary" in changes or "fallbacks" in changes:
        parent = cfg
        for part in path:
            parent = parent[part]
        require(not isinstance(parent.get("model"), str), "LEGACY")
        patch["model"] = {k: v for k, v in changes.items() if k != "thinking"}
        if "primary" in changes:
            require(ref(changes["primary"]) or (kind == "agent" and changes["primary"] is None))
        if "fallbacks" in changes:
            require(
                (isinstance(changes["fallbacks"], list) and changes["fallbacks"])
                or (kind == "agent" and changes["fallbacks"] is None)
            )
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
        permitted_models = route_policy(rules["baseline"], rules, rows)
        if target == "rollback":
            permitted_models.update(route_policy(cfg, rules, rows))
        d = route(defaults)
        overrides = route(entry)
        custom = {k: v for k, v in overrides.items() if v is not None}
        allow = entry.get("modelPolicy", defaults.get("modelPolicy", {})).get("allow", [])
        for effective in (d, d | custom):
            require(effective["fallbacks"], "FALLBACK")
            validate_route(**effective, rows=rows, auth=auth, approved=permitted_models, allow=allow, apply=apply)
        if target.startswith("topic:") and changes["primary"]:
            validate_route(changes["primary"], [], (d | custom)["thinking"], rows, auth, permitted_models, allow, apply)
        if target == "allowlist":
            require(all(not e.get("modelPolicy") for e in agents["entries"].values()), "POLICY")
            for k in changes["allow"]:
                validate_route(k, [], None, rows, auth, permitted_models, allow, apply)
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
            validate_route(target[6:], [], None, rows, auth, permitted_models, allow, apply)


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
    require(actor.get(), "OAUTH")
    cfg = snap["sourceConfig"]
    rules = dict(policy(), baseline=cfg)
    recovery = None
    if target == "rollback":
        rid = changes.get("rollback_id")
        require(
            set(changes) == {"rollback_id"} and isinstance(rid, str) and re.fullmatch("[0-9a-f]{48}", rid), "ROLLBACK"
        )
        recovery = json.loads((BACKUPS / ("model-" + rid + ".json")).read_text())
        require(
            recovery["owner"] == actor.get()
            and recovery["afterDigest"] == digest(cfg)
            and recovery.get("committedHash") == revision,
            "CONFLICT",
        )
        path, leaf, patch = recovery["path"], {}, recovery["inverse"]
    elif target.startswith("order:"):
        provider = target[6:]
        require(key(provider) and set(changes) == {"profiles"} and type(changes["profiles"]) is list, "ORDER")
        entries, ids = await profiles(client, provider)
        order = changes["profiles"]
        pmeta = next(
            p for p in (await client._model_rpc("models.authStatus"))["providers"] if p["provider"] == provider
        )
        require(
            len(pmeta["profiles"]) == len(ids)
            and (not pmeta.get("profileOrder") or set(pmeta["profileOrder"]) == set(ids.values())),
            "ORDER",
        )
        require(
            entries
            and all(not x["orderManagedElsewhere"] for x in entries)
            and len(order) == len(ids)
            and set(order) == set(ids)
            and any(x["id"] == order[0] and x["status"] == "ok" for x in entries),
            "ORDER",
        )
        path, leaf = ["auth", "order"], {provider: [ids[x] for x in order]}
        patch = nested(path, leaf)
    else:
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
    if recovery:
        schemas = recovery["schemas"]
        if path == ["auth", "order"]:
            require(recovery["profileDigest"] == digest((await profiles(client, recovery["provider"]))[1]), "CONFLICT")
    for name in schemas:
        schema = await client._model_rpc("config.schema.lookup", {"path": name})
        require(schema.get("reloadKind") == "hot", "RESTART")
    intent = [revision, target, changes, patch]
    await validate(client, after, target, changes, rules, True)
    plan, expires = ticket(intent, plan_id, consume=not dry_run)
    if target.startswith("endpoint:"):
        require(rules["endpoints"][target[9:]].get("testedFromGateway") is True or dry_run, "ENDPOINT")
    result = dict(
        before=project(client, cfg),
        after=project(client, after),
        planId=plan,
        target=target,
        dryRun=dry_run,
        wouldChange=cfg != after,
        plan_id=plan,
        expiresAt=expires,
        requiresConfirmation=dry_run,
        inferenceVerified=False,
    )
    if target.startswith("order:") or (recovery and path == ["auth", "order"]):
        for label, source in (("before", cfg), ("after", after)):
            result[label]["order"] = {
                k: [handle(k, v) for v in values]
                for k, values in source.get("auth", {}).get("order", {}).items()
                if key(k)
            }
    if target.startswith("endpoint:"):
        result["after"]["register"] = target[9:]
    if dry_run or cfg == after:
        return result
    audit("begin", plan)
    # Exclusive durable recovery record. Only generated model keys, never full config.
    backup = BACKUPS / ("model-" + plan + ".json")
    undo = inverse(cfg, patch)
    replace = [".".join(path + ["model", "fallbacks"])] if "fallbacks" in changes else []
    if target == "allowlist":
        replace = ["agents.defaults.modelPolicy.allow"]
    if recovery:
        replace = recovery["replacePaths"]
    record = dict(
        baseHash=revision,
        inverse=undo,
        replacePaths=replace,
        owner=actor.get(),
        afterDigest=digest(after),
        path=path,
        schemas=schemas,
    )
    if path == ["auth", "order"]:
        record["provider"] = recovery["provider"] if recovery else provider
        record["profileDigest"] = recovery["profileDigest"] if recovery else digest(ids)
    with os.fdopen(os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as f:
        json.dump(record, f)
        f.flush()
        os.fsync(f.fileno())
    try:
        ack = await client._model_rpc(
            "config.patch",
            {"baseHash": revision, "raw": json.dumps(patch), **({"replacePaths": replace} if replace else {})},
        )
        require(ack.get("hash"), "VERIFY")
        record["committedHash"] = ack["hash"]
        tmp = backup.with_suffix(".tmp")
        with os.fdopen(os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as f:
            json.dump(record, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, backup)
        import asyncio

        for delay in (0, 0.3, 1, 2):
            if delay:
                await asyncio.sleep(delay)
            current = await client._model_rpc("config.get")
            if current.get("hash") == ack["hash"] and current.get("configRevisionHash") == current.get(
                "appliedConfigHash"
            ):
                break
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
        audit("verified", plan)
        return dict(**result, revision=current["hash"], healthy=True, rollback_id=plan)
    except Exception:
        audit("uncertain", plan)
        # Never replay a possibly committed write or overwrite an intervening edit.
        raise OpenClawError(
            "MODEL_VERIFY_REQUIRED", "Read state and health before recovery. No write retried."
        ) from None


async def dispatch(operation, *args):
    try:
        return {"ok": True, **await operation(OpenClawClient(OpenClawConfig.from_env()), *args)}
    except OpenClawError as exc:
        error = {"code": exc.code}
        if exc.code == "MODEL_VERIFY_REQUIRED":
            error["recoveryId"] = args[-1]
        return {"ok": False, "error": error}
    except Exception:
        return {"ok": False, "error": {"code": "MODEL_INVALID_OR_UNAVAILABLE"}}


actor = ContextVar("ck_owner", default=None)
_pending = {}
TTL = 600


def ticket(intent, supplied=None, *, consume=False):
    owner = actor.get()
    require(owner, "OAUTH")
    now = time.time()
    for k in list(_pending):
        if _pending[k][0] <= now:
            del _pending[k]
    fingerprint = digest([owner, intent])
    if consume:
        require(supplied in _pending and _pending[supplied][1] == fingerprint, "PLAN")
        return supplied, _pending.pop(supplied)[0]
    require(len(_pending) < 256, "BUSY")
    token = secrets.token_hex(24)
    _pending[token] = (now + TTL, fingerprint)
    return token, now + TTL


def audit(action, plan):
    logging.getLogger(__name__).warning(
        "model action=%s actor=%s operation=%s", action, actor.get()[:12], digest(plan)[:16]
    )


def permitted(cfg, rules):
    agents = cfg["agents"]
    refs = set()
    for item in [agents["defaults"], *agents.get("entries", {}).values()]:
        rt = route(item)
        refs.update(x for x in [rt["primary"], *(rt["fallbacks"] or [])] if x)
    return refs


def route_policy(cfg, rules, rows):
    refs = permitted(cfg, rules)
    # Only the existing OAuth/Codex family may discover new siblings automatically.
    trusted = any(k.startswith("openai/") and rows.get(k, {}).get("runtime") == "codex" for k in refs)
    out = dict(rules.get("approved", {}))
    for k, row in rows.items():
        if k in refs or (trusted and k.startswith("openai/") and row["runtime"] == "codex"):
            out.setdefault(k, {"runtime": row["runtime"] or "unreported", "existingRoute": True})
    return out


def handle(provider, profile):
    return digest([provider, profile])[:24]


async def profiles(client, provider=None):
    require(actor.get(), "OAUTH")
    auth = await client._model_rpc("models.authStatus")
    result = []
    mapping = {}
    for p in auth["providers"]:
        name = p["provider"]
        if not key(name) or (provider and provider != name):
            continue
        order = p.get("profileOrder") or []
        for x in p.get("profiles", []):
            pid = x.get("profileId")
            if not isinstance(pid, str) or not pid or x.get("type") != "oauth":
                continue
            tag = handle(name, pid)
            mapping[tag] = pid
            email = x.get("email")
            result.append(
                dict(
                    provider=name,
                    id=tag,
                    authType="oauth",
                    email=email
                    if isinstance(email, str) and re.fullmatch(r"[\w.+-]{1,64}@[\w.-]{1,190}\.[a-zA-Z]{2,24}", email)
                    else None,
                    status=x.get("status") if x.get("status") in AUTH else "unknown",
                    expiresAt=number((x.get("expiry") or {}).get("at")),
                    lastUsedAt=number(x.get("lastUsedAt")),
                    priority=order.index(pid) + 1 if pid in order else None,
                    active=None,
                    quota=None,
                    orderManagedElsewhere=bool(
                        p.get("profileOrderStored") or p.get("profileOrderLocked") == "provider-config"
                    ),
                )
            )
    return result, mapping


async def qualify(client, model, thinking, inference, confirm_cost, plan_id):
    client._require_write_enabled()
    require(actor.get() and ref(model) and thinking in LEVELS)
    snap = await client._model_rpc("config.get")
    cfg = snap["sourceConfig"]
    rows, auth = await catalog(client)
    rules = route_policy(cfg, policy(), rows)
    validate_route(
        model, [], thinking, rows, auth, rules, cfg["agents"]["defaults"].get("modelPolicy", {}).get("allow", [])
    )
    provider, mid = model.split("/", 1)
    plugin = cfg.get("plugins", {}).get("entries", {}).get("llm-task", {})
    enabled = plugin.get("enabled") is True and plugin.get("llm", {}).get("allowModelOverride") is True
    out = dict(
        model=model,
        auth=auth[provider]["status"],
        runtime=rows[model]["runtime"],
        catalogReady=auth[provider].get("catalogReady"),
        thinking=thinking,
        toolSupport=rows[model]["supportsTools"],
        toolCallingTested=False,
        isolatedConfigured=enabled,
        inferenceTested=False,
    )
    allowed = plugin.get("llm", {}).get("allowedCompletionModels")
    enabled = enabled and (not allowed or model in allowed)
    out["isolatedConfigured"] = enabled
    if not inference:
        return out
    require(enabled, "ISOLATION_UNAVAILABLE")
    require(
        snap.get("valid")
        and snap.get("configRevisionHash")
        and snap["configRevisionHash"] == snap.get("appliedConfigHash"),
        "INACTIVE",
    )
    plan, expires = ticket(["probe", snap["hash"], model, thinking], plan_id, consume=confirm_cost)
    if not confirm_cost:
        return dict(**out, plan_id=plan, expiresAt=expires, mayBill=True)
    audit("probe", plan)
    body = {
        "tool": "llm-task",
        "action": "json",
        "args": {
            "provider": provider,
            "model": mid,
            "thinking": thinking,
            "schema": {
                "type": "object",
                "properties": {"check": {"const": 7}},
                "required": ["check"],
                "additionalProperties": False,
            },
            "prompt": 'Return exactly {"check":7} as JSON.',
            "maxTokens": 64,
            "timeoutMs": 30000,
        },
    }
    url = client.config.rpc_url.removesuffix("/api/v1/admin/rpc") + "/tools/invoke"
    start = time.monotonic()
    async with httpx.AsyncClient(
        transport=client._transport, trust_env=False, follow_redirects=False, timeout=35
    ) as session:
        async with session.stream(
            "POST", url, headers={"Authorization": "Bearer " + client.config.token}, json=body
        ) as r:
            require(r.status_code == 200, "PROBE")
            raw = bytearray()
            async for chunk in r.aiter_bytes():
                raw.extend(chunk)
                require(len(raw) <= 65536, "PROBE")
    data = json.loads(raw)
    details = data.get("result", {}).get("details", {})
    require(
        data.get("ok")
        and details.get("json") == {"check": 7}
        and details.get("provider") == provider
        and details.get("model") in (mid, model),
        "PROBE",
    )
    out.update(inferenceTested=True, actualModel=model, elapsedMs=round((time.monotonic() - start) * 1000))
    audit("probe-ok", plan)
    return out
