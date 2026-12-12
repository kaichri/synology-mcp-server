"""Closed OpenRouter operations. Never relay raw errors, credentials or arbitrary upstream fields."""

import asyncio
import datetime as dt
import json
import logging
import math
import os
import re
import time
from pathlib import Path
import httpx
from openclaw_models import actor, digest, ticket
from openclaw_client import OpenClawError, _bool_env

ROOT = Path("/data/openrouter")
LOCK = asyncio.Lock()
SLUG = r"[a-z0-9][a-z0-9_-]{0,95}"
MODEL = r"[A-Za-z0-9][\w.-]{0,80}/[A-Za-z0-9][\w.+:-]{0,140}"
PUBLIC = {"models": "models", "providers": "providers", "endpoints": "models/{}/endpoints"}
PRIVATE = {
    "presets": "presets",
    "preset": "presets/{}",
    "versions": "presets/{}/versions",
    "version": "presets/{}/versions/{}",
    "credits": "credits",
    "activity": "activity",
    "keys": "keys",
    "generation": "generation",
    "key": "key",
    "publish": "presets/{}/chat/completions",
}
SECRET = re.compile(r"sk-|bearer\s|api[_ -]?key|password|secret|token\s*[:=]|https?://|@|[A-Za-z0-9_-]{40,}", re.I)


class Fault(Exception):
    pass


def check(ok, code="INVALID"):
    if not ok:
        raise Fault(code)


def pick(x, fields):
    return {k: x[k] for k in fields.split() if k in x}


def clean(x):
    if isinstance(x, dict):
        return {
            k: v
            if k in ("revision", "plan_id") and isinstance(v, str) and re.fullmatch(r"(?:sha256:)?[a-f0-9]{48,64}", v)
            else clean(v)
            for k, v in x.items()
            if not SECRET.search(k)
        }
    if isinstance(x, list):
        return [clean(v) for v in x]
    if isinstance(x, str) and (len(x) > 256 or SECRET.search(x)):
        return "[redacted]"
    return x


def credential(write=False):
    check(not ROOT.is_symlink(), "SECRET_MODE")
    file = ROOT / ("write" if write else "read")
    if not file.exists() and not write:
        file = ROOT / "write"
    if not file.is_file():
        return None
    check(not file.is_symlink() and file.stat().st_mode & 0o077 == 0, "SECRET_MODE")
    value = file.read_text().strip()
    check(re.fullmatch(r"[!-~]{12,512}", value), "SECRET_FORMAT")
    return value


async def api(op, *parts, **params):
    write = op == "publish"
    route = (PUBLIC | PRIVATE)[op].format(*parts)
    headers = {"Accept-Encoding": "identity"}
    if op in PRIVATE:
        token = credential(write)
        check(token, "NOT_CONFIGURED")
        headers["Authorization"] = "Bearer " + token
    try:
        async with (
            asyncio.timeout(22),
            httpx.AsyncClient(timeout=12, trust_env=False, follow_redirects=False) as client,
        ):
            async with client.stream(
                "POST" if write else "GET",
                "https://openrouter.ai/api/v1/" + route,
                headers=headers,
                **({"json": params} if write else {"params": params}),
            ) as response:
                if response.status_code != 200:
                    raise Fault(
                        {401: "AUTH", 403: "PERMISSION", 404: "NOT_FOUND", 409: "CONFLICT", 429: "RATE_LIMIT"}.get(
                            response.status_code, "REJECTED" if 400 <= response.status_code < 500 else "UPSTREAM"
                        )
                    )
                check(response.headers.get("content-encoding", "identity") == "identity", "RESPONSE")
                buf = bytearray()
                async for b in response.aiter_raw(65536):
                    buf.extend(b)
                    check(len(buf) <= 16_000_000, "SIZE")
                data = json.loads(buf)["data"]
                check(
                    isinstance(
                        data, list if op in ("models", "providers", "activity", "keys", "presets", "versions") else dict
                    ),
                    "RESPONSE",
                )
                return data
    except (TimeoutError, httpx.TimeoutException):
        raise Fault("TIMEOUT") from None
    except (httpx.HTTPError, ValueError, TypeError, KeyError):
        raise Fault("RESPONSE") from None


def page(rows, offset, limit):
    return dict(data=rows[offset : offset + limit], total=len(rows), offset=offset)


def ids(x):
    return ([x["model"]] if x.get("model") else []) + (x.get("models") or [])


def model(x):
    p = x["pricing"]
    s = x["supported_parameters"]
    arch = x["architecture"]

    def price(key):
        v = float(p.get(key, -1))
        return round(v * 1e6, 8) if math.isfinite(v) and v >= 0 else None

    return dict(
        **pick(x, "id name canonical_slug context_length created expiration_date supported_parameters"),
        family=arch.get("instruct_type") or x["id"].split("/")[0],
        max_output=x["top_provider"].get("max_completion_tokens"),
        pricing_per_token=pick(p, "prompt completion input_cache_read input_cache_write internal_reasoning request"),
        input_per_million=price("prompt"),
        output_per_million=price("completion"),
        tools="tools" in s,
        structured="structured_outputs" in s,
        reasoning="reasoning" in s,
        vision="image" in arch["input_modalities"],
        free=price("prompt") == price("completion") == 0 and float(p.get("request", 0)) == 0,
    )


def matches(x, f):
    for k, v in f.items():
        if k in ("tools", "structured", "reasoning", "vision", "free"):
            check(type(v) is bool)
            ok = x[k] == v
        elif k in ("min_context", "created_since", "max_input", "max_output"):
            check(type(v) in (int, float) and math.isfinite(v) and v >= 0)
            a = x[
                {
                    "min_context": "context_length",
                    "created_since": "created",
                    "max_input": "input_per_million",
                    "max_output": "output_per_million",
                }[k]
            ]
            ok = a is not None and (a <= v if k.startswith("max") else a >= v)
        else:
            check(k in ("family", "author", "search") and isinstance(v, str) and 0 < len(v) <= 100)
            ok = (
                v.lower() == x["id"].split("/")[0].lower()
                if k == "author"
                else v.lower() in (x["id"] + " " + x["name"] + " " + x["family"]).lower()
            )
        if not ok:
            return False
    return True


def version(v):
    cfg = v["config"]
    safe = pick(cfg, " ".join(FIELDS))
    if isinstance(safe.get("provider"), dict):
        safe["provider"] = pick(safe["provider"], " ".join(ROUTE))
    if isinstance(safe.get("reasoning"), dict):
        safe["reasoning"] = pick(safe["reasoning"], "effort enabled exclude max_tokens")
    return dict(
        **pick(v, "version created_at updated_at"),
        config=safe,
        order=ids(cfg),
        unknown_count=len(cfg.keys() - FIELDS),
        unsupported=sorted(k for k in cfg.keys() - FIELDS if re.fullmatch("[a-z_]{1,32}", k)),
        unsupported_nested=safe != pick(cfg, " ".join(FIELDS)),
        system_prompt_present=bool(v.get("system_prompt")),
    )


def summary(x):
    return pick(x, "slug name status created_at updated_at")


def snapshot(x):
    # The envelope and its designated version have independent lifetimes.
    active = version(x["designated_version"])
    for field in ("created_at", "updated_at"):
        if field in active:
            active["version_" + field] = active.pop(field)
    return dict(
        **summary(x),
        revision=digest(x),
        **active,
        description_present=bool(x.get("description")),
    )


async def read(view, preset, model_id, version_id, offset, limit, filters, date_from, date_to, generation, provider):
    check(0 <= offset <= 100000 and 1 <= limit <= 50)
    paging = dict(offset=offset, limit=limit)
    if view in ("status", "config"):
        result = dict(
            configured=bool(credential()),
            authenticated=False,
            keyType="management",
            permissions=[],
            lastValidation=int(time.time()),
            authStatus="NOT_CONFIGURED",
        )
        if result["configured"]:
            try:
                check((await api("key")).get("is_management_key") is True, "KEY_TYPE")
                await api("presets", limit=1)
                result.update(authenticated=True, permissions=["presets:read"], authStatus="OK")
            except Fault as e:
                result["authStatus"] = str(e)
        return result
    if view == "presets":
        return dict(data=[summary(x) for x in await api(view, **paging)], **paging)
    if view in ("preset", "preset-versions", "preset-version"):
        check(re.fullmatch(SLUG, preset))
        if view == "preset-versions":
            return dict(data=[version(v) for v in await api("versions", preset, **paging)], **paging)
        if view == "preset-version":
            check(version_id > 0)
            return version(await api("version", preset, version_id))
        x = snapshot(await api("preset", preset))
        catalog = {a["id"]: a for a in await api("models")}
        x["missing_from_catalog"] = [i for i in x["order"] if i not in catalog]
        x["expiration"] = {
            i: catalog[i]["expiration_date"] for i in x["order"] if i in catalog and catalog[i].get("expiration_date")
        }
        return x
    if view == "models":
        query = {}
        if provider:
            names = [x["name"] for x in await api("providers") if x["slug"] == provider]
            check(len(names) == 1, "PROVIDER")
            query["providers"] = names[0]
        rows = [model(x) for x in await api(view, **query)]
        if model_id:
            filters = {**filters, "search": model_id}
        return page([x for x in rows if matches(x, filters)], offset, limit)
    if view == "providers":
        return page([pick(x, "name slug headquarters datacenters") for x in await api(view)], offset, limit)
    if view == "endpoints":
        check(re.fullmatch(MODEL, model_id, re.ASCII))
        return page(
            [
                pick(
                    e,
                    "provider_name tag status quantization context_length max_completion_tokens pricing supported_parameters uptime_last_1d latency_last_30m throughput_last_30m",
                )
                for e in (await api(view, model_id))["endpoints"]
                if not provider or e["tag"].split("/")[0] == provider
            ],
            offset,
            limit,
        )
    if view == "credits":
        d = await api(view)
        return dict(
            total_credits=d["total_credits"],
            total_usage=d["total_usage"],
            remaining=round(d["total_credits"] - d["total_usage"], 9),
        )
    if view == "generation":
        check(re.fullmatch(r"gen-[\w-]{4,128}", generation, re.ASCII))
        return pick(
            await api(view, id=generation),
            "created_at model provider_name latency generation_time native_tokens_prompt native_tokens_completion native_tokens_reasoning native_tokens_cached total_cost cache_discount",
        )
    if view in ("key", "keys"):

        def usage(x):
            return pick(
                x,
                "usage usage_daily usage_weekly usage_monthly byok_usage limit limit_remaining limit_reset rate_limit",
            )

        if view == "key":
            return usage(await api(view))
        rows = await api(view, offset=offset)
        return dict(data=[dict(ref=digest(x["hash"])[:16], **usage(x)) for x in rows[:limit]], offset=offset)
    check(view in ("usage", "activity"))
    today = dt.datetime.now(dt.UTC).date()
    start = dt.date.fromisoformat(date_from) if date_from else today - dt.timedelta(days=30)
    end = dt.date.fromisoformat(date_to) if date_to else today - dt.timedelta(days=1)
    check(today - dt.timedelta(days=30) <= start <= end < today, "RANGE")
    fields = "usage requests prompt_tokens completion_tokens reasoning_tokens cached_tokens byok_usage_inference"
    rows = [
        pick(x, "date model provider_name " + fields)
        for x in await api("activity")
        if str(start) <= x["date"][:10] <= str(end)
        and (not model_id or x["model"] == model_id)
        and (not provider or x["provider_name"] == provider)
    ]
    totals = {}
    for x in rows:
        y = totals.setdefault((x["model"], x["provider_name"]), pick(x, "model provider_name"))
        for k in fields.split():
            if x.get(k) is not None:
                y[k] = y.get(k, 0) + x[k]
    return dict(
        **page(rows if view == "activity" else sorted(totals.values(), key=lambda x: -x["usage"]), offset, limit),
        usage=sum(x["usage"] for x in rows),
        date_from=str(start),
        date_to=str(end),
    )


FIELDS = set(
    "model models temperature top_p top_k max_tokens max_completion_tokens reasoning provider frequency_penalty presence_penalty seed min_p top_a repetition_penalty".split()
)
ROUTE = set(
    "order only ignore allow_fallbacks require_parameters data_collection zdr max_price sort quantizations preferred_max_latency preferred_min_throughput".split()
)


def num(v, a, b, integer=False):
    check(type(v) in ((int,) if integer else (int, float)) and a <= v <= b)


def sequence(v):
    check(isinstance(v, list) and 1 <= len(v) <= 64 and all(isinstance(s, str) for s in v) and len(set(v)) == len(v))


async def validate(cfg):
    check(cfg and cfg.keys() <= FIELDS and not ("model" in cfg and "models" in cfg), "UNSAFE_CONFIG")
    check(not ("max_tokens" in cfg and "max_completion_tokens" in cfg))
    chain = ids(cfg)
    sequence(chain)
    check(len(chain) <= 8 and all(re.fullmatch(MODEL, i, re.ASCII) for i in chain))
    for k, v in cfg.items():
        if k in ("top_p", "min_p", "top_a"):
            num(v, 0, 1)
        elif k == "temperature":
            num(v, 0, 2)
        elif k in ("frequency_penalty", "presence_penalty"):
            num(v, -2, 2)
        elif k == "repetition_penalty":
            num(v, 0.01, 2)
        elif k in ("max_tokens", "max_completion_tokens", "top_k", "seed"):
            num(v, 0 if k in ("seed", "top_k") else 1, 2147483647, True)
    r = cfg.get("reasoning", {})
    check(
        isinstance(r, dict)
        and r.keys() <= {"effort", "max_tokens", "enabled", "exclude"}
        and not ("effort" in r and "max_tokens" in r)
    )
    if "effort" in r:
        check(r["effort"] in ("none", "minimal", "low", "medium", "high", "xhigh", "max"))
    if "max_tokens" in r:
        num(r["max_tokens"], 1, 10**7, True)
    for k in ("enabled", "exclude"):
        check(type(r.get(k, False)) is bool)
    p = cfg.get("provider", {})
    check(isinstance(p, dict) and p.keys() <= ROUTE, "UNSAFE_ROUTING")
    check(not ("order" in p and "sort" in p))
    for k in ("allow_fallbacks", "require_parameters", "zdr"):
        check(type(p.get(k, False)) is bool)
    check(p.get("data_collection", "deny") in ("allow", "deny"))
    sort = p.get("sort", "price")
    if isinstance(sort, dict):
        check(sort.keys() <= {"by", "partition"} and sort.get("partition", "model") == "model")
        sort = sort["by"]
    check(sort in ("price", "latency", "throughput", "exacto"))
    for k in ("preferred_max_latency", "preferred_min_throughput"):
        if k in p:
            num(p[k], 0, 1e7)
    if "quantizations" in p:
        sequence(p["quantizations"])
        check(set(p["quantizations"]) <= set("int4 int8 fp4 mxfp4 nvfp4 fp6 fp8 mxfp8 fp16 bf16 fp32 unknown".split()))
    if "max_price" in p:
        price = p["max_price"]
        check(
            isinstance(price, dict) and price and price.keys() <= {"prompt", "completion", "image", "audio", "request"}
        )
        for v in price.values():
            check(isinstance(v, str) and re.fullmatch(r"\d{1,8}(?:\.\d{1,12})?", v))
    if p.keys() & {"order", "only", "ignore"}:
        providers = {x["slug"] for x in await api("providers")}
        for k in ("order", "only", "ignore"):
            if k in p:
                sequence(p[k])
                check(set(p[k]) <= providers, "PROVIDER")
        order = set(p.get("order", []))
        only = set(p.get("only", []))
        check(not (order | only) & set(p.get("ignore", [])) and (not only or order <= only))
    catalog = {x["id"]: x for x in await api("models")}
    for i in chain:
        check(i in catalog, "UNAVAILABLE")
        expiry = catalog[i].get("expiration_date")
        check(not expiry or dt.date.fromisoformat(expiry[:10]) > dt.datetime.now(dt.UTC).date(), "EXPIRED")
    return {i: pick(catalog[i]["pricing"], "prompt completion request") for i in chain}


def merge(old, changes):
    check(isinstance(changes, dict) and changes and changes.keys() <= FIELDS)
    result = old.copy()
    for k, v in changes.items():
        if k in ("model", "models"):
            result.pop("model" if k == "models" else "models", None)
        if k in ("provider", "reasoning"):
            check(isinstance(v, dict) and v)
            prior = old.get(k, {}).copy()
            for name, value in v.items():
                if value is None:
                    check(
                        name
                        in (
                            "order",
                            "sort",
                            "preferred_min_throughput",
                            "preferred_max_latency",
                            "effort",
                            "max_tokens",
                        )
                        and name in prior
                    )
                    del prior[name]
                elif name == "max_price":
                    prior[name] = {**prior.get(name, {}), **value}
                else:
                    prior[name] = value
            v = prior
        result[k] = v
    check(not {"model", "models"} <= changes.keys())
    return result


async def current(slug, create):
    try:
        x = await api("preset", slug)
    except Fault as e:
        if create and str(e) == "NOT_FOUND":
            return None
        raise
    check(not create and x["slug"] == slug and x["status"] == "active", "CONFLICT")
    return x


def revision(x):
    return digest(x) if x else "absent"


def backup(x):
    path = ROOT / "history"
    path.mkdir(mode=0o700, exist_ok=True)
    check(not path.is_symlink() and (os.name == "nt" or path.stat().st_mode & 0o077 == 0), "BACKUP")
    file = path / revision(x)
    if not file.exists():
        with os.fdopen(os.open(file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as f:
            json.dump(x, f)
            f.flush()
            os.fsync(f.fileno())
    check(not file.is_symlink() and json.loads(file.read_text()) == x, "BACKUP")


async def update(target, changes, expected_revision, dry_run, plan_id):
    check(_bool_env("OPENCLAW_ALLOW_WRITE", False) and (ROOT / "enabled").is_file() and credential(True), "DISABLED")
    match = re.fullmatch(r"preset:(" + SLUG + r")(?::(create|rollback))?", target)
    check(match and len(json.dumps(changes)) <= 16384 and clean(changes) == changes)
    slug, action = match.groups()
    create = action == "create"
    async with LOCK:
        check((await api("key")).get("is_management_key") is True, "KEY_TYPE")
        x = await current(slug, create)
        check(revision(x) == expected_revision, "CONFLICT")
        old = x["designated_version"] if x else {"config": {}}
        check(not version(old)["unsupported_nested"], "UNSAFE_CONFIG")
        check(not old.get("system_prompt") and old["config"].keys() <= FIELDS, "UNSAFE_CONFIG")
        if action == "rollback":
            check(
                set(changes) == {"version"}
                and type(changes["version"]) is int
                and 0 < changes["version"] < old["version"]
            )
            prior = await api("version", slug, changes["version"])
            check(prior["version"] == changes["version"] and not prior.get("system_prompt"), "UNSAFE_CONFIG")
            cfg = prior["config"]
        else:
            cfg = merge(old["config"], changes)
        check(clean(cfg) == cfg and clean(old["config"]) == old["config"], "UNSAFE_CONFIG")
        prices = await validate(cfg)
        before = old["config"]
        intent = ["openrouter", target, expected_revision, changes, cfg, prices, digest(credential(True))]
        check((dry_run and not plan_id) or (not dry_run and plan_id))
        plan, expiry = ticket(intent, plan_id, consume=not dry_run)
        if dry_run:
            return dict(
                plan_id=plan,
                expires=expiry,
                before=before,
                after=cfg,
                usd_per_token=prices,
                impact="New active version for every consumer. Price, privacy and availability may change. No automatic undo of creation.",
                unchanged=before == cfg,
            )
        check(before != cfg, "UNCHANGED")
        if x:
            backup(x)
        check(revision(await current(slug, create)) == expected_revision, "CONFLICT")
        log = logging.getLogger(__name__)

        def audit(event):
            log.warning("router %s actor=%s operation=%s", event, actor.get()[:12], digest(plan)[:16])

        check((ROOT / "enabled").is_file() and digest(credential(True)) == intent[-1], "DISABLED")
        audit("begin")
        try:
            response = await api("publish", slug, messages=[{"role": "user", "content": "."}], **cfg)
        except Exception:
            response = None
        try:
            after = await current(slug, False)
            saved = after["designated_version"]
            check(
                saved["config"] == cfg
                and not saved.get("system_prompt")
                and (
                    not x
                    or (
                        after["id"] == x["id"]
                        and saved["version"] > old["version"]
                        and after.get("description") == x.get("description")
                        and after["name"] == x["name"]
                    )
                )
                and (response is None or response["designated_version_id"] == after["designated_version_id"])
            )
        except Exception:
            audit("uncertain")
            return dict(ok=False, error={"code": "VERIFY_REQUIRED"}, previous_version=old.get("version"))
        audit("verified" if response else "observed_after_error")
        return dict(**snapshot(after), previous_version=old.get("version"), reconciled=response is None)


async def dispatch(operation, *args):
    try:
        check(actor.get(), "OAUTH")
        async with asyncio.timeout(90):
            result = clean(await operation(*args))
            check(len(json.dumps(result)) < 256000, "SIZE")
            encoded = json.dumps(result)
            for write in (False, True):
                value = credential(write)
                check(not value or value not in encoded, "REDACTED")
            return {"ok": True, **result}
    except Fault as e:
        code = str(e)
    except OpenClawError:
        code = "PLAN"
    except TimeoutError:
        code = "VERIFY_REQUIRED" if operation is update else "TIMEOUT"
    except Exception:
        code = "INVALID_OR_UNAVAILABLE"
    return {"ok": False, "error": {"code": code}}
