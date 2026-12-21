"""Deterministic URL canonicalization, deduplication, and Reciprocal Rank Fusion (M3).

All functions in this module are pure, perform no network/HTTP/fetch calls, and
produce byte-identical output regardless of provider completion order.
"""
from __future__ import annotations

from fractions import Fraction
from typing import Any
from urllib.parse import unquote_plus, urlsplit, urlunsplit

from exa_provider import canonical_host

PROVIDER_ORDER: tuple[str, ...] = (
    "exa_direct",
    "exa_remote_mcp",
    "deepseek",
    "tavily_keyless",
    "parallel_keyless",
)

DEFAULT_RRF_K = 60

TRACKING_PARAMS = frozenset({
    "gclid",
    "gbraid",
    "wbraid",
    "dclid",
    "fbclid",
    "msclkid",
    "yclid",
    "mc_cid",
    "mc_eid",
    "igshid",
    "_hsenc",
    "_hsmi",
})


def _is_tracking_param(name: str) -> bool:
    lower = name.lower()
    return lower.startswith("utm_") or lower in TRACKING_PARAMS


def url_key(url: str) -> str:
    """Return a conservative canonical comparison key for a validated http(s) URL.

    Used strictly for deduplication/comparison; never emitted as the output URL.
    Preserves scheme (http vs https), www vs apex, mobile vs desktop hosts,
    path case, non-standard ports, client-side route fragments (#! / #/), and
    all non-tracking query parameters in their original order.
    """
    parts = urlsplit(url.strip())
    scheme = parts.scheme.lower()
    host = canonical_host(parts.hostname or "") or (parts.hostname or "").lower()

    port = parts.port
    default_port = 80 if scheme == "http" else (443 if scheme == "https" else None)
    if port is not None and port != default_port:
        netloc = f"{host}:{port}"
    else:
        netloc = host

    path = parts.path
    if path.endswith("/"):
        path = path[:-1]

    # Compare the raw text: decoding would merge distinct non-UTF-8 values.
    query = "&".join(
        part for part in parts.query.split("&")
        if not _is_tracking_param(unquote_plus(part.partition("=")[0]))
    )

    fragment = parts.fragment if parts.fragment.startswith(("!", "/")) else ""
    return urlunsplit((scheme, netloc, path, query, fragment))


def deduplicate_provider_rows(rows: list[dict]) -> list[dict]:
    """Deduplicate rows within a single provider by url_key, keeping the first occurrence."""
    seen: set[str] = set()
    unique: list[dict] = []
    for row in rows:
        raw_url = row.get("url")
        if not isinstance(raw_url, str) or not raw_url.strip():
            continue
        key = url_key(raw_url)
        if key in seen:
            continue
        seen.add(key)
        unique.append(row)
    return unique


def merge_and_rank(
    provider_rows: dict[str, list[dict]],
    num_results: int,
    *,
    k: int = DEFAULT_RRF_K,
    provider_order: tuple[str, ...] = PROVIDER_ORDER,
) -> list[dict[str, Any]]:
    """Merge validated results from multiple providers using exact-Fraction RRF.

    Ordering is completely independent of the order in which providers returned:
    providers are processed in fixed registry order, scores are summed as exact
    ``fractions.Fraction(1, k + rank)``, and ties break deterministically by:
      1. RRF score descending
      2. number of distinct providers descending
      3. best single-provider rank ascending
      4. registry order of the best provider ascending
      5. canonical url_key alphabetically ascending
    """
    if num_results <= 0 or not provider_rows:
        return []

    order_index = {name: idx for idx, name in enumerate(provider_order)}
    ordered_providers = sorted(
        provider_rows.keys(),
        key=lambda p: (order_index.get(p, len(provider_order)), p),
    )

    scores: dict[str, Fraction] = {}
    sources_map: dict[str, list[dict[str, Any]]] = {}
    # (best_rank, best_provider_idx, row_dict)
    best_row: dict[str, tuple[int, int, dict[str, Any]]] = {}

    for prov in ordered_providers:
        p_idx = order_index.get(prov, len(provider_order))
        unique_rows = deduplicate_provider_rows(provider_rows[prov])
        for rank, row in enumerate(unique_rows, start=1):
            key = url_key(row["url"])
            scores[key] = scores.get(key, Fraction(0)) + Fraction(1, k + rank)
            sources_map.setdefault(key, []).append({
                "provider": prov,
                "rank": rank,
                "url": row["url"],
                "published_at": row.get("published_at"),
            })
            candidate = (rank, p_idx, row)
            current = best_row.get(key)
            if current is None or (rank, p_idx) < (current[0], current[1]):
                best_row[key] = candidate

    ranked_keys = sorted(
        scores.keys(),
        key=lambda key: (
            -scores[key],
            -len(sources_map[key]),
            best_row[key][0],
            best_row[key][1],
            key,
        ),
    )

    merged: list[dict[str, Any]] = []
    for key in ranked_keys[:num_results]:
        _, _, chosen = best_row[key]
        merged.append({
            "url": chosen["url"],
            "title": chosen.get("title"),
            "text": chosen.get("text", ""),
            "text_kind": chosen.get("text_kind", "excerpt"),
            "published_at": chosen.get("published_at"),
            "rrf_score": round(float(scores[key]), 6),
            "sources": sources_map[key],
        })
    return merged
