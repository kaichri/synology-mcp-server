"""Pure-function unit tests for search_merge.py URL canonicalization, dedup, and RRF (M3)."""
from __future__ import annotations

import pytest

from search_merge import deduplicate_provider_rows, merge_and_rank, url_key


def _row(url: str, title: str = "T", text: str = "Body", text_kind: str = "excerpt", published_at=None):
    return {
        "url": url,
        "title": title,
        "text": text,
        "text_kind": text_kind,
        "published_at": published_at,
    }


def test_url_key_strips_only_tracking_params_and_preserves_semantic_params():
    base = "https://example.org/article?id=42&page=2&lang=de&ref=nav&source=rss"
    tracked = (
        "https://example.org/article?utm_source=x&id=42&gclid=1&gbraid=2&wbraid=3"
        "&dclid=4&fbclid=5&msclkid=6&yclid=7&mc_cid=8&mc_eid=9&igshid=10"
        "&_hsenc=11&_hsmi=12&UTM_MEDIUM=email&page=2&lang=de&ref=nav&source=rss"
    )
    assert url_key(tracked) == url_key(base)
    # Parameter order and distinct semantic values stay distinct
    assert url_key("https://example.org/article?id=42&page=2") != url_key("https://example.org/article?id=42&page=3")
    assert url_key("https://example.org/article?a=1&b=2") != url_key("https://example.org/article?b=2&a=1")


def test_url_key_conservative_host_scheme_port_path_and_fragment_rules():
    # Host case, trailing dot, default port, trailing slash normalized
    assert url_key("HTTPS://Example.ORG.:443/docs/") == url_key("https://example.org/docs")
    assert url_key("http://example.org:80/docs/") == url_key("http://example.org/docs")

    # Non-standard port preserved
    assert url_key("https://example.org:8443/docs") != url_key("https://example.org/docs")

    # Scheme, www vs apex, mobile vs desktop NOT merged
    assert url_key("http://example.org/a") != url_key("https://example.org/a")
    assert url_key("https://www.example.org/a") != url_key("https://example.org/a")
    assert url_key("https://m.example.org/a") != url_key("https://example.org/a")

    # Path case preserved
    assert url_key("https://example.org/Docs") != url_key("https://example.org/docs")

    # Normal fragment stripped, client-side routing fragments (#! / #/) preserved
    assert url_key("https://example.org/a#section-1") == url_key("https://example.org/a")
    assert url_key("https://example.org/app#!/items/1") != url_key("https://example.org/app")
    assert url_key("https://example.org/app#/items/1") != url_key("https://example.org/app")
    assert url_key("https://example.org/app#/items/1") != url_key("https://example.org/app#/items/2")


def test_deduplicate_provider_rows_keeps_first_occurrence():
    rows = [
        _row("https://example.org/a?utm_source=1", title="First"),
        _row("https://example.org/a?fbclid=2", title="Duplicate"),
        _row("https://example.org/b", title="Second"),
    ]
    dedup = deduplicate_provider_rows(rows)
    assert [r["title"] for r in dedup] == ["First", "Second"]


def test_rrf_matches_m1_architecture_example():
    # M1 §8.1: Exa=[A, B, C], DeepSeek=[C, D, A], Tavily=[C, E]
    # Expected: C (0.048660), A (0.032266), then B, D, E (0.016129 each, registry order)
    a = "https://example.org/a"
    b = "https://example.org/b"
    c = "https://example.org/c"
    d = "https://example.org/d"
    e = "https://example.org/e"

    merged = merge_and_rank(
        {
            "tavily_keyless": [_row(c, "C-tv"), _row(e, "E-tv")],
            "deepseek": [_row(c, "C-ds"), _row(d, "D-ds"), _row(a + "?utm_source=x", "A-ds")],
            "exa_direct": [_row(a, "A-exa", text_kind="highlights"), _row(b, "B-exa"), _row(c, "C-exa")],
        },
        num_results=10,
    )

    assert [m["url"] for m in merged] == [c, a, b, d, e]
    assert merged[0]["rrf_score"] == 0.04866
    assert merged[1]["rrf_score"] == 0.032266
    assert [m["rrf_score"] for m in merged[2:]] == [0.016129, 0.016129, 0.016129]
    # Original URLs preserved in sources for A
    assert [s["provider"] for s in merged[1]["sources"]] == ["exa_direct", "deepseek"]
    assert merged[1]["sources"][1]["url"] == a + "?utm_source=x"


def test_duplicate_in_same_provider_gives_no_extra_rrf_boost():
    u_dup = "https://example.org/dup"
    u_other = "https://example.org/other"
    merged = merge_and_rank(
        {
            "exa_direct": [_row(u_dup), _row(u_dup + "?utm_campaign=z"), _row(u_other)],
            "deepseek": [_row(u_other)],
        },
        num_results=5,
    )
    # u_other appears in both providers (rank 2 + rank 1) -> must beat u_dup (rank 1 once)
    assert merged[0]["url"] == u_other
    assert merged[1]["url"] == u_dup
    assert len(merged[1]["sources"]) == 1


def test_conflicting_metadata_uses_best_ranked_occurrence_without_mixing():
    url = "https://example.org/item"
    # DeepSeek has rank 1 with published_at=None; Exa has rank 2 with a date.
    # Best rank (rank 1, deepseek) wins for title/text/published_at (remains None, never mixed!).
    merged = merge_and_rank(
        {
            "exa_direct": [_row("https://example.org/top"), _row(url, "Exa Title", "Exa Text", "highlights", "2026-11-01T00:00:00Z")],
            "deepseek": [_row(url + "?utm_source=ds", "DS Title", "DS Summary", "provider_summary", None)],
        },
        num_results=5,
    )
    item = next(m for m in merged if m["title"] == "DS Title")
    assert item["url"] == url + "?utm_source=ds"
    assert item["text"] == "DS Summary"
    assert item["text_kind"] == "provider_summary"
    assert item["published_at"] is None
    assert len(item["sources"]) == 2
    assert {s["provider"]: s["published_at"] for s in item["sources"]} == {
        "exa_direct": "2026-11-01T00:00:00Z",
        "deepseek": None,
    }


def test_tie_breaker_registry_order_and_alphabetical_url_key_and_truncation():
    merged = merge_and_rank(
        {
            "deepseek": [_row("https://example.org/z"), _row("https://example.org/a")],
            "exa_direct": [_row("https://example.org/m")],
        },
        num_results=2,
    )
    # Rank 1 tie between exa_direct (/m) and deepseek (/z): exa_direct wins by registry order
    assert [m["url"] for m in merged] == ["https://example.org/m", "https://example.org/z"]
