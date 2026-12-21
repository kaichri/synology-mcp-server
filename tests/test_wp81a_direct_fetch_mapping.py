"""WP8.1-N1: Direct Exa /contents URL/ID mapping over the in-process MCP string contract.

Synthetic responses only (httpx.MockTransport for Direct, callable mock for Remote).
The Direct mapping must follow the WP8-01 identity rule of the Remote provider:
the url field wins, id only replaces a missing url, contradicting claims and
entries claimed by several requested URLs serve nothing.
"""

import asyncio
import json

import httpx
import pytest

import exa_provider as exa
from test_web_v032_goldens import A, B, PAGE, SECOND, capture, combined, fetch

CONFLICT = {"url": B, "id": A, "title": "Pegel Nord", "text": "second"}


def run_case(case, monkeypatch):
    return asyncio.run(capture(case, monkeypatch))


def direct_batch_pages(contents, monkeypatch):
    case = combined(direct={"/search": {"results": [PAGE, SECOND]}, "/contents": contents}, mode="direct")
    result = run_case(case, monkeypatch)
    assert result["calls"][-1] == {"direct": "/contents", "urls": [A, B]}
    pages = json.loads(result["text"])["contents"]["results"]
    assert [p["requested_url"] for p in pages] == [A, B]
    return pages


def assert_page_error(page):
    assert page["text"] == ""
    assert page["error"]["code"] == "EXA_UNAVAILABLE"
    assert page["error"]["reason"] == "page_content_unavailable"


def test_n1_direct_web_fetch_rejects_conflicting_identity(monkeypatch):
    text = run_case(fetch(direct={"/contents": {"results": [CONFLICT]}}, mode="direct"), monkeypatch)["text"]
    assert "second" not in text
    assert json.loads(text)["error"]["code"] == "EXA_UNAVAILABLE"


def test_n1_direct_pipeline_one_entry_never_serves_two_urls(monkeypatch):
    pages = direct_batch_pages({"results": [CONFLICT]}, monkeypatch)
    assert all("second" not in p["text"] for p in pages)
    for page in pages:
        assert_page_error(page)


def test_n1_direct_contradicting_claim_blocks_both_named_urls(monkeypatch):
    pages = direct_batch_pages({"results": [PAGE, CONFLICT]}, monkeypatch)
    for page in pages:
        assert_page_error(page)


def test_n1_direct_id_fallback_and_matching_pairs_still_map(monkeypatch):
    pages = direct_batch_pages({"results": [{"id": B, "text": "by id"}, {**PAGE, "id": A}]}, monkeypatch)
    assert [p["text"] for p in pages] == [PAGE["text"], "by id"]
    assert all("error" not in p for p in pages)


def test_n1_direct_single_moved_url_requires_proof(monkeypatch):
    moved = {"url": "https://river.example/a-moved", "text": "moved"}
    text = run_case(fetch(direct={"/contents": {"results": [moved]}}, mode="direct"), monkeypatch)["text"]
    assert "moved" not in text
    assert json.loads(text)["error"]["reason"] == "page_content_unavailable"


SHAPES = [
    [CONFLICT],
    [PAGE, CONFLICT],
    [SECOND, PAGE],
    [{"id": B, "text": "by id"}, PAGE],
    [{"url": A, "id": A, "text": "x"}, {"url": A, "text": "y"}],
    [{"url": A + "/", "text": "slash"}, SECOND],
]


@pytest.mark.parametrize("entries", SHAPES)
def test_n1_direct_and_remote_serve_the_same_urls(entries):
    def served(result):
        return [p["requested_url"] for p in result["results"] if "error" not in p]

    async def remote_call(tool, arguments):
        return json.dumps({"results": entries})

    direct = exa.DirectExaApiProvider(
        "synthetic", transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"results": entries})))
    direct_result = asyncio.run(direct.contents([A, B]))
    remote_result = asyncio.run(exa.RemoteExaMcpProvider(remote_call).contents([A, B]))
    assert served(direct_result) == served(remote_result)
