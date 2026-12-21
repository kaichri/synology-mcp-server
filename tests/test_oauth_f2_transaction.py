"""A1 F2: client metadata (CIMD) resolution never runs inside the OAuth write transaction.

Deterministic gates instead of sleeps. Synthetic credentials, temporary SQLite
databases and local httpx mocks only.
"""
import sqlite3
import threading
import time

import httpx
import jwt
import pytest

from oauth_server import CodeGrant, RefreshGrant
from oauth_store import digest
from test_oauth import (BASE, CLIENT, META, REDIRECT, apps, authorize, config,  # noqa: F401
                        exchange, mock_cimd, password_hash)

WAIT = 10  # upper bound only; every wait below ends on an event
_threads = []


@pytest.fixture(autouse=True)
def release_held_requests(apps):  # noqa: F811 - depends on apps, so it tears down first
    """Fail cleanly on regression: open every gate and join requests before the apps close."""
    yield
    while GatedCIMD.gates:
        GatedCIMD.gates.pop().set()
    while _threads:
        _threads.pop().join(WAIT)


class GatedCIMD:
    """Records the transaction/lock state at HTTP entry and can hold responses."""
    gates = []

    def __init__(self, oauth, monkeypatch, hold=1, response=None):
        self.oauth, self.hold = oauth, hold
        self.calls, self.gate = [], threading.Event()
        self.entered = threading.Semaphore(0)
        self.response = response or (lambda request: httpx.Response(200, json=META))
        GatedCIMD.gates.append(self.gate)
        self._lock = threading.Lock()
        mock_cimd(monkeypatch, self.handle)

    def handle(self, request):
        store = self.oauth.store
        with self._lock:
            self.calls.append({"in_transaction": store.db.in_transaction, "lock_owned": store.lock._is_owned()})
            held = len(self.calls) <= self.hold
        if held:
            self.entered.release()
            assert self.gate.wait(WAIT)
        return self.response(request)

    def wait_entered(self, count=1):
        for _ in range(count):
            assert self.entered.acquire(timeout=WAIT), "metadata request was not reached"


def run(fn):
    result = {}

    def target():
        try:
            result["value"] = fn()
        except BaseException as error:  # noqa: BLE001
            result["error"] = error
    thread = threading.Thread(target=target, daemon=True)
    _threads.append(thread)
    thread.start()
    return thread, result


def finished(thread, result):
    thread.join(WAIT)
    assert not thread.is_alive()
    if "error" in result:
        raise result["error"]
    return result["value"]


def expire(oauth, age=7200):
    oauth.store.execute("UPDATE clients SET fetched=? WHERE id=?", (int(time.time()) - age, CLIENT))


def refresh(public, token):
    return public.post("/oauth/token", data={"grant_type": "refresh_token", "client_id": CLIENT,
                                             "refresh_token": token, "resource": BASE + "/mcp"})


def code_used(oauth, code):
    return oauth.store.one("SELECT used FROM codes WHERE hash=?", (digest(code),))["used"]


def assert_store_free(oauth, lan):
    """Probe from other threads: store lock, SQLite writer slot, /healthz, JWT status reads."""
    assert oauth.store.lock.acquire(blocking=False)
    oauth.store.lock.release()
    other = sqlite3.connect(oauth.config.database, timeout=0, isolation_level=None)
    try:
        other.execute("BEGIN IMMEDIATE")
        other.execute("ROLLBACK")
    finally:
        other.close()
    health = run(lambda: lan.get("/healthz"))
    response = finished(*health)
    assert response.status_code == 200 and response.json() == {"status": "ok"}


@pytest.mark.parametrize("grant", ["authorization_code", "refresh_token"])
def test_expired_cache_resolves_outside_transaction_and_lock(apps, monkeypatch, grant):
    lan, public, oauth = apps
    other = exchange(public, authorize(public)).json()
    if grant == "refresh_token":
        issued = exchange(public, authorize(public)).json()
        call = lambda: refresh(public, issued["refresh_token"])  # noqa: E731
    else:
        code = authorize(public)
        call = lambda: exchange(public, code)  # noqa: E731
    expire(oauth)
    cimd = GatedCIMD(oauth, monkeypatch)
    pending = run(call)
    cimd.wait_entered()
    assert_store_free(oauth, lan)
    assert oauth.verify_access(other["access_token"])["client_id"] == CLIENT
    assert pending[0].is_alive()  # still waiting on the held metadata response
    cimd.gate.set()
    assert finished(*pending).status_code == 200
    assert cimd.calls == [{"in_transaction": False, "lock_owned": False}]
    assert oauth.store.one("SELECT fetched FROM clients WHERE id=?", (CLIENT,))["fetched"] > time.time() - 60


@pytest.mark.parametrize("grant", ["authorization_code", "refresh_token"])
def test_fresh_cache_needs_no_metadata_request(apps, monkeypatch, grant):
    _, public, oauth = apps
    mock_cimd(monkeypatch, lambda request: pytest.fail("unexpected metadata request"))
    response = exchange(public, authorize(public))
    assert response.status_code == 200
    if grant == "refresh_token":
        assert refresh(public, response.json()["refresh_token"]).status_code == 200


def test_snapshot_never_resolves_another_client_under_the_lock(apps, monkeypatch):
    _, _, oauth = apps
    mock_cimd(monkeypatch, lambda request: pytest.fail("unexpected metadata request"))
    with oauth.resolved_client(CLIENT) as client:
        assert oauth.query_client(CLIENT) is client
        assert oauth.query_client("https://claude.ai/oauth/mcp-oauth-client-metadata") is None
    assert oauth.query_client(CLIENT).client_id == CLIENT
    with oauth.resolved_client("https://evil.example/client.json") as client:
        assert client is None and oauth.query_client(CLIENT) is None


@pytest.mark.parametrize("age, failure, status", [
    (7200, lambda request: httpx.Response(404), 400),
    (7200, lambda request: httpx.Response(200, content=b"not json",
                                          headers={"Content-Type": "application/json"}), 400),
    (90000, lambda request: (_ for _ in ()).throw(httpx.ConnectTimeout("timeout", request=request)), 400),
    # Existing semantics: a transient error may use metadata cached during the last 24 hours.
    (7200, lambda request: (_ for _ in ()).throw(httpx.ConnectTimeout("timeout", request=request)), 200),
    (7200, lambda request: httpx.Response(503), 200),
])
def test_metadata_failures_keep_semantics_and_consume_nothing(apps, monkeypatch, age, failure, status):
    _, public, oauth = apps
    code = authorize(public)
    expire(oauth, age)
    cimd = GatedCIMD(oauth, monkeypatch, hold=0, response=failure)
    response = exchange(public, code)
    assert response.status_code == status, response.text
    assert all(call == {"in_transaction": False, "lock_owned": False} for call in cimd.calls)
    if status == 400:
        assert response.json()["error"] == "invalid_client"
        assert code_used(oauth, code) == 0
        oauth.store.cache_client(CLIENT, META)
        assert exchange(public, code).status_code == 200
    else:
        assert code_used(oauth, code) == 1


def test_code_consumed_by_other_request_during_resolution(apps, monkeypatch):
    _, public, oauth = apps
    code = authorize(public)
    expire(oauth)
    cimd = GatedCIMD(oauth, monkeypatch, hold=1)
    slow = run(lambda: exchange(public, code))
    cimd.wait_entered()
    fast = exchange(public, code)  # not blocked by the held metadata request
    assert fast.status_code == 200
    cimd.gate.set()
    late = finished(*slow)
    assert late.status_code == 400 and late.json()["error"] == "invalid_grant"
    with pytest.raises(jwt.InvalidTokenError):  # replay revoked the code's family
        oauth.verify_access(fast.json()["access_token"])


@pytest.mark.parametrize("grant", ["authorization_code", "refresh_token"])
def test_parallel_redemptions_resolve_concurrently_with_one_winner(apps, monkeypatch, grant):
    _, public, oauth = apps
    if grant == "refresh_token":
        token = exchange(public, authorize(public)).json()["refresh_token"]
        call = lambda: refresh(public, token)  # noqa: E731
    else:
        code = authorize(public)
        call = lambda: exchange(public, code)  # noqa: E731
    expire(oauth)
    cimd = GatedCIMD(oauth, monkeypatch, hold=2)
    first, second = run(call), run(call)
    cimd.wait_entered(2)  # both wait on metadata at once: neither holds the store lock
    cimd.gate.set()
    responses = [finished(*first), finished(*second)]
    assert sorted(response.status_code for response in responses) == [200, 400]
    winner = next(response for response in responses if response.status_code == 200).json()
    with pytest.raises(jwt.InvalidTokenError):
        oauth.verify_access(winner["access_token"])
    assert refresh(public, winner["refresh_token"]).status_code == 400


def test_revocation_during_resolution_prevents_rotation(apps, monkeypatch):
    _, public, oauth = apps
    issued = exchange(public, authorize(public)).json()
    expire(oauth)
    cimd = GatedCIMD(oauth, monkeypatch, hold=1)
    pending = run(lambda: refresh(public, issued["refresh_token"]))
    cimd.wait_entered()
    revoked = public.post("/oauth/revoke", data={"client_id": CLIENT, "token": issued["refresh_token"]})
    assert revoked.status_code == 200
    cimd.gate.set()
    late = finished(*pending)
    assert late.status_code == 400 and late.json()["error"] == "invalid_grant"
    assert oauth.store.one("SELECT COUNT(*) AS n FROM tokens")["n"] == 1


def test_revocation_after_rotation_covers_new_credentials(apps, monkeypatch):
    _, public, oauth = apps
    issued = exchange(public, authorize(public)).json()
    unrelated = exchange(public, authorize(public)).json()
    expire(oauth)
    GatedCIMD(oauth, monkeypatch, hold=0)
    rotated = refresh(public, issued["refresh_token"])
    assert rotated.status_code == 200
    assert public.post("/oauth/revoke", data={"client_id": CLIENT, "token": issued["refresh_token"]}).status_code == 200
    with pytest.raises(jwt.InvalidTokenError):
        oauth.verify_access(rotated.json()["access_token"])
    assert refresh(public, rotated.json()["refresh_token"]).status_code == 400
    assert oauth.verify_access(unrelated["access_token"])["scope"] == "mcp:read offline_access"


def test_own_failed_resolution_never_uses_metadata_refreshed_meanwhile(apps, monkeypatch):
    _, public, oauth = apps
    code = authorize(public)
    expire(oauth)
    bad = dict(META, grant_types=["refresh_token"])  # no authorization_code: rejected metadata
    cimd = GatedCIMD(oauth, monkeypatch, hold=1, response=lambda request: httpx.Response(200, json=bad))
    pending = run(lambda: exchange(public, code))
    cimd.wait_entered()
    oauth.store.cache_client(CLIENT, META)  # concurrent valid refresh by another request
    cimd.gate.set()
    response = finished(*pending)
    assert response.status_code == 400 and response.json()["error"] == "invalid_client"
    assert code_used(oauth, code) == 0


@pytest.mark.parametrize("grant", ["authorization_code", "refresh_token"])
def test_write_failure_rolls_back_issuance_and_consumption(apps, monkeypatch, grant):
    _, public, oauth = apps
    issued = exchange(public, authorize(public)).json()
    code = authorize(public)
    expire(oauth)
    GatedCIMD(oauth, monkeypatch, hold=0)
    before = oauth.store.one("SELECT COUNT(*) AS n FROM tokens")["n"]

    def fail(*args):
        raise RuntimeError("simulated write failure")
    if grant == "refresh_token":
        monkeypatch.setattr(RefreshGrant, "revoke_old_credential", fail)
        pairs = [("grant_type", "refresh_token"), ("client_id", CLIENT),
                 ("refresh_token", issued["refresh_token"]), ("resource", BASE + "/mcp")]
    else:
        monkeypatch.setattr(CodeGrant, "delete_authorization_code", fail)
        pairs = [("grant_type", "authorization_code"), ("client_id", CLIENT), ("code", code),
                 ("redirect_uri", REDIRECT), ("code_verifier", "a" * 64), ("resource", BASE + "/mcp")]
    with pytest.raises(RuntimeError):
        oauth.token_sync(pairs, {})
    assert oauth.store.one("SELECT COUNT(*) AS n FROM tokens")["n"] == before
    assert not oauth.store.db.in_transaction and oauth.store.lock.acquire(blocking=False)
    oauth.store.lock.release()
    monkeypatch.undo()
    if grant == "refresh_token":
        assert refresh(public, issued["refresh_token"]).status_code == 200
    else:
        assert code_used(oauth, code) == 0
        assert exchange(public, code).status_code == 200


def test_consent_post_outage_never_fetches_inside_transaction(apps, monkeypatch):
    _, public, oauth = apps
    expire(oauth)
    cimd = GatedCIMD(oauth, monkeypatch, hold=0, response=lambda request: httpx.Response(503))
    code = authorize(public)  # GET and POST each resolve once; stale fallback keeps working
    assert cimd.calls == [{"in_transaction": False, "lock_owned": False}] * 2
    assert exchange(public, code).status_code == 200
