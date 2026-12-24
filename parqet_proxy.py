"""Transparent proxy for the official Parqet MCP server.

CK MCP mirrors whatever tools Parqet offers: names, descriptions, schemas, arguments, results and errors
are passed on as they are. There is no tool list, no Parqet REST client and no Parqet logic in here. The
listener decides about access with the existing CK MCP scopes: a tool that Parqet marks with
``readOnlyHint: true`` needs ``mcp:read``, every other tool needs ``mcp:write``.

Tokens belong to a private Parqet integration of the owner (sign-in: ``parqet_signin.py``). They live in the
existing OAuth database, next to the signing key, and are never logged. Parqet invalidates both old tokens
with every renewal. Therefore only one renewal runs at a time, it waits for running calls, it finishes even
if its request went away, and the new pair is stored before it is used.

Reads are sent again once after a refused token or session. A write is sent exactly once.
"""
import asyncio
from contextlib import asynccontextmanager
import json
import logging
import re
import sqlite3
import time

import httpx2
from mcp.shared.exceptions import MCPError
from starlette.concurrency import run_in_threadpool

_log = logging.getLogger("ck.parqet")

MCP_URL = "https://mcp.parqet.com/mcp"
TOKEN_URL = "https://connect.parqet.com/oauth2/token"
PROTOCOL_VERSION = "2025-06-18"
MAX_RESPONSE_BYTES = 32 << 20
CALL_SECONDS = 60
LIST_SECONDS = 10  # a slow Parqet must not hold up the tool list of CK MCP
CATALOG_SECONDS = 300
WRITE_CHECK_SECONDS = 1
RETRY_LIST_SECONDS = 60
RENEW_BEFORE_SECONDS = 300
_SETTING = "parqet_connection"

_transport = None  # test hook: an httpx2 transport


class Failure(Exception):
    """A request without a usable answer. ``sent`` tells whether Parqet may have processed it."""

    def __init__(self, message, *, status=0, sent=False):
        super().__init__(message)
        self.status, self.sent = status, sent


def is_read_only(tool):
    """Only an explicit hint counts. Descriptions and names never grant anything."""
    annotations = tool.get("annotations") if isinstance(tool, dict) else None
    return isinstance(annotations, dict) and annotations.get("readOnlyHint") is True


def tool_failure(text):
    return {"content": [{"type": "text", "text": "Parqet proxy: " + text}], "isError": True}


async def _post(url, *, headers, timeout, **body):
    """One request, no redirects (a token must not follow them), no retry."""
    options = {"timeout": httpx2.Timeout(timeout, connect=10), "trust_env": False, "follow_redirects": False}
    if _transport is not None:
        options["transport"] = _transport
    try:
        async with asyncio.timeout(timeout), httpx2.AsyncClient(**options) as client:
            async with client.stream("POST", url, headers=headers, **body) as response:
                content = bytearray()
                async for chunk in response.aiter_bytes():
                    content += chunk
                    if len(content) > MAX_RESPONSE_BYTES:
                        raise Failure("the answer is too large", status=response.status_code, sent=True)
                return response.status_code, response.headers, bytes(content)
    except (httpx2.ConnectError, httpx2.ConnectTimeout):
        raise Failure("Parqet is not reachable") from None
    except (TimeoutError, httpx2.TimeoutException):
        raise Failure("Parqet did not answer in time", sent=True) from None
    except httpx2.HTTPError as error:
        raise Failure(f"the connection to Parqet failed ({type(error).__name__})", sent=True) from None


def _message(content, media_type, message_id):
    """The JSON-RPC answer from a JSON body or an event stream."""
    text = content.decode("utf-8", "replace")
    candidates = [text]
    if media_type == "text/event-stream":
        candidates = ["\n".join(line[5:].removeprefix(" ") for line in event.splitlines() if line.startswith("data:"))
                      for event in re.split(r"\r?\n\r?\n", text)]
    for candidate in candidates:
        try:
            message = json.loads(candidate)
        except ValueError:
            continue
        if isinstance(message, dict) and message.get("id") == message_id and (
                isinstance(message.get("result"), dict) or isinstance(message.get("error"), dict)):
            return message
    raise Failure("Parqet sent an unreadable answer", sent=True)


class ParqetProxy:
    def __init__(self, store, local_tools):
        self._store, self._local_tools = store, local_tools
        row = store.one("SELECT value FROM settings WHERE name=?", (_SETTING,))
        self._state = json.loads(row["value"]) if row else None
        self._unsaved = False
        self._lock = asyncio.Lock()
        self._active, self._quiet = 0, asyncio.Event()
        self._quiet.set()
        self._renewing = None
        self._local = None
        self._counter = 0
        self._forget_session()

    def _forget_session(self):
        self._session = None  # (session id, protocol version) once initialized
        self._catalog, self._checked, self._list_again = {}, None, 0.0

    # ------------------------------------------------------------------ connection and tokens

    @property
    def connected(self):
        return self._state is not None

    @property
    def needs_sign_in(self):
        return self._state is None or not self._state["refresh"]

    def status(self):
        """For the owner's page. Contains no token."""
        state = self._state or {}
        return {"connected": self.connected, "needs_sign_in": self.needs_sign_in, "client_id": state.get("client_id", ""),
                "scope": state.get("scope", ""), "since": state.get("since")}

    async def _save(self):
        value = None if self._state is None else json.dumps(self._state)

        def write():
            if value is None:
                self._store.execute("DELETE FROM settings WHERE name=?", (_SETTING,))
            else:
                self._store.execute("INSERT OR REPLACE INTO settings VALUES (?, ?)", (_SETTING, value))
        try:
            await run_in_threadpool(write)
            self._unsaved = False
        except sqlite3.Error:
            self._unsaved = True  # the pair stays usable in memory and is stored before the next call
            _log.error("parqet connection could not be stored")

    async def _token_request(self, form):
        status, _, content = await _post(TOKEN_URL, data=form, headers={"Accept": "application/json"}, timeout=30)
        try:
            answer = json.loads(content)
        except ValueError:
            answer = None
        if status != 200:
            raise Failure(f"the Parqet sign-in service answered {status}", status=status, sent=True)
        if not (isinstance(answer, dict) and isinstance(answer.get("access_token"), str)
                and isinstance(answer.get("refresh_token"), str) and type(answer.get("expires_in")) is int):
            raise Failure("the Parqet sign-in service sent an unreadable answer", sent=True)
        return {"access": answer["access_token"], "refresh": answer["refresh_token"],
                "expires": time.time() + answer["expires_in"], "scope": str(answer.get("scope", ""))}

    async def _renew(self):
        await self._quiet.wait()  # running calls still use the old token
        state = self._state
        if state is None or not state["refresh"]:
            return
        try:
            fresh = await self._token_request({"grant_type": "refresh_token", "client_id": state["client_id"],
                                               "refresh_token": state["refresh"]})
        except Failure as error:
            if 400 <= error.status < 500 and error.status not in (408, 429):
                self._state = {**state, "access": "", "refresh": ""}
                await self._save()
                _log.warning("parqet refused the token renewal; a new sign-in is needed")
            raise
        self._state = {**state, **fresh}
        await self._save()
        _log.info("parqet token renewed")

    async def _renewal(self):
        """Joins or starts the only renewal. A cancelled caller does not stop it."""
        if self._renewing is None:
            self._renewing = asyncio.create_task(self._renew())
        task = self._renewing
        try:
            await asyncio.shield(task)
        finally:
            if task.done():
                self._renewing = None

    @asynccontextmanager
    async def _token(self, refused=None):
        """Lends a valid access token. ``refused`` is one that Parqet has just rejected."""
        async with self._lock:
            if self._renewing is not None:
                await self._renewal()
            if self._unsaved:
                await self._save()
            if not self.needs_sign_in and (
                    self._state["access"] == refused or self._state["expires"] - time.time() < RENEW_BEFORE_SECONDS):
                try:
                    await self._renewal()
                except Failure as error:
                    if not self.needs_sign_in:
                        raise Failure(str(error), status=error.status) from None
            if self.needs_sign_in:
                raise Failure("the connection to Parqet has expired. The owner has to sign in again at /oauth/parqet")
            token = self._state["access"]
            self._active += 1
            self._quiet.clear()
        try:
            yield token
        finally:
            self._active -= 1
            if not self._active:
                self._quiet.set()

    async def connect(self, client_id, code, verifier, redirect_uri):
        fresh = await self._token_request({"grant_type": "authorization_code", "client_id": client_id, "code": code,
                                           "redirect_uri": redirect_uri, "code_verifier": verifier})
        await self._replace({**fresh, "client_id": client_id, "since": int(time.time())})

    async def disconnect(self):
        await self._replace(None)

    async def _replace(self, state):
        async with self._lock:
            if self._renewing is not None:
                try:
                    await self._renewal()
                except Failure:
                    pass
            await self._quiet.wait()
            self._state = state
            self._forget_session()
            await self._save()

    # ------------------------------------------------------------------ MCP

    async def _send(self, token, method, params=None, *, notify=False, timeout=CALL_SECONDS):
        message = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        if not notify:
            self._counter += 1
            message["id"] = self._counter
        headers = {"Authorization": "Bearer " + token, "Accept": "application/json, text/event-stream"}
        if self._session is not None:
            session_id, version = self._session
            headers["MCP-Protocol-Version"] = version
            if session_id:
                headers["Mcp-Session-Id"] = session_id
        status, reply, content = await _post(MCP_URL, json=message, headers=headers, timeout=timeout)
        if not 200 <= status < 300:
            # 4xx is a refusal; after 408 or 5xx it stays open whether the call took effect.
            raise Failure(f"Parqet answered HTTP {status}", status=status, sent=status == 408 or status >= 500)
        if notify:
            return None, reply
        return _message(content, reply.get("content-type", "").split(";")[0].strip().lower(), message["id"]), reply

    async def _open(self, token):
        """Starts a session unless there is one. Two at the same time do no harm, the last one stays."""
        if self._session is not None:
            return
        try:
            answer, reply = await self._send(token, "initialize", {
                "protocolVersion": PROTOCOL_VERSION, "capabilities": {}, "clientInfo": {"name": "ck-mcp", "version": "1"}})
            if "error" in answer:
                raise Failure("Parqet refused the MCP session")
            session = (reply.get("mcp-session-id"), str(answer["result"].get("protocolVersion") or PROTOCOL_VERSION))
            self._session = session
            await self._send(token, "notifications/initialized", notify=True)
        except Failure as error:
            self._session = None
            raise Failure(str(error), status=error.status) from None  # the actual call was not sent

    async def _request(self, method, params, *, once=False):
        refused = None
        for attempt in (1, 2):
            async with self._token(refused) as token:
                try:
                    await self._open(token)
                    return (await self._send(token, method, params))[0]
                except Failure as error:
                    if error.status in (400, 401, 404):
                        self._session = None
                    if once or attempt == 2 or error.status not in (400, 401, 404):
                        raise
                    refused = token if error.status == 401 else None

    async def tools(self, *, max_age=CATALOG_SECONDS):
        """The current tools of Parqet by name. A name that CK MCP uses itself is left out."""
        if self._checked is not None and time.monotonic() - self._checked < max_age:
            return self._catalog
        found, cursor = {}, None
        for _ in range(50):
            answer = await self._request("tools/list", {"cursor": cursor} if cursor else {})
            if "error" in answer:
                raise Failure("Parqet refused the tool list")
            for tool in answer["result"].get("tools") or []:
                if isinstance(tool, dict) and isinstance(tool.get("name"), str) and not await self.is_local(tool["name"]):
                    found[tool["name"]] = tool
            cursor = answer["result"].get("nextCursor")
            if not cursor:
                self._catalog, self._checked = found, time.monotonic()
                return found
        raise Failure("the tool list of Parqet does not end")

    async def is_local(self, name):
        if self._local is None:
            self._local = frozenset(tool.name for tool in await self._local_tools())
        return name in self._local

    async def handles(self, name):
        """Whether a call belongs to Parqet. Arguments of a mistyped CK MCP tool must not end up there."""
        if not self.connected or not isinstance(name, str) or await self.is_local(name):
            return False
        try:
            return name.startswith("parqet_") or name in await self.tools()
        except Failure:
            return False

    async def listed(self):
        """For tools/list: never fails and never waits long. During an outage the last known tools stay."""
        if self.needs_sign_in:
            return []
        if time.monotonic() >= self._list_again:
            try:
                async with asyncio.timeout(LIST_SECONDS):
                    await self.tools()
            except (Failure, TimeoutError) as error:
                self._list_again = time.monotonic() + RETRY_LIST_SECONDS
                _log.warning("parqet tool list not available: %s",
                             error if isinstance(error, Failure) else "timeout")
        return list(self._catalog.values())

    async def call(self, name, arguments, may_write):
        """Returns the unchanged result, or None if the call needs write access that is missing."""
        started = time.monotonic()
        write, dispatched, outcome = True, False, "failed"
        try:
            tool = (await self.tools()).get(name)
            write = not is_read_only(tool)
            if write:
                if not may_write:
                    outcome = "scope"
                    return None
                # Proves token and session right before the only attempt, and that the tool is unchanged.
                await self.tools(max_age=WRITE_CHECK_SECONDS)
            params = {"name": name} if arguments is None else {"name": name, "arguments": arguments}
            dispatched = True
            answer = await self._request("tools/call", params, once=write)
            if "error" in answer:
                outcome = "error"
                error = answer["error"]
                code = error.get("code")
                raise MCPError(code if type(code) is int else -32603, str(error.get("message", "")), error.get("data"))
            outcome = "tool_error" if answer["result"].get("isError") else "ok"
            return answer["result"]
        except Failure as error:
            text = str(error)
            if write and dispatched and error.sent:
                outcome = "unknown"
                text += (". The outcome of this write is unknown and it was not repeated. "
                         "Check the current data in Parqet before trying again.")
            else:
                text += ". Nothing was changed." if write else "."
            return tool_failure(text)
        finally:
            _log.info("parqet call: tool=%s write=%s outcome=%s ms=%d", name if name in self._catalog else "<unknown>",
                      write, outcome, (time.monotonic() - started) * 1000)
