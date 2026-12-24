"""Owner page for the connection to Parqet: /oauth/parqet and its callback.

Uses the login, limits and database of the CK MCP OAuth server. The sign-in at Parqet is an authorization
code flow with PKCE, a single-use state and a cookie that binds it to the browser of the owner.
"""
import base64
import hashlib
import html
import json
import re
import secrets
import time
from urllib.parse import urlencode

from starlette.concurrency import run_in_threadpool
from starlette.responses import HTMLResponse
from starlette.routing import Route

from oauth_server import SECURITY_HEADERS
from oauth_store import digest
from parqet_proxy import Failure, is_read_only

AUTHORIZE_URL = "https://connect.parqet.com/oauth2/authorize"
SCOPE = "portfolio:read portfolio:write"
PATH = "/oauth/parqet"
COOKIE = "__Host-ck-parqet"
SIGN_IN_SECONDS = 600
_CLIENT_ID = re.compile(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")


def _page(body, status=200, **headers):
    return HTMLResponse('<!doctype html><html lang="de"><meta charset="utf-8"><title>Parqet-Verbindung</title>'
                        "<h1>Parqet-Verbindung</h1>" + body, status, headers={**SECURITY_HEADERS, **headers})


def _message(text, status=200):
    return _page(f'<p>{html.escape(text)}</p><p><a href="{PATH}">Zur Parqet-Verbindung</a></p>', status)


class Pages:
    def __init__(self, oauth, proxy):
        self.oauth, self.proxy = oauth, proxy
        self.base = oauth.config.public_base_url
        self.redirect_uri = self.base + PATH + "/callback"

    async def show(self, request):
        if await run_in_threadpool(self.oauth.store.limited, "authorize", 60):
            return _message("Zu viele Anfragen. Bitte eine Minute warten.", 429)
        csrf = secrets.token_urlsafe(32)
        response = _page(f'''<form method="post" action="{html.escape(self.base + PATH)}">
<input type="hidden" name="csrf" value="{csrf}">
<p><label>Benutzername <input name="username" autocomplete="username" required maxlength="200"></label></p>
<p><label>Passwort <input type="password" name="password" autocomplete="current-password" required maxlength="1024"></label></p>
<p><label>Client-ID der privaten Parqet-Integration (nur beim ersten Verbinden)
<input name="client_id" autocomplete="off" maxlength="36"></label></p>
<button name="action" value="status">Status anzeigen</button>
<button name="action" value="connect">Mit Parqet verbinden</button>
<button name="action" value="disconnect">Verbindung trennen</button></form>
<p>Redirect-URL f\u00fcr die Parqet Developer Console: <code>{html.escape(self.redirect_uri)}</code></p>''',
                         **{"Referrer-Policy": "strict-origin"})
        response.set_cookie(COOKIE, csrf, max_age=SIGN_IN_SECONDS, secure=True, httponly=True, samesite="lax", path="/")
        return response

    async def submit(self, request):
        form = dict(await self.oauth.read_form(request) or ())
        cookie = request.cookies.get(COOKIE, "")
        if (request.headers.get("origin") != self.base or not cookie
                or not secrets.compare_digest(cookie.encode(), form.get("csrf", "").encode())):
            return _message("Das Formular ist abgelaufen. Bitte neu laden.", 403)
        if await run_in_threadpool(self.oauth.store.limited, "login", 10):
            return _message("Zu viele Anmeldungen. Bitte eine Minute warten.", 429)
        if not await run_in_threadpool(self.oauth.owner_login, form):
            return _message("Benutzername oder Passwort ist falsch.", 403)
        action = form.get("action")
        if action == "status":
            return await self.status()
        if action == "disconnect":
            await self.proxy.disconnect()
            return _message("Getrennt. Die Freigabe selbst entfernst du in Parqet unter Profil, Integrationen.")
        if action != "connect":
            return _message("Unbekannte Aktion.", 400)
        client_id = form.get("client_id", "").strip() or self.proxy.status()["client_id"]
        if not _CLIENT_ID.fullmatch(client_id):
            return _message("Die Client-ID fehlt oder ist ung\u00fcltig. Sie hat 36 Zeichen mit Bindestrichen.", 400)
        verifier, state = secrets.token_urlsafe(48), secrets.token_urlsafe(32)
        await run_in_threadpool(self.oauth.store.execute, "INSERT INTO pending VALUES (?,?,?,?)", (
            "parqet:" + digest(state), json.dumps({"client_id": client_id, "verifier": verifier}), digest(cookie),
            int(time.time()) + SIGN_IN_SECONDS))
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        target = AUTHORIZE_URL + "?" + urlencode({
            "response_type": "code", "client_id": client_id, "redirect_uri": self.redirect_uri, "scope": SCOPE,
            "state": state, "code_challenge": challenge, "code_challenge_method": "S256"})
        # Not a redirect: Chromium applies form-action to the whole redirect chain of a form and blocks it silently,
        # and Parqet redirects on to further hosts. A page with Refresh is a new navigation.
        return _page(f'<p>Weiter zur Anmeldung bei Parqet.</p><p><a href="{html.escape(target)}">Zu Parqet</a></p>',
                     Refresh="0;url=" + target)

    def _take(self, state, cookie):
        store = self.oauth.store
        with store.transaction():
            row = store.one("SELECT * FROM pending WHERE id=?", ("parqet:" + digest(state),))
            if (not row or row["expires"] <= time.time() or not cookie
                    or not secrets.compare_digest(row["csrf_hash"], digest(cookie))):
                return None
            store.execute("DELETE FROM pending WHERE id=?", (row["id"],))  # one attempt only
            return json.loads(row["params"])

    async def callback(self, request):
        if await run_in_threadpool(self.oauth.store.limited, "authorize", 60):
            return _message("Zu viele Anfragen. Bitte eine Minute warten.", 429)
        query = request.query_params
        pending = await run_in_threadpool(self._take, query.get("state", ""), request.cookies.get(COOKIE, ""))
        if pending is None:
            return _message("Die Anmeldung ist abgelaufen oder geh\u00f6rt nicht zu diesem Browser. Bitte neu verbinden.", 403)
        if not query.get("code"):
            return _message("Parqet hat die Freigabe nicht erteilt.", 403)
        try:
            await self.proxy.connect(pending["client_id"], query["code"], pending["verifier"], self.redirect_uri)
        except Failure:
            return _message("Parqet hat die Anmeldung nicht abgeschlossen. Bitte neu verbinden.", 502)
        response = await self.status()
        response.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="lax")
        return response

    async def status(self):
        status = self.proxy.status()
        if not status["connected"]:
            return _message("Nicht verbunden.")
        if status["needs_sign_in"]:
            return _message("Die Verbindung ist abgelaufen. Bitte neu verbinden.")
        try:
            tools = await self.proxy.tools(max_age=0)
        except Failure as error:
            return _message(f"Verbunden, aber der Parqet MCP antwortet nicht: {error}")
        rows = "".join(f"<li><code>{html.escape(name)}</code>: {'mcp:read' if is_read_only(tool) else 'mcp:write'}</li>"
                       for name, tool in tools.items())
        since = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(status["since"]))
        return _page(f"<p>Verbunden seit {since}.</p>"
                     f"<p>{len(tools)} Tools und die n\u00f6tige CK-MCP-Berechtigung:</p><ul>{rows}</ul>")

    def routes(self):
        return [Route(PATH, self.show, methods=["GET"]), Route(PATH, self.submit, methods=["POST"]),
                Route(PATH + "/callback", self.callback, methods=["GET"])]
