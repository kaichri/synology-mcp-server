# CK MCP v0.3.1 – Claude OAuth Compatibility (Abschlussbericht)

Stand: 2026-12-17. Branch `feature/claude-oauth-v0.3.1`, nur lokal. Kein Push, kein Release, kein Deployment.

## Ergebnis

| Punkt | Status |
| --- | --- |
| Automatisiert getestet (offline, gemockte Claude-Metadaten) | **Ja**, volle Suite grün: 801 bestanden, 3 übersprungen |
| Real mit Claude verifiziert | **Nein**, erst nach Deployment möglich |
| Echtes Claude-CIMD abgerufen und Testdaten daran ausgerichtet | Ja (Abruf ohne Redirects, HTTP 200, `application/json`) |
| Worker-MCP-Review | **Nicht erfolgt**: kein Worker-Tool in dieser Sitzung, direkter Aufruf am CK MCP vorbei wäre gegen AGENTS.md |
| Empfehlung | **GO** für Deployment nach Freigabe des konkreten Plans; **NO-GO** für GitHub-Release bis zur Live-Verifikation mit Claude |

## Bestätigte Root Cause

`OAuthService.query_client()` ließ nur Client-IDs zu, die auf `https://chatgpt.com/oauth/(<id>/)?client.json` passen. Claude sendet `https://claude.ai/oauth/mcp-oauth-client-metadata`. Damit lieferte `query_client()` `None`, und Authlib antwortete mit `invalid_client` ("The client does not exist on this server."). Zusätzlich hätte `valid_redirect()` nur ChatGPT-Callbacks akzeptiert, und die Consent-CSP erlaubte `form-action` nur zu `https://chatgpt.com`. Der Browser hätte also den Redirect zu `claude.ai` blockiert.

Tatsächliches Claude-Metadokument (öffentlich, abgerufen 2026-12-17):

```json
{"client_id":"https://claude.ai/oauth/mcp-oauth-client-metadata","client_name":"Claude","client_uri":"https://claude.ai",
 "redirect_uris":["https://claude.ai/api/mcp/auth_callback"],
 "grant_types":["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:jwt-bearer"],
 "response_types":["code"],"token_endpoint_auth_method":"none"}
```

## Weitere Inkompatibilitäten und ChatGPT-Annahmen

| Bereich | Befund | Maßnahme |
| --- | --- | --- |
| Redirect-Validierung | nur ChatGPT-Muster, nicht an Client gebunden | providerspezifisch: Claude nur exakter Callback, ChatGPT unverändert |
| Consent-CSP (`form-action`) | fest `https://chatgpt.com` | CSP auf den validierten Callback-Host des Requests |
| Token-Endpoint-Auth | `none` für Claude passend | Claude-Dokument muss `token_endpoint_auth_method=none` haben |
| Scopes | Claude nutzt `scope` aus `WWW-Authenticate` (`mcp:read`) plus `offline_access` | passt, keine Erweiterung |
| Resource (RFC 8707) | Claude sendet die kanonische URL inkl. `/mcp` | passt; bei Refresh optional, bei Abweichung abgelehnt |
| Refresh-Rotation | Claude erwartet bei Rotation neues Token in derselben Antwort und `invalid_grant` bei ungültigem Token | erfüllt, getestet |
| JWT-Bearer-Grant im Claude-Dokument | nicht implementiert | wird mit `unsupported_grant_type` abgelehnt, kein Einfluss auf den Code-Flow |
| Claude Code | eigene Client-ID mit Loopback-Callbacks | bewusst nicht unterstützt, abgelehnt |
| Netz | Claude nutzt nur IPv4 und braucht einen öffentlichen A-Record; WAF/Geo-Filter müssen Anthropic-IPs zulassen | nicht lokal prüfbar, Teil des Smoke-Tests |
| LAN-Browser-Consent | dieselbe NAT-Loopback-/Split-DNS-Falle wie bei ChatGPT | dokumentiert |
| `_meta.securitySchemes` in `tools/list` | OpenAI-spezifisch, für Claude harmlos | keine Änderung |

## Geänderte Dateien

- `oauth_server.py`: Konstanten für ChatGPT/Claude, `valid_redirect(client_id, uri)` providergebunden, `Client.check_redirect_uri` prüft Policy **und** exakten Metadaten-Eintrag, `query_client()` akzeptiert zusätzlich die exakte Claude-ID und verlangt bei Claude `client_name` und `token_endpoint_auth_method=none`, `consent_csp(host)`, Consent-Seite zeigt den Rückkehr-Host. Fetch (kein Redirect, `trust_env=False`, 5 s, 64 KiB, exakter Content-Type), Cache (1 h frisch, 24 h stale nur bei Ausfall), PKCE, State, Resource, Scopes, Rotation, Revocation und DB-Schema bleiben unverändert.
- `tests/test_oauth.py`, `tests/test_hardening.py`: neue und parametrisierte Tests (siehe unten).
- `README.md`, `SECURITY.md`, `CHANGELOG.md` (v0.3.1, unreleased), `docs/openclaw-integration.md`, `docs/nas-deployment-management.md` (Deployment-, Smoke- und Rollback-Ablauf).

Keine neuen Abhängigkeiten, keine DB-Migration, keine Tool-Änderung (`tests/tool_schemas.json` unverändert).

## Tests

Volle Suite (`python -m pytest -q`): **801 passed, 3 skipped** (Baseline v0.3.0 ohne Claude-Tests: 783 passed, 3 skipped).

Neue Abdeckung:

- Kompletter Claude-Flow: Discovery (401 + PRM + AS-Metadaten), Consent, Code mit PKCE, Token, Refresh-Rotation, Replay-Erkennung, Revocation, MCP `initialize`, `tools/list`, `tools/call` (`current_time`).
- Code-/Token-Bindung: falscher Verifier, falscher Callback, falsche Resource, Code eines Clients beim anderen Client.
- Ungültige und Lookalike-Client-IDs ohne Netzabruf: `http`, Subdomain-Spoofing, Port, Userinfo, Backslash, Trailing-Dot, Groß-/Kleinschreibung, Pfad-Varianten und Encodings, Whitespace, `claude.com`, `www.`, Claude-Code-ID, `/confidential_client`.
- Callback-Angriffe: Cross-Provider in beide Richtungen, Query, Fragment, Port, Fremd-Host. Kein `Location`-Header bei Ablehnung.
- Manipulierte Metadaten: falsche `client_id`, fehlender Name, leere oder fremde Callbacks, Confidential-Auth, fehlende Grants und Response-Types.
- Fetch-Fehler: Redirect (302/307, nicht gefolgt), falscher Content-Type, >64 KiB, 404, kein JSON, kein Objekt. Stale-Cache nur bei 5xx/Transportfehler und nur bis 24 h.
- Isolation: getrennte Cache-Einträge; Refresh- und Revocation-Tokens sind nicht zwischen ChatGPT und Claude austauschbar; Scope beim Refresh nur einschränkbar.
- Ungültige Scopes, Resource und PKCE für beide Provider parametrisiert. Vollständige ChatGPT-Regression über die bestehende Suite.

## Security-Review (eigener, kritischer Review)

- Keine generische HTTPS-Freigabe: Claude ist eine exakte Zeichenkette, ChatGPT ein unverändertes `fullmatch`-Muster. Die Fetch-URL ist immer die geprüfte Konstante, daher kein neuer SSRF-Pfad.
- Callback zweifach geprüft (Provider-Policy und exakter Metadaten-Eintrag). Ein Claude-Dokument mit ChatGPT-Callback wird insgesamt verworfen und nicht gecacht.
- Die CSP-Erweiterung nutzt den Host aus der Authlib-`Location`, die nur aus einem validierten Callback entsteht. Ein ungültiger Redirect führt zu 400 ohne `Location`.
- Keine Rechteerweiterung: Claudes Challenge-Scope ist `mcp:read`; Schreib- und Admin-Tools bleiben serverseitig scope-geprüft.
- Bestehende Grants: DB-Schema und ChatGPT-Pfad sind unverändert, keine Token-Rotation, keine Neuerstellung der DB.
- Rest-Befunde (kein Blocker): globale Rate-Limits gelten gemeinsam für beide Provider; der Cache ist 1 h frisch, während Anthropic `max-age=300` sendet. Ändert Anthropic sein Dokument (z. B. zusätzlicher Callback), schlägt die Validierung sicher fehl und es erscheint wieder `invalid_client`.

**Worker-Aufrufe: keine.** In dieser Sitzung stand kein `worker_execute`-Tool zur Verfügung. Ein Aufruf am CK MCP vorbei ist laut AGENTS.md unzulässig. Ein unabhängiger Review kann nachgeholt werden, über einen Client mit CK-MCP-Verbindung und den Parametern `data_class=synthetic`, `cloud_allowed=false`, `max_output_tokens=2000`, `timeout_ms=30000`.

Hinweis zur Herkunft: Ein großer Teil der Implementierung lag beim Start dieses Auftrags bereits uncommittet im Arbeitsverzeichnis (Änderungen 23:28–23:30, parallel liefen Codex-Prozesse). Ich habe den Stand vollständig geprüft, um weitere Tests, Doku und Korrekturen ergänzt (u. a. einen entfernten Disclaimer in `SECURITY.md` wiederhergestellt) und auf dem Feature-Branch committet.

## Verbleibende Risiken

1. Kompatibilität ist nicht live mit Claude verifiziert.
2. Öffentlicher IPv4-A-Record und eventuelle WAF-/Geo-Filter gegenüber Anthropic-IPs sind nicht geprüft.
3. Das MCP-Transport-Origin-Allowlisting ist mit ChatGPT erprobt, mit Claude-Backend-Requests aber nur offline getestet.
4. Änderungen am Claude-Metadokument brechen den Connector, bis CK MCP nachzieht (fail closed).
5. Kein unabhängiger Worker-Review.

## Deployment-Plan (nur nach ausdrücklicher Freigabe)

Ablauf gemäß [NAS-Runbook](../nas-deployment-management.md#ck-mcp-v031-claude-oauth), Ziel ist die geprüfte Spitze von `feature/claude-oauth-v0.3.1` (Code-Commit `0e20703` plus dieser reine Doku-Commit), nur `ck-mcp`:

1. `nas status`, danach `nas plan build ck-mcp --target <Branch-Spitze>`. Plan vorlegen und nach Freigabe ausführen.
2. `nas plan promote ck-mcp`: Zielrevision, Image-IDs, kurzer Stopp von CK und Worker für das verifizierte Kaltbackup (inkl. OAuth-SQLite und Signaturschlüssel), danach Umschaltung. Plan-Hash vorlegen und separat freigeben lassen. Keine Änderungen an Worker-Revision, OpenClaw, Reverse Proxy, DDNS oder Ports.
3. Healthchecks: LAN `/healthz` 200; externes `/mcp` 401 mit `WWW-Authenticate`; beide `.well-known`-Dokumente; Neustartzähler.
4. Smoke-Tests: zuerst ChatGPT (lesender Tool-Aufruf, Refresh beobachten). Danach Claude Web (Connector hinzufügen, Consent zeigt `claude.ai`, `current_time`), anschließend Desktop und Cowork. Keine Tokens oder Codes protokollieren.
5. Rollback bei Fehlschlag: `nas status`, `nas diagnose ck-mcp`, `nas plan rollback ck-mcp` mit erneuter Freigabe. Der Vorgänger nutzt dasselbe OAuth-Volume, ChatGPT-Grants bleiben erhalten. Bereits ausgegebene Claude-Access-Tokens laufen bis zum Ablauf weiter; bei Bedarf vorher gezielt widerrufen. Kein Restore der DB ohne festgestellten Datenverlust.

Erst nach erfolgreichem Claude-Smoke-Test: Push von `feature/claude-oauth-v0.3.1`, Merge, Tag `v0.3.1` und Release, jeweils nur nach Freigabe.
