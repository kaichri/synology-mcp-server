# OpenClaw Search: Hardening, Modellwiederherstellung und Release-Vorbereitung

Stand: 2026-12-17 (Europe/Vienna). Öffentliche Zusammenfassung; vollständige
Betriebsunterlagen (Plan-Digests, Image-IDs, Backup-Referenzen, Roh-Evidenz)
liegen in den privaten Operator-Unterlagen unter
`.venv/deployment/openclaw-websearch/`.

## 1. Ergebnis und GO/NO-GO

| Gegenstand | Status |
| --- | --- |
| Sicherheitsstatus | **GO mit dokumentierten Restrisiken**; keine kritische Lücke gefunden |
| Token-Datei / `0600` | **Nicht umgestellt**: `0600` würde OpenClaw den Lesezugriff entziehen; Analyse und Migration vorbereitet |
| Cron-Job-Modelle | **Stock Watchlist und Energie-Tarifmonitor auf `openai/gpt-6-luna` zurückgestellt**, Original-Fallbacks/Thinking wiederhergestellt |
| Suchprovider-Hardening | **GO**: Filter nur für Direct Exa, echtes Filter-Echo, fail-closed bei Mischversionen |
| Tests | **757 passed, 3 skipped**; Plugin **26/26**; Clean-Source-Lauf und frische venv **757/3** und **26/26** |
| Produktionsstatus | **GO**: CK MCP, Worker MCP und OpenClaw healthy; neue CK-MCP-Version aktiv; Filter-End-to-End verifiziert |
| Release-Vorbereitung | **GO**; Version **v0.3.0**, Plugin **0.2.0** |
| GitHub-Push / öffentliches Release | **GO**; Betreiberfreigabe erteilt; Veröffentlichung als v0.3.0 aus dem finalen Release-Commit, Tag/Release erst nach grünem CI |

Der reguläre 13:00-Uhr-Lauf der Stock Watchlist wurde auf ausdrückliche
Anweisung nicht abgewartet; er ist eine ausstehende, nicht blockierende
Produktionsbeobachtung. Der isolierte GPT-6-Luna-Test nach der Rückstellung
war erfolgreich.

## 2. Sicherheitsstatus

### 2.1 Token-Datei, UID/GID und `0600`

Die Token-Datei kann mit der aktuellen Container-/Mount-Konfiguration **nicht
auf `0600`** umgestellt werden, ohne die Funktion zu brechen:

- CK MCP läuft als UID/GID `10001:10001`, OpenClaw als `1000:1000`.
- Der Mount `/openclaw-job-configs` ist `10001:1000` mit Modus `0750` (nicht
  setgid); die Datei wird von CK MCP mit `0644` erzeugt und von OpenClaw über
  das „other“-Leserecht gelesen. Der erfolgreiche produktive Lesezugriff ist
  durch die Suchläufe belegt.
- `0600` würde UID 1000 den Zugriff entziehen; `0640` ebenfalls, solange die
  Dateigruppe nicht `1000` ist. Eine reine Modusänderung wäre ein Ausfall.
- Ein direktes `stat` auf dem Host war für den nicht-privilegierten
  NAS-Benutzer wegen des `0700`-Workspace nicht möglich; die Bewertung stützt
  sich auf Container-UID/GID, Mount-Metadaten, Schreibcode und den
  erfolgreichen Lesezugriff.
- Der Host-Benutzer außerhalb der Container kann den Workspace nicht
  durchqueren. Innerhalb des OpenClaw-Workspace ist die Datei für den Agenten
  und in Workspace-Backups lesbar. Der Token gewährt nur `web_search`/
  `web_fetch`; OpenClaw selbst erreicht `/mcp` netzwerkseitig ohnehin.

Die **Docker-Secret-Migration** ist vorbereitet, aber **nicht aktiviert**:
`OPENCLAW_SEARCH_CLIENT_TOKEN_FILE` und `file:`-Token sind getestet; eine
Migration bräuchte neue Compose-Secrets/Mounts in CK MCP und OpenClaw, eine
Nas-Admin-Re-Baseline und koordinierte Container-Neustarts. Das ist nicht
ohne Betreiberfreigabe und nicht als risikoarmer Nebenbei-Schritt möglich.

### 2.2 Endpoint-/Tool-Grenze

Geprüft mit lokalen ASGI-/Raw-HTTP-Proben und Produktions-Read-only-Probes:

- `/openclaw/mcp` ohne/falschem/Legacy/Basic/Query-Token: **401**; Trailing
  Slash und falscher Host: **404/421**; falsche Origin: **403**; Token wird
  nicht echoartig zurückgegeben.
- Auf `/openclaw/mcp` sind **alle 37 Nicht-Such-Tools** abgelehnt;
  `tools/list` enthält exakt `web_search` und `web_fetch`. `current_time`,
  `openclaw_models_get`, `openclaw_cron_update`, `worker_execute` und andere
  Tools sind nicht erreichbar.
- Pfadvarianten (`/openclaw/%6dcp`, `/openclaw/./mcp`, `/openclaw/foo/../mcp`,
  `/openclaw/mcp/`, `//openclaw/mcp`) ergeben unter uvicorn/Produktion
  **401/404**, keinen Bypass. Der TestClient-200 bei `//openclaw/mcp` war ein
  httpx-URL-Join-Artefakt (Host `openclaw`, Pfad `/mcp`), kein Server-Bypass.
- Der externe OAuth-Listener routet `/openclaw/mcp` nicht (**404**); WAN ist
  der Pfad nicht erreichbar. `/mcp` bleibt das bestehende offene LAN-Interface
  (**200**).
- `/tools/invoke` und `/api/v1/admin/rpc` am Gateway erfordern den
  Gateway-Token (**401** ohne Auth); der Suchtoken ist davon getrennt und
  wird beim CK-MCP-Start fail-closed gegen `MCP_AUTH_TOKEN`,
  `OPENCLAW_GATEWAY_TOKEN`, `EXA_API_KEY`, `MCP_REMOTE_TOKEN` und Worker-Token
  geprüft.
- **Residual:** Eine auf `/openclaw/mcp` erzeugte MCP-Session kann auf dem
  offenen LAN-`/mcp` wiederverwendet werden; `/mcp` bleibt bewusst
  unauthentifiziert. Der Suchtoken ist keine LAN-Segmentierung. Ein
  kompromittierter LAN-Client oder OpenClaw-Agent kann die bestehende offene
  LAN-Tool-Fläche unabhängig vom Suchtoken nutzen.
- **Residual:** Das MCP-SDK kann Session-IDs auf INFO loggen; produktive
  Sichtbarkeit wurde nicht geprüft. Logs sind zu schützen.

## 3. Cron-Job-Modelle

| Job | Modell | Job-Fallbacks | Thinking | Status |
| --- | --- | --- | --- | --- |
| Stock Watchlist | `openai/gpt-6-luna` | keine (globales Preset geerbt) | `low` | wiederhergestellt; Original-`configRevision`/Payload bestätigt |
| Energie-Tarifmonitor | `openai/gpt-6-luna` | keine (globales Preset geerbt) | `low` | wiederhergestellt; isolierter E2E-Test erfolgreich |
| Jobradar, Wetter, Markt-News, YouTube, Crypto, Markt-Kurse, Schlusskurs, Heartbeat, Memory | unverändert | unverändert | unverändert | nicht angefasst |

Globale Standardmodelle und Fallbacks wurden nicht geändert. Die temporäre
DeepSeek-/OpenRouter-Konfiguration bleibt als dokumentierter Rollback-Pfad
erhalten.

Stock Watchlist lief nach der Provider-Qualifikation mit dem OpenRouter-Preset
erfolgreich um 11:00 und 12:00 Uhr. Nach der Rückstellung wurde ein isolierter
GPT-6-Luna-End-to-End-Test erfolgreich abgeschlossen; der reguläre 13:00-Lauf
ist eine ausstehende, nicht blockierende Produktionsbeobachtung (siehe
Abschnitt 4). Energie wurde mit GPT-6 Luna isoliert end-to-end geprüft; der
nächste reguläre Lauf ist am 01.01.2027.

## 4. Tatsächliche Web-Search-Aufrufe

Alle Angaben stammen aus Session-Historien/Produktions-RPCs; isolierte
Qualifikationsjobs hatten `delivery.mode="none"` und wurden entfernt.

| Lauf | Dauer | Tatsächliche Aufrufe | Ergebnis/Quelle |
| --- | --- | --- | --- |
| GPT-6 Luna, einfacher Suchtest | 16,3 s | 2 `web_search` | `provider=ck-mcp`; Börse Stuttgart |
| OpenRouter-Preset (DeepSeek), einfacher Suchtest | 11,6 s | 2 `web_search`, 2 `web_fetch` | `provider=ck-mcp`; Börse Stuttgart |
| GPT-6.1 Sol (Codex), einfacher Suchtest | 17,5 s | 1 `web_search`, 2 `web_fetch` | `provider=ck-mcp`; Börse Stuttgart |
| Stock Watchlist, 11:00 (DeepSeek) | 29,0 s | 6 `web_search`, 0 `web_fetch` | Status ok, `NO_REPLY`, keine Zustellung |
| Stock Watchlist, 12:00 (DeepSeek, gehärteter Stack) | 17,8 s | 2 `web_search`, 0 `web_fetch` | Status ok, `NO_REPLY`, keine Zustellung |
| Stock Watchlist, 13:00 (GPT-6 Luna, nach Rückstellung) | nicht abgewartet | – | Ausstehende, nicht blockierende Produktionsbeobachtung; kein Abschlussblocker |
| Stock Watchlist, isolierte GPT-6-Luna-Qualifikation nach Rückstellung | 16,5 s | 3 `web_search`, 0 `web_fetch` | Status ok, `NO_REPLY`; `freshness="day"` erfolgreich, einmal `country`/`language` explizit abgelehnt |
| Energie, isolierte DeepSeek-Qualifikation | 56,2 s | 11 `web_search`, 2 `web_fetch`, 0 Browser | Status ok, Tarifbericht |
| Energie, isolierte GPT-6-Luna-Qualifikation (gehärteter Stack) | 46,3 s | 11 `web_search`, 3 `web_fetch`, 0 Browser | Status ok; einmal `country`/`language` abgelehnt, keine stillen Filterverluste |
| Produktions-Endpoint, gefilterte Suche | 0,65 s | `domain_filter` + `freshness` | `provider=ck-mcp`, 2 Treffer, `filters`-Echo vorhanden |
| Produktions-Endpoint, Datumsfilter | 0,75 s | `date_after` + `date_before` | `provider=ck-mcp`, 2 Treffer, `filters`-Echo vorhanden |

Der 12:00-Lauf ist der letzte beobachtete produktive Cron-Lauf; der 13:00-Lauf
ist eine ausstehende, nicht blockierende Produktionsbeobachtung. Die übrigen
Modellläufe sind isolierte Qualifikationen. `NO_REPLY` wurde jeweils durch
tatsächliche Suchaufrufe und Kursprüfung belegt, nicht allein als Text
gewertet.

## 5. Suchprovider-Hardening

- **Filter:** `freshness` (`day`/`week`/`month`/`year`), `date_after`/
  `date_before` (`YYYY-MM-DD`, `date_before` exklusiv um 00:00 UTC) und
  `domain_filter` (include-only, Hostname/Path oder reine `*.`-Wildcard,
  max. 20) sind implementiert. Sie werden nur von **Direct Exa** angewandt.
  Exa Remote MCP unterstützt diese Felder nicht und wird bei Filtern niemals
  verwendet; ohne Direct gibt es `filters_require_direct`.
- **Kein stilles Ignorieren:** Das Plugin verlangt bei Filtern das
  `filters`-Echo von CK MCP. Fehlt es (z. B. neues Plugin gegen altes CK MCP)
  oder weicht es ab, liefert das Plugin `filters_not_applied`; ungefilterte
  Aufrufe bleiben zwischen Versionen kompatibel. Deployment: CK MCP zuerst,
  Plugin danach; Rollback als Paar.
- **Denylist/Wildcard-Grenzen:** `-domain` wird mit
  `unsupported_domain_denylist` abgelehnt, `*.domain/path` mit
  `invalid_domain_filter`; Exas `excludeDomains` wird nicht über das
  Core-`domain_filter` exponiert.
- **Fehler/Health:** `/healthz` prüft die Datenbankbereitschaft, nicht Exa.
  CK-MCP-Ausfall, Auth-Fehler, Timeout, 429/5xx, Malformed und fehlende
  Filterbestätigung werden als Fehler gemeldet; es gibt keinen stillen
  Fallback und keinen erfundenen Erfolg. Ein `network_error`-Test ist
  enthalten.
- **Kein Cache:** Für zeitkritische Finanzdaten wurde kein Such-Cache
  eingeführt; jede Suche geht an CK MCP/Exa.

## 6. Tests und Review

- **Python:** 757 passed, 3 skipped (vollständiger Lauf); Clean-Source-Export
  erneut 757/3; eine frische, wegwerfbare venv wurde mit den gepinnten
  `requirements-dev.txt` (Hash-Prüfung) installiert, `pip check` ohne Befund,
  und die Tests daraus erneut 757/3.
- **Plugin:** 26/26; Clean-Source-Export 26/26.
- **OAuth-Flake:** Der zuvor sporadische Ein-Sekunden-Fehler im
  Refresh-Lifetime-Test wurde als legitime Sekundengrenzen-Abweichung
  toleriert und 5/5 isoliert bestätigt; keine Token-Semantik geändert.
- **Security-Proben:** Auth-Matrix, 37/37 Tool-Ablehnungen, Pfadvarianten,
  Session-Replay, Filter-Echo, Mixed-Version-Fehler, Remote-only-Fehler;
  Secret-Scan (eigener Marker-Scan + Gitleaks) im Tree und in der
  erreichbaren History ohne Treffer.
- **Unabhängiger Review:** kein kritischer/hoher Code-Defekt im Endzustand;
  H1 (Mixed-Version-Filterverlust), M1 (Token-Isolation), M2 (Domain-Semantik),
  M3 (CI-Plugin-Tests), L1/L2 wurden behoben; H2 (Report) durch sanitisierte
  Fassung und diesen Bericht adressiert. Restrisiken/L4/L5 sind unten
  dokumentiert.
- **CI:** Der Workflow führt jetzt Python- und Plugin-Tests aus (Node
  24.22.1); ein GitHub-CI-Lauf ist ohne Push noch nicht erfolgt.

## 7. Produktionsstatus (Read-only)

- **Container:** CK MCP, Worker MCP und OpenClaw `healthy`, `managed=true`,
  `mounts_match=true`, `pending=null`, Restarts 0. CK MCP läuft mit dem
  gehärteten Image; das Vorgängerimage ist als Rollback-Punkt erhalten.
  Worker- und OpenClaw-Image sind gegenüber der Ausgangslage unverändert.
- **OpenClaw:** `health.ok=true`, 20 Plugins geladen, `ck-mcp-search` geladen,
  `plugins.errors=[]`, Hot Reload aktiv, Telegram `ready`; `0 paired`,
  `0 pending`; `tools.web.search={provider:"ck-mcp",maxResults:5,timeoutSeconds:60}`,
  Config gültig; `apiKey` ist in `config.get` redigiert (`__OPENCLAW_REDACTED__`,
  on-disk-Form daher nicht read-only beweisbar).
- **Netz/Endpoints:** `/healthz` 200, `/openclaw/mcp` ohne Token 401,
  `/mcp` 200; gefilterte Produktionssuche über den OpenClaw-Provider liefert
  `provider=ck-mcp`, Treffer und bestätigtes `filters`-Echo; ein nicht
  unterstützter Filter (`country`) wird explizit abgelehnt.
- **Cron:** 12 konfigurierte Jobs (11 aktiv, ETH/BTC deaktiviert);
  Stock/Energie zurückgestellt; keine temporären Qualifikationsjobs, keine
  Pairing-/Git-Server-Reste.
- **Logs:** Keine Plugin-Fehler; die Warnung
  `WEB_SEARCH_PROVIDER_INVALID_AUTODETECT` trat nur transient während der
  Plugin-Reloads (09:25/10:36 UTC) auf, nicht im laufenden Betrieb; seit 11:00
  UTC drei unabhängige Session-Warnungen (SQLite-Write, langsame
  Lifecycle-Operation), keine Suchprovider-Fehler.
- **Sicherheitsproben:** Auth-/Allowlist-/Pfad-/Session-Matrix wie in
  Abschnitt 2; keine kritische Lücke.

## 8. Release-Vorbereitung

- **Version:** **v0.3.0** (nächster Minor nach dem öffentlichen
  Tag v0.2.0; additive Filter, Provider-Adapter und Endpoint; keine bekannten
  Breaking Changes). Plugin-Version **0.2.0**.
- **Commits:** Provider-/Recovery-Basis `d689fa0`; Hardening-/Deploy-Commit
  `89134bd`; der abschließende Report-/Test-Commit enthält diesen Bericht und
  ändert keinen Laufzeitcode. Der Deploy-Zielcommit für die gehärtete
  CK-MCP-Version ist `89134bd`; Code und installiertes Plugin stammen aus
  diesem Stand; der Abgleich des öffentlichen Trees erfolgt per `git diff`.
- **History-Hygiene:** Die frühere detaillierte Betriebsfassung mit
  Deployment-Hashes wurde vor Veröffentlichung aus dem öffentlichen Branch
  entfernt und in die privaten Operator-Unterlagen verschoben; die
  öffentliche History enthält keine realen LAN-Adressen, Job-IDs/Chat-IDs,
  Tokens oder Plan-/Image-Digests. Alte Test-/Zwischencommits sind nicht
  erreichbar und dürfen nicht gepusht werden.
- **Push-Regel:** nur `origin main` und das Tag `v0.3.0` (nach Freigabe und
  grünem CI); kein `--mirror`, kein `--all`, kein Reflog-/Alt-Commit-Push.
- **Release-Checkliste:** Clean-Source-Installation mit gepinnten
  Abhängigkeiten und `pip check` erledigt; keine neuen Runtime-Abhängigkeiten,
  Plugin ohne npm-Abhängigkeiten; MIT-Lizenz und Copyright (2026 kaichri)
  geprüft; Plugin-Paket deklariert nun MIT; keine vendorierten
  Fremdkomponenten; bestehende Dependency-Lizenzprüfung bleibt unverändert.
  Betreiberfreigabe für Push/Tag/Release liegt vor; der GitHub-CI-Lauf ist das
  letzte Gate vor Tag und Release.
- **Veröffentlichung:** Freigabe erteilt; ausschließlich `main` und der
  annotierte Tag `v0.3.0` werden aus dem finalen Release-Commit veröffentlicht
  (kein Force-Push, kein `--all`, kein `--mirror`, keine Alt-Commits).

## 9. Verbleibende Restrisiken

- **CK-MCP-Abhängigkeit:** `ck-mcp` ist einziger `web_search`-Provider; bei
  Ausfall klare Fehler statt stillem Fallback.
- **Token im Workspace:** `0644` im `0700`-Workspace; Rotations- und
  Docker-Secret-Migrationspfad vorbereitet. `0600` ist ohne Ownership-/ACL-/
  Secret-Änderung nicht funktionsfähig.
- **LAN-Grenze:** `/mcp` bleibt offen; Session-Replay auf `/mcp` möglich; der
  Token schützt den dedizierten Pfad und die Tool-Allowlist, nicht das LAN.
- **Filter:** Direct-only; bei Direct-Ausfall oder fehlendem Echo klare
  Fehler; `domain_filter` include-only, keine Denylist; Ergebnis kann
  `filters_not_applied`/`filters_require_direct` erfordern und einen Retry.
- **Preset-Backend/Kosten:** `openrouter/@preset/openclaw-cloud` und
  Modellkosten/Quota sind über die read-only-Verbindung nicht verifizierbar.
- **Beobachtungen:** MCP-SDK-Session-IDs in INFO-Logs (Produktion nicht
  geprüft); on-disk `file:`-Form des `apiKey` ist über `config.get` redigiert
  und nicht unabhängig lesbar; Worker-MCP-Review und lokales LLM waren nicht
  verfügbar.

## 10. Rollback

1. **Filter-/Plugin-Rollback:** CK MCP und Plugin als Paar zurückrollen
   (zuerst Plugin/Provider deaktivieren bzw. Plugin auf 0.1.0 zurück, dann
   CK MCP). CK-MCP-Only-Rollback mit neuem Plugin lässt Filter fail-closed
   scheitern; kein stiller Verlust.
2. **CK MCP:** erhaltenes Vorgängerimage über den dokumentierten NAS-Admin-
   Rollback wiederherstellen (neue Freigabe erforderlich); OAuth-Volume nicht
   löschen.
3. **Modelle:** Für Stock/Energie liegen Backups der DeepSeek-/Preset-
   Konfiguration vor; Rückstellung per revisionsgeprüftem `cron.update`.
   Aktuelle Original-Konfiguration ist durch `configRevision`-Abgleich
   bestätigt.
4. **Token:** Datei über freigegebenen Host-Zugriff rotieren/entfernen; bei
   CK-MCP-Rollback entfällt der Endpoint. Bei Verdacht auf Kompromittierung
   Token rotieren und OpenClaw-Provider deaktivieren.

## 11. Private Evidenz

- `.venv/deployment/openclaw-websearch/review-hardening/` (Review,
  Security-Proben, Produktions-Read-only-Snapshots)
- `.venv/deployment/openclaw-websearch/backup/` (Job-Backups, Session-
  Historien der Qualifikationsläufe)
- `.venv/deployment/openclaw-websearch/release-scan/` (Gitleaks,
  Clean-Source-Export, Security-Probe)
- `.venv/deployment/openclaw-websearch/reports/` (detaillierte
  Betriebsfassung mit Plan-/Image-/Config-Hashes)
