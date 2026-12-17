# OpenClaw Web-Suche: Wiederherstellung und CK-MCP-Provider

Öffentliche Zusammenfassung, Stand 2026-12-17. Die vollständigen
Betriebsunterlagen mit Plan-Digests, Image-IDs, Backup-Referenzen und
Container-Revisionen liegen in den privaten Operator-Unterlagen; sie sind
bewusst nicht Teil des öffentlichen Source-Trees.

## Ergebnis

| Gegenstand | Votum |
| --- | --- |
| Phase A – Evidenz und Job-Matrix | **GO** |
| Phase A – Wiederherstellung der betroffenen Recherche-Jobs | **GO** |
| Phase B – Implementierung des CK-MCP-Search-Providers | **GO** |
| Phase B – Kontrollierte Aktivierung | **GO** |
| Gesamtfreigabe | **GO mit Auflagen** (Restrisiken unten) |

## Root Cause

Die Stock Watchlist lief in einem isolierten Codex-Cron-Run. Ohne explizit
gewählten Suchprovider unterdrückte die Codex-Runtime das managed
`web_search`-Tool; das schmale `toolsAllow` deaktivierte zusätzlich die native
Codex-Suche. Der Preflight meldete „no web search provider is selected“, und
die Session fand nur `web_fetch`. Ein reiner Modellwechsel behob das Problem
nicht: Der erste Lauf mit dem OpenRouter-Preset war fehlerfrei, nutzte aber
weiterhin nur `web_fetch`.

Ein expliziter Provider (`tools.web.search.provider="ck-mcp"`) erzwingt den
managed Suchpfad auch unter Codex. Die CK-MCP-Modellvalidierung erzeugte
zusätzlich `MODEL_INVALID` für eine unqualifizierte Preset-Referenz und
`MODEL_FALLBACK`, wenn das Primary das geerbte Fallback selbst war;
`thinking="medium"` ist auf dem Preset nicht verfügbar.

## Umsetzung

- **CK MCP:** token-geschützter LAN-Pfad `/openclaw/mcp`, Tool-Allowlist
  `{web_search, web_fetch}`, optionales `structured=true`, dedizierter
  Suchclient-Token mit atomarer Provisionierung im bestehenden
  `job-configs`-Mount und Rotation per Datei/Neustart.
- **OpenClaw-Plugin `ck-mcp-search`:** nativer Provider `ck-mcp` mit
  MCP-Streamable-HTTP-Client, 60-s-Timeout ohne Timeout-Retry, begrenzten
  Retries nur bei transienten Fehlern, Token-Redaction und strengem
  Ergebnis-Mapping.
- **Filter:** `freshness`, `date_after`/`date_before` und `domain_filter` sind
  Direct-Exa-only implementiert; Remote Exa MCP unterstützt sie nicht und
  wird bei Filtern niemals stillschweigend verwendet. Nicht unterstützte
  Filter und leere Ergebnisse werden explizit als Fehler gemeldet.
- **Cron-Modellvalidierung:** Ein Job-Override auf das geerbte Fallback darf
  eine Single-Candidate-Kette haben; ohne Modell-Override bleibt eine
  nichtleere Fallback-Kette Pflicht.
- **Betrieb:** Stock Watchlist und Energie-Tarifmonitor wurden zunächst auf
  den OpenRouter-Preset umgestellt, mit `ck-mcp` qualifiziert und nach
  erfolgreicher Prüfung wieder auf ihr ursprüngliches Modell zurückgestellt.
  Wetter, Jobradar, Skript-Jobs, Memory und Heartbeat blieben unverändert.

## Verifikation

- **GPT-6 Luna, GPT-6.1 Sol (Codex) und OpenRouter-Preset:** reale
  `web_search`-Aufrufe mit `provider="ck-mcp"` und Quellen; keine
  Telegram-Zustellung aus den isolierten Qualifikationsläufen.
- **Stock Watchlist:** isolierte Qualifikation und reguläre Läufe mit
  tatsächlichen Suchaufrufen; keine ausgelöste Schwelle, `NO_REPLY`.
- **Energie-Tarifmonitor:** isolierter Lauf mit Such- und Fetch-Aufrufen, ohne
  Browser, Status ok; nächster regulärer Lauf 01.01.2027.
- **Tests:** vollständige Python-Suite und Plugin-Tests grün; Details im
  Hardening-Bericht vom 17.12.2026.
- **Unabhängiger Review:** keine kritischen Befunde; die verbleibenden
  Restrisiken sind dokumentiert.

## Sicherheit und Restrisiken

- Der Token schützt den OpenClaw-Pfad und die Tool-Allowlist, ist aber keine
  LAN-Netzsegmentierung: `/mcp` bleibt das bestehende offene LAN-Interface.
  Eine auf `/openclaw/mcp` erzeugte MCP-Session kann auf `/mcp` wiederverwendet
  werden, wenn der LAN-Host erreichbar ist.
- Der Token liegt als `0644`-Datei im `0700`-OpenClaw-Workspace, weil CK MCP
  als `10001:10001` und OpenClaw als `1000:1000` läuft; `0600` würde den
  Lesezugriff des Plugins entfernen. Die Docker-Secret-Migration ist
  vorbereitet, aber nicht aktiviert.
- `ck-mcp` ist der einzige `web_search`-Provider; bei CK-MCP-Ausfall gibt es
  klare Fehler statt eines stillen Fallbacks. `/healthz` prüft die
  Datenbankbereitschaft, nicht die Exa-Verfügbarkeit; Suchfehler werden auf
  Tool-Ebene erkannt.
- Preset-Backend, Preis und Quota von `openrouter/@preset/openclaw-cloud`
  sind über die vorhandene read-only-Verbindung nicht verifizierbar.
- Für zeitkritische Finanzdaten wurde kein Such-Cache eingeführt.

## Rollback

1. Provider per revisionsgeprüftem `config.patch` deaktivieren oder auf einen
   verifizierten Provider umstellen; optional Plugin deinstallieren.
2. Bei CK-MCP-Problemen das erhaltene Vorgängerimage über den dokumentierten
   NAS-Admin-Rollback wiederherstellen (neue Freigabe erforderlich).
3. Jobs über ihre gesicherten `configRevision`/Payloads zurückstellen; keine
   direkten Datenbankänderungen.
4. Die Token-Datei kann über den freigegebenen Host-Zugriff rotiert oder
   entfernt werden; bei einem CK-MCP-Rollback entfällt der Endpoint.
