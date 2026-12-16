# Gemeinsame NAS-Verwaltung

Stand 16. Dezember 2026. Dieses Runbook beschreibt die optionale gemeinsame NAS-Verwaltung für Synology-NAS mit LAN-SSH-Zugang. Lesen und Schreiben erfolgen über diesen SSH-Zugang ohne weitere Passwortabfrage. Die [Abnahmekriterien](nas-qualification.md) nennen die Prüfungen, mit denen der Betreiber diese Verwaltung für seine Umgebung freigibt.

## Betriebsmodell

MCP-fähige Agenten und lokale Automatisierung nutzen dieselbe Python-CLI aus dem CK-MCP-Checkout. Sie gibt JSON auf stdout aus und meldet Fehler über einen Exitcode ungleich null. Ein Agent führt die Aufrufe aus. Der Betreiber bestätigt den konkreten Eingriff im Gespräch. Bei der Ersteinrichtung gibt er einmal das DSM-Passwort in das von OpenSSH geöffnete Terminal ein. Der Agent liest, speichert und überträgt das Passwort nie selbst.

Die Verbindung läuft über den LAN-SSH-Zugang mit einem vorhandenen Schlüssel und fest hinterlegtem Hostschlüssel. Der Installer erzeugt weder neue Benutzer noch weitere SSH-Schlüssel, Listener oder Proxy-Routen. Die Anwendungscontainer erhalten keinen Docker-Zugang. Die Berechtigung des DSM-Administrators bleibt ein eigener Vertrauensbereich. Das Betriebsmodell setzt einen vertrauenswürdigen Agentenrechner voraus.

**Freigabegrenze.** Der Agent zeigt Aktion, Ziel, konkrete Revision oder Image-ID, Auswirkungen auf Nachbardienste, Ausfallzeit, Backup und Rückweg. Erst auf eine ausdrückliche Zustimmung zu diesem Plan folgt genau ein Schreibaufruf. Der SHA-256-Wert bindet Installation, Plattform, Generation, beobachteten Zustand, Ziel und Nutzdaten. Jeder akzeptierte Auftrag erhöht die Generation. Der Hash schützt vor Verwechslung und erneuter Ausführung. Ein Inhaber des SSH-Zugangs kann ihn selbst berechnen. Die NAS kann die Zustimmung im Chat nicht unabhängig nachweisen. Auch beliebiger Anwendungscode innerhalb der freigegebenen Builds kann auf die jeweiligen Anwendungsdaten zugreifen. Deshalb gehört der Review des Ziel-Commits zur Freigabe.

## Einheitlicher Agentenaufruf

In der Tabelle bezeichnet `nas` den Aufruf `python <CK-Checkout>/nas-admin/local_cli.py`. Es ist kein zusätzlich zu installierender Shell-Alias. Der Aufrufer kann in jedem Projektverzeichnis stehen. Unter Windows startet der Agent den Installer mit einer eigenen Konsole. Lokale Pfade werden aus dem ignorierten `nas-admin/local/local.env` gelesen. Erweiterbare Pfade zeigt [config.env.example](../nas-admin/config.env.example). Nach einer Verschiebung des Checkouts sind die Pfade zu Schlüsseln, Quell-Checkouts und optionalen Launcher-Verzeichnissen zu prüfen.

| Aufruf | Wirkung |
| --- | --- |
| `nas check` | Prüft lokale Dateien und qualifizierte Hashes und erstellt den Installer im Speicher. Liefert den exakten Paket-Hash. |
| `nas update --check` | Prüft lokale Dateien, die Rezepte und den bekannten Ausgangsstand und liefert Update-Hash, Alt-/Neu-Hashes sowie eine Statusaufnahme. Führt keine Änderung aus. |
| `nas update --approved <Update-Hash>` | Einmaliger, freigegebener Austausch der Verwaltungsdateien und gepinnten Rezepte auf einer bestehenden Installation. Erstellt vorher eine root-private Sicherung und stellt sie bei Fehlern wieder her. |
| `nas qualify` | Vergleicht die Git-Blobs von CK und Worker mit den archivierten Referenz-Paketsätzen. |
| `nas install --approved <Paket-Hash>` | Einmaliger privilegierter Bootstrap. Erfordert eigene ausdrückliche Freigabe. |
| `nas status` | Dienst- und Image-IDs, Health, letzte Probe-Exitcodes, Restarts, OOM, Vorgänger, offene Operation, vorbereitete Images, letzte erfolgreiche Aktion und Plattformprüfung. |
| `nas diagnose <Dienst>` | Rechte und Mount-Ziele, Netzwerke, Portexposition, Ressourcen, Compose-Version, Logmuster, CK-OAuth- oder Worker-Modellprüfung. |
| `nas export-image <Dienst> --target <Pfad>` | Exportiert das vorbereitete (sonst das laufende) Image eines verwalteten Dienstes als Docker-Archiv auf den lokalen Aufruferpfad; liefert Image-ID, OCI-/Downgrade-Labels und SHA-256. Für ungefilterten Scan/SBOM und Label-Nachweis; keine Änderung am NAS-Zustand. |
| `nas backups <Dienst>`, `nas profiles <Dienst>`, `nas discover` | Verifizierte Sicherungen, versionierte Verwaltungskonfigurationen oder aufnahmefähige Container. |
| `nas plan <Aktion> <Dienst> [--target <Ziel>]` | Erzeugt den Vorschlag aus dem aktuellen Zustand. Der Plan kann fachlich noch an späteren Vorbedingungen scheitern. |
| `nas apply <Aktion> <Dienst> [--target <Ziel>] --approved <Plan-Hash>` | Wiederholt die lesende Prüfung und sendet den ausdrücklich genehmigten Auftrag einmal. |

Zulässige Standarddienste sind die verwalteten Compose-Dienste (`ck-mcp`, `worker-mcp`, `openclaw`); weitere Dienste werden über `enroll` aufgenommen, sofern sie die Voraussetzungen erfüllen. Die folgende Tabelle gilt für `plan` und `apply`.

| Aktion | Ziel und Grenzen |
| --- | --- |
| `build` | Vollständige Git-Commit-ID, andernfalls HEAD. Bei OpenClaw SHA-256-Digest aus dem offiziellen GHCR-Repository. Stellt ein Image bereit und vermerkt dessen ID. |
| `promote` | Letztes vorbereitetes Image dieses Dienstes. Alte Image-ID und neue ID vor der Freigabe vergleichen. |
| `deploy` | Gleiche Zielangabe wie bei Build. Umfasst Image-Bereitstellung, Kaltbackup und Umschaltung. |
| `start`, `stop`, `restart` | Nur die registrierte Container-ID. Start und Neustart warten auf Health. |
| `save-profile`, `configure` | Lokale JSON-Datei mit begrenzten Compose-Servicefeldern oder SHA-256 eines gespeicherten Profils. Speichern allein verändert keine Container. Anwenden erzeugt nach dem Backup einen Ersatzcontainer mit denselben Mounts und Netzwerkbindungen. |
| `reconnect` | Verbindet CK bzw. Worker erneut mit dem bei Einrichtung erfassten gemeinsamen Netz, sofern Name und ID stimmen. |
| `backup` | Neue Sicherung unter der Vorgangs-ID mit Prüfung und Prüfsummen. |
| `restore` | Sicherungs-ID aus `backups`. Rekonstruiert Daten isoliert in einem neuen privaten Verzeichnis und schreibt Besitz- und Modusinformationen separat. Die Umschaltung produktiver Daten ist eine eigenständige administrative Entscheidung. |
| `rollback` | Vorherigen Container dieses Dienstes wieder starten. Erfordert einen von der Verwaltung selbst zurückbehaltenen Vorgänger. Zwischenzeitliche Daten und Widerrufe bleiben wirksam. |
| `recover` | Nach einer unterbrochenen Aktion noch registrierte Container der betroffenen Gruppe starten und prüfen. Bei einem bereits eingesetzten Ersatz ist der freizugebende Rückweg `rollback`. |
| `repair-permissions` | Private Profil- und verifizierte Archivverzeichnisse auf 0700 und darin enthaltene root-eigene reguläre Dateien auf 0600 setzen. |
| `enroll` | Vollständige Container-ID aus `discover`. Die Aufnahme prüft Dienstidentität, Isolation und Umfang. |
| `requalify` | Nach separater Prüfung eines Patch-Updates die Plattformkennung für die gesamte Installation neu erfassen. Der benannte Standarddienst dient als Bezugspunkt. |

`nas check`/`nas install` sind der Neuanlage-Installer und verweigern eine bestehende Installation. Für einen Rezept- oder Verwaltungswechsel wird `nas update` verwendet. Es prüft vor jeder Änderung die bekannten Hashes der installierten Verwaltungsdateien, Rezepte und Launcher, den Zustand der drei Dienste und eine leere Vorgangsliste. Die neue Paketdatei wird wie beim Installer zunächst unprivilegiert nach `/tmp` übertragen, unter einem einmaligen interaktiven `sudo` gegen ihren Hash geprüft und ausgeführt. Neue Dateien werden atomar ersetzt, die Integritätsliste der Installation wird aktualisiert und der Lese-/Schreib-Selbsttest wiederholt. Es entstehen keine neuen SSH-Benutzer, Schlüssel, Listener, Proxy-Regeln oder dauerhaften sudo-Regeln. Die vorherige Verwaltung liegt unter dem privaten Zustandsverzeichnis in `admin-update-*`; bei einem Fehler stellt das Update sie automatisch wieder her. Nach einem harten Abbruch ist der tatsächliche Zustand mit dem Rettungszugang zu prüfen und die Sicherung von Hand zurückzuspielen; es gibt keinen automatischen Wiederanlauf.

Die installierten Verwaltungsdateien und Rezepte werden in `nas status` unter `artifacts` als SHA-256-Werte ausgewiesen; die Integritätsprüfung bindet sie an den Abnahmestand. `nas plan` warnt, wenn diese Werte fehlen oder von den lokalen Dateien und Rezepten abweichen. `nas apply build`, `deploy`, `promote` und `rollback` verweigern vorher jede Änderung. Nach einem Update müssen alle Pläne neu erzeugt werden, weil sich der Status geändert hat. Die Rezeptbindung trennt die aktuellen Build-Rezepte von den archivierten v0.0.5-Rezepten, die ausschließlich `nas qualify` verwendet.

Beispiel für ein CK-Profil:

```json
{
  "environment": {
    "WORKER_MCP_MAX_OUTPUT_TOKENS": 16384,
    "WORKER_MCP_MAX_TIMEOUT_MS": 210000,
    "WORKER_MCP_DEADLINE_SECONDS": 240
  }
}
```

Der Dienstbereich umfasst die im [Ressourcenmodul](../nas-admin/nas_side/resources.py) definierten Werte, CPU-Gewicht und RAM-Limit in Bytes. Für Worker ist zusätzlich die lokale Modell-ID und die Route-Konfiguration des MVP zulässig: `WORKER_ROUTES` (nur `qwen`, `glm`, `openrouter`), die zugehörigen `WORKER_ROUTE_<NAME>_*`-Werte, `WORKER_REQUEST_LIMIT_USD`, `WORKER_MONTH_LIMIT_USD`, `WORKER_CONFIG_FILE` und das Leeren von `WORKER_PROFILE_QUALITY` für den Routenmodus. `WORKER_ROUTE_*_OR_API_KEY_FILE` akzeptiert nur Pfade unter `/run/secrets` oder `/run/secrets.shared`; Secret-Inhalte werden nie als Umgebungsvariable angenommen. Vor dem Wechsel gleicht der Agent die enabled lokalen Routen mit dem konfigurierten LAN-Katalog ab. Die Prüfung löst keine Inferenz aus. Freie Shell-Kommandos, Interpreter, Docker-Argumente, vollständige Compose-Dateien, zusätzliche Ports, Host-Mounts, Secret-Inhalte, fremde Pfade und Rechteänderungen an Anwendungsdateien sind ausgeschlossen. Profilversionen liegen root-privat. Eine spätere Neuerstellung über die DSM-Oberfläche oder die alten Compose-Dateien kann die Änderungen verlieren und erfordert einen erneuten Abgleich.

`nas diagnose worker-mcp` meldet im Routenmodus die nicht-geheime Routenzusammenfassung (`configuration`), den Metadatenstatus der OpenRouter-Key-Datei (`openrouter_key`, ohne Inhalt) und die aggregierten Ledger-Zustände (`ledger`: Schema, Requests/Attempts/Reservierungen nach Status, aktive Route-Blocks und Event-Zähler). Damit lassen sich offene `held`/`unresolved`-Zustände vor und nach einem Wechsel prüfen, ohne die SQLite-Datei zu verändern.

`nas export-image` ist auf `worker-mcp` und `ck-mcp` begrenzt, bevorzugt das in `status.builds` vorbereitete Image und prüft die Archivintegrität lokal. Das Archiv wird nur temporär für den Scan/SBOM benötigt und danach gelöscht; es enthält keine Secrets, aber den vollständigen Anwendungs-Image-Inhalt.

## Einmalige Installation und Abnahme

1. Der Agent prüft `check`, `qualify`, den Hostschlüssel, die aktuelle DSM-/Container-Manager-Version und die lokalen Prüfergebnisse. Einen unabhängigen administrativen Rettungszugang bereithalten. Vor der Bestätigung Installationsumfang und Hash vorlegen.
2. Nach Freigabe startet der Agent `install`. Er überträgt die Paketbytes zunächst ohne Privilegien in eine temporäre Datei. Ein einziger interaktiver sudo-Aufruf prüft die gleichen in den Speicher gelesenen Bytes gegen den lokalen Hash und führt sie aus. Bei Erfolg entfernt der Client die temporäre Datei und prüft den Zugang erneut in einer frischen SSH-Verbindung.
3. Der [Bootstrap](../nas-admin/install/bootstrap.py) prüft DSM, Engine, aktive Include-Direktive, Elternverzeichnisse, ACLs und vorhandene Container. Er verweigert das Überschreiben einer bestehenden Installation. Die Werkzeuge liegen in einem root-eigenen Installationsverzeichnis, der private Zustand in einem root-privaten Zustandsverzeichnis. Das sudo-Drop-in erlaubt dem vorgesehenen Konto ausschließlich die argumentlosen Einstiegspunkte `read` und `write` mit `NOPASSWD: NOSETENV`. Beide laufen mit isoliertem System-Python und festem Pfad. Die Rollen trennen Operationsarten. Der Betreiber kann beide Rechte erhalten. [sudoers-Argumentregeln](https://man7.org/linux/man-pages/man5/sudoers.5.html)
4. Der Installer prüft, soweit vorhanden, mit visudo. Ein separater Wächter zieht bei fehlendem Abschlussmarker nach 150 Sekunden das eigene Drop-in zurück. Der Installer prüft selbst mit abgesenkten Rechten, leerem sudo-Cache, echtem Status und einem absichtlich ungültigen Schreibaufruf. Bei erkanntem Fehler nimmt er die gerade angelegten Dateien zurück. Ein harter Abbruch kann Verzeichnisse hinterlassen. In diesem Fall den tatsächlichen Zustand prüfen.
5. Der Agent verifiziert nach der Einrichtung Status, Diagnosen, Ablehnung von Zusatzargumenten, unzulässigen Rollen und veralteten Plänen. Im Status bezeichnet `qualified` die geprüfte Plattform und die Integrität der Verwaltung. Pro Dienst zusätzlich `managed`, `mounts_match` und `restriction` auswerten. Docker kann das primäre Netzwerk mit seiner ID angeben. Die Verwaltung ordnet diese dem bereits verbundenen Netz zu. Die Einstellung `shareable` bezeichnet einen eigenen IPC-Namensraum. Host-IPC und der Beitritt zu einem fremden Container bleiben gesperrt. [Docker zu IPC-Modi](https://docs.docker.com/reference/cli/docker/container/run/#ipc-settings---ipc)

## Ablauf bei Änderungen und Störungen

Die Verwaltungsprogramme lesen die wirksame Konfiguration der registrierten Container. Sie starten keine im beschreibbaren Projektverzeichnis hinterlegten Skripte. Die qualifizierten Laufzeit-, Health-, Image- und SQLite-Sicherungsfunktionen werden bei der Paketierung per Hash geprüft. Der historische Gesamtablauf enthält interaktive Zwischenstopps und einen automatischen Rückbau. Der Agentenablauf ersetzt diese Steuerung. Mitgelieferte Produktionsdetails der privaten Launcher bleiben außerhalb von Git.

CK und Worker bilden eine Sicherungsgruppe. Für beide pausiert der Agent zuerst CK, dann Worker. Der bestehende Backup-Launcher prüft die Datenvolumes, SQLite-Integrität, OAuth-Signaturschlüssel und offene Worker-Aufträge. Anschließend startet Worker vor CK. Bei Deployments folgt der Wechsel des Zieldienstes mit eigener kurzer Unterbrechung. Zwischen Backup und Wechsel können neue Anwendungsdaten entstehen. Für einen koordinierten Release erst Worker, dann CK separat freigeben. Beim Rückbau CK vor Worker. Die fachliche Abnahme umfasst OAuth, Tool Discovery, die LAN-Sperre und den separat genehmigten Client-Test.

OpenClaw sichert die gemounteten Konfigurations-, Workspace- und Authentifizierungsbereiche des Gateways. Weitere verwaltete Dienste sichern ihre jeweiligen Datenvolumes. Weitere Schreiber vor der Wartung ausschließen. Private Archive sind auf der NAS im Klartext und enthalten sensible Daten. Andere Host-Konfigurationen, zusätzliche Secret-Dateien und Offsite-Sicherung erfordern die bestehende separate Sicherungsstrategie. Bei Restore werden nur reguläre Dateien und Verzeichnisse rekonstruiert. Archive mit Links oder Spezialdateien benötigen eine manuelle Prüfung.

Docker Compose validiert die begrenzten Konfigurationsänderungen. Die eigentliche Umschaltung nutzt die Engine-API v1.43 über den lokalen Unix-Socket, die bisherige Containerkonfiguration und die feste Image-ID. Das vermeidet die Auswertung fremder Compose-Eingaben mit Root-Rechten. Der vorherige Container bleibt gestoppt erhalten. Ein erster Rückbau auf einen Stand vor Installation setzt die früheren qualifizierten Rettungsunterlagen voraus. Ältere Vorgänger und Sicherungen beanspruchen Platz und werden bewusst nicht automatisch gelöscht. [Compose-Vertrauensmodell](https://docs.docker.com/compose/trust-model/), [Docker Engine API](https://docs.docker.com/reference/api/engine/version/v1.43/)

Nach SSH-Abbruch oder Timeout zuerst `status` abrufen und Vorgangs-ID mit `last` oder `pending` vergleichen. Eine globale Sperre und die bisherigen Launcher-Sperren verhindern parallele Schreiber. Ein unterbrochener Aufruf kann auf der NAS weiterlaufen. Bei belegter Sperre abwarten. Der Agent wiederholt einen Schreibaufruf niemals automatisch. Ein offener Vorgang sperrt weitere reguläre Änderungen. Bei unklarer Containeridentität, fehlendem Vorgänger oder inkompatiblen Daten den Rettungszugang verwenden. Das root-private `audit.jsonl` dokumentiert Beginn, Ergebnis und Ablehnungen. Die Generation und offene Vorgänge liegen in `state.json`. Lokale Root-Administratoren können diese Dateien verändern.

## Updates, Erweiterung und Rücknahme

Nach DSM- oder Container-Manager-Updates zuerst SSH, sudo-Drop-in, effektive Rechte, Mounts, Dienste und Diagnosen prüfen. Bei veränderter Plattformkennung sind reguläre Schreibzugriffe gesperrt. Innerhalb des geprüften DSM-/Container-Manager-/Python-Rahmens kommt nach Review `requalify` infrage. Fehlende Regeln, geänderte vertrauenswürdige Programme oder neue Versionsfamilien benötigen administrative Prüfung. Die Lösung repariert keine privilegierten Regeln beim Booten.

Neue zustandslose Dienste können bei der regulären Bereitstellung durch einen Docker-Administrator die Kennzeichnung `io.ck.nas-ops=managed` und einen Namen `nas-app-<name>` erhalten. Sie benötigen Healthcheck, nichtprivilegierten Benutzer, verworfene Capabilities, keine Datenmounts und die vorgesehenen Isolationseinstellungen. Nach `discover` und freigegebenem `enroll` stehen Diagnose und Lifecycle bereit. Für zustandsbehaftete Dienste zuerst Build-Kontext, Datengrenzen, Probe, Sicherungsgruppe und Rückweg im zentralen Code qualifizieren. Eine Änderung am privilegierten Programm oder an einem gepinnten Dockerfile erfordert einen kontrollierten administrativen Austausch; dafür ist ausschließlich das hashgebundene `nas update` mit vorheriger Freigabe vorgesehen. Es gibt keinen selbstbeschreibbaren Skript- oder Pluginpfad und keinen automatischen Bezug neuer Regeln oder Rezepte.

Zur Deaktivierung über den Rettungszugang laufende Aufträge prüfen, neue Zugriffe durch Entfernen ausschließlich des eigenen sudo-Drop-ins sperren, die effektive Richtlinie prüfen und anschließend das eindeutig identifizierte Programmverzeichnis aus dem Betrieb nehmen. Private Sicherungen, Journal und Audit für die Wiederherstellung erhalten. Vor einem Notfallwechsel zum vorherigen Launcher dessen alte Image-IDs und tatsächliche Mounts mit dem aktuellen Stand abgleichen. Interaktive sudo-Verfahren sind nach Abnahme auf solche ausdrücklich autorisierten Notfälle beschränkt.
