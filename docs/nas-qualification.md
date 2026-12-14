# NAS-Abnahme und Projektintegration

Stand 14. Dezember 2026. **Die Synology hat die Abnahme für den passwortlosen Verwaltungszugang bestanden.** Der [Betriebsablauf](nas-deployment-management.md) beschreibt die zentralen Kommandos. Vergleichsgrundlage waren die Freigabeberichte, Launcher und Pakete von Worker MCP v0.0.4 und v0.0.5, die CK-Gateway-Abnahme sowie die lokalen OpenClaw- und OpenPortfolio-Unterlagen.

## Geräteprotokoll

Das installierte Bündel hatte den SHA-256-Wert `492195ea2ae1c0db42aaa48e65d6fac3143969d56833707952904b5a11afb833`. Die ersten beiden Aufrufe scheiterten vor der dauerhaften Einrichtung. Der erste lieferte keinen verwertbaren Fehler. Beim zweiten wies die gemeinsame Isolationsprüfung den Docker-Zustand zurück. Nach beiden Versuchen waren die Programm- und Datenverzeichnisse wieder frei. Der korrigierte Installer ordnet Netzwerk-IDs zu und weist Einschränkungen je Dienst aus. Alle drei laufenden Dienste meldeten private IPC-Namensräume, `no-new-privileges`, passende Mounts, Health `healthy`, null Neustarts und keine Einschränkung.

| Prüfung auf dem Gerät | Ergebnis |
| --- | --- |
| Passwortloses Schreiben | Ein inaktives CK-Profil mit den drei bestehenden Worker-Grenzwerten gespeichert und per Digest zurückgelesen. Im Worker-Profilbereich blieb es unsichtbar. Generation 1, keine offene Operation. |
| Rechte und negative Fälle | 17 von 17 Einzelprüfungen einschließlich der Schreibprobe und der Statuskontrolle bestanden. Beide Einstiegspunkte mit Zusatzargumenten, direkter Docker-, Python- und Shell-Aufruf, falsche Rollen, unbekannte Aktion, verbrauchter Plan, Zusatzfeld, fremder Dienst und unzulässiges Volume-Feld wurden abgewiesen. Programm- und Richtlinienpfad, private Ablage und Docker-Socket bestanden den Zugriffstest. |
| Erreichbarkeit | Die Prüfsummen von SSH-Konfiguration und autorisierten Schlüsseln sowie der sortierten lokalen TCP-Listener in IPv4 und IPv6 stimmten vor und nach Einrichtung überein. Kein neuer Verwaltungsendpunkt. |
| CK MCP | OAuth-Prüfungen lieferten 401, 200 und 200. Skripte und Registry waren schreibgeschützt, der freigegebene Job-Konfigurationsbereich beschreibbar. |
| Worker MCP | Die Limits entsprachen dem dokumentierten v0.0.5-Stand. Der Katalog meldete das konfigurierte Modell als fehlend. Bei diesem Befund blockiert die Vorprüfung den Worker-Wechsel. Keine Inferenz oder Modelländerung. |
| OpenClaw | Gateway erreichbar und gesund. Drei Datenmounts erfasst. Die Logauswertung ergab zwei Treffer für „failed“. Aus den anonymisierten Mustern lässt sich keine Ursache ableiten. |
| Projektintegration | Status aus allen vier Projektverzeichnissen erfolgreich. Für die drei laufenden Dienste je ein Build-, Deployment- und Backup-Plan erfolgreich. Alle drei Rollback-Pläne wurden mangels verwaltetem Vorgänger korrekt abgewiesen. |
| OpenPortfolio | Die CLI und Projektanweisungen sind eingebunden. Die Erkennung fand keinen aufnahmefähigen Container. Ein Plan für den unregistrierten Dienst wurde abgewiesen. Nach separater Erstbereitstellung ist die Aufnahme über die vollständige Container-ID vorgesehen. |

Die produktiven Container- und Image-IDs blieben während der Schreibprobe gleich. Der Auftrag umfasste weder eine Produktionsumschaltung noch eine Wiederherstellung. Es wurden auch keine Dienste für ein Kaltbackup angehalten.

## Nachweise

- DSM 7.4.1-90080 Update 2, Python 3.8.15, sudo 1.9.5p2, OpenSSH 8.2p1, Docker Client und Engine 24.0.2 sowie Compose 2.20.1. Der Installer bestätigte die aktive Include-Regel und prüfte die effektiven Rechte mit abgesenkten Privilegien.
- Der lokale Befehl `qualify` vergleicht die beiden Git-Stände mit den inneren Archiven aus der privaten Release-Ablage. Alle 15 CK- und 60 Worker-Builddateien stimmen mit `launchers/canonical-release` überein. Unter `packages/abschluss-c1` weichen alle 75 Dateien ausschließlich durch CRLF ab. Diese Zuordnung widerspricht der dortigen Kurzbeschreibung. Die abweichenden Archive dürfen keine Buildquelle sein.
- Unter Windows bestand die frühere Offline-Suite mit 596 erfolgreichen und drei plattformbedingt übersprungenen Tests. Nach der Korrektur der Isolation bestanden alle 67 gezielten [NAS-Tests](../tests/test_nas_deployment.py). Der lokale Docker-Desktop-Test verwendete Alpine, zwei temporäre Netze und API v1.43 über die Windows-Pipe. Er bestätigte den Wechsel und die Rückkehr zur ursprünglichen Container-ID. Ein isolierter Python-Linux-Container prüfte den korrigierten Bootstrap mit simulierten DSM-Daten.
- Der lokale Worker lehnte einen synthetischen Testentwurf mit `PROVIDER_MODEL_MISMATCH` vor dem Modellaufruf ab. Keine Wiederholung. Tokenverbrauch, Kosten, Modelllaufzeit und Ergebnisqualität sind nicht verfügbar.

## Rückblick auf reale Betriebsprobleme

| Vorfall oder Aufgabe | Umgesetzte Kontrolle | Grenze der Prüfung |
| --- | --- | --- |
| Windows-Checkout mit CRLF, Go-Formatprüfung in der Teststufe des Legacy-Builders | Git-Objekte, vollständige Go-Testquellen, LF-Prüfung, Archivvergleich | Der reale Neuaufbau auf DSM steht aus. |
| Fehlgeschlagenes PowerShell-5.1-Quoting und falscher SSH-Exitcode | Python-Argumentlisten und JSON über stdin, fester Remote-Befehl, Exitcode und Planabgleich | SSH-Versionstest und Offline-Transporttests bestanden. |
| Vererbte Schreibrechte im Freigabeordner | Eigene root-private Ablage, Rechte- und DSM-ACL-Prüfung, Zugriffstest mit abgesenkten Rechten | Effektive Rechte beim Bootstrap und in separater SSH-Sitzung bestätigt. |
| Inkompatible Compose-Abhängigkeiten und fehlende Kernel-Controller | Laufender Core als Ausgangspunkt, begrenzte Compose-Projektion, CPU-Gewicht statt CPU-Quota | Ein neues Mehrcontainerprojekt oder ein Adapter braucht eine eigene Qualifikation. |
| Unpassendes lokales Provider-Modell | Katalogvergleich vor Worker-Wechsel, eigener Modellwechsel über das Profil | Der Katalogtest ersetzt keine fachliche Inferenzabnahme. |
| Timeout- und Token-Grenzen zu klein | Beide Dienstprofile decken die Parameter der archivierten neuen Overlays ab | Die Grenzen verwalteter Clients bleiben separat. |
| Zusätzliche Overrides nach einem Rückbau | Container-ID, Laufzeitbindungen und Mount-Identität prüfen | Persistente ursprüngliche Compose-Dateien werden nicht umgeschrieben. |
| Fehlerhafte Zuordnung des alten CK-Gateway-Rollbacks zum Worker | Getrennter Vorgänger je Dienst, erneute Freigabe, Laufzeitprüfung | Ein Altstand vor Erstinstallation gehört zum Notfallpfad. |
| Defekte oder unvollständige SQLite-Sicherung | Die qualifizierte Kaltbackup-Routine prüft die Kopie und die Datenbank | Wiedereinspielung in die Produktion braucht einen getrennten Datenabgleich. |
| Unklarer Ausgang nach Abbruch, Doppelklick oder altem Bericht | Persistente Generation, offene Operation, Sperre und separater Wiederanlauf | Reale Netzunterbrechung und Prozessabbruch auf DSM ausstehend. |
| Fehlender Zugang zum gemeinsamen Netz | Rückverbindung nur zur ursprünglichen Netzwerk-ID | Neuerstellung oder Wechsel des Netzes braucht eine administrative Entscheidung. |
| Unbekannte Fehler in Logs | Begrenzte Fehlerklassen, Muster-Hashes, Health-Exitcodes, Speicher und Rechte | Vollständige unbekannte Meldungen und Stacktraces erfordern kontrollierte Einzelfalldiagnose. |

**95-%-Ziel.** Die archivierten Releases liefern konkrete Fehlerbilder, aber keine vollständige, nach Häufigkeit gewichtete Auftragsliste. Für die Abnahme alle regulären Wartungsaufträge eines repräsentativen Zeitraums erfassen, auch fehlgeschlagene, manuell übernommene und bisher unbekannte Fälle. Ein Auftrag zählt einmal. Der Zähler umfasst nur vollständig ohne weiteren sudo-Dialog erledigte Aufträge. Der Nenner umfasst alle regulären Aufträge einschließlich nötiger Ausweichverfahren. Die einmalige Einrichtung fällt außerhalb dieses Betriebszeitraums. Mindestens 95 Prozent sind erst bei gemessener Zielerreichung belegbar. Die Zahl der Tests und Teilkommandos ist dafür ungeeignet.

## Wiederholbare Abnahme und offene Belastungstests

1. Installer-Hash freigeben, bestehende Admin-Rettungssitzung offen halten, Installer einmal ausführen. In einer zweiten Sitzung Status und die drei Diagnosen prüfen. Beide Einstiegspunkte mit Zusatzargumenten abweisen. Leere Schreibanfrage, falsche Rolle, direktes Docker, Interpreter und Shell mit kaltem sudo-Cache müssen ohne Rechtegewinn scheitern.
2. Auf einem ausdrücklich freigegebenen isolierten Ziel Build, Konfigurationsprofil, Backup, isolierten Restore, Promote, Health und Rollback prüfen. Bytevergleich, UID/GID, Portbindung, Mounts, gemeinsame Netzwerk-ID, OAuth und Worker-Scope dokumentieren. Kostenpflichtige Inferenz benötigt eine eigene Freigabe.
3. In der Testumgebung SSH in Build und Umschaltung unterbrechen. Status muss den Vorgang identifizieren. Zweiter Schreiber und erneute Ausführung des alten Plans müssen scheitern. Bei einem Fehler vor dem Wechsel Wiederanlauf prüfen, nach dem Wechsel den ausdrücklich freigegebenen Rückbau. Keine Nutzdaten in den Audit-Ausgaben.
4. DSM- und Paketänderungen in einer Testumgebung simulieren. Veränderungen des Plattformstands müssen reguläre Schreibzugriffe sperren. Nur unterstützte Patch-Stände nach erneuter Rechte-, Dienst- und Diagnoseprüfung freigeben.
5. Die projektspezifischen Hinweise sind in den Agenten- und Betriebsdokumenten sowie in den globalen Codex-Regeln hinterlegt. Bei Änderungen des CLI-Vertrags diese Hinweise erneut prüfen. Historische Belege mit Prüfsummen bleiben archiviert.

## Zuordnung der Projektablagen

| Projekt | Standard nach Abnahme | Besonderheiten |
| --- | --- | --- |
| CK MCP | `ck-mcp`, AGENTS.md, README und dieses Runbook | OAuth-Daten, zwei Listener und externe OpenClaw-Konfigurationen erhalten. |
| Worker MCP | `worker-mcp`, AGENTS.md und DEPLOYMENT.md | Gemeinsames Netz, nur lokaler Provider, Ledger und Budgetgrenzen. |
| OpenClaw | `openclaw`, AGENTS.md und DEPLOYMENT.md im Verwaltungsprojekt | Gateway per Digest, Scheduler und weitere Schreiber prüfen. Alte Upgrade-Skripte für Sondermigrationen separat beurteilen. |
| OpenPortfolio | `openportfolio`, AGENTS.md und DEPLOYMENT.md | Bestehendes Projekt ausdrücklich aufnehmen. Produktionsdaten, Belege und Finanzinhalte verbleiben auf der NAS. Die lokalen Docker-Verifikationsskripte sind Entwicklungstests. |
| Globale Codex-Regeln | Zentrale CLI über ihren maschinenlokalen Pfad | Die Projektregeln gelten für jeden Harness. Kein Modell und kein MCP-Client ist für den Transport erforderlich. |

Neue Projekte dokumentieren denselben CLI-Pfad, die Dienst-ID, zulässige Ressourcen, Abnahmeproben und die Rückkehrstrategie. Sie führen keine zweite Kopie des NAS-Codes, der SSH-Konfiguration oder der sudo-Regeln mit. Die vorhandenen Spezial-Launcher für den historischen Erstaufbau bleiben als genehmigungspflichtige Notfallunterlagen erhalten.
