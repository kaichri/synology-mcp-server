# Passwortlose NAS-Deployment-Verwaltung

Dieses Dokument enthält das Konzept und den Sicherheitsreview. Installation und Produktionsbetrieb erfordern eine gesonderte Freigabe. Modell, DSM-Build und Container-Manager-Version der NAS sind aus den Projektunterlagen nicht belegbar. Die Kompatibilität bleibt bis zur Prüfung auf dem Zielgerät offen.

## Zugang und Berechtigungen

Ein lokaler SSH-Client spricht per SSH einen zentralen Verwaltungseinstieg auf der NAS an. Er verwendet den vorhandenen SSH-Schlüssel, einen unabhängig verifizierten und fest hinterlegten NAS-Hostschlüssel, `BatchMode=yes`, `IdentitiesOnly=yes` und deaktiviertes Agent-Forwarding. Eine etwaige Passphrase des privaten Schlüssels bleibt erhalten und kann lokal über den SSH-Agent entsperrt werden. Ein sudo-Passwort wird weder gespeichert noch transportiert. Die einmalige Einrichtung und die manuelle Wiederherstellung nutzen den bestehenden administrativen Zugang.

Vorgesehen sind zwei SSH-Rollen mit getrennten lokalen Konten für Lesen und Anwenden. Der vorhandene öffentliche Schlüssel wird pro Konto mit einem festen, root-kontrollierten Einstiegspunkt hinterlegt. Effektive SSH-Regeln müssen öffentliche Schlüssel als einzige Anmeldung für diese Konten erzwingen, Shell, SFTP/SCP, PTY, Forwarding und Benutzer-Startskripte sperren und den Zugriff auf das Verwaltungsnetz begrenzen. Auch Schlüsseldateien, ihre Elternpfade und die für den Einstieg verwendete Login-Shell müssen vor Änderungen durch die Rollen geschützt sein. Wird derselbe private Schlüssel bereits für einen unbeschränkten Adminzugang verwendet, bleibt dessen Reichweite bei Schlüsselverlust bestehen. Die getrennten Rollen begrenzen dann den Verwaltungsweg. Eine Änderung des bestehenden Adminzugangs erfordert eine eigene Entscheidung. [OpenSSH-Handbuch zu erzwungenen Befehlen und Schlüsseloptionen](https://man.openbsd.org/sshd.8)

Synology dokumentiert für den regulären DSM-SSH-Administrationsweg Konten der Gruppe `administrators`. Ob der installierte Build einen ausreichend eingeschränkten separaten Rollenzugang zulässt, ist die erste Abnahmebedingung. Falls DSM Admin-Gruppenmitgliedschaft voraussetzt, kommt ein Konto nur infrage, wenn die breite DSM-/sudo-Berechtigung effektiv entzogen und die Beschränkung über SSH **und** DSM-Web/API nachgewiesen werden kann. Scheitert dieser Nachweis, bleibt der interaktive Verwaltungsweg bestehen und die NOPASSWD-Lösung wird auf diesem Build nicht aktiviert. [Synology zu SSH und Root-Zugang](https://kb.synology.com/en-eu/DSM/tutorial/How_to_login_to_DSM_with_root_permission_via_SSH_Telnet), [Synology zu Schlüsselanmeldung](https://kb.synology.com/en-us/DSM/tutorial/How_to_log_in_to_DSM_with_key_pairs_as_admin_or_root_permission_via_SSH_on_computers)

| Rolle | Zulässige Aktionen | Freigabe |
| --- | --- | --- |
| Lesen | Status, Health, Soll-/Ist-Release und Plan aus fest definierten Metadaten | SSH-Anmeldung genügt. Ausgabe enthält ausschließlich freigegebene Felder. |
| Anwenden | Deployment, Backup, Rollback; Restore als eigener Vorgang | Explizite, signierte Einzelfreigabe pro Vorgang. |
| Administration | Werkzeuge, Schlüssel, Vertrauensanker, Releases, Richtlinien und Wiederherstellung verwalten | Bestehender administrativer Zugang und gesonderte Freigabe. |

Die SSH-Einstiegspunkte ordnen ausschließlich festgelegte Aktionsnamen statisch einem root-eigenen Programm zu. SSH-Eingaben dienen niemals als Shellcode. `sudo -n` verhindert Passwortabfragen. Beispiel mit Platzhalterpfaden, vorbehaltlich der Prüfung mit dem installierten `visudo`:

```sudoers
nas_read  ALL=(root) NOPASSWD: NOSETENV: /VERIFIZIERTER/PFAD/nas-status ""
nas_apply ALL=(root) NOPASSWD: NOSETENV: /VERIFIZIERTER/PFAD/nas-apply "", /VERIFIZIERTER/PFAD/nas-backup "", /VERIFIZIERTER/PFAD/nas-rollback "", /VERIFIZIERTER/PFAD/nas-restore ""
```

`""` verlangt einen Aufruf ohne Kommandozeilenargumente. Jedes Werkzeug prüft dies zusätzlich selbst. sudo-Regeln erteilen weder direkten Docker-/Socket-Zugriff noch Rechte für Python, Shell, Editoren oder Dateikopierprogramme. `sudo -l` muss die gesamte effektive Berechtigung beider Konten bestätigen, einschließlich geerbter Regeln. [sudoers-Handbuch zur Argumentprüfung und zu `NOSETENV`](https://man7.org/linux/man-pages/man5/sudoers.5.html)

## Von der Freigabe zur Ausführung

1. **Plan lesen.** Der Plan zeigt Ziel-NAS, Dienst, Aktion, Ist- und Zielstand, erwartete Änderungen, Auswirkungen, Backup-Ziel und gegebenenfalls den konkreten Rückkehrstand. Er verwendet geprüfte Release-Metadaten. Nur root darf Releases registrieren. Anwendungskonten können keine Release-Dateien hochladen, austauschen oder registrieren.
2. **Plan ausdrücklich freigeben.** Eine menschliche Freigabe erzeugt mit einem getrennt verwahrten Freigabeschlüssel ein signiertes, kurzlebiges Einmalticket. Der vorhandene SSH-Schlüssel bleibt für den Transport zuständig. Das Ticket bindet Aktion, NAS, Dienst, erwarteten Ist-Zustand, Plan- und Release-Digests, Backup-/Restore-ID oder freigegebenes Backup-Ziel, Antragsteller, Freigebenden, Gültigkeit und eindeutige Vorgangs-ID. Ein Backup als Teil eines Deployments muss ausdrücklich im signierten Plan stehen. Ein fehlgeschlagener Healthcheck löst keine zusätzliche Aktion aus.
3. **Prüfen und ausführen.** Schreibwerkzeuge akzeptieren über stdin ausschließlich das begrenzte, strikt validierte Ticketformat. Sie verifizieren Signatur, Aktion, Rolle, Gültigkeit und Soll-/Ist-Übereinstimmung. Unter einer gemeinsamen Sperre prüfen sie den Zustand erneut und verbuchen die Einmal-ID dauerhaft vor der ersten Änderung. Konflikte, unbekannte Versionen oder fehlende Auditierbarkeit sperren die Ausführung. Ein Journal markiert Zwischenstände und unterbrochene Vorgänge. Nach einem Abbruch folgt eine lesende Zustandsprüfung. Jede weitere schreibende Aktion braucht eine neue Freigabe.

Die Einstiegsprogramme, ihre Abhängigkeiten, Registry, Freigabe-Vertrauensanker, Journale und alle übergeordneten Pfade liegen in geschützten Verzeichnissen mit überprüften Unix-Rechten **und DSM-ACLs**. Eingaben benennen ausschließlich bekannte Dienste und registrierte IDs. Root löst diese als feste, vertrauenswürdige Pfade auf und prüft die Integrität der tatsächlich verwendeten Dateien unter der Sperre. Nur vom Administrator kontrollierte Verzeichnisse dürfen die validierten Inhalte aufnehmen. Programme starten mit absolutem Pfad, fester Argumentliste, fester Arbeitsumgebung und expliziter Docker-/Compose-Konfiguration. Dateien aus Benutzerverzeichnissen, Symlink-Wechsel, geerbte Docker-Kontexte, Compose-Overrides, Plugins und Umgebungsvariablen dürfen keine privilegierte Ausführung beeinflussen.

Die Release-Prüfung umfasst den vollständigen Compose-Eingabesatz einschließlich referenzierter Dateien, Mounts, Ports, Netzwerke, Hooks und Image-Digests. Der Anwendungsweg verwendet geprüfte Images per Digest und keinen Build aus einem Arbeitscheckout. Optionale Docker-Features werden nur nach Versionsprüfung zugelassen. Mutable Anwendungsdaten bleiben in ihren definierten Volumes und dürfen später nicht als privilegierte Steuerdateien dienen. [Docker Compose Trust Model](https://docs.docker.com/compose/trust-model/)

SSH und sudo protokollieren Anmeldungen und Aufrufe. Die Werkzeuge erfassen zusätzlich UTC-Zeit, Rolle, Freigabe-ID, Dienst, Aktion, vorherigen und geplanten Stand, Ergebnis und Ablehnungsgrund in einem root-geschützten Audit-Log. Ticket, Secrets, Roh-`inspect`, aufgelöste Compose-Dateien und ungefilterte Containerlogs gehören weder in die Audit-Ausgabe noch in die Statusantwort. Ein persistenter lokaler Audit-Eintrag geht der ersten Änderung voraus. Nach Abschluss werden Ergebnis und tatsächlicher Stand erfasst. Für Nachweise auch bei kompromittierter NAS ist eine getrennte, geschützte Log-Senke erforderlich. Lokale Logs allein bleiben für root veränderbar.

## Sicherheitsreview und Freigabegrenzen

| Risiko | Bedingung für die Freigabe |
| --- | --- |
| Änderungen an der Compose-Eingabe können dem Docker-Daemon weitreichende Hostrechte erteilen. | Ein unabhängiger Review des kompletten Release-Satzes geht der Registrierung voraus. Ein Digest garantiert die Identität des geprüften Inhalts. [Docker Compose Trust Model](https://docs.docker.com/compose/trust-model/) |
| Ein kompromittierter SSH-Schlüssel kann beide Rollen erreichen. | Schreibvorgänge erfordern zusätzlich eine unabhängig verwahrte menschliche Signatur. Freigabeschlüssel und SSH-Schlüssel müssen unabhängig widerrufbar sein. Ein bestehender Adminzugang mit demselben SSH-Schlüssel bleibt ein eigenes Risiko. |
| Ein DSM-Update kann SSH- oder sudo-Regeln verändern, bevor ein Werkzeug seinen Versionscheck ausführt. | Kein Konto erhält sudo-Vollrechte oder Docker-Zugriff über Gruppen. SSH bleibt auf das Verwaltungsnetz begrenzt. Die Update-Abnahme prüft verschärfende **und** aufweichende Änderungen. Gibt der Build hierfür keine belastbare Grenze her, bleibt der Schreibweg gesperrt. |
| Ein Prozessabbruch kann ein Deployment teilweise anwenden. | Journal und gemeinsame Sperre sind verbindlich. Während ein Vorgang ungeklärt ist, werden neue Schreibvorgänge gesperrt. Die nächste Freigabe bindet den tatsächlich festgestellten Zustand. |

## Dienst- und Datengrenzen

- **CK MCP:** Bindings und OAuth-Grenzen aus dem bestehenden Deployment beibehalten. Das benannte `oauth-data`-Volume enthält SQLite und Signaturschlüssel. Backups verschlüsseln, Zugriff beschränken und SQLite mit der Backup-API oder nach sauberem Stop sichern. Ein Restore kann zwischenzeitliche Token-Widerrufe rückgängig machen und benötigt deshalb einen eigenen Freigabe- und Abnahmeplan. [CK-MCP-Betriebsdokumentation](../README.md#docker)
- **Worker MCP:** Eigenes Release mit eigenen freigegebenen Backup-Daten. CK erreicht Worker ausschließlich über `ck-worker-internal` mit dem dedizierten `worker:execute`-Token. Kein neuer öffentlicher Port oder Reverse-Proxy-Eintrag. Der gemeinsame Netzwerk-Lebenszyklus ist separat. Für Rollbacks zählt das konkret abgenommene Vorgänger-Manifest. Nach dem Umschaltlauf `v005-20261213-184006-c3` vom 13.12.2026 ist der verifizierte CK-Rückbau Stand `12543c426842` mit Worker-Netz und Token-Bild `sha256:e7c2b2f53316…`; der Worker-Rückbau ist `worker-mcp:0.0.4` mit `sha256:682279990e91…` (Quelle `e26a2e4` plus Core-Compose aus `646e819`). Ein älterer netzunabhängiger Rückweg gilt nur, sofern er ausdrücklich als Ziel freigegeben wird. [Worker-Betriebsdokumentation](../README.md#worker-mcp-delegation-internal-network)
- **OpenClaw:** Zunächst kein freigeschalteter Deployment-Dienst. Später eigenes Release- und Restore-Profil mit der installierten Version qualifizieren. Extern gemountete Produktionskonfigurationen beibehalten. Laufzeitstatus, Baselines und ausführbare Skripte folgen den bestehenden Mount- und Berechtigungsregeln. [OpenClaw-Integration und Rollback](openclaw-integration.md#7-deployment-chatgpt-tool-discovery--rollback)

## Runbook für eine spätere Freigabe

### 1. DSM vor der Installation qualifizieren

Den NAS-Modelltyp, vollständigen DSM-Build samt Update-Stand, Container-Manager-Paketversion, Engine-/Compose-Version sowie OpenSSH-, `sudo`- und `visudo`-Version erfassen. Den Build aus DSM **Systemsteuerung → Aktualisieren und Wiederherstellen → DSM-Aktualisierung** oder dem **Info-Center** verifizieren. Mit dem bestehenden administrativen Zugang die effektive SSH-Konfiguration einschließlich der Regeln für beide Rollen prüfen. Den tatsächlich geladenen sudoers-Include, dessen Dateinamenskonvention, absolute Docker-/Compose-Pfade, DSM-ACLs, persistenten Speicher und Audit-Schnittstelle feststellen. `sudoers.d` wird erst verwendet, wenn die aktive Richtlinie es nachweislich einliest. Neustart und Update-Verhalten auf einem geeigneten Testsystem oder in einem freigegebenen Wartungsfenster qualifizieren. [Synology-Anleitung zur Versionsprüfung](https://kb.synology.com/en-uk/DSM/tutorial/How_to_check_DSM_version_on_Synology_NAS)

### 2. Installieren und schrittweise freischalten

1. Separaten administrativen Rettungszugang in einer zweiten Sitzung prüfen und offen halten. Vorherigen SSH-/sudoers-Stand, ACLs und relevante Paket-/Deployment-Metadaten geschützt sichern. Für jede spätere Rücknahme den exakten Ausgangszustand dokumentieren.
2. Geprüfte Verwaltungsprogramme, Vertrauensanker und Release-Metadaten im verifizierten root-kontrollierten Pfad installieren. Geschützte Audit- und Journalziele einrichten. Die Verwaltungsrollen zunächst mit gesperrtem Schreibweg bereitstellen.
3. Kandidaten für SSH und sudoers vor Aktivierung mit der installierten `sshd`-Prüffunktion bzw. `visudo` prüfen. sudoers-Drop-in atomar aktivieren, vollständige aktive Richtlinie erneut validieren und effektive Rechte prüfen. Lesenden Zugang zuerst in einer frischen Sitzung abnehmen. Schreibweg erst mit separater Freigabe und qualifiziertem Testziel aktivieren.

### 3. Abnahme durchführen

| Prüfung | Erwartung |
| --- | --- |
| SSH mit bestehendem Schlüssel | Status geht ohne Passwortdialog. Passwortanmeldung, freier Befehl, Shell, Dateiübertragung und Forwarding werden abgewiesen. |
| Effektive Rechte | Von beiden Rollen aus bleiben allgemeines sudo, Docker-Socket, Python, Shell und Schreibzugriffe auf Programme, Releases, Ticketspeicher und Audit gesperrt. Die Leserolle kann keinen Schreibvorgang starten. |
| Schreibschutz | Zusatzargumente, unbekannte IDs, manipulierte Artefakte, externe Pfade oder geänderte Tool-Abhängigkeiten führen zur Ablehnung. Zustandsprüfung und Journal bestätigen ausbleibende Änderungen. |
| Einzelfreigabe | Fehlende, abgelaufene, manipulierte, fremde und wiederverwendete Freigaben scheitern. Bei zwei gleichzeitigen Anfragen kann dasselbe Ticket höchstens einmal eine Änderung starten. Veralteter Ist-Stand und fehlender Audit-Speicher sperren die Aktion. |
| Positivablauf auf Testziel | Genehmigtes Deployment, Backup, Rollback und isolierter Restore liefern nachvollziehbare Audit-Einträge. Healthcheck-Fehler und Prozessabbruch führen zu einem sichtbaren Zwischenstand ohne automatische Wiederholung. |
| Dienstprüfung | CK LAN-Health und externe OAuth-Grenze prüfen. Worker bleibt ausschließlich dienstintern erreichbar und CK bleibt bei einem Worker-Ausfall nutzbar. Zugangsbeschränkung und Audit über Neustart und DSM-/Paket-Update erneut testen. |

### 4. Rollback und DSM-Updates

**Deployment zurücknehmen.** Ist-Zustand lesen, konkreten Vorgänger samt unverändertem Image-Digest und passendem Compose-Manifest bestimmen und frisch freigeben lassen. Datenkompatibilität, Netzwerk und erforderliche Secret-Versionen prüfen. Vorgänger mit bestehender Projektidentität und vorhandenen Volumes starten, anschließend Health, OAuth und Netzwerkgrenzen prüfen. Keine Volume-Löschung und keine automatische Datenrücksicherung. Bei inkompatiblen Daten erst den separat freigegebenen Restore-Plan auf einem isolierten Ziel abnehmen.

**Verwaltung zurücknehmen.** Über den Rettungszugang neue Aufträge sperren und laufenden Vorgang samt Journalzustand prüfen. Zuerst die neuen sudo-Berechtigungen entziehen und mit `visudo` validieren, dann die hinzugefügten SSH-Regeln und Kontenschlüssel zurücknehmen. Frühere Konfiguration gezielt wiederherstellen und einen neuen Admin-Login testen. Audit und Vorgangsstatus geschützt sichern. Dienstcontainer, Volumes und gemeinsames Netz erfordern hierfür keine Änderung.

**DSM oder Container Manager aktualisiert.** Schreibwerkzeuge vergleichen bei jedem Aufruf die laufenden Versionen und die Integritätsmerkmale der qualifizierten Installation mit dem root-geschützten Abnahmestand. Abweichung sperrt Schreibvorgänge. Vor geplanten Updates Schreibweg deaktivieren. Danach SSH-Zwangspfad, Schlüssel-/Kontorechte, sudoers-Include, ACLs, Tool-/Pluginpfade, Audit und Abnahmematrix erneut prüfen. Ein lokal erhaltener, überprüfter Installationssatz erlaubt die bewusste Wiederherstellung entfernter Regeln. Keine automatische Wiedereinspielung privilegierter Regeln nach dem Update. [Synology zu DSM-Updates](https://kb.synology.com/en-us/DSM/help/DSM/AdminCenter/system_dsmupdate?version=7)
