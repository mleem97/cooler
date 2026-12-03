# Cooler – Kurzanleitung (Deutsch)

**Cooler** ist eine öffentliche, lokal betriebene Wartungs- und Sicherheits-CLI mit TUI für Linux-Hosts mit Coolify. Aktueller Entwicklungsstand: siehe `VERSION` und GitHub Releases. Die Software ist weiterhin eine Entwickler-Vorschau. Nicht als CIS-/OWASP-zertifiziert bezeichnen. Die Beta-Installer für Proxy, Bugsink und Wazuh sind noch nicht auf beliebigen öffentlichen Zielservern geprüft.

## Einzeiler-Installation (öffentliche Entwicklervorschau)

Vorher das Installationsskript prüfen. Bis zur Veröffentlichung eines
verifizierten Stable-Releases installiert dies den veränderlichen main-Branch:

```bash
curl -fsSL https://raw.githubusercontent.com/mleem97/cooler/main/scripts/bootstrap.sh | sudo bash -s -- --ref latest
```

Nur für den aktuellen Benutzer: `sudo bash` durch `bash` und die Argumente
durch `-- --user --ref main` ersetzen. Es wird nur Cooler installiert –
keine Container und keine Host-Härtung ungefragt durchgeführt.

## Installation aus einem heruntergeladenen Release oder Quellcode

```bash
sudo bash install.sh --system
cooler version
cooler doctor
cooler status
cooler
```

Für Benutzer ohne Root-Rechte:

```bash
bash install.sh --user
~/.local/bin/cooler version
```

Bash, Zsh und Fish erhalten automatisch Completion-Dateien. Öffne anschließend eine neue Shell. Ohne TUI kann `cooler tui` direkt gestartet werden. Auf Headless-Servern ist `cooler status` sinnvoll.

## Host prüfen, ohne etwas zu verändern

```bash
cooler audit
cooler audit --json
cooler audit-compose /pfad/zur/compose.yaml
cooler plan --profile all
cooler verify --profile edge
```

## Coolify über die **offizielle** CLI verwalten

Die offizielle Coolify-CLI kannst du über Cooler mit Prüfung des GitHub-Release-Digests installieren; anschließend muss ein eigener Benutzerkontext authentifiziert werden. Tokens liegen nicht in Cooler:

```bash
cooler coolify install-cli --check
cooler coolify install-cli --user --yes
cooler coolify context verify
cooler coolify resource list
cooler coolify app list
cooler coolify server list
cooler coolify update       # Offizielle CLI aktualisieren
```

Aktuelle Anleitung der Original-CLI: https://coolify.io/docs/cli/installation

**Wichtig:** `cooler update` aktualisiert *Cooler*, `cooler coolify update` aktualisiert die *offizielle Coolify-CLI*. Weder einer dieser Befehle ist ein automatisches Upgrade deines Coolify-Servers oder aller laufenden Container.

## Reparatur, Installation und Autostart

```bash
sudo cooler repair --yes
sudo cooler service restart coolify-proxy --yes
sudo cooler service logs coolify-proxy --lines 150

# Beta-Installer nur nach Prüfung und ausdrücklich freigegeben:
sudo cooler service install coolify-bugsink --experimental --yes
sudo cooler service install coolify-wazuh --manager DEIN-WAZUH-MANAGER --experimental --yes
sudo cooler apply --profile edge --experimental --yes

# Nach dem Boot nur vorhandene, gestoppte Edge-Dienste starten:
sudo cooler boot install --yes
```

Verhindere eine SSH-Aussperrung: keine ungetesteten Änderungen an Firewall, VPN, SSH-Port oder Root-Anmeldung. Der `repair`-Befehl lässt nicht vorhandene Komponenten unverändert und installiert **nichts** automatisch ohne deine explizite Entscheidung.

## GitHub-Updates

Das ZIP enthält ein eigenständiges, veröffentlichungsfähiges GitHub-Repository. Das Repository ist unter https://github.com/mleem97/cooler veröffentlicht. Für `cooler update` ist weiterhin ein stabiles Release erforderlich:

```bash
cooler update --check
sudo cooler update --require-attestation
sudo cooler rollback --yes
```

Für öffentliche Releases ist keine GitHub-CLI (`gh`), Anmeldung oder API-Token erforderlich. Cooler richtet einen Sigstore-Verifier bei Bedarf in einer isolierten Python-Umgebung ein; benötigt werden Python 3.11+ und das venv-Modul. Die kryptografische Prüfung ist auch ohne `--require-attestation` verpflichtend. Signaturen, SHA256 und der Release-Workflow schützen vor bestimmten Updatefehlern, sind aber kein Nachweis für sichere Anwendungslogik. Vor einer öffentlichen Veröffentlichung die Apache-2.0-/Markennamen sowie gebündelten Beta-Skripte rechtlich und technisch prüfen.

## Cooler Sharing (Teamkapazität)

Die Verwaltungsfunktion `cooler sharing` organisiert Anträge zur Nutzung
derselben **physischen Serverhardware** durch verschiedene Coolify-Teams.
Jedes Team erhält zwingend eine separat abgesicherte VM mit eigenem Docker
und SSH. Weder der gemeinsame Docker-Host noch die interne Coolify-Datenbank
werden für Team-Sharing umgeschrieben.

Die Anträge werden derzeit nur durch einen lokalen Administrator erfasst.
Eine öffentliche Selbstbedienungs-API und automatisches VM-Provisioning
sind noch nicht implementiert. Die Befehle mit Beispielen stehen in
[SERVER_SHARING.md](SERVER_SHARING.md); im TUI öffnet `t` das Team-Menü.

## Zusätzliche Funktionen

- `cooler runners --policy /etc/cooler/runners.json validate` prüft GitHub-ARC-
  und Forgejo-Runner-Pools. Für den Autoscaler in beiden Forgejo-Instanzen:
  [Runner-Guide](RUNNERS.md) (experimentell).
- `cooler security plan`, `cooler security apply --yes`,
  `cooler security rollback --yes` für eine begrenzte Kernel-Baseline.
- `cooler compliance report` gibt einen belegorientierten Status aus, kein Zertifikat.
- `cooler backup plan/run/check/restore` mit extern konfiguriertem Restic-Ziel.
- `cooler observability plan/render` erstellt eine private Observability-Vorlage.
- `cooler provision-vm --backend incus|proxmox` plant und erstellt lokale VMs,
  ohne direkt eine gemeinsame Docker-Instanz für mehrere Teams freizugeben.

Alle Beispiele mit Dummy-Digests und Demo-Domains müssen vor einem echten Deploy
ersetzt werden. Host-/Cluster-Eingriffe erfolgen ausschließlich auf Zustimmung.

## Assistent für den gesamten Stack

`cooler setup init` erzeugt eine Konfiguration mit geführter Auswahl.
`cooler setup plan --module all` zeigt alle fehlenden Komponenten und einen
Änderungsvergleich. Erst `cooler setup apply --approve HASH --yes` darf den
vorgeschlagenen Plan ausführen. Neue Coolify-Services nutzen die offizielle CLI;
vorhandene werden nicht automatisch überschrieben.

Auch im TUI über **W** verfügbar. [Setup-Details](SETUP_WIZARD.md).

## Automatische GitHub-Promotion

Branches und PRs werden nach einer konservativen Sicherheitsrichtlinie geprüft.
Auch Dependabot-Updates dürfen nur nach erfolgreichen aktuellen Checks und
zulässigem, begrenztem Diff automatisch gemergt werden. Kritische Änderungen,
Entwürfe und Forks bleiben reviewpflichtig: [Promotion-Details](PROMOTION.md).


Der automatische Release-Ablauf ist unter `.github/workflows/release-promotion.yml` hinterlegt. Bei einem Versionssprung auf `main` müssen CI und Security für denselben Commit erfolgreich sein. Anschließend wird das attestierte Release erstellt. Releases werden nicht aus PR-Branches erzeugt.


Bei einem Fehler wegen fehlendem `python3-venv` muss unter Debian/Ubuntu einmalig das passende `python3-venv`-Paket installiert werden. Die öffentliche GitHub-Release-API und Sigstore werden ohne Benutzer-Token angesprochen. Ein fehlgeschlagener Signatur-Check darf keinen Versionswechsel auslösen.

## Native TUI ab v0.7.0

Das neue Go-TUI bietet die Bereiche **Stack-Apps**, **Host-Statistiken** und
**Operationen**. Die einzelnen `coolify-*`-Module sind getrennt auswählbar.
Mit `c` konfigurierst du ein einzelnes Modul; `?` in einem Eingabefeld
öffnet die durch Coolify bereitgestellte Auswahl für Kontexte, Projekte,
Server oder Templates. `p` zeigt den Installationsplan, `r` die Prüfung
vorhandener Apps. Änderungen erfordern eine Vorschau und die explizite
Bestätigung `SAVE` beziehungsweise `INSTALL`.

Der Einzeiler mit `--ref latest` installiert ein signaturgeprüftes Release
mit kompiliertem Go-TUI. Er benötigt Python 3.11+ einschließlich `venv`, aber
weder Go auf dem Zielserver noch `gh` oder persönliche GitHub-Tokens.
`--ref main` bleibt ein nicht attestierter Entwickler-Checkout.
