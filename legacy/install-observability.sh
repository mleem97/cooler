#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
BASE=/opt/coolify-observability
SRC=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
[[ $EUID -eq 0 ]] || { echo 'Root benötigt' >&2; exit 1; }
usage(){ echo 'usage: install-observability.sh bugsink|wazuh|all|status [--manager HOST] [--agent-name NAME]'; }
service=${1:-}; [[ $# -gt 0 ]] && shift || true
MANAGER=${WAZUH_MANAGER:-}; AGENT_NAME=${WAZUH_AGENT_NAME:-$(hostname -s)}
if [[ -z $MANAGER && -f /etc/coolify-tui/wazuh-manager && ! -L /etc/coolify-tui/wazuh-manager ]]; then
  MANAGER=$(< /etc/coolify-tui/wazuh-manager)
fi
while (($#)); do case "$1" in --manager) MANAGER=${2:?}; shift 2;; --agent-name) AGENT_NAME=${2:?}; shift 2;; *) usage; exit 2;; esac; done
safe_host(){ [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$ ]] && [[ "$1" != *..* ]]; }
install_bugsink(){
  command -v docker >/dev/null || { echo 'Docker fehlt' >&2; return 1; }
  docker info >/dev/null || { echo 'Docker nicht erreichbar' >&2; return 1; }
  docker compose version >/dev/null || { echo 'Docker Compose Plugin fehlt' >&2; return 1; }
  if ! docker network inspect coolify >/dev/null 2>&1; then
    echo 'Netz coolify fehlt, lege es an'; docker network create coolify >/dev/null
  fi
  install -d -m 0700 "$BASE"
  if [[ ! -f $BASE/.env ]]; then
    command -v openssl >/dev/null || { echo 'openssl fehlt' >&2; return 1; }
    key=$(openssl rand -hex 48); dbpass=$(openssl rand -hex 32); rootpass=$(openssl rand -hex 32); adminpass=$(openssl rand -hex 24)
    { printf 'BUGSINK_SECRET_KEY=%s\n' "$key"; printf 'MYSQL_PASSWORD=%s\n' "$dbpass"; printf 'MYSQL_ROOT_PASSWORD=%s\n' "$rootpass"; printf 'BUGSINK_ADMIN_EMAIL=admin@localhost.invalid\n'; printf 'BUGSINK_ADMIN_PASSWORD=%s\n' "$adminpass"; } > "$BASE/.env"
    chmod 0600 "$BASE/.env"
    echo "ADMIN: Passwort nur in $BASE/.env (root-only). Vor öffentlicher Freigabe E-Mail setzen und Passwort ändern."
  fi
  [[ ! -L $BASE/.env && ! -L $BASE/compose.yaml ]] || { echo 'Symlink im Ziel abgelehnt' >&2; return 1; }
  install -m 0600 "$SRC/compose.bugsink.yaml" "$BASE/compose.yaml"
  docker compose --project-directory "$BASE" --env-file "$BASE/.env" -f "$BASE/compose.yaml" config -q
  docker compose --project-directory "$BASE" --env-file "$BASE/.env" -f "$BASE/compose.yaml" pull
  docker compose --project-directory "$BASE" --env-file "$BASE/.env" -f "$BASE/compose.yaml" up -d --wait --wait-timeout 180
  echo 'Bugsink intern verfügbar: http://127.0.0.1:18000 (z.B. SSH-Tunnel). Noch NICHT öffentlich erreichbar.'
}
install_wazuh(){
  if ! safe_host "$MANAGER"; then
    echo 'Wazuh braucht eine vorhandene Manager-Adresse: --manager HOST (keine automatische Erfindung eines Servers).' >&2; return 2
  fi
  safe_host "$AGENT_NAME" || { echo 'Ungültiger Agent-Name' >&2; return 2; }
  command -v systemctl >/dev/null || { echo 'systemd benötigt' >&2; return 1; }
  if ! command -v wazuh-control >/dev/null && [[ ! -x /var/ossec/bin/wazuh-control ]]; then
    if command -v apt-get >/dev/null; then
      export DEBIAN_FRONTEND=noninteractive
      apt-get update
      apt-get install -y --no-install-recommends ca-certificates curl gnupg
      install -d -m 0755 /usr/share/keyrings
      tmp=$(mktemp); trap 'rm -f "$tmp"' RETURN
      curl --fail --location --silent --show-error https://packages.wazuh.com/key/GPG-KEY-WAZUH -o "$tmp"
      gpg --dearmor --yes -o /usr/share/keyrings/wazuh.gpg "$tmp"
      chmod 0644 /usr/share/keyrings/wazuh.gpg
      printf '%s\n' 'deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main' > /etc/apt/sources.list.d/wazuh.list
      apt-get update
      WAZUH_MANAGER="$MANAGER" WAZUH_AGENT_NAME="$AGENT_NAME" apt-get install -y wazuh-agent
      apt-mark hold wazuh-agent >/dev/null # prevent agent being newer than manager automatically
    else
      echo 'Installer unterstützt zurzeit Debian/Ubuntu-Hosts; Wazuh-Agent auf anderer Distribution nicht automatisch installieren.' >&2; return 2
    fi
  fi
  cfg=/var/ossec/etc/ossec.conf
  [[ -f $cfg ]] || { echo 'Wazuh-Konfiguration fehlt nach Installation' >&2; return 1; }
  # Docker event module: isolated venv, not system pip. If unavailable, keep listener disabled.
  docker_listener=0
  if command -v docker >/dev/null && [[ -f /var/ossec/wodles/docker/DockerListener ]]; then
    if command -v apt-get >/dev/null; then
      apt-get install -y --no-install-recommends python3-venv >/dev/null || true
    fi
    install -d -m 0755 "$BASE"
    if python3 -m venv "$BASE/wazuh-docker-venv" && "$BASE/wazuh-docker-venv/bin/pip" install --disable-pip-version-check 'docker==7.1.0'; then
      python3 - "/var/ossec/wodles/docker/DockerListener" "$BASE/wazuh-docker-venv/bin/python3" <<'PYSHEBANG'
from pathlib import Path
import sys
p=Path(sys.argv[1]); current=p.read_bytes()
if not current.startswith(b'#!'): raise SystemExit('DockerListener has unexpected interpreter format')
p.with_name(p.name+'.before-coolify-tui').write_bytes(current) if not p.with_name(p.name+'.before-coolify-tui').exists() else None
p.write_bytes(('#!'+sys.argv[2]+'\n').encode()+current.split(b'\n',1)[1])
PYSHEBANG
      docker_listener=1
    else
      echo 'Docker-Python-Modul nicht installiert. Wazuh-Docker-Listener bleibt deaktiviert.' >&2
    fi
  fi
  # Existing Docker JSON logs can be collected without changing the Docker daemon.
  docker_root=''
  docker_driver=''
  if command -v docker >/dev/null 2>&1; then
    docker_root=$(docker info --format '{{.DockerRootDir}}' 2>/dev/null || true)
    docker_driver=$(docker info --format '{{.LoggingDriver}}' 2>/dev/null || true)
  fi
  python3 - "$cfg" "$MANAGER" "$docker_listener" "$docker_root" "$docker_driver" <<'PY'
import sys,xml.etree.ElementTree as ET,shutil,datetime
from pathlib import Path
p=Path(sys.argv[1]); manager=sys.argv[2]; enabled=sys.argv[3]=='1'; docker_root=sys.argv[4]; docker_driver=sys.argv[5]; root=ET.parse(p).getroot()
# Wazuh allows multiple ossec_config roots in some configs; only edit existing main config.
if root.tag!='ossec_config': raise SystemExit('Unbekannte Wazuh-Konfigurationsstruktur')
client=root.find('client')
if client is None: client=ET.SubElement(root,'client')
server=client.find('server')
if server is None: server=ET.SubElement(client,'server')
address=server.find('address')
if address is None: address=ET.SubElement(server,'address')
address.text=manager
wodles=[x for x in root.findall('wodle') if x.get('name')=='docker-listener']
wodle=wodles[0] if wodles else ET.SubElement(root,'wodle',{'name':'docker-listener'})
disabled=wodle.find('disabled')
if disabled is None: disabled=ET.SubElement(wodle,'disabled')
disabled.text='no' if enabled else 'yes'
# Collect application logs when Docker uses its json-file driver, retaining
# native Docker log rotation and not altering existing daemon.json settings.
if docker_driver == 'json-file' and docker_root.startswith('/') and '..' not in Path(docker_root).parts:
    location = docker_root.rstrip('/') + '/containers/*/*-json.log'
    if not any((item.findtext('location') or '') == location for item in root.findall('localfile')):
        entry=ET.SubElement(root,'localfile')
        ET.SubElement(entry,'log_format').text='syslog'
        ET.SubElement(entry,'location').text=location
elif docker_driver == 'journald':
    if not any((item.findtext('location') or '') == 'journald' for item in root.findall('localfile')):
        entry=ET.SubElement(root,'localfile')
        ET.SubElement(entry,'log_format').text='journald'
        ET.SubElement(entry,'location').text='journald'
backup=p.with_name('ossec.conf.backup-'+datetime.datetime.now().strftime('%Y%m%d%H%M%S'))
shutil.copy2(p,backup)
ET.ElementTree(root).write(p,encoding='unicode',xml_declaration=False)
PY
  systemctl daemon-reload
  systemctl enable --now wazuh-agent
  systemctl restart wazuh-agent
  systemctl is-active --quiet wazuh-agent || { echo 'Wazuh-Agent nicht aktiv' >&2; return 1; }
  echo "Wazuh Host-Agent aktiv; Manager=$MANAGER. Agent-Registrierung/Dateneingang im Manager prüfen."
}
case "$service" in
 bugsink) install_bugsink;;
 wazuh) install_wazuh;;
 all) install_bugsink; install_wazuh;;
 status) docker ps -a --filter name=coolify-bugsink --format '{{.Names}} {{.Status}}' 2>/dev/null || true; systemctl is-active wazuh-agent 2>/dev/null || true;;
 *) usage; exit 2;;
esac
