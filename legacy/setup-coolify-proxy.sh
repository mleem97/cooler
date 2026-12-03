#!/usr/bin/env bash
# Installs, repairs or updates the Coolify proxy with automatic service restart.
set -Eeuo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin

if [[ " ${*} " == *" --help "* || " ${*} " == *" -h "* ]]; then
  printf '%s\n' \
    'Aufruf: sudo bash setup-coolify-proxy.sh [--check] [--docker-socket /pfad/docker.sock] [--proxy-dir /pfad/proxy]' \
    'Standard: fehlenden Proxy einrichten, vorhandenen reparieren/aktualisieren und Dienste automatisch starten.' \
    '--check: nur pruefen und geplante Anlagen anzeigen; keine dauerhaften Aenderungen.' \
    'Fehlende Compose, Verzeichnisse, Netzwerk und CrowdSec-Sicherheitskette werden automatisch eingerichtet.'
  exit 0
fi

if [[ ${EUID} -ne 0 ]]; then
  printf '%s\n' 'Als root starten: sudo bash setup-coolify-proxy.sh' >&2
  exit 1
fi
if [[ ! -d /run/systemd/system ]] || ! command -v systemctl >/dev/null \
   || ! systemctl show --property=Version --value >/dev/null 2>&1; then
  printf '%s\n' 'Ein laufendes systemd wird benötigt. Es wurde nichts eingerichtet.' >&2
  exit 1
fi
if ! command -v docker >/dev/null; then
  printf '%s\n' 'Docker-CLI fehlt im Systempfad; der vorhandene Docker-Daemon wird nicht verändert.' >&2
  exit 1
fi

if ! command -v python3 >/dev/null; then
  if [[ " ${*} " == *" --check "* ]]; then
    printf '%s\n' 'Python 3 fehlt; --check installiert keine Pakete.' >&2
    exit 1
  fi
  if command -v apt-get >/dev/null; then
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3
  elif command -v dnf >/dev/null; then
    dnf install -y python3
  elif command -v yum >/dev/null; then
    yum install -y python3
  else
    printf '%s\n' 'Python 3 fehlt; automatische Paketinstallation unterstützt apt-get, dnf und yum.' >&2
    exit 1
  fi
fi

exec python3 - "$@" <<'COOLIFY_PROXY_SETUP_PYTHON'
"""Local host preparation and scoped proxy restart with best-effort runtime recovery."""
import argparse
import contextlib
import copy
import datetime
import fcntl
import json
import http.client
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
from urllib.parse import quote

PROXY = "coolify-proxy"
OLD_ROTATOR = "coolify-proxy-logrotate"
CONFIG_DIR = Path("/etc/coolify-proxy-security")
STATE_DIR = Path("/var/lib/coolify-proxy-security")
HOOK = Path("/usr/local/lib/coolify-proxy-security/rotate-hook.py")
UNIT_DIR = Path("/etc/systemd/system")
SERVICE = "coolify-proxy-logrotate.service"
TIMER = "coolify-proxy-logrotate.timer"
BEGIN = "# BEGIN COOLIFY_PROXY_SECURITY MANAGED\n"
END = "# END COOLIFY_PROXY_SECURITY MANAGED\n"
KEYS = ("COOLIFY_PROXY_DOCKER_SOCKET", "COOLIFY_PROXY_SOCKET_USER", "COOLIFY_PROXY_DATA_DIR")
SAFE_PATH = re.compile(r"/[A-Za-z0-9_./-]+\Z")
INSPECT = ('{"name":{{json .Name}},"running":{{json .State.Running}},"mounts":{{json .Mounts}},'
           '"managed":{{json (index .Config.Labels "coolify.managed")}},'
           '"proxy":{{json (index .Config.Labels "coolify.proxy")}},'
           '"project":{{json (index .Config.Labels "com.docker.compose.project")}},'
           '"service":{{json (index .Config.Labels "com.docker.compose.service")}},'
           '"working_dir":{{json (index .Config.Labels "com.docker.compose.project.working_dir")}},'
           '"image":{{json .Config.Image}},'
           '"userns":{{json .HostConfig.UsernsMode}}}')


class SetupError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise SetupError(message)


def clean_env():
    environment = {k: v for k, v in os.environ.items() if not k.startswith(("DOCKER_", "COMPOSE_", "COOLIFY_PROXY_"))}
    environment["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin"
    # CLI absence is insufficient: this flag can also come from Compose's .env.
    environment["COMPOSE_REMOVE_ORPHANS"] = "false"
    return environment


def stop_process_group(process):
    # Docker's Compose plugin is a child of the docker CLI. Kill its whole
    # process group before recovery, so it cannot keep creating containers.
    saved = {}
    for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
        saved[sig] = signal.signal(sig, signal.SIG_IGN)
    try:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.communicate(timeout=5)
        # A detached plugin child may have closed its inherited pipes already.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    finally:
        for sig, previous in saved.items():
            signal.signal(sig, previous)


def run(argv, *, allow_failure=False, timeout=30):
    process = None
    try:
        process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   text=True, env=clean_env(), start_new_session=True)
        stdout, stderr = process.communicate(timeout=timeout)
        result = subprocess.CompletedProcess(argv, process.returncode, stdout, stderr)
    except BaseException as error:
        if process is not None:
            stop_process_group(process)
        if isinstance(error, (OSError, subprocess.TimeoutExpired)):
            raise SetupError("Ein benötigter lokaler Befehl ist fehlgeschlagen oder hat sein Zeitlimit erreicht.")
        raise
    if result.returncode and not allow_failure:
        # Never print raw subprocess output: Docker/config diagnostics can contain secrets.
        raise SetupError("Lokaler Befehl fehlgeschlagen: " + Path(argv[0]).name)
    return result


def report(message, *, error=False):
    # A disconnected SSH/UI terminal must not interrupt service recovery.
    try:
        print(message, file=sys.stderr if error else sys.stdout, flush=True)
    except (OSError, ValueError):
        pass


def safe_path(value, description):
    require(isinstance(value, (str, Path)), description + ": ungültiger Pfad.")
    text = str(value)
    require(SAFE_PATH.fullmatch(text) and ".." not in Path(text).parts,
            description + ": nur absolute Pfade ohne Leerzeichen/Sonderzeichen werden unterstützt.")
    return Path(text)


def controller_root_for(directory):
    """Official Coolify data ownership is UID9999; scope that exception strictly."""
    root = Path("/data/coolify").resolve()
    directory = Path(directory)
    return root if directory == root or root in directory.parents else None


def owner_allowed(uid, path, allowed_owners, controller_root=None):
    if uid in allowed_owners:
        return True
    path = Path(path)
    if controller_root is None:
        return False
    if uid == 9999 and (path == controller_root or controller_root in path.parents):
        return True
    # Coolify may own its proxy data tree as the unprivileged UID 65532.
    # Scope this exception to that exact subtree; never trust it for /data/coolify.
    proxy_root = controller_root / "proxy"
    return bool(uid == 65532 and (path == proxy_root or proxy_root in path.parents))


def environment_owner_allowed(uid, settings):
    if uid in (0, settings["daemon_uid"]):
        return True
    if settings["rootless"]:
        return False
    controller = controller_root_for(settings["directory"])
    directory = Path(settings["directory"])
    return bool(controller is not None and (
        uid == 9999 or
        (uid == 65532 and (directory == controller / "proxy" or
                              controller / "proxy" in directory.parents))))


@contextlib.contextmanager
def directory_fd(path, *, allowed_owners=(0,), controller_root=None):
    """Pin every path component; root never follows a swapped directory symlink."""
    path = safe_path(path, "Verzeichnis")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    current = Path("/")
    try:
        for part in path.parts[1:]:
            current /= part
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            require(owner_allowed(info.st_uid, current, allowed_owners, controller_root) and not info.st_mode & 0o022,
                    "Unsichere Verzeichniskomponente: " + str(current))
        yield fd
    finally:
        os.close(fd)


def regular_bytes(path, *, missing=False, dir_fd=None, allowed_owners=(0,), controller_root=None):
    if dir_fd is None:
        try:
            with directory_fd(path.parent, allowed_owners=allowed_owners, controller_root=controller_root) as parent_fd:
                return regular_bytes(path, missing=missing, dir_fd=parent_fd)
        except FileNotFoundError:
            if missing:
                return None, None
            raise SetupError("Erforderliches Verzeichnis fehlt: " + str(path.parent))
    """No-follow regular-file read; preserve arbitrary unrelated dotenv content."""
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except FileNotFoundError:
        if missing:
            return None, None
        raise SetupError("Erforderliche Datei fehlt: " + str(path))
    except OSError:
        raise SetupError("Datei konnte nicht sicher gelesen werden: " + str(path))
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                "Nur reguläre Dateien ohne Hardlinks sind zulässig: " + str(path))
        require(info.st_size <= 2 * 1024 * 1024, "Konfigurationsdatei ist unerwartet groß.")
        require(not info.st_mode & 0o022, "Konfigurationsdatei ist fremd beschreibbar: " + str(path))
        with os.fdopen(fd, "rb", closefd=False) as stream:
            return stream.read(2 * 1024 * 1024 + 1), info
    finally:
        os.close(fd)


def secure_directory(path, *, mode=0o700, allowed_owners=(0,), create=False, controller_root=None):
    """Reject symlink components; validate the final directory owner and mode."""
    path = safe_path(path, "Verzeichnis")
    current = Path("/")
    for part in path.parts[1:]:
        current /= part
        try:
            info = current.lstat()
        except FileNotFoundError:
            require(create, "Verzeichnis fehlt: " + str(current))
            current.mkdir(mode=mode)
            info = current.lstat()
        require(stat.S_ISDIR(info.st_mode), "Verzeichniskomponente ist kein echtes Verzeichnis: " + str(current))
        require(owner_allowed(info.st_uid, current, allowed_owners, controller_root) and not info.st_mode & 0o022,
                "Unsichere Verzeichniskomponente: " + str(current))
    require(owner_allowed(info.st_uid, path, allowed_owners, controller_root) and not info.st_mode & 0o022,
            "Unsichere Verzeichnisrechte/-eigentümer: " + str(path))
    return info


def socket_user(info, security_options):
    require(stat.S_ISSOCK(info.st_mode), "Der ermittelte Docker-Pfad ist kein Unix-Socket.")
    require(not info.st_mode & stat.S_IWOTH, "Der Docker-Socket ist öffentlich beschreibbar; zuerst dessen Konfiguration prüfen.")
    rootless = any(option == "name=rootless" or option.startswith("name=rootless,") for option in security_options)
    userns = any(option == "name=userns" or option.startswith("name=userns,") for option in security_options)
    if rootless:
        require(info.st_uid != 0 and info.st_mode & stat.S_IWUSR,
                "Rootless-Socket besitzt keine erwartete unprivilegierte Eigentümerzuordnung.")
        return "0:0", True
    require(not userns, "Rootful Docker mit userns-remap benötigt eine gesondert geprüfte Zuordnung; keine Änderung vorgenommen.")
    require(info.st_uid == 0 and info.st_mode & stat.S_IWGRP,
            "Rootful-Socket benötigt den erwarteten root-Eigentümer und Schreibrecht für seine Gruppe; Rechte werden nicht verändert.")
    return "65534:" + str(info.st_gid), False


def proxy_directory(observation, *, require_mount=True):
    """Use container metadata even when the proxy is stopped or its files are missing."""
    mounts = [m for m in observation.get("mounts", []) if m.get("Destination", "").rstrip("/") == "/traefik"]
    working = observation.get("working_dir")
    require(isinstance(working, str) and working, "Compose-Arbeitsverzeichnis fehlt am bestehenden Proxy; automatische .env-Zuordnung ist nicht eindeutig.")
    working = safe_path(working, "Compose-Arbeitsverzeichnis").resolve(strict=False)
    require(len(mounts) <= 1 and (not require_mount or len(mounts) == 1),
            "Der bestehende Proxy benötigt einen eindeutigen Host-Verzeichnismount nach /traefik.")
    if mounts:
        require(mounts[0].get("Type") == "bind", "Der Proxy-Datenmount muss ein Host-Verzeichnis sein.")
        source = safe_path(mounts[0].get("Source"), "Proxy-Verzeichnis").resolve(strict=False)
        require(working == source, "Compose-Arbeitsverzeichnis und /traefik-Hostmount unterscheiden sich; keine automatische .env-Änderung.")
    else:
        source = working
    require(source != Path("/"), "Das Wurzelverzeichnis ist kein zulässiges Proxy-Verzeichnis.")
    return safe_path(source, "Proxy-Verzeichnis")


def docker_call(binary, socket, args, **kwargs):
    return run([str(binary), "--host=unix://" + str(socket), *args], **kwargs)


def discovery_directory_exists(path, owners, controller_root):
    """Validate the existing prefix without creating a missing directory."""
    path = safe_path(path, "Proxy-Verzeichnis")
    nearest = path
    while True:
        try:
            nearest.lstat()
            break
        except FileNotFoundError:
            require(nearest.parent != nearest, "Der Verzeichnispfad konnte nicht geprüft werden.")
            nearest = nearest.parent
    if nearest == Path("/"):
        info = nearest.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid in owners and not info.st_mode & 0o022,
                "Unsicheres Wurzelverzeichnis bei der Proxy-Pfadprüfung.")
    else:
        secure_directory(nearest, allowed_owners=owners, controller_root=controller_root)
    return nearest == path


def discovery_container(binary, endpoint, name):
    result = docker_call(binary, endpoint,
                         ["inspect", "--type=container", "--format", INSPECT, name],
                         allow_failure=True, timeout=12)
    require(result.returncode == 0, "Ein vorhandener Container konnte nicht sicher geprüft werden: " + name)
    observation = json.loads(result.stdout)
    require(isinstance(observation, dict) and observation.get("name") == "/" + name,
            "Unerwartete Metadaten eines vorhandenen Containers: " + name)
    return observation


def discover(binary, explicit=None, proxy_dir=None):
    """Find the existing proxy or an unambiguous local daemon for bootstrap.

    Absence is established through successful container/network listings, not
    inferred from a failed inspect request. This function never mutates a host.
    """
    if explicit:
        candidates = [safe_path(explicit, "Docker-Socket")]
    else:
        candidates = [Path("/var/run/docker.sock"), *Path("/run/user").glob("*/docker.sock")]
    requested_directory = safe_path(proxy_dir, "Proxy-Verzeichnis").resolve(strict=False) if proxy_dir else None
    if requested_directory is not None:
        require(requested_directory != Path("/"), "Das Wurzelverzeichnis ist kein zulässiges Proxy-Verzeichnis.")
    roles = {PROXY: "traefik", "coolify-proxy-socket": "socket-proxy", OLD_ROTATOR: "traefik-logrotate"}
    records, seen, unavailable, inaccessible = [], set(), [], False
    for candidate in candidates:
        try:
            candidate = candidate.resolve(strict=True)
            if candidate in seen:
                continue
            seen.add(candidate)
            safe_path(candidate, "Docker-Socket")
            info = candidate.stat()
            if not stat.S_ISSOCK(info.st_mode):
                require(not explicit, "Der ausgewählte Docker-Pfad ist kein Unix-Socket.")
                continue
            result = docker_call(binary, candidate, ["info", "--format", "{{.ID}}"], allow_failure=True, timeout=12)
            if result.returncode:
                unavailable.append(str(candidate))
                require(not explicit, "Der ausgewählte Docker-Daemon ist nicht erreichbar; ein fehlender Proxy wird nicht mit einem ausgefallenen Daemon gleichgesetzt.")
                continue
            daemon_id = result.stdout.strip()
            require(daemon_id and len(daemon_id) <= 200 and not any(c.isspace() for c in daemon_id),
                    "Docker-Daemon-ID konnte nicht sicher ermittelt werden.")
            options = json.loads(docker_call(binary, candidate, ["info", "--format", "{{json .SecurityOptions}}"], timeout=12).stdout)
            require(isinstance(options, list) and all(isinstance(item, str) for item in options),
                    "Docker lieferte unerwartete Sicherheitsmetadaten.")
            mapping_error = None
            try:
                user, rootless = socket_user(info, options)
            except SetupError as error:
                # An unrelated daemon must not block a clearly identified proxy.
                mapping_error = str(error)
                user, rootless = None, None
            names_result = docker_call(binary, candidate, ["ps", "-a", "--format", "{{.Names}}"], timeout=12)
            names = set(names_result.stdout.splitlines())
            observations = {name: discovery_container(binary, candidate, name)
                            for name in (*roles, "coolify") if name in names}
            collisions, directories, proxy = [], [], None
            sidecars = []
            for name, service in roles.items():
                observation = observations.get(name)
                if observation is None:
                    continue
                owned = (observation.get("managed") == "true"
                         and observation.get("project") == "coolify-proxy"
                         and observation.get("service") == service
                         and (name != PROXY or observation.get("proxy") == "true"))
                if not owned:
                    collisions.append(name)
                    continue
                directory = proxy_directory(observation, require_mount=name in {PROXY, OLD_ROTATOR})
                directories.append(directory)
                if name == PROXY:
                    proxy = observation
                else:
                    sidecars.append(name)
            require(len(set(directories)) <= 1, "Proxy-Dienste desselben Daemons verweisen auf verschiedene Verzeichnisse.")
            controller = observations.get("coolify") or {}
            image = str(controller.get("image", "")).split("@", 1)[0].split(":", 1)[0]
            has_controller = (controller.get("project") == "coolify" and controller.get("service") == "coolify"
                              and image in {"ghcr.io/coollabsio/coolify", "coollabsio/coolify"})
            records.append({"socket": str(candidate), "user": user, "rootless": rootless,
                            "directory": str(directories[0]) if directories else None,
                            "daemon_id": daemon_id, "daemon_uid": info.st_uid, "daemon_gid": info.st_gid,
                            "proxy_exists": proxy is not None, "proxy_running": bool(proxy and proxy.get("running")),
                            "discovery_source": "proxy" if proxy is not None else "sidecar" if sidecars else "coolify" if has_controller else "daemon",
                            "mapping_error": mapping_error, "collisions": collisions})
        except FileNotFoundError:
            require(not explicit, "Der ausgewählte Docker-Socket fehlt; kein erreichbarer Docker-Daemon an diesem Pfad.")
            continue
        except (json.JSONDecodeError, KeyError, TypeError):
            raise SetupError("Docker lieferte unerwartete Metadaten; keine automatische Änderung.")
        except PermissionError:
            inaccessible = True
            require(not explicit, "Der ausgewählte Docker-Socket oder sein Pfad ist nicht zugänglich.")
    require(records, "Kein erreichbarer lokaler Docker-Daemon gefunden. Docker starten oder den lokalen Socket mit --docker-socket angeben.")
    require(not inaccessible, "Nicht alle gefundenen Socket-Pfade waren zugänglich; expliziten --docker-socket verwenden.")
    # One Docker daemon can expose several local Unix sockets. Do not mistake
    # aliases for multiple hosts, and prefer an alias with valid socket mapping.
    by_daemon = {}
    for record in records:
        previous = by_daemon.get(record["daemon_id"])
        if previous is not None:
            require(all(previous[key] == record[key] for key in
                        ("directory", "proxy_exists", "proxy_running", "discovery_source", "collisions")),
                    "Der Zustand eines mehrfach erreichbaren Docker-Daemons hat sich während der Erkennung geändert; erneut ausführen.")
        if previous is None or previous["mapping_error"] and not record["mapping_error"]:
            by_daemon[record["daemon_id"]] = record
    records = list(by_daemon.values())
    matches = [record for record in records if record["proxy_exists"]]
    if not matches:
        matches = [record for record in records if record["discovery_source"] in {"sidecar", "coolify"}]
    if not matches:
        require(not unavailable, "Ein lokaler Docker-Socket antwortet nicht; vor einer Ersteinrichtung den gewünschten Daemon mit --docker-socket auswählen.")
        matches = records
    require(len(matches) == 1, "Mehrere passende Docker-Daemons gefunden. Den gewünschten lokalen Socket mit --docker-socket auswählen.")
    selected = matches[0]
    require(not selected["mapping_error"], selected["mapping_error"] or "Ungültige Docker-Socket-Zuordnung.")
    require(not selected["collisions"], "Ein reservierter Proxy-Containername gehört zu einem anderen Projekt: " + ", ".join(selected["collisions"]))
    if selected["directory"] is not None:
        directory = Path(selected["directory"])
        require(requested_directory is None or requested_directory == directory,
                "--proxy-dir darf das Datenverzeichnis eines vorhandenen Proxy-Dienstes nicht ändern.")
    else:
        directory = requested_directory or Path("/data/coolify/proxy")
    selected["directory"] = str(directory)
    owners = (0, selected["daemon_uid"])
    controller_root = controller_root_for(directory)
    selected["directory_exists"] = discovery_directory_exists(directory, owners, controller_root)
    selected["dynamic_exists"] = discovery_directory_exists(directory / "dynamic", owners, controller_root)
    # Existing but invalid file types are deliberately not treated as absence.
    selected["compose_exists"] = any(os.path.lexists(directory / name) for name in ("docker-compose.yml", "docker-compose.yaml"))
    network = docker_call(binary, selected["socket"], ["network", "inspect", "coolify", "--format", "{{json .Name}}"],
                          allow_failure=True, timeout=12)
    if network.returncode == 0:
        require(json.loads(network.stdout) == "coolify", "Unerwartete Antwort für das coolify-Netzwerk.")
        selected["coolify_network_exists"] = True
    else:
        networks = docker_call(binary, selected["socket"], ["network", "ls", "--format", "{{.Name}}"], timeout=12).stdout.splitlines()
        require("coolify" not in networks, "Das bestehende coolify-Netzwerk konnte nicht sicher geprüft werden.")
        selected["coolify_network_exists"] = False
    selected.pop("mapping_error")
    selected.pop("collisions")
    return selected


def merge_environment(original, settings):
    try:
        text = original.decode("utf-8") if original is not None else ""
    except UnicodeDecodeError:
        raise SetupError("Die vorhandene .env ist kein UTF-8-Text.")
    require("\x00" not in text, "Die vorhandene .env enthält Nullbytes.")
    starts, ends = text.count(BEGIN), text.count(END)
    require(starts == ends and starts <= 1, "Uneindeutiger verwalteter .env-Abschnitt; keine Änderung.")
    if starts:
        start, end = text.index(BEGIN), text.index(END)
        require(start < end, "Ungültiger verwalteter .env-Abschnitt.")
        text = text[:start] + text[end + len(END):]
    for key in KEYS:
        require(not re.search(r"(?m)^\s*(?:export\s+)?" + key + r"\s*=", text),
                "Ein verwalteter Proxy-Wert existiert außerhalb des verwalteten Abschnitts: " + key)
    if text and not text.endswith("\n"):
        text += "\n"
    values = (settings["socket"], settings["user"], settings["directory"])
    return (text + BEGIN + "".join(k + "=" + v + "\n" for k, v in zip(KEYS, values)) + END).encode()


def write_atomic(path, data, mode, owner=(0, 0), backup_dir=None, allowed_owners=(0,), controller_root=None):
    with directory_fd(path.parent, allowed_owners=allowed_owners, controller_root=controller_root) as parent_fd:
        previous, info = regular_bytes(path, missing=True, dir_fd=parent_fd)
        if previous == data and info and stat.S_IMODE(info.st_mode) == mode and (info.st_uid, info.st_gid) == owner:
            return False
        if info is not None and backup_dir is not None:
            name = str(path).lstrip("/").replace("/", "__") + ".bak"
            with directory_fd(backup_dir) as backup_fd:
                fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=backup_fd)
                with os.fdopen(fd, "wb") as stream:
                    stream.write(previous)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.fsync(backup_fd)
        temporary = ".proxy-prep-" + secrets.token_hex(12)
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode, dir_fd=parent_fd)
        try:
            os.fchmod(fd, mode)
            os.fchown(fd, *owner)
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            os.fsync(parent_fd)
        finally:
            try:
                os.unlink(temporary, dir_fd=parent_fd)
            except FileNotFoundError:
                pass
        return True


def environment_owner(info, settings, directory_info):
    if not settings["rootless"]:
        return (info.st_uid, info.st_gid) if info else (directory_info.st_uid, directory_info.st_gid)
    uid, gid = settings["daemon_uid"], settings["daemon_gid"]
    require(directory_info.st_uid == uid,
            "Rootless-Proxy-Verzeichnis muss dem erkannten Docker-Benutzer gehören; sonst ist der Compose-Ausführungsbenutzer unklar.")
    if info is None or info.st_uid == uid:
        return (uid, info.st_gid if info else gid)
    readable = bool(info.st_mode & 0o004 or (info.st_gid == gid and info.st_mode & 0o040))
    require(info.st_uid == 0 and readable,
            "Vorhandene root-private .env ist für den Rootless-Benutzer nicht lesbar; Berechtigungen werden nicht eigenmächtig erweitert.")
    return uid, gid


def validate_log_owner(settings):
    if not settings["rootless"]:
        return
    with directory_fd(Path(settings["directory"]), allowed_owners=(0, settings["daemon_uid"]),
                      controller_root=controller_root_for(settings["directory"])) as parent_fd:
        try:
            info = os.stat("access.log", dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            return
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                "Rootless-Access-Log muss eine reguläre Datei ohne Hardlinks sein.")
        require((info.st_uid, info.st_gid) == (settings["daemon_uid"], settings["daemon_gid"]),
                "Rootless-Access-Log hat andere Eigentümer als der Docker-Benutzer; keine automatische Rechteänderung.")


def hook_source(binary, settings):
    constants = {"docker": str(binary), "socket": settings["socket"], "daemon_id": settings["daemon_id"], "directory": settings["directory"]}
    return ("#!" + str(Path(sys.executable).resolve()) + "\n" + '''# Generated by setup-coolify-proxy.sh; do not edit.
import json, os, stat, subprocess, sys
from pathlib import Path
SETTINGS = ''' + repr(constants) + '''
ENV = {k:v for k,v in os.environ.items() if not k.startswith("DOCKER_")}
ENV["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin"
def docker(args):
    result = subprocess.run([SETTINGS["docker"], "--host=unix://"+SETTINGS["socket"], *args],
                            capture_output=True, text=True, timeout=15, env=ENV)
    if result.returncode:
        raise RuntimeError("Docker-Abfrage fehlgeschlagen")
    return result.stdout.strip()
def ready():
    if docker(["info", "--format", "{{.ID}}"] ) != SETTINGS["daemon_id"]:
        raise RuntimeError("Docker-Daemon stimmt nicht mehr mit der Einrichtung überein")
    old = docker(["ps", "--filter", "name=^/coolify-proxy-logrotate$", "--format", "{{.Names}}"])
    if old:
        print("Host-Rotation wartet: alter Coolify-Rotationscontainer läuft noch.", file=sys.stderr)
        return False
    running = docker(["inspect", "--type=container", "--format", "{{.State.Running}}", "coolify-proxy"])
    if running != "true":
        return False
    mounts = json.loads(docker(["inspect", "--type=container", "--format", "{{json .Mounts}}", "coolify-proxy"]))
    if not any(m.get("Type")=="bind" and m.get("Destination", "").rstrip("/")=="/traefik"
               and str(Path(m.get("Source", "")).resolve())==SETTINGS["directory"] for m in mounts):
        raise RuntimeError("Proxy-Logverzeichnis stimmt nicht mehr mit der Einrichtung überein")
    path = Path(SETTINGS["directory"]) / "access.log"
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise RuntimeError("Access-Log ist keine reguläre Datei ohne Hardlinks")
    return True
try:
    mode = sys.argv[1] if len(sys.argv)==2 else "invalid"
    if mode not in {"check", "pre", "reopen"}:
        raise RuntimeError("Ungültiger Hook-Aufruf")
    if not ready():
        sys.exit(1)
    if mode == "reopen":
        docker(["kill", "--signal=USR1", "coolify-proxy"])
except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired):
    print("Coolify-Logrotation: sichere Prüfung oder USR1 fehlgeschlagen; Journal prüfen.", file=sys.stderr)
    sys.exit(255 if len(sys.argv)>1 and sys.argv[1]=="check" else 1)
''').encode()


def rendered_files(binary, logrotate, settings):
    data = settings["directory"]
    python = str(Path(sys.executable).resolve())
    rotate_as = (":" + str(settings["daemon_uid"]) + " :" + str(settings["daemon_gid"])
                 if settings["rootless"] else "root root")
    configuration = f'''# Generated by setup-coolify-proxy.sh. Separate from /etc/logrotate.d.
{data}/access.log {{
    daily
    maxsize 20M
    rotate 7
    missingok
    notifempty
    compress
    delaycompress
    create 0640
    su {rotate_as}
    sharedscripts
    prerotate
        {python} {HOOK} pre
    endscript
    postrotate
        {python} {HOOK} reopen
    endscript
}}
'''
    service = f'''[Unit]
Description=Rotate Coolify proxy logs using the detected Docker endpoint
After=network.target
ConditionPathExists={data}/access.log

[Service]
Type=oneshot
User=root
Group=root
StateDirectory=coolify-proxy-security
StateDirectoryMode=0700
ExecCondition={python} {HOOK} check
ExecStart={logrotate} --state {STATE_DIR}/logrotate.status {CONFIG_DIR}/logrotate.conf
TimeoutStartSec=90
Nice=10
NoNewPrivileges=true
PrivateTmp=true
SyslogIdentifier=coolify-proxy-logrotate
'''
    timer = '''[Unit]
Description=Check Coolify proxy access logs every ten minutes

[Timer]
OnCalendar=*-*-* *:00/10:00
AccuracySec=30s
Persistent=true
Unit=coolify-proxy-logrotate.service

[Install]
WantedBy=timers.target
'''
    return {HOOK: (hook_source(binary, settings), 0o700),
            CONFIG_DIR / "logrotate.conf": (configuration.encode(), 0o600),
            UNIT_DIR / SERVICE: (service.encode(), 0o644),
            UNIT_DIR / TIMER: (timer.encode(), 0o644)}


def install_logrotate(check):
    path = shutil.which("logrotate")
    if path:
        return safe_path(Path(path).resolve(), "logrotate")
    require(not check, "logrotate fehlt. --check installiert keine Pakete; normaler Lauf installiert es automatisch.")
    for manager in ("apt-get", "dnf", "yum"):
        binary = shutil.which(manager)
        if binary:
            environment = clean_env()
            environment["DEBIAN_FRONTEND"] = "noninteractive"
            commands = ([[binary, "update"], [binary, "install", "-y", "--no-install-recommends", "logrotate"]]
                        if manager == "apt-get" else [[binary, "install", "-y", "logrotate"]])
            for command in commands:
                try:
                    result = subprocess.run(command, env=environment, timeout=600, check=False)
                except (OSError, subprocess.TimeoutExpired):
                    raise SetupError("Automatische Installation von logrotate fehlgeschlagen oder Zeitlimit erreicht.")
                require(result.returncode == 0, "Automatische Installation von logrotate fehlgeschlagen.")
            path = shutil.which("logrotate")
            require(path, "logrotate ist nach der Paketinstallation nicht auffindbar.")
            return safe_path(Path(path).resolve(), "logrotate")
    raise SetupError("logrotate fehlt; automatische Installation unterstützt apt-get, dnf und yum.")


# Lifecycle of the saved Coolify proxy project. Never stop unrelated workloads.
SERVICE_NAMES = {"traefik": PROXY, "socket-proxy": "coolify-proxy-socket", "traefik-logrotate": OLD_ROTATOR}
PROJECT = "coolify-proxy"
ATTEMPT_LABEL = "io.coolify-proxy-security.setup-attempt"


def compose_command(binary, settings, compose_file, env_file, arguments):
    return [str(binary), "--host=unix://" + settings["socket"], "compose",
            "--project-name", PROJECT, "--project-directory", settings["directory"],
            "--env-file", str(env_file), "-f", str(compose_file), *arguments]


def saved_compose(settings):
    directory = Path(settings["directory"])
    files = [directory / name for name in ("docker-compose.yml", "docker-compose.yaml")]
    present = [path for path in files if path.exists()]
    require(len(present) == 1, "Genau eine gespeicherte docker-compose.yml oder docker-compose.yaml wird benötigt.")
    content, info = regular_bytes(present[0], allowed_owners=(0, settings["daemon_uid"]),
                                  controller_root=controller_root_for(directory))
    require(environment_owner_allowed(info.st_uid, settings), "Unerwarteter Eigentümer der gespeicherten Compose.")
    return present[0], content


def validate_compose_model(model, settings):
    require(isinstance(model, dict) and model.get("name") == PROJECT,
            "Die gespeicherte Compose muss zum Projekt coolify-proxy gehören.")
    services = model.get("services")
    require(isinstance(services, dict) and set(services) == {"traefik", "socket-proxy"},
            "Zuerst die mitgelieferte Compose mit genau traefik und socket-proxy in Coolify speichern. Der alte Rotationscontainer wird vom Skript abgelöst.")
    for service, value in services.items():
        require(isinstance(value, dict) and value.get("container_name") == SERVICE_NAMES[service],
                "Unerwarteter Containername im Proxy-Projekt: " + service)
        labels = value.get("labels", {})
        require(isinstance(labels, dict) and str(labels.get("coolify.managed")).lower() == "true",
                "Coolify-Verwaltungslabel fehlt: " + service)
        require(value.get("image") and not any(value.get(key) for key in ("build", "profiles", "volumes_from", "develop")),
                "Der Proxy benötigt unmittelbar startbare Images ohne Builds, Profile oder volumes_from.")
        require(not value.get("privileged") and not value.get("pid", "").startswith("container:")
                and not value.get("ipc", "").startswith(("container:", "service:"))
                and not value.get("network_mode", "").startswith(("container:", "service:")),
                "Nicht unterstützte gemeinsame Container-Namespaces im Proxy-Projekt.")
        for dependency in value.get("depends_on", {}):
            require(dependency in services, "Eine Proxy-Abhängigkeit liegt außerhalb des geprüften Projekts.")
    proxy = services["traefik"]
    require(str(proxy.get("labels", {}).get("coolify.proxy")).lower() == "true", "Coolify-Proxy-Label fehlt.")
    mounts = proxy.get("volumes", [])
    require(any(m.get("type") == "bind" and m.get("target", "").rstrip("/") == "/traefik"
                and m.get("source") == settings["directory"] for m in mounts),
            "Die gespeicherte Compose verwendet ein anderes Traefik-Datenverzeichnis.")
    require("coolify" in proxy.get("networks", {}) and model.get("networks", {}).get("coolify", {}).get("external") is True,
            "Das vorhandene externe coolify-Netz muss erhalten bleiben.")
    health = proxy.get("healthcheck", {})
    require(health.get("test") and not health.get("disable") and health["test"][0] != "NONE",
            "Traefik benötigt einen aktiven Container-Healthcheck.")
    if "socket-proxy" in services:
        sidecar = services["socket-proxy"]
        require(not sidecar.get("ports") and not sidecar.get("network_mode"), "Der Socket-Proxy darf keine Hostports oder Host-Netze öffnen.")
        require(any(m.get("type") == "bind" and m.get("source") == settings["socket"]
                    and m.get("target") == "/var/run/docker.sock" and m.get("read_only") is True
                    for m in sidecar.get("volumes", [])),
                "Der Socket-Proxy benötigt genau den ermittelten Docker-Socket als schreibgeschützten Mount.")
        require(sidecar.get("user") == settings["user"], "Die Socket-Benutzerzuordnung stimmt nicht mit dem Daemon überein.")
    return services


def endpoint_config(endpoint, old_id=None):
    """Keep deliberate endpoint configuration, never stale allocated IP/endpoint IDs."""
    result = {key: copy.deepcopy(endpoint[key]) for key in
              ("IPAMConfig", "Links", "DriverOpts", "GwPriority") if endpoint.get(key) is not None}
    aliases = [alias for alias in (endpoint.get("Aliases") or [])
               if alias and alias not in {old_id, old_id[:12] if old_id else None}]
    if aliases:
        result["Aliases"] = aliases
    return result


def restore_container_payload(snapshot):
    config = copy.deepcopy(snapshot["Config"])
    config["Image"] = snapshot["Image"]
    host = copy.deepcopy(snapshot["HostConfig"])
    require(not host.get("AutoRemove") and not host.get("VolumesFrom"),
            "Automatisch entfernte Container oder volumes_from können nicht sicher wiederhergestellt werden.")
    for key in ("NetworkMode", "IpcMode", "PidMode"):
        require(not str(host.get(key, "")).startswith("container:"),
                "Container-Namespace-Abhängigkeiten werden nicht automatisch neu aufgebaut.")
    # Docker's Config.Volumes alone would create NEW anonymous volumes.
    # Reuse every observed volume by its actual name, including anonymous ones.
    volumes = {mount["Destination"]: mount for mount in snapshot.get("Mounts", []) if mount.get("Type") == "volume"}
    for mount in volumes.values():
        require(mount.get("Name"), "Der Name eines bestehenden Volumes fehlt.")
    existing = {mount.get("Target"): mount for mount in host.get("Mounts", [])}
    for target, mount in volumes.items():
        value = existing.get(target, {"Type": "volume", "Target": target, "ReadOnly": not mount.get("RW", True)})
        value["Source"] = mount["Name"]
        value["Type"] = "volume"
        existing[target] = value
    if volumes:
        def bind_target(value):
            parts = value.split(":")
            return parts[1] if len(parts) > 1 else parts[0]
        host["Binds"] = [value for value in (host.get("Binds") or []) if bind_target(value) not in volumes]
        host["Mounts"] = list(existing.values())
    config["HostConfig"] = host
    endpoints = snapshot.get("NetworkSettings", {}).get("Networks", {})
    config["NetworkingConfig"] = {"EndpointsConfig": {name: endpoint_config(value, snapshot.get("Id"))
                                                       for name, value in endpoints.items()}}
    return config


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=60)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def engine_request(settings, version, method, path, body=None):
    connection = UnixHTTPConnection(settings["socket"])
    try:
        data = json.dumps(body).encode() if body is not None else None
        connection.request(method, "/v" + version + path, body=data,
                           headers={"Content-Type": "application/json"} if body is not None else {})
        response = connection.getresponse()
        content = response.read(8 * 1024 * 1024 + 1)
        require(200 <= response.status < 300 and len(content) <= 8 * 1024 * 1024,
                "Eine lokale Docker-Wiederherstellungsoperation ist fehlgeschlagen.")
        return json.loads(content) if content else None
    except (OSError, http.client.HTTPException, ValueError):
        raise SetupError("Die lokale Docker-API konnte den Wiederherstellungsschritt nicht abschließen.")
    finally:
        connection.close()


class ProxyLifecycle:
    def __init__(self, binary, settings, model, compose_file, env_path):
        self.binary, self.settings, self.model = binary, settings, model
        self.compose_file, self.env_path = compose_file, env_path
        self.services = validate_compose_model(model, settings)
        self.before, self.expected_images, self.candidates = {}, {}, {}
        self.route_networks = {}
        self.version = None
        self.changed = False
        self.attempt = secrets.token_hex(16)
        self.override_file = Path(env_path).parent / "attempt.compose.json"

    def docker(self, arguments, **kwargs):
        return docker_call(self.binary, self.settings["socket"], arguments, **kwargs)

    def compose(self, arguments, **kwargs):
        extra = ["-f", str(self.override_file)] if self.override_file.exists() else []
        return run(compose_command(self.binary, self.settings, self.compose_file, self.env_path, extra + arguments), **kwargs)

    def inspect(self, name):
        result = self.docker(["inspect", "--type=container", name], allow_failure=True)
        if result.returncode:
            # Differentiate missing containers from an unavailable daemon.
            self.check_daemon()
            names = self.docker(["ps", "-a", "--format", "{{.Names}}"]).stdout.splitlines()
            require(name not in names, "Ein vorhandener Proxy-Container konnte nicht geprüft werden.")
            return None
        parsed = json.loads(result.stdout)
        require(len(parsed) == 1 and parsed[0].get("Name") == "/" + name, "Unerwartete Docker-Containerantwort.")
        return parsed[0]

    def check_daemon(self):
        current = self.docker(["info", "--format", "{{.ID}}"], timeout=12).stdout.strip()
        require(current == self.settings["daemon_id"], "Der Docker-Daemon hat sich seit der Prüfung geändert.")

    def validate_container(self, value, service):
        labels = value.get("Config", {}).get("Labels") or {}
        require(labels.get("com.docker.compose.project") == PROJECT
                and labels.get("com.docker.compose.service") == service
                and labels.get("coolify.managed") == "true",
                "Der Containername gehört nicht zum erwarteten Coolify-Proxy-Projekt: " + SERVICE_NAMES[service])
        require(labels.get("com.docker.compose.project.working_dir") == self.settings["directory"],
                "Ein Proxy-Container stammt aus einem anderen Compose-Verzeichnis.")

    def prepare(self):
        self.check_daemon()
        self.version = self.docker(["version", "--format", "{{.Server.APIVersion}}"], timeout=12).stdout.strip()
        require(re.fullmatch(r"1\.[0-9]+", self.version), "Docker-API-Version konnte nicht bestimmt werden.")
        swarm = self.docker(["info", "--format", "{{.Swarm.LocalNodeState}}"], timeout=12).stdout.strip()
        require(swarm == "inactive", "Dieses Skript ist für Docker Compose vorgesehen, nicht für Docker Swarm.")
        for service, name in SERVICE_NAMES.items():
            value = self.inspect(name)
            if value is None:
                continue
            self.validate_container(value, service)
            require(not value.get("State", {}).get("Paused"),
                    "Ein betroffener Container ist ausdrücklich pausiert; diese Pause wird nicht automatisch aufgehoben.")
            restore_container_payload(value)  # Reject unsupported recovery shapes before stopping anything.
            self.before[service] = value
        # An empty or stopped project is an installation/repair case. Only the
        # newly started target is required to pass its readiness checks.
        self.discover_route_networks()
        self.check_networks()
        return self.before

    def discover_route_networks(self):
        """Recover only provable backend networks when the proxy no longer exists."""
        if "traefik" in self.before:
            return
        identities = self.docker(["ps", "--quiet", "--filter", "label=coolify.managed=true",
                                  "--filter", "label=traefik.enable=true"]).stdout.split()
        template = ('{"labels":{{json .Config.Labels}},'
                    '"networks":{{json .NetworkSettings.Networks}}}')
        for identity in identities:
            require(re.fullmatch(r"[a-f0-9]{12,64}", identity), "Unerwartete Backend-Container-ID.")
            result = self.docker(["inspect", "--type=container", "--format", template, identity])
            value = json.loads(result.stdout)
            labels, networks = value.get("labels") or {}, value.get("networks") or {}
            require(labels.get("coolify.managed") == "true" and labels.get("traefik.enable") == "true",
                    "Eine Backend-Zuordnung hat sich während der Prüfung geändert.")
            selected = labels.get("traefik.docker.network")
            if selected:
                require(selected in networks, "Ein Backend nennt ein Traefik-Netz, an dem es nicht angeschlossen ist.")
            elif "coolify" in networks:
                selected = "coolify"
            elif len(networks) == 1:
                selected = next(iter(networks))
            else:
                report("Hinweis: Ein Backend mit mehreren Netzen benötigt traefik.docker.network für die automatische Zuordnung.")
                continue
            require(selected not in {"none", "host", "bridge"}, "Ein Backend verwendet kein geeignetes benutzerdefiniertes Proxy-Netz.")
            network_id = networks[selected].get("NetworkID")
            require(network_id, "Eine Backend-Netzwerk-ID fehlt.")
            previous = self.route_networks.get(selected)
            require(not previous or previous["NetworkID"] == network_id, "Eine Backend-Netzwerk-ID hat sich geändert.")
            self.route_networks[selected] = {"NetworkID": network_id}

    def check_networks(self):
        expected = {name: endpoint["NetworkID"] for name, endpoint in self.route_networks.items()}
        for value in self.before.values():
            for name, endpoint in value.get("NetworkSettings", {}).get("Networks", {}).items():
                require(endpoint.get("NetworkID"), "Netzwerk-ID fehlt am Ausgangsproxy.")
                require(name not in expected or expected[name] == endpoint["NetworkID"], "Uneindeutige Netzwerk-ID.")
                expected[name] = endpoint["NetworkID"]
        for name, identity in expected.items():
            current = self.docker(["network", "inspect", "--format", "{{.Id}}", name], timeout=12).stdout.strip()
            require(current == identity, "Ein bestehendes Proxy-Netzwerk wurde ersetzt oder entfernt: " + name)

    def pull(self):
        override = {"services": {name: {"labels": {ATTEMPT_LABEL: self.attempt}} for name in self.services}}
        fd = os.open(self.override_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as stream:
            json.dump(override, stream)
        self.compose(["pull", *self.services], timeout=900)
        for service, value in self.services.items():
            identity = self.docker(["image", "inspect", "--format", "{{.Id}}", value["image"]], timeout=30).stdout.strip()
            require(re.fullmatch(r"sha256:[a-f0-9]{64}", identity), "Ein heruntergeladenes Image konnte nicht eindeutig geprüft werden.")
            self.expected_images[service] = identity

    def unchanged(self):
        self.check_daemon()
        self.check_networks()
        for service, name in SERVICE_NAMES.items():
            current = self.inspect(name)
            previous = self.before.get(service)
            require((current or {}).get("Id") == (previous or {}).get("Id"),
                    "Ein anderer Prozess hat einen Proxy-Container verändert; erneut ausführen.")
            if previous and not previous.get("State", {}).get("Restarting"):
                require(current["State"].get("Running") == previous["State"].get("Running"),
                        "Der Zustand eines Proxy-Containers hat sich während der Prüfung geändert.")

    def stop(self):
        self.unchanged()
        self.changed = True  # A failed/timeout stop may still have stopped its container.
        for service in ("traefik", "traefik-logrotate", "socket-proxy"):
            value = self.before.get(service)
            if value and (value["State"].get("Running") or value["State"].get("Restarting")):
                self.docker(["stop", "--time", "60", value["Id"]], timeout=90)
        for service, value in self.before.items():
            current = self.inspect(SERVICE_NAMES[service])
            require(current and current["Id"] == value["Id"] and not current["State"].get("Running"),
                    "Ein betroffener Proxy-Container wurde nicht kontrolliert gestoppt.")

    def reconnect(self, service, current):
        previous = self.before.get(service)
        if previous is None:
            if service != "traefik" or not self.route_networks:
                return
            previous = {"Id": None, "NetworkSettings": {"Networks": self.route_networks}}
        self.check_networks()
        old_networks = previous.get("NetworkSettings", {}).get("Networks", {})
        current_networks = current.get("NetworkSettings", {}).get("Networks", {})
        for name, endpoint in old_networks.items():
            desired = endpoint_config(endpoint, previous["Id"])
            attached = current_networks.get(name)
            if attached:
                require(attached.get("NetworkID") == endpoint["NetworkID"], "Proxy-Netzwerk-ID stimmt nicht überein.")
                aliases_ok = set(desired.get("Aliases", [])).issubset(attached.get("Aliases") or [])
                ipam_ok = not desired.get("IPAMConfig") or desired["IPAMConfig"] == attached.get("IPAMConfig")
                options_ok = all(not desired.get(key) or desired[key] == attached.get(key)
                                 for key in ("Links", "DriverOpts", "GwPriority"))
                if aliases_ok and ipam_ok and options_ok:
                    continue
                desired["Aliases"] = sorted(set(desired.get("Aliases", [])) | set(attached.get("Aliases") or []))
                engine_request(self.settings, self.version, "POST", "/networks/" + quote(endpoint["NetworkID"], safe="") + "/disconnect",
                               {"Container": current["Id"], "Force": False})
            engine_request(self.settings, self.version, "POST", "/networks/" + quote(endpoint["NetworkID"], safe="") + "/connect",
                           {"Container": current["Id"], "EndpointConfig": desired})
        final = self.inspect(SERVICE_NAMES[service])
        require(final and final["Id"] == current["Id"], "Der Proxy wurde während der Netzwerkwiederherstellung ersetzt.")
        final_networks = final.get("NetworkSettings", {}).get("Networks", {})
        for name, endpoint in old_networks.items():
            attached = final_networks.get(name, {})
            desired = endpoint_config(endpoint, previous["Id"])
            require(attached.get("NetworkID") == endpoint["NetworkID"]
                    and set(desired.get("Aliases", [])).issubset(attached.get("Aliases") or [])
                    and (not desired.get("IPAMConfig") or desired["IPAMConfig"] == attached.get("IPAMConfig")),
                    "Eine ursprüngliche Proxy-Netzwerkanbindung konnte nicht bestätigt werden: " + name)

    def wait_healthy(self, service, expected_id=None, timeout=180):
        deadline = time.monotonic() + timeout
        healthy_count = 0
        while time.monotonic() < deadline:
            current = self.inspect(SERVICE_NAMES[service])
            require(current is not None, "Ein erwarteter Proxy-Dienst fehlt: " + service)
            self.validate_container(current, service)
            if expected_id:
                require(current["Id"] == expected_id, "Ein anderer Prozess hat einen gestarteten Proxy-Dienst ersetzt.")
            state = current["State"]
            healthy = state.get("Running") and not state.get("Restarting") and state.get("Health", {}).get("Status", "healthy") == "healthy"
            healthy_count = healthy_count + 1 if healthy else 0
            if healthy_count >= 2:
                return current
            time.sleep(2)
        raise SetupError("Der Proxy-Dienst wurde nicht innerhalb des Zeitlimits gesund: " + service)

    def start(self):
        self.compose(["up", "-d", "--pull", "never", "--no-build", *self.services], timeout=240)
        self.check_daemon()
        for service in self.services:
            current = self.inspect(SERVICE_NAMES[service])
            require(current is not None, "Ein gestarteter Proxy-Dienst fehlt.")
            self.validate_container(current, service)
            require(current["Image"] == self.expected_images[service]
                    and current.get("Config", {}).get("Labels", {}).get(ATTEMPT_LABEL) == self.attempt,
                    "Der Proxy verwendet ein unerwartetes Image oder stammt nicht aus diesem Startversuch.")
            self.candidates[service] = current["Id"]
            if service == "traefik":
                self.reconnect(service, current)
        for service in self.services:
            self.wait_healthy(service, self.candidates[service])
        self.check_networks()
        # The deprecated rotator must not return after a host/daemon reboot.
        # Keep its container and volumes available for recovery, never delete it.
        if "traefik-logrotate" in self.before and "traefik-logrotate" not in self.services:
            self.docker(["update", "--restart=no", self.before["traefik-logrotate"]["Id"]], timeout=30)

    def rollback(self, skip_legacy=False):
        """Restore original runtime; the canonical desired YAML remains in Coolify."""
        self.check_daemon()
        failures = []
        # Ownership is proven by a unique per-attempt label, including partial up failures.
        for service in ("traefik", "traefik-logrotate", "socket-proxy"):
            if skip_legacy and service == "traefik-logrotate":
                continue
            try:
                current = self.inspect(SERVICE_NAMES[service])
                previous = self.before.get(service)
                if current is None or previous and current["Id"] == previous["Id"]:
                    continue
                self.validate_container(current, service)
                require(current.get("Config", {}).get("Labels", {}).get(ATTEMPT_LABEL) == self.attempt
                        and service in self.services
                        and (service not in self.candidates or current["Id"] == self.candidates[service]),
                        "Ein unerwarteter Container verhindert die sichere Wiederherstellung; kein fremder Container wurde entfernt.")
                if current["State"].get("Running"):
                    self.docker(["stop", "--time", "60", current["Id"]], timeout=90)
                self.docker(["rm", current["Id"]], timeout=30)  # Never -v: preserve all existing volumes.
            except Exception:
                failures.append(service + ": Kandidat konnte nicht sicher entfernt werden")
        for service in ("socket-proxy", "traefik", "traefik-logrotate"):
            if skip_legacy and service == "traefik-logrotate":
                continue
            previous = self.before.get(service)
            if previous is None:
                continue
            try:
                current = self.inspect(SERVICE_NAMES[service])
                if current is None:
                    self.check_networks()
                    payload = restore_container_payload(previous)
                    result = engine_request(self.settings, self.version, "POST",
                                            "/containers/create?name=" + quote(SERVICE_NAMES[service], safe=""), payload)
                    require(result and result.get("Id"), "Ein ursprünglicher Proxy-Container konnte nicht wieder angelegt werden.")
                    current = self.inspect(SERVICE_NAMES[service])
                    require(current and current["Id"] == result["Id"], "Unerwarteter Container bei der Wiederherstellung.")
                else:
                    require(current["Id"] == previous["Id"], "Ein unerwarteter Container belegt den ursprünglichen Namen.")
                self.reconnect(service, current)
                policy = previous["HostConfig"].get("RestartPolicy", {})
                name = policy.get("Name", "no") or "no"
                if name == "on-failure" and policy.get("MaximumRetryCount"):
                    name += ":" + str(policy["MaximumRetryCount"])
                self.docker(["update", "--restart=" + name, current["Id"]], timeout=30)
                if previous["State"].get("Running"):
                    if not current["State"].get("Running"):
                        self.docker(["start", current["Id"]], timeout=60)
                    previous_state = previous.get("State", {})
                    if (not previous_state.get("Restarting") and
                            previous_state.get("Health", {}).get("Status", "healthy") == "healthy"):
                        self.wait_healthy(service, current["Id"])
                    else:
                        restored = self.inspect(SERVICE_NAMES[service])
                        require(restored and restored["Id"] == current["Id"] and
                                (restored["State"].get("Running") or restored["State"].get("Restarting")),
                                "Der zuvor bereits fehlerhafte Dienst konnte nicht wieder gestartet werden.")
                elif current["State"].get("Running"):
                    self.docker(["stop", "--time", "60", current["Id"]], timeout=90)
            except Exception:
                failures.append(service + ": ursprünglicher Zustand nicht vollständig wiederhergestellt")
        require(not failures, "Automatische Wiederherstellung unvollständig: " + "; ".join(failures))


def capture_files(paths, settings):
    captured = {}
    for path in paths:
        is_project = path.parent == Path(settings["directory"])
        data, info = regular_bytes(path, missing=True,
                                  allowed_owners=(0, settings["daemon_uid"]) if is_project else (0,),
                                  controller_root=controller_root_for(path.parent) if is_project else None)
        captured[path] = (data, stat.S_IMODE(info.st_mode) if info else None,
                          (info.st_uid, info.st_gid) if info else None)
    return captured


def restore_files(captured, written, settings):
    failures = []
    for path in reversed(written):
        try:
            original, mode, owner = captured[path]
            is_project = path.parent == Path(settings["directory"])
            kwargs = {"allowed_owners": (0, settings["daemon_uid"]) if is_project else (0,),
                      "controller_root": controller_root_for(path.parent) if is_project else None}
            if original is not None:
                write_atomic(path, original, mode, owner, **kwargs)
            else:
                with directory_fd(path.parent, **kwargs) as parent_fd:
                    try:
                        info = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
                        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "Eine geänderte Datei kann nicht sicher zurückgenommen werden.")
                        os.unlink(path.name, dir_fd=parent_fd)
                        os.fsync(parent_fd)
                    except FileNotFoundError:
                        pass
        except Exception:
            failures.append(str(path))
    require(not failures, "Einige Host-Dateien konnten nicht wiederhergestellt werden: " + ", ".join(failures))


def signal_abort(signum, frame):
    raise SetupError("Einrichtung durch Signal unterbrochen; automatische Wiederherstellung wird gestartet.")


def drain_rotation(timeout=30):
    # Let rename -> USR1 finish before replacing the hook/configuration.
    deadline = time.monotonic() + timeout
    while True:
        activity = run(["systemctl", "show", "--property=ActiveState", "--value", SERVICE], allow_failure=True).stdout.strip()
        if activity not in {"active", "activating", "deactivating", "reloading"}:
            return
        require(time.monotonic() < deadline, "Eine Logrotation ist noch aktiv; später erneut ausführen.")
        time.sleep(2)


def restore_timer(active, enabled):
    run(["systemctl", "daemon-reload"])
    # Remove enablement introduced by this attempt before restoring its kind.
    run(["systemctl", "disable", TIMER], allow_failure=True)
    run(["systemctl", "disable", "--runtime", TIMER], allow_failure=True)
    if enabled in {"enabled", "enabled-runtime"}:
        command = ["systemctl", "enable"]
        if enabled == "enabled-runtime":
            command.append("--runtime")
        run(command + [TIMER])
    else:
        run(["systemctl", "disable", TIMER], allow_failure=True)
    if active:
        run(["systemctl", "start", TIMER])
    else:
        run(["systemctl", "stop", TIMER], allow_failure=True)


# BEGIN EMBEDDED_BOOTSTRAP_RESOURCES
EMBEDDED_PROXY_COMPOSE = b'# setup-coolify-proxy.sh legt diese Compose bei fehlender Konfiguration selbst an.\n# Eine vorhandene Coolify-Konfiguration weiterhin in Coolify pflegen.\n# Das Skript setzt alle COOLIFY_PROXY_*-Werte und \xc3\xbcbernimmt Einrichtung/Stop/Start.\nname: coolify-proxy\n\nx-logging: &bounded-logging\n  driver: json-file\n  options:\n    max-size: "10m"\n    max-file: "3"\n\nnetworks:\n  coolify:\n    external: true\n    name: coolify\n  docker-api:\n    internal: true\n\nvolumes:\n  traefik-plugins:\n    name: coolify-proxy-plugins\n\nservices:\n  socket-proxy:\n    container_name: coolify-proxy-socket\n    image: wollomatic/socket-proxy:1.14.0\n    pull_policy: always\n    restart: unless-stopped\n    user: "${COOLIFY_PROXY_SOCKET_USER:?Zuerst setup-coolify-proxy.sh auf dem Host ausfuehren}"\n    read_only: true\n    cap_drop:\n      - ALL\n    security_opt:\n      - no-new-privileges:true\n    networks:\n      - docker-api\n    volumes:\n      - type: bind\n        source: ${COOLIFY_PROXY_DOCKER_SOCKET:?Zuerst setup-coolify-proxy.sh auf dem Host ausfuehren}\n        target: /var/run/docker.sock\n        read_only: true\n        bind:\n          create_host_path: false\n    command:\n      - \'-listenip=0.0.0.0\'\n      - \'-allowfrom=coolify-proxy\'\n      # $$ wird von Compose zum Regex-Endanker $.\n      - \'-allowHEAD=^/_ping$$\'\n      # Nur Discovery/Inspect/Events; keine Schreibmethoden, Execs oder Archive.\n      - \'-allowGET=^(/v[0-9]+\\.[0-9]+)?/(_ping|version|events|containers/json|containers/[a-zA-Z0-9_.-]+/json|networks|networks/[a-zA-Z0-9_.-]+)(\\?.*)?$$\'\n      - \'-allowhealthcheck\'\n      - \'-watchdoginterval=30\'\n      - \'-stoponwatchdog\'\n      - \'-loglevel=info\'\n      - \'-logjson\'\n    healthcheck:\n      test: ["CMD", "./healthcheck"]\n      interval: 10s\n      timeout: 5s\n      retries: 3\n      start_period: 10s\n    logging: *bounded-logging\n    labels:\n      - traefik.enable=false\n      - coolify.managed=true\n\n  traefik:\n    container_name: coolify-proxy\n    image: traefik:v3.8.0\n    pull_policy: always\n    restart: always\n    read_only: true\n    cap_drop:\n      - ALL\n    cap_add:\n      - NET_BIND_SERVICE\n      # Coolify verwendet unter anderem UID 9999 mit Verzeichnisrechten 0700.\n      # Erh\xc3\xa4lt Schreibzugriff auf ACME/Logs ohne bestehende Besitzer zu \xc3\xa4ndern.\n      - DAC_OVERRIDE\n    security_opt:\n      - no-new-privileges:true\n    stop_grace_period: 60s\n    extra_hosts:\n      - host.docker.internal:host-gateway\n    depends_on:\n      socket-proxy:\n        condition: service_healthy\n    networks:\n      - coolify\n      - docker-api\n    ports:\n      - \'80:80\'\n      - \'443:443\'\n      - \'443:443/udp\'\n    healthcheck:\n      test: ["CMD", "wget", "-q", "--spider", "http://127.0.0.1:8082/ping"]\n      interval: 10s\n      timeout: 3s\n      retries: 5\n      start_period: 30s\n    volumes:\n      - type: bind\n        source: ${COOLIFY_PROXY_DATA_DIR:-/data/coolify/proxy}\n        target: /traefik\n        bind:\n          create_host_path: false\n      - type: bind\n        source: ${COOLIFY_PROXY_DATA_DIR:-/data/coolify/proxy}/dynamic\n        target: /traefik/dynamic\n        read_only: true\n        bind:\n          create_host_path: false\n      - traefik-plugins:/plugins-storage\n    tmpfs:\n      - /tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777\n    command:\n      - \'--ping=true\'\n      - \'--ping.entrypoint=health\'\n      - \'--entrypoints.health.address=127.0.0.1:8082\'\n      - \'--api.dashboard=false\'\n      - \'--api.insecure=false\'\n      - \'--entrypoints.http.address=:80\'\n      - \'--entrypoints.https.address=:443\'\n      # Bei vorgeschaltetem Cloudflare Full (strict) verwenden.\n      # Traefiks ACME-HTTP-Challenge bleibt auf Port 80 erreichbar.\n      - \'--entrypoints.http.http.redirections.entrypoint.to=https\'\n      - \'--entrypoints.http.http.redirections.entrypoint.scheme=https\'\n      - \'--entrypoints.http.http.redirections.entrypoint.permanent=true\'\n      - \'--entrypoints.http.http.encodequerysemicolons=true\'\n      - \'--entrypoints.https.http.encodequerysemicolons=true\'\n      - \'--entrypoints.http.http2.maxConcurrentStreams=250\'\n      - \'--entrypoints.https.http2.maxConcurrentStreams=250\'\n      - \'--entrypoints.https.http3=true\'\n      - \'--providers.docker=true\'\n      - \'--providers.docker.endpoint=tcp://socket-proxy:2375\'\n      - \'--providers.docker.exposedbydefault=false\'\n      - \'--providers.file.directory=/traefik/dynamic/\'\n      - \'--providers.file.watch=true\'\n      - \'--certificatesresolvers.letsencrypt.acme.httpchallenge=true\'\n      - \'--certificatesresolvers.letsencrypt.acme.httpchallenge.entrypoint=http\'\n      - \'--certificatesresolvers.letsencrypt.acme.storage=/traefik/acme.json\'\n      - \'--experimental.plugins.bouncer.modulename=github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin\'\n      - \'--experimental.plugins.bouncer.version=v1.8.2\'\n      - \'--log.level=INFO\'\n      - \'--log.format=json\'\n      - \'--entrypoints.https.http.middlewares=security-global@file\'\n      - \'--accesslog=true\'\n      - \'--accesslog.filepath=/traefik/access.log\'\n      - \'--accesslog.format=json\'\n      - \'--accesslog.fields.headers.defaultmode=drop\'\n      - \'--accesslog.fields.headers.names.Cf-Connecting-Ip=keep\'\n      - \'--accesslog.fields.headers.names.Cf-Ipcountry=keep\'\n      - \'--accesslog.fields.headers.names.Cf-Cache-Status=keep\'\n      - \'--accesslog.fields.headers.names.Cf-Verified-Bot=keep\'\n      - \'--accesslog.fields.headers.names.Cf-Ray=keep\'\n      - \'--accesslog.fields.headers.names.X-Forwarded-For=keep\'\n      - \'--accesslog.fields.headers.names.User-Agent=keep\'\n      - \'--accesslog.fields.headers.names.Referer=keep\'\n    logging: *bounded-logging\n    labels:\n      - traefik.enable=false\n      - coolify.managed=true\n      - coolify.proxy=true\n'

# Embedded into setup-coolify-proxy.sh; uses that script's checked helpers.


def bootstrap_directory_policy(path, settings):
    """Ownership applies only to newly created components, never existing ones."""
    project = Path(settings["directory"])
    controller = controller_root_for(project)
    within_project = path == project or project in path.parents
    within_controller = controller is not None and (path == controller or controller in path.parents)
    if settings["rootless"]:
        if within_project or within_controller:
            return (settings["daemon_uid"], settings["daemon_gid"]), 0o700
        return (0, 0), 0o755
    if within_controller:
        return (9999, 0), 0o700
    # Ancestors outside Coolify's scoped UID9999 tree must remain root-owned.
    return (0, 0), 0o755 if path in Path(settings["directory"]).parents else 0o700


def bootstrap_rootless_access(path, settings, mode=os.X_OK):
    """Actually test the unprivileged identity; do not infer access from mode bits."""
    if not settings["rootless"]:
        return
    pid = os.fork()
    if pid == 0:
        try:
            os.setgroups([])
            os.setgid(settings["daemon_gid"])
            os.setuid(settings["daemon_uid"])
            accessible = os.access(str(path), mode, effective_ids=True)
            if accessible and Path(path).is_dir():
                os.chdir(path)
            os._exit(0 if accessible else 1)
        except BaseException:
            os._exit(1)
    _, status = os.waitpid(pid, 0)
    require(os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0,
            "Der Rootless-Docker-Benutzer kann den vorhandenen Pfad nicht benutzen: " + str(path)
            + ". Bestehende Rechte bleiben erhalten; einen zugänglichen --proxy-dir verwenden.")


def bootstrap_directory_plan(path, settings):
    path = safe_path(path, "Proxy-Verzeichnis")
    owners = (0, settings["daemon_uid"])
    controller = controller_root_for(settings["directory"])
    missing, current, nearest = [], Path("/"), Path("/")
    leaf_info = None
    for part in path.parts[1:]:
        current /= part
        if missing:
            missing.append(current)
            continue
        try:
            info = current.lstat()
        except FileNotFoundError:
            missing.append(current)
            continue
        require(stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o022
                and owner_allowed(info.st_uid, current, owners, controller),
                "Unsicherer bestehender Verzeichnispfad: " + str(current))
        nearest = current
        if current == path:
            leaf_info = info
    bootstrap_rootless_access(nearest, settings, os.X_OK)
    return missing, leaf_info


def bootstrap_create_directories(path, settings):
    """No-follow directory walk; initialize only components created by this call."""
    owners = (0, settings["daemon_uid"])
    controller = controller_root_for(settings["directory"])
    created, current = [], Path("/")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in path.parts[1:]:
            current /= part
            made = False
            try:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except FileNotFoundError:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                    made = True
                except FileExistsError:
                    pass
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            try:
                info = os.fstat(child)
                if made:
                    require(info.st_uid == os.geteuid() and stat.S_ISDIR(info.st_mode),
                            "Ein neues Verzeichnis hat sich während der Anlage geändert.")
                    owner, mode = bootstrap_directory_policy(current, settings)
                    os.fchown(child, *owner)
                    os.fchmod(child, mode)
                    os.fsync(child)
                    os.fsync(fd)
                    created.append(current)
                    info = os.fstat(child)
                require(stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o022
                        and owner_allowed(info.st_uid, current, owners, controller),
                        "Unsicherer Verzeichnispfad: " + str(current))
            except BaseException:
                os.close(child)
                raise
            os.close(fd)
            fd = child
    finally:
        os.close(fd)
    return created


def bootstrap_create_file(path, content, owner, settings):
    """Publish complete bytes only if the final name is still absent."""
    owners = (0, settings["daemon_uid"])
    controller = controller_root_for(settings["directory"])
    with directory_fd(path.parent, allowed_owners=owners, controller_root=controller) as parent_fd:
        temporary = ".proxy-bootstrap-" + secrets.token_hex(16)
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent_fd)
        try:
            os.fchmod(fd, 0o600)
            os.fchown(fd, *owner)
            with os.fdopen(fd, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            try:
                os.link(temporary, path.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd, follow_symlinks=False)
            except FileExistsError:
                raise SetupError("Eine andere Einrichtung hat inzwischen die Compose angelegt; vorhandene Datei bleibt erhalten.")
        finally:
            try:
                os.unlink(temporary, dir_fd=parent_fd)
            except FileNotFoundError:
                pass
            os.fsync(parent_fd)


def initialize_project(settings, compose_bytes, check=False):
    """Plan or create missing proxy files; preserve existing canonical YAML."""
    directory = safe_path(settings["directory"], "Proxy-Verzeichnis")
    require(directory != Path("/"), "Das Wurzelverzeichnis ist kein Proxy-Verzeichnis.")
    require(isinstance(compose_bytes, bytes) and compose_bytes, "Die eingebettete Proxy-Compose fehlt.")
    missing, directory_info = bootstrap_directory_plan(directory, settings)
    dynamic_missing, _ = bootstrap_directory_plan(directory / "dynamic", settings)
    missing_paths = list(dict.fromkeys([*missing, *dynamic_missing]))
    if directory_info is not None:
        project_owner = directory_info.st_uid, directory_info.st_gid
        if settings["rootless"]:
            require(directory_info.st_uid == settings["daemon_uid"],
                    "Ein bestehendes Rootless-Proxy-Verzeichnis muss dem ermittelten Docker-Benutzer gehören.")
    else:
        project_owner, _ = bootstrap_directory_policy(directory, settings)
    present = [directory / name for name in ("docker-compose.yml", "docker-compose.yaml")
               if os.path.lexists(directory / name)]
    require(len(present) <= 1, "Mehrere gespeicherte Proxy-Composes gefunden; vorhandene Dateien bleiben erhalten.")
    compose_path = present[0] if present else directory / "docker-compose.yml"
    if present:
        content, info = regular_bytes(compose_path, allowed_owners=(0, settings["daemon_uid"]),
                                      controller_root=controller_root_for(directory))
        require(environment_owner_allowed(info.st_uid, settings), "Unerwarteter Eigentümer der vorhandenen Proxy-Compose.")
        bootstrap_rootless_access(compose_path, settings, os.R_OK)
    else:
        content = compose_bytes
        missing_paths.append(compose_path)
    result = {"compose_path": compose_path, "compose_content": content,
              "project_owner": project_owner, "directory_info": directory_info,
              "created_paths": [], "compose_created": False, "missing_paths": missing_paths}
    if check:
        return result
    result["created_paths"].extend(bootstrap_create_directories(directory, settings))
    result["created_paths"].extend(bootstrap_create_directories(directory / "dynamic", settings))
    bootstrap_rootless_access(directory, settings, os.R_OK | os.W_OK | os.X_OK)
    bootstrap_rootless_access(directory / "dynamic", settings, os.R_OK | os.X_OK)
    if not present:
        bootstrap_create_file(compose_path, content, project_owner, settings)
        result["compose_created"] = True
        result["created_paths"].append(compose_path)
    result["directory_info"] = directory.lstat()
    settings["directory_exists"] = settings["dynamic_exists"] = settings["compose_exists"] = True
    return result


def ensure_coolify_network(binary, settings, check=False):
    """Create only a missing named bridge on the previously selected daemon."""
    def docker(arguments, **kwargs):
        return docker_call(binary, settings["socket"], arguments, **kwargs)

    def inspect_network():
        response = docker(["network", "inspect", "coolify", "--format", "{{json .}}"], allow_failure=True, timeout=12)
        if response.returncode:
            names = docker(["network", "ls", "--format", "{{.Name}}"], timeout=12).stdout.splitlines()
            require("coolify" not in names, "Das bestehende coolify-Netzwerk konnte nicht sicher geprüft werden.")
            return None
        try:
            value = json.loads(response.stdout)
        except ValueError:
            raise SetupError("Das coolify-Netzwerk ist nicht eindeutig prüfbar.")
        require(isinstance(value, dict) and value.get("Name") == "coolify"
                and value.get("Driver") == "bridge" and value.get("Scope") == "local"
                and not value.get("Internal") and not value.get("Ingress")
                and re.fullmatch(r"[a-f0-9]{64}", value.get("Id", "")),
                "Das vorhandene coolify-Netz entspricht keinem lokalen, nach außen verbundenen Docker-Bridge-Netz.")
        return value

    require(docker(["info", "--format", "{{.ID}}"], timeout=12).stdout.strip() == settings["daemon_id"],
            "Der Docker-Daemon hat sich seit der Erkennung geändert.")
    existing = inspect_network()
    if existing is not None:
        settings["coolify_network_exists"] = True
        return {"name": "coolify", "id": existing["Id"], "created": False, "missing": False}
    if check:
        return {"name": "coolify", "id": None, "created": False, "missing": True}
    created = docker(["network", "create", "--driver", "bridge", "--attachable", "--label",
                      "io.coolify-proxy-security.created=true", "coolify"], timeout=30)
    identity = created.stdout.strip()
    require(re.fullmatch(r"[a-f0-9]{64}", identity), "Das neue coolify-Netzwerk konnte nicht eindeutig zugeordnet werden.")
    verified = inspect_network()
    require(verified is not None and verified["Id"] == identity,
            "Ein gleichzeitig verändertes coolify-Netzwerk verhindert die eindeutige Einrichtung.")
    settings["coolify_network_exists"] = True
    return {"name": "coolify", "id": identity, "created": True, "missing": False}

# END EMBEDDED_BOOTSTRAP_RESOURCES

# BEGIN EMBEDDED_BOOTSTRAP_SECURITY
"""Embedded helper for a missing CrowdSec middleware; uses the setup's safe I/O helpers.

This file is a source fragment for setup-coolify-proxy.sh, not a second installer.
It deliberately retains initialized CrowdSec data after a failed proxy start.
"""
import hashlib as _security_hashlib

SECURITY_PROJECT = "coolify-proxy-security"
SECURITY_CONTAINER = "coolify-proxy-crowdsec"
SECURITY_IMAGE = "crowdsecurity/crowdsec:v1.8.2"
SECURITY_MARKER = "# Managed by setup-coolify-proxy.sh: CrowdSec bootstrap v1\n"
SECURITY_OWNER_LABEL = "io.coolify-proxy-security.managed"
SECURITY_BOUNCER_MIDDLEWARE = "coolify-proxy-security-crowdsec"
SECURITY_HEADERS_MIDDLEWARE = "coolify-proxy-security-headers"


def read_security_definition(directory, settings):
    """Find the actual middleware definition, preserving external files verbatim."""
    directory = Path(directory)
    if not directory.exists():
        return None
    found = []
    reserved = []
    own_file = Path(settings["directory"]) / "dynamic" / "coolify-proxy-security.yaml"
    for path in sorted(directory.rglob("*")):
        suffix = path.suffix.lower()
        if suffix not in {".yaml", ".yml", ".toml"} or path.is_dir():
            continue
        data, _ = regular_bytes(path, allowed_owners=(0, settings["daemon_uid"]),
                                controller_root=controller_root_for(path.parent))
        try:
            if suffix == ".toml":
                try:
                    import tomllib as toml_reader
                except ImportError:
                    import tomli as toml_reader
                value = toml_reader.loads(data.decode("utf-8"))
            else:
                import yaml
                value = yaml.safe_load(data)
        except ImportError:
            raise SetupError("Für die Prüfung vorhandener Traefik-Dateien fehlt PyYAML bzw. tomli; die Host-Vorbereitung muss diese Abhängigkeit installieren.")
        except Exception:
            raise SetupError("Eine vorhandene dynamische Traefik-Datei ist nicht gültig: " + str(path))
        if isinstance(value, dict):
            http = value.get("http") or {}
            require(isinstance(http, dict), "Die HTTP-Sektion einer dynamischen Traefik-Datei ist ungültig: " + str(path))
            middlewares = http.get("middlewares") or {}
            if isinstance(middlewares, dict) and any(name in middlewares for name in
                    (SECURITY_BOUNCER_MIDDLEWARE, SECURITY_HEADERS_MIDDLEWARE)):
                reserved.append((path, data.startswith(SECURITY_MARKER.encode())))
            if isinstance(middlewares, dict) and "security-global" in middlewares:
                found.append({"path": path, "data": data,
                              "managed": data.startswith(SECURITY_MARKER.encode())})
    require(len(found) <= 1, "security-global ist mehrfach definiert; vorhandene Sicherheitsketten werden nicht gegeneinander überschrieben.")
    if not found or found[0]["path"] == own_file and found[0]["managed"]:
        require(all(path == own_file and managed for path, managed in reserved),
                "Eine fremde dynamische Datei verwendet bereits einen reservierten CrowdSec-Middleware-Namen; sie wird nicht überschrieben.")
    return found[0] if found else None


class SecurityBootstrap:
    """Provision one owned local CrowdSec engine only where the middleware is missing.

    Order: plan -> prepare -> pull -> stop_existing -> start -> verify_bouncer.
    prepare/pull happen before proxy downtime; start activates dynamic configuration
    only after CrowdSec is healthy. External middleware is left exactly as found.
    """

    def __init__(self, binary, settings, check=False):
        self.binary, self.settings, self.check = binary, settings, check
        self.directory = Path(settings["directory"]) / "security"
        self.state_file = self.directory / "bootstrap-state.json"
        self.key_file = self.directory / "bouncer.key"
        self.acquisition_file = self.directory / "traefik-acquisition.yaml"
        self.compose_file = self.directory / "crowdsec-compose.yaml"
        self.dynamic_file = Path(settings["directory"]) / "dynamic" / "coolify-proxy-security.yaml"
        self.owner = ((settings["daemon_uid"], settings["daemon_gid"])
                      if settings["rootless"] else (0, 0))
        self.enabled = False
        self.manage_dynamic = False
        self.before = None
        self.definition = None
        self.expected_image = None
        self.key_created = False
        self.attempt = secrets.token_hex(16)
        self.bouncer_name = None
        self.started_id = None
        self.stopped_existing = False
        self.api_version = None
        self.previous_compose = None

    def docker(self, arguments, **kwargs):
        return docker_call(self.binary, self.settings["socket"], arguments, **kwargs)

    def _read(self, path, missing=False):
        return regular_bytes(path, missing=missing, allowed_owners=(0, self.settings["daemon_uid"]),
                             controller_root=controller_root_for(path.parent))

    def _write(self, path, data, mode=0o600):
        return write_atomic(path, data, mode, owner=self.owner,
                            allowed_owners=(0, self.settings["daemon_uid"]),
                            controller_root=controller_root_for(path.parent))

    def _check_daemon(self):
        identity = self.docker(["info", "--format", "{{.ID}}"], timeout=12).stdout.strip()
        require(identity == self.settings["daemon_id"], "Der Docker-Endpunkt des CrowdSec-Setups hat sich geändert.")

    def _inspect(self):
        result = self.docker(["inspect", "--type=container", SECURITY_CONTAINER], allow_failure=True)
        if result.returncode:
            self._check_daemon()
            names = self.docker(["ps", "-a", "--format", "{{.Names}}"]).stdout.splitlines()
            require(SECURITY_CONTAINER not in names, "Ein vorhandener CrowdSec-Container konnte nicht geprüft werden.")
            return None
        value = json.loads(result.stdout)
        require(isinstance(value, list) and len(value) == 1, "Uneindeutige CrowdSec-Containerantwort.")
        value = value[0]
        labels = value.get("Config", {}).get("Labels") or {}
        require(value.get("Name") == "/" + SECURITY_CONTAINER
                and labels.get(SECURITY_OWNER_LABEL) == "true"
                and labels.get("com.docker.compose.project") == SECURITY_PROJECT
                and labels.get("com.docker.compose.service") == "crowdsec"
                and labels.get("com.docker.compose.project.working_dir") == str(self.directory),
                "Der Name coolify-proxy-crowdsec ist bereits durch einen anderen Stack belegt; dieser wird nicht verändert.")
        require(not value.get("State", {}).get("Paused"), "Der vorhandene eigene CrowdSec-Container ist pausiert.")
        return value

    def _verify_volume_names(self):
        for suffix in ("config", "data"):
            name = SECURITY_PROJECT + "-" + suffix
            result = self.docker(["volume", "inspect", name], allow_failure=True)
            if result.returncode:
                self._check_daemon()
                existing = self.docker(["volume", "ls", "--format", "{{.Name}}"]).stdout.splitlines()
                require(name not in existing, "Ein vorhandenes CrowdSec-Volume konnte nicht geprüft werden.")
                continue
            values = json.loads(result.stdout)
            require(len(values) == 1 and values[0].get("Name") == name,
                    "Uneindeutiges CrowdSec-Volume.")
            labels = values[0].get("Labels") or {}
            require(labels.get(SECURITY_OWNER_LABEL) == "true"
                    and labels.get("com.docker.compose.project") == SECURITY_PROJECT,
                    "Ein gleichnamiges fremdes CrowdSec-Volume wird nicht übernommen: " + name)

    def plan(self):
        self.definition = read_security_definition(Path(self.settings["directory"]) / "dynamic", self.settings)
        state, _ = self._read(self.state_file, missing=True)
        if state is not None:
            try:
                metadata = json.loads(state)
                require(metadata.get("schema") == 1 and metadata.get("project") == SECURITY_PROJECT,
                        "Unbekannter CrowdSec-Bootstrap-Zustand.")
            except (ValueError, AttributeError):
                raise SetupError("Der eigene CrowdSec-Bootstrap-Zustand ist nicht lesbar.")
        owned_definition = bool(self.definition and self.definition["path"] == self.dynamic_file
                                and self.definition["managed"])
        self.manage_dynamic = self.definition is None or owned_definition
        self.enabled = self.manage_dynamic or state is not None
        if not self.enabled:
            return {"enabled": False, "mode": "external", "middleware": str(self.definition["path"])}
        self.before = self._inspect()
        if self.before:
            restore_container_payload(self.before)
        self._verify_volume_names()
        if state is None and not owned_definition:
            for path in (self.key_file, self.acquisition_file, self.compose_file):
                content, _ = self._read(path, missing=True)
                require(content is None, "Eine für das CrowdSec-Setup vorgesehene Datei existiert bereits ohne eigene Zuordnung: " + str(path))
        dynamic, _ = self._read(self.dynamic_file, missing=True)
        if self.manage_dynamic and dynamic is not None:
            require(dynamic.startswith(SECURITY_MARKER.encode()), "Die vorgesehene dynamische CrowdSec-Datei gehört zu einer anderen Konfiguration.")
        return {"enabled": True, "mode": "repair" if self.before else "install",
                "middleware": "managed" if self.manage_dynamic else "external-preserved"}

    def _compose(self, arguments, **kwargs):
        return run([str(self.binary), "--host=unix://" + self.settings["socket"], "compose",
                    "--project-name", SECURITY_PROJECT, "--project-directory", str(self.directory),
                    "--env-file", "/dev/null", "-f", str(self.compose_file), *arguments], **kwargs)

    def _model(self):
        return {
            "name": SECURITY_PROJECT,
            "services": {"crowdsec": {
                "container_name": SECURITY_CONTAINER, "image": SECURITY_IMAGE,
                "restart": "unless-stopped", "read_only": True,
                "cap_drop": ["NET_RAW"], "security_opt": ["no-new-privileges:true"],
                "stop_grace_period": "60s",
                "environment": {"COLLECTIONS": "crowdsecurity/traefik",
                                "DISABLE_ONLINE_API": "true", "CUSTOM_HOSTNAME": "coolify-proxy-local"},
                "networks": ["coolify"],
                "volumes": [
                    {"type": "bind", "source": str(self.acquisition_file),
                     "target": "/etc/crowdsec/acquis.d/traefik.yaml", "read_only": True,
                     "bind": {"create_host_path": False}},
                    {"type": "bind", "source": self.settings["directory"],
                     "target": "/var/log/traefik", "read_only": True,
                     "bind": {"create_host_path": False}},
                    {"type": "volume", "source": "config", "target": "/etc/crowdsec"},
                    {"type": "volume", "source": "data", "target": "/var/lib/crowdsec/data"},
                ],
                "secrets": [{"source": "bouncer", "target": "bouncer_key_" + self.bouncer_name}],
                "tmpfs": ["/tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777"],
                "healthcheck": {"test": ["CMD", "cscli", "lapi", "status"],
                                "interval": "10s", "timeout": "5s", "retries": 18,
                                "start_period": "120s"},
                "logging": {"driver": "json-file", "options": {"max-size": "10m", "max-file": "3"}},
                "labels": {"traefik.enable": "false", "coolify.managed": "true",
                           SECURITY_OWNER_LABEL: "true", "io.coolify-proxy-security.setup-attempt": self.attempt},
            }},
            "networks": {"coolify": {"external": True, "name": "coolify"}},
            "volumes": {name: {"name": SECURITY_PROJECT + "-" + name,
                               "labels": {SECURITY_OWNER_LABEL: "true"}} for name in ("config", "data")},
            "secrets": {"bouncer": {"file": str(self.key_file)}},
        }

    def prepare(self):
        if not self.enabled or self.check:
            return
        # The shared creator pins directory FDs and sets ownership through fchown;
        # a writable parent must not redirect a privileged pathname chown.
        bootstrap_create_directories(self.directory, self.settings)
        secure_directory(self.directory, allowed_owners=(0, self.settings["daemon_uid"]),
                         controller_root=controller_root_for(self.directory))
        bootstrap_rootless_access(self.directory, self.settings, os.R_OK | os.X_OK)
        # Claim only our reserved files before writing them so an interrupted first
        # installation can resume, without claiming arbitrary pre-existing files.
        self._write(self.state_file, json.dumps({"schema": 1, "project": SECURITY_PROJECT,
                    "daemon_id": self.settings["daemon_id"]}, indent=2).encode())
        content, info = self._read(self.key_file, missing=True)
        if content is None:
            content = (secrets.token_hex(32) + "\n").encode()
            self._write(self.key_file, content)
            self.key_created = True
        key = content.decode("ascii").strip()
        require(re.fullmatch(r"[a-f0-9]{64}", key), "Der eigene CrowdSec-Schlüssel hat ein unerwartetes Format; er wird nicht blind ersetzt.")
        if info is not None:
            require(stat.S_IMODE(info.st_mode) == 0o600 and (info.st_uid, info.st_gid) == self.owner,
                    "Der eigene CrowdSec-Schlüssel benötigt private Rechte und die passende Docker-Benutzerzuordnung.")
        # A lost key gets a new registration name; native registration deliberately
        # does not replace existing keys. No unrelated bouncer is deleted.
        self.bouncer_name = "coolify_proxy_" + _security_hashlib.sha256(key.encode()).hexdigest()[:16]
        # A fresh proxy has not created access.log yet. Keep watching its directory
        # so the first Traefik startup is acquired without a manual CrowdSec restart.
        self._write(self.acquisition_file, b"source: file\nfilenames:\n  - /var/log/traefik/access.log\nforce_inotify: true\nlabels:\n  type: traefik\n")
        self.previous_compose, _ = self._read(self.compose_file, missing=True)
        self._write(self.compose_file, (SECURITY_MARKER + json.dumps(self._model(), indent=2) + "\n").encode())
        if self.before:
            self._write(self.directory / "runtime-before.json", json.dumps(self.before, indent=2).encode())
        self._compose(["config", "--quiet"], timeout=60)

    def pull(self):
        if not self.enabled or self.check:
            return
        self._compose(["pull", "crowdsec"], timeout=900)
        self.expected_image = self.docker(["image", "inspect", "--format", "{{.Id}}", SECURITY_IMAGE], timeout=30).stdout.strip()
        require(re.fullmatch(r"sha256:[a-f0-9]{64}", self.expected_image), "Das CrowdSec-Image konnte nicht geprüft werden.")
        # A nonce is needed to attribute actual replacements, but should not make
        # an unchanged service get recreated on every successful setup run.
        if self.before and self.before.get("Image") == self.expected_image and self.previous_compose:
            try:
                previous = json.loads(self.previous_compose.decode().removeprefix(SECURITY_MARKER))
                desired = self._model()
                label = "io.coolify-proxy-security.setup-attempt"
                previous["services"]["crowdsec"]["labels"].pop(label, None)
                desired["services"]["crowdsec"]["labels"].pop(label, None)
                prior_attempt = self.before.get("Config", {}).get("Labels", {}).get(label, "")
                if previous == desired and re.fullmatch(r"[a-f0-9]{32}", prior_attempt):
                    self.attempt = prior_attempt
                    self._write(self.compose_file, (SECURITY_MARKER + json.dumps(self._model(), indent=2) + "\n").encode())
            except (ValueError, KeyError, TypeError, AttributeError):
                pass  # An uncertain previous model is applied as a real change.

    def stop_existing(self):
        if not self.enabled or self.check:
            return
        current = self._inspect()
        require((current or {}).get("Id") == (self.before or {}).get("Id"),
                "Der eigene CrowdSec-Container wurde zwischenzeitlich durch einen anderen Prozess ersetzt.")
        if current and current.get("State", {}).get("Running"):
            self.stopped_existing = True
            self.docker(["stop", "--time", "60", current["Id"]], timeout=90)

    def _dynamic(self):
        return {"http": {"middlewares": {
            "security-global": {"chain": {"middlewares": [SECURITY_BOUNCER_MIDDLEWARE, SECURITY_HEADERS_MIDDLEWARE]}},
            SECURITY_HEADERS_MIDDLEWARE: {"headers": {"contentTypeNosniff": True,
                                                    "referrerPolicy": "strict-origin-when-cross-origin"}},
            SECURITY_BOUNCER_MIDDLEWARE: {"plugin": {"bouncer": {
                "enabled": True, "logLevel": "INFO", "logFormat": "json",
                "crowdsecLapiScheme": "http", "crowdsecLapiHost": SECURITY_CONTAINER + ":8080",
                "crowdsecLapiKeyFile": "/traefik/security/bouncer.key",
                "crowdsecMode": "stream", "updateIntervalSeconds": 60,
                "updateMaxFailure": 0, "streamStartupBlock": True, "crowdsecAppsecEnabled": False,
            }}},
        }}}

    def start(self):
        if not self.enabled or self.check:
            return
        self._check_daemon()
        self.stop_existing()
        self._compose(["up", "-d", "--pull", "never", "--no-build", "--wait",
                       "--wait-timeout", "360", "crowdsec"], timeout=420)
        current = self._inspect()
        require(current and current.get("State", {}).get("Running")
                and current.get("State", {}).get("Health", {}).get("Status") == "healthy"
                and current.get("Image") == self.expected_image
                and current.get("Config", {}).get("Labels", {}).get("io.coolify-proxy-security.setup-attempt") == self.attempt,
                "Der eigene CrowdSec-Dienst ist noch nicht gesund oder verwendet ein unerwartetes Image.")
        self.started_id = current["Id"]
        # Recheck before adding a file-provider middleware to a running proxy.
        definition = read_security_definition(Path(self.settings["directory"]) / "dynamic", self.settings)
        if self.manage_dynamic:
            require(definition is None or definition["path"] == self.dynamic_file and definition["managed"],
                    "Eine andere Sicherheitskette wurde während der Einrichtung angelegt; sie wird nicht überschrieben.")
            self._write(self.dynamic_file, (SECURITY_MARKER + json.dumps(self._dynamic(), indent=2) + "\n").encode())
        elif self.definition:
            require(definition and definition["path"] == self.definition["path"]
                    and definition["data"] == self.definition["data"],
                    "Die vorhandene externe Sicherheitskette hat sich während der Einrichtung geändert.")

    def verify_bouncer(self, proxy_id=None):
        if not self.enabled or not self.manage_dynamic or self.check:
            return
        # Read the key inside the container. Neither the host command arguments nor
        # its captured output contain the secret. An HTTP 401 is a setup failure.
        command = ('key=$(cat /traefik/security/bouncer.key); '
                   'test -n "$key"; '
                   'wget -q -O /dev/null --header="X-Api-Key: $key" '
                   '"http://' + SECURITY_CONTAINER + ':8080/v1/decisions/stream?startup=true"')
        self.docker(["exec", proxy_id or "coolify-proxy", "sh", "-ec", command], timeout=30)

    def restore_runtime(self):
        """Do not undo initialized persistent security state or roll back its database.

        If stopping failed before replacement, start the surviving original when
        it was running. A healthy replacement stays available for retry. A failed
        owned replacement can be recreated with the previous image/runtime,
        reusing persistent data; this is not a rollback of the database schema.
        """
        if not self.enabled or self.check or self.before is None:
            return
        self._check_daemon()
        current = self._inspect()
        if current and self.before and current["Id"] == self.before["Id"]:
            if self.before.get("State", {}).get("Running") and not current.get("State", {}).get("Running"):
                self.docker(["start", current["Id"]], timeout=60)
            elif not self.before.get("State", {}).get("Running") and current.get("State", {}).get("Running"):
                self.docker(["stop", "--time", "60", current["Id"]], timeout=90)
            return
        if current:
            require(current.get("Config", {}).get("Labels", {}).get("io.coolify-proxy-security.setup-attempt") == self.attempt,
                    "Ein anderer CrowdSec-Startversuch belegt den Namen; dieser Container wird nicht entfernt.")
            if current.get("State", {}).get("Running") and current.get("State", {}).get("Health", {}).get("Status") == "healthy":
                if not self.before.get("State", {}).get("Running"):
                    self.docker(["stop", "--time", "60", current["Id"]], timeout=90)
                return  # Keep a successfully initialized independent security service.
            if current.get("State", {}).get("Running"):
                self.docker(["stop", "--time", "60", current["Id"]], timeout=90)
            self.docker(["rm", current["Id"]], timeout=30)  # No volume deletion.
        version = self.docker(["version", "--format", "{{.Server.APIVersion}}"], timeout=12).stdout.strip()
        require(re.fullmatch(r"1\.[0-9]+", version), "Die Docker-API-Version für die CrowdSec-Wiederherstellung fehlt.")
        for name, endpoint in self.before.get("NetworkSettings", {}).get("Networks", {}).items():
            identity = self.docker(["network", "inspect", "--format", "{{.Id}}", name], timeout=12).stdout.strip()
            require(identity and identity == endpoint.get("NetworkID"), "Ein ursprüngliches CrowdSec-Netzwerk wurde ersetzt.")
        payload = restore_container_payload(self.before)
        if self.key_created:
            # With an irretrievably lost host key, preserve the newly registered
            # credential instead of reviving an obsolete bouncer-name/key pair.
            for mount in payload["HostConfig"].get("Mounts", []):
                if mount.get("Source") == str(self.key_file) and str(mount.get("Target", "")).startswith("/run/secrets/bouncer_key_coolify_proxy_"):
                    mount["Target"] = "/run/secrets/bouncer_key_" + self.bouncer_name
            binds = []
            for binding in payload["HostConfig"].get("Binds") or []:
                parts = binding.split(":")
                if len(parts) >= 2 and parts[0] == str(self.key_file) and parts[1].startswith("/run/secrets/bouncer_key_coolify_proxy_"):
                    parts[1] = "/run/secrets/bouncer_key_" + self.bouncer_name
                binds.append(":".join(parts))
            if payload["HostConfig"].get("Binds") is not None:
                payload["HostConfig"]["Binds"] = binds
        result = engine_request(self.settings, version, "POST", "/containers/create?name=" + SECURITY_CONTAINER, payload)
        require(result and result.get("Id"), "Der ursprüngliche CrowdSec-Container konnte nicht wieder angelegt werden.")
        restored_id = result["Id"]
        if self.before.get("State", {}).get("Running"):
            self.docker(["start", restored_id], timeout=60)
            deadline = time.monotonic() + 180
            while time.monotonic() < deadline:
                restored = self._inspect()
                require(restored and restored["Id"] == restored_id, "Ein anderer Prozess hat die CrowdSec-Wiederherstellung ersetzt.")
                state = restored.get("State", {})
                if state.get("Running") and state.get("Health", {}).get("Status", "healthy") == "healthy":
                    return
                time.sleep(2)
            raise SetupError("Die CrowdSec-Laufzeit wurde wieder angelegt, ist aber noch nicht gesund; persistente Daten wurden nicht zurückgesetzt.")

    def status_summary(self):
        if not self.enabled:
            return "Vorhandene externe security-global-Kette unverändert übernommen."
        return ("Eigener CrowdSec-Dienst aktiv; lokale Traefik-Logerkennung und Bouncer-Schlüssel eingerichtet. "
                "AppSec und Online-Signal-Sharing sind in dieser Basis nicht aktiviert.")

# END EMBEDDED_BOOTSTRAP_SECURITY

def install_security_parsers(check, settings):
    missing = []
    try:
        import yaml
    except ImportError:
        missing.append("yaml")
    dynamic = Path(settings["directory"]) / "dynamic"
    if dynamic.exists() and any(dynamic.rglob("*.toml")):
        try:
            import tomllib
        except ImportError:
            try:
                import tomli
            except ImportError:
                missing.append("tomli")
    if not missing:
        return
    require(not check, "Zum Prüfen dynamischer Konfigurationen fehlen Python-Parser. Ein normaler Lauf installiert sie automatisch.")
    for manager in ("apt-get", "dnf", "yum"):
        binary = shutil.which(manager)
        if not binary:
            continue
        packages = [("python3-yaml" if manager == "apt-get" else "python3-pyyaml")
                    if name == "yaml" else "python3-tomli" for name in missing]
        if manager == "apt-get":
            run([binary, "update"], timeout=600)
            run([binary, "install", "-y", "--no-install-recommends", *packages], timeout=600)
        else:
            run([binary, "install", "-y", *packages], timeout=600)
        try:
            __import__("importlib").invalidate_caches()
            for name in missing:
                __import__(name)
        except ImportError:
            raise SetupError("Die benötigten Parser sind im verwendeten Python nicht verfügbar; das System-Python verwenden.")
        return
    raise SetupError("Die automatische Installation der Python-Parser benötigt apt-get, dnf oder yum.")


def validate_managed_security_proxy(model, security):
    if not getattr(security, "manage_dynamic", False):
        return
    commands = model.get("services", {}).get("traefik", {}).get("command", [])
    require(isinstance(commands, list) and all(isinstance(item, str) for item in commands),
            "Die gespeicherte Traefik-Konfiguration benötigt prüfbare Befehlsargumente für die CrowdSec-Einrichtung.")
    flags = {}
    for argument in commands:
        if argument.startswith("--") and "=" in argument:
            key, value = argument[2:].split("=", 1)
            require(key.lower() not in flags, "Ein Traefik-Befehlsargument ist mehrfach definiert.")
            flags[key.lower()] = value
    required = {
        "experimental.plugins.bouncer.modulename": "github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin",
        "accesslog": "true", "accesslog.format": "json", "accesslog.filepath": "/traefik/access.log",
        "entrypoints.http.http.redirections.entrypoint.to": "https",
        "entrypoints.http.http.redirections.entrypoint.scheme": "https",
    }
    require(all(flags.get(key) == value for key, value in required.items()),
            "Die gespeicherte Compose benötigt Bouncer-Plugin, JSON-Access-Log und HTTPS-Weiterleitung aus der beigefügten Vorlage.")
    version = re.fullmatch(r"v1\.8\.([0-9]+)", flags.get("experimental.plugins.bouncer.version", ""))
    require(version is not None and int(version.group(1)) >= 2,
            "Die automatische CrowdSec-Kette benötigt das geprüfte Plugin-Profil v1.8.2 oder einen neueren v1.8-Patch.")
    require(flags.get("providers.file.directory", "").rstrip("/") == "/traefik/dynamic",
            "Die neue CrowdSec-Kette benötigt den File-Provider /traefik/dynamic.")
    middlewares = [value.strip() for value in flags.get("entrypoints.https.http.middlewares", "").split(",")]
    require("security-global@file" in middlewares,
            "Die gespeicherte Compose bindet security-global@file nicht am HTTPS-Einstiegspunkt ein.")


@contextlib.contextmanager
def installation_lock(check=False):
    if check:
        yield
        return
    for directory in (CONFIG_DIR, STATE_DIR, HOOK.parent):
        info = secure_directory(directory, create=True)
        require(not info.st_mode & 0o077, "Privates Einrichtungsverzeichnis benötigt 0700: " + str(directory))
    lock_fd = os.open(STATE_DIR / "setup.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(lock_fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == 0
                and stat.S_IMODE(info.st_mode) == 0o600, "Unsichere Setup-Sperrdatei.")
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SetupError("Eine andere Einrichtung läuft bereits.")
        yield
    finally:
        os.close(lock_fd)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Coolify-Proxy automatisch installieren, reparieren oder aktualisieren und betroffene Dienste neu starten.")
    parser.add_argument("--check", action="store_true", help="Nur prüfen und fehlende Ressourcen anzeigen; keine Installation oder Dienstwechsel")
    parser.add_argument("--docker-socket", help="Optionaler lokaler Unix-Socket bei mehreren Docker-Daemons")
    parser.add_argument("--proxy-dir", help="Optionales Datenverzeichnis für eine neue Installation")
    args = parser.parse_args(argv)
    require(os.geteuid() == 0, "Als root ausführen: sudo bash setup-coolify-proxy.sh")
    binary = shutil.which("docker")
    require(binary, "Docker-CLI fehlt. Das Skript richtet den Proxy auf einem Docker-/Coolify-Host ein.")
    binary = safe_path(Path(binary).resolve(), "Docker-CLI")
    require(binary.stat().st_uid == 0 and not binary.stat().st_mode & 0o022,
            "Docker-CLI muss root gehören und darf nicht fremd beschreibbar sein.")
    settings = discover(binary, args.docker_socket, args.proxy_dir)
    with installation_lock(args.check):
        return apply_setup(binary, settings, args)


def apply_setup(binary, settings, args):
    initialized = initialize_project(settings, EMBEDDED_PROXY_COMPOSE, check=args.check)
    network = ensure_coolify_network(binary, settings, check=args.check)
    dotenv = Path(settings["directory"]) / ".env"
    owners = (0, settings["daemon_uid"])
    controller_root = controller_root_for(dotenv.parent)
    directory_info = initialized["directory_info"] or SimpleNamespace(
        st_uid=initialized["project_owner"][0], st_gid=initialized["project_owner"][1])
    original, info = regular_bytes(dotenv, missing=True, allowed_owners=owners, controller_root=controller_root)
    if info:
        require(environment_owner_allowed(info.st_uid, settings), "Unerwarteter Eigentümer der Proxy-.env.")
    owner = environment_owner(info, settings, directory_info)
    if initialized["directory_info"] is not None:
        validate_log_owner(settings)
    merged = merge_environment(original, settings)
    compose_file, compose_original = initialized["compose_path"], initialized["compose_content"]
    logrotate = install_logrotate(args.check)
    install_security_parsers(args.check, settings)
    security = SecurityBootstrap(binary, settings, check=args.check)
    security_plan = security.plan()
    files = rendered_files(binary, logrotate, settings)
    for path in files:
        _, generated_info = regular_bytes(path, missing=True)
        require(generated_info is None or generated_info.st_uid == 0,
                "Vorhandene generierte Systemdatei gehört nicht root: " + str(path))
    report("Erkannt: " + ("rootless Docker" if settings["rootless"] else "rootful Docker"))
    report("Docker-Socket: " + settings["socket"])
    report("Coolify-Proxy-Verzeichnis: " + settings["directory"])
    report("Socket-Proxy-Benutzer im Container: " + settings["user"])
    mode = "Aktualisierung" if settings.get("proxy_running") else "Reparatur" if settings.get("proxy_exists") else "Ersteinrichtung"
    report("Betriebsart: " + mode)
    if initialized["compose_created"]:
        report("Fehlende Proxy-Compose aus der eingebetteten Vorlage angelegt.")
    if network["created"]:
        report("Fehlendes Docker-Netz coolify angelegt.")
    if not args.check:
        security.prepare()
    if not args.check:
        for directory in (CONFIG_DIR, STATE_DIR, HOOK.parent):
            private_info = secure_directory(directory, create=True)
            require(not private_info.st_mode & 0o077, "Privates Einrichtungsverzeichnis benötigt 0700: " + str(directory))
        secure_directory(UNIT_DIR)
    # The check mode only uses private temporary files, never changes host configuration.
    with tempfile.TemporaryDirectory(prefix="coolify-proxy-validate-", dir=None if args.check else STATE_DIR) as temporary:
        staged = Path(temporary)
        env_file = staged / ".env"
        env_file.write_bytes(merged)
        env_file.chmod(0o600)
        candidate = staged / "logrotate.conf"
        candidate.write_bytes(files[CONFIG_DIR / "logrotate.conf"][0])
        candidate.chmod(0o600)
        run([str(logrotate), "--debug", str(candidate)])
        validation_compose = compose_file
        validation_settings = settings
        if args.check and not compose_file.exists():
            validation_compose = staged / "docker-compose.yml"
            validation_compose.write_bytes(compose_original)
            validation_compose.chmod(0o600)
            if not Path(settings["directory"]).exists():
                validation_settings = dict(settings, directory=str(staged))
        model = json.loads(run(compose_command(binary, validation_settings, validation_compose, env_file, ["config", "--format", "json"]), timeout=60).stdout)
        validate_managed_security_proxy(model, security)
        lifecycle = ProxyLifecycle(binary, settings, model, compose_file, env_file)
        if args.check:
            lifecycle.prepare()
            if initialized["missing_paths"]:
                report("Würde fehlende Proxy-Verzeichnisse/Compose anlegen: " + str(len(initialized["missing_paths"])) + " Pfade.")
            if network["missing"]:
                report("Würde das fehlende Docker-Netz coolify anlegen.")
            if security_plan["enabled"]:
                report("Würde den eigenen CrowdSec-Dienst und die benötigten Schlüssel einrichten bzw. prüfen.")
            report("Würde Traefik und den Socket-Proxy automatisch starten.")
            report("Prüfung abgeschlossen. Keine Pakete, dauerhaften Konfigurationen oder Dienste geändert.")
            return 0
        previous_handlers = {}
        timer_active, timer_enabled = False, "disabled"
        timer_touched = False
        completed = False
        written = []
        captured = {}
        backups = None
        try:
            current, _ = regular_bytes(dotenv, missing=True, allowed_owners=owners, controller_root=controller_root)
            require(current == original and saved_compose(settings)[1] == compose_original,
                    "Compose oder .env haben sich während der Prüfung geändert; erneut ausführen.")
            lifecycle.prepare()
            captured = capture_files([dotenv, *files], settings)
            timer_active = run(["systemctl", "is-active", "--quiet", TIMER], allow_failure=True).returncode == 0
            timer_enabled = run(["systemctl", "is-enabled", TIMER], allow_failure=True).stdout.strip()
            require(timer_enabled in {"enabled", "enabled-runtime", "disabled", "not-found", ""},
                    "Der vorhandene Rotationstimer hat einen nicht automatisch wiederherstellbaren Aktivierungszustand; keine Dienständerung.")
            stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
            backups = STATE_DIR / ("backup-" + stamp)
            secure_directory(backups, create=True)
            write_atomic(backups / "runtime-before.json", json.dumps({"daemon_id": settings["daemon_id"],
                         "attempt": lifecycle.attempt, "containers": lifecycle.before,
                         "route_networks": lifecycle.route_networks,
                         "crowdsec": security.before}, indent=2).encode(), 0o600)
            write_atomic(backups / "desired-compose.yml", compose_original, 0o600)
            for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
                previous_handlers[sig] = signal.signal(sig, signal_abort)
            report("Prüfungen erfolgreich. Lade benötigte Images vor Änderungen an laufenden Diensten.")
            lifecycle.pull()
            security.pull()
            require(saved_compose(settings)[1] == compose_original,
                    "Die gespeicherte Compose wurde während des Image-Downloads geändert; kein Dienst wurde gestoppt.")
            current, _ = regular_bytes(dotenv, missing=True, allowed_owners=owners, controller_root=controller_root)
            require(current == original, "Die Proxy-.env wurde während des Image-Downloads geändert; erneut ausführen.")
            confirmed = json.loads(run(compose_command(binary, settings, compose_file, env_file, ["config", "--format", "json"]), timeout=60).stdout)
            require(confirmed == model, "Die aufgelöste Compose hat sich geändert; keine Proxy-Dienste gestoppt.")
            timer_touched = True
            run(["systemctl", "stop", TIMER], allow_failure=not timer_active)
            drain_rotation()
            report("Stoppe die betroffenen Proxy-Dienste kontrolliert; anschließend erfolgt der automatische Start.")
            lifecycle.stop()
            security.stop_existing()
            # Record each path before its write: even a post-rename fsync failure is recoverable.
            written.append(dotenv)
            write_atomic(dotenv, merged, 0o600, owner, backups, allowed_owners=owners, controller_root=controller_root)
            for path, (content, mode) in files.items():
                written.append(path)
                write_atomic(path, content, mode, backup_dir=backups)
            run([str(logrotate), "--debug", str(CONFIG_DIR / "logrotate.conf")])
            run(["systemctl", "daemon-reload"])
            require(saved_compose(settings)[1] == compose_original,
                    "Coolify hat die gespeicherte Compose während der Einrichtung geändert; Wiederherstellung erforderlich.")
            # Keep the private staged env/attempt override for this start. Future Coolify
            # starts use the identical managed values now stored in the project's .env.
            security.start()
            lifecycle.start()
            security.verify_bouncer(lifecycle.candidates.get("traefik"))
            run(["systemctl", "enable", "--now", TIMER])
            require(run(["systemctl", "is-active", "--quiet", TIMER], allow_failure=True).returncode == 0,
                    "Der neue Rotationstimer wurde nicht aktiv.")
            completed = True
            report("Fertig: gespeicherte Proxy-Compose gestartet, Healthchecks und bisherige Proxy-Netze geprüft.")
            report("Host-Logrotation ist aktiv. Ein vorhandener alter Rotationscontainer bleibt gestoppt und ohne Autostart als Rückfallbestand erhalten.")
            report(security.status_summary())
            report("Private Konfigurations- und Laufzeitsicherungen: " + str(backups))
            report("Kein zusätzlicher manueller Proxy-Neustart erforderlich.")
        except BaseException:
            if completed:
                raise
            # Ignore repeat termination signals while recovering; SIGKILL/power loss
            # cannot be handled by a process and are not claimed to be recoverable.
            for sig in previous_handlers:
                signal.signal(sig, signal.SIG_IGN)
            recovery_errors = []
            rotation_busy = False
            if timer_touched:
                try:
                    run(["systemctl", "stop", TIMER], allow_failure=True)
                    drain_rotation(timeout=105)
                except Exception:
                    rotation_busy = True
                    recovery_errors.append("Logrotation ist weiterhin aktiv; Rotationsdateien und alter Rotationscontainer bleiben für einen sicheren Abschluss unverändert")
            if written:
                try:
                    recoverable = [path for path in written if path == dotenv] if rotation_busy else written
                    restore_files(captured, recoverable, settings)
                except Exception:
                    recovery_errors.append("Host-Konfiguration konnte nicht vollständig wiederhergestellt werden")
            if security.enabled:
                try:
                    security.restore_runtime()
                except Exception:
                    recovery_errors.append("Eigener CrowdSec-Dienst konnte nicht vollständig wiederhergestellt werden")
            if lifecycle.changed:
                report("Einrichtung fehlgeschlagen: stelle ursprüngliche Proxy-Dienste automatisch wieder her.", error=True)
                try:
                    if rotation_busy:
                        lifecycle.rollback(skip_legacy=True)
                    else:
                        lifecycle.rollback()
                except Exception:
                    recovery_errors.append("Proxy-Laufzeit konnte nicht vollständig wiederhergestellt werden")
            if timer_touched:
                try:
                    if rotation_busy:
                        run(["systemctl", "disable", TIMER], allow_failure=True)
                    else:
                        restore_timer(timer_active, timer_enabled)
                except Exception:
                    recovery_errors.append("Vorheriger Rotationstimer konnte nicht vollständig wiederhergestellt werden")
            if recovery_errors:
                report("Wiederherstellung unvollständig: " + "; ".join(recovery_errors) + ".", error=True)
                if backups:
                    report("Private Sicherungen für die Wiederherstellung: " + str(backups), error=True)
            elif lifecycle.changed:
                report("Vorheriger Proxy-Laufzeitstand wiederhergestellt." if lifecycle.before else
                       "Fehlgeschlagene eigene Proxy-Kandidaten entfernt; kein vorheriger Proxy musste zurückgesetzt werden.", error=True)
            if initialized["created_paths"] or security.enabled:
                report("Vorbereitete Dateien, Netzwerke, CrowdSec-Daten und Schlüssel bleiben für einen erneuten Lauf erhalten.", error=True)
            raise
        finally:
            for sig, previous in previous_handlers.items():
                signal.signal(sig, previous)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (SetupError, OSError, ValueError, KeyError, TypeError) as error:
        report("Fehler: " + (str(error) if isinstance(error, SetupError) else "Lokale Prüfung oder Dateizugriff fehlgeschlagen."), error=True)
        report("Details zum erreichten Zustand stehen oben. Private Sicherungen bleiben erhalten.", error=True)
        sys.exit(1)
COOLIFY_PROXY_SETUP_PYTHON
