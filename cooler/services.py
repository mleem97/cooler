"""Known services and explicit, guarded lifecycle operations."""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Literal
import time

from .runtime import run, require_root, command_exists


@dataclass(frozen=True)
class Service:
    name: str
    description: str
    kind: Literal["docker", "systemd"]
    target: str
    category: str


SERVICES = (
    Service("coolify", "Coolify control plane", "docker", "coolify", "core"),
    Service("coolify-db", "Coolify database", "docker", "coolify-db", "core"),
    Service("coolify-redis", "Coolify Redis", "docker", "coolify-redis", "core"),
    Service("coolify-sentinel", "Coolify Sentinel", "docker", "coolify-sentinel", "core"),
    Service("coolify-proxy-socket", "Read-only Docker API proxy", "docker", "coolify-proxy-socket", "edge"),
    Service("coolify-proxy-crowdsec", "CrowdSec detection engine", "docker", "coolify-proxy-crowdsec", "edge"),
    Service("coolify-proxy", "Traefik reverse proxy", "docker", "coolify-proxy", "edge"),
    Service("coolify-bugsink", "Bugsink application errors", "docker", "coolify-bugsink", "observability"),
    Service("coolify-wazuh", "Wazuh native host agent", "systemd", "wazuh-agent", "host"),
    Service("coolify-actionsrunner", "GitHub ARC / Forgejo controller manager", "docker", "coolify-actionsrunner", "runners"),
)
BY_NAME = {s.name: s for s in SERVICES}
EDGE_ORDER = ("coolify-proxy-socket", "coolify-proxy-crowdsec", "coolify-proxy")


@dataclass(frozen=True)
class Status:
    name: str
    state: str
    health: str = "unknown"
    exists: bool = False
    detail: str = ""

    @property
    def ready(self) -> bool:
        return self.state == "running" and self.health in ("healthy", "none", "unknown")


def status(name: str) -> Status:
    service = BY_NAME.get(name)
    if not service:
        raise ValueError("Unbekannter Dienst: " + name)
    if service.kind == "systemd":
        unit = run(["systemctl", "show", service.target, "--property=LoadState,ActiveState,SubState", "--no-pager"], timeout=10)
        if unit.code:
            return Status(name, "unknown", detail=unit.err.strip())
        fields = dict(line.split("=", 1) for line in unit.out.splitlines() if "=" in line)
        if fields.get("LoadState") in ("not-found", "masked", "error", None):
            return Status(name, "missing", detail=fields.get("LoadState", "not installed"))
        state = "running" if fields.get("ActiveState") == "active" else (fields.get("ActiveState") or "unknown")
        return Status(name, state, "none", True, fields.get("SubState", ""))
    p = run(["docker", "inspect", "--type", "container", "--format", "{{json .}}", service.target], timeout=12)
    if p.code:
        return Status(name, "missing" if "No such" in p.err or "No such" in p.out else "unknown", detail=p.err.strip())
    try:
        data = json.loads(p.out)
        state = data["State"]
        health = state.get("Health", {}).get("Status", "none")
        return Status(name, state.get("Status", "unknown"), health, True, data.get("Config", {}).get("Image", ""))
    except (ValueError, KeyError, TypeError) as e:
        return Status(name, "unknown", detail=f"Docker inspect parse: {e}")


def all_status() -> list[Status]:
    return [status(s.name) for s in SERVICES]


def operate(name: str, action: str) -> str:
    require_root("der Dienstverwaltung")
    if action not in ("start", "restart", "stop"):
        raise ValueError("Ungültige Dienstaktion")
    service = BY_NAME.get(name)
    if not service:
        raise ValueError("Kein verwalteter Dienst")
    before = status(name)
    if not before.exists:
        raise RuntimeError(f"{name} existiert nicht. Verwende 'cooler service install {name}'.")
    if action == "start" and before.state == "running":
        return f"{name}: bereits gestartet"
    if action == "stop" and before.state not in ("running", "restarting", "paused"):
        return f"{name}: bereits gestoppt"
    argv = ["docker", action, service.target] if service.kind == "docker" else ["systemctl", action, service.target]
    result = run(argv, timeout=120)
    if result.code:
        raise RuntimeError((result.err or result.out).strip() or f"Exit {result.code}")
    after = status(name)
    return f"{name}: {before.state} → {after.state} (health={after.health})"


def logs(name: str, lines: int = 100) -> str:
    if not 1 <= lines <= 2000:
        raise ValueError("Zeilenzahl außerhalb 1..2000")
    service = BY_NAME.get(name)
    if not service:
        raise ValueError("Unbekannter Dienst")
    argv = (["docker", "logs", "--timestamps", "--tail", str(lines), service.target]
            if service.kind == "docker" else
            ["journalctl", "-u", service.target, "-n", str(lines), "--no-pager", "--output", "short-iso"])
    result = run(argv, timeout=30)
    if result.code:
        raise RuntimeError((result.err or result.out).strip())
    return (result.out + result.err).rstrip()


def wait_ready(name: str, *, timeout: float = 65.0, delay: float = 2.0) -> bool:
    """Wait for Docker to report healthy rather than trusting a successful start call."""
    deadline = time.monotonic() + timeout
    while True:
        state = status(name)
        if state.ready:
            return True
        if state.state in ("dead", "exited", "missing", "unknown"):
            return False
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(delay, remaining))


def repair_edge(*, restart_unhealthy: bool = False) -> list[str]:
    """Only touch existing edge containers; never overwrite Coolify state."""
    require_root("der Wiederherstellung")
    reports = []
    for name in EDGE_ORDER:
        st = status(name)
        if not st.exists:
            reports.append(f"{name}: fehlt; Abbruch vor abhängigen Diensten (kein stiller Security-Bypass)")
            break
        if st.ready:
            reports.append(f"{name}: gesund, unverändert")
            continue
        if st.state == "running" and not restart_unhealthy:
            reports.append(f"{name}: ungesund; Abbruch vor abhängigen Diensten (verwende --restart-unhealthy nach Diagnose)")
            break
        if st.state in ("restarting", "paused") and not restart_unhealthy:
            reports.append(f"{name}: {st.state}; Abbruch vor abhängigen Diensten")
            break
        action = "restart" if st.state == "running" else "start"
        reports.append(operate(name, action))
        if not wait_ready(name):
            reports.append(f"{name}: Healthcheck fehlgeschlagen; Abbruch vor abhängigen Diensten")
            break
    return reports


def install_service(name: str, *, manager: str | None = None, experimental: bool = False) -> str:
    """Local legacy adapters opt-in only: public defaults must not mutate blindly."""
    require_root("der Dienstinstallation")
    if not experimental:
        raise RuntimeError("Installer noch im Beta-Profil: erneut mit --experimental aufrufen, nachdem 'cooler plan' geprüft wurde")
    service = BY_NAME.get(name)
    if not service:
        raise ValueError("Unbekannter Dienst")
    before = status(name)
    if before.state == "unknown":
        raise RuntimeError(
            f"{name}: Status unbekannt ({before.detail or 'Docker/systemd nicht erreichbar'}). "
            "Keine Installation, bevor der vorhandene Zustand überprüft wurde."
        )
    if before.exists:
        if before.ready:
            return f"{name}: bereits installiert und aktiv; keine Änderung"
        raise RuntimeError(
            f"{name}: bereits vorhanden, aber {before.state}/{before.health}. "
            "Nicht erneut installieren. Logs prüfen und gezielt starten/reparieren."
        )
    legacy = Path(__file__).resolve().parent.parent / "legacy"
    if name in EDGE_ORDER:
        script = legacy / "setup-coolify-proxy.sh"
        argv = ["bash", str(script)]
    elif name == "coolify-bugsink":
        script = legacy / "install-observability.sh"
        argv = ["bash", str(script), "bugsink"]
    elif name == "coolify-wazuh":
        if not manager:
            raise RuntimeError("--manager <hostname> erforderlich. Kein Wazuh-Manager wird erfunden.")
        import re
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}", manager) or ".." in manager:
            raise ValueError("Ungültiger Wazuh-Manager")
        script = legacy / "install-observability.sh"
        argv = ["bash", str(script), "wazuh", "--manager", manager]
    elif name == "coolify-actionsrunner":
        raise RuntimeError("Actions Runner installation needs explicit Kubernetes context and credentials. Use 'cooler actionsrunner plan' and 'cooler actionsrunner install --kube-context CONTEXT --yes --experimental'.")
    elif service.category == "core":
        raise RuntimeError("Coolify-Kerndienste nur aus der originalen Coolify-Compose wiederherstellen, nicht blind installieren")
    else:
        raise RuntimeError(f"Kein Installer für {name}")
    if not script.is_file() or script.is_symlink():
        raise RuntimeError("Lokaler Installer fehlt oder ist ein Symlink")
    result = run(argv, timeout=1800)
    if result.code:
        raise RuntimeError(f"Installationsfehler ({result.code}): {(result.err or result.out)[-3500:]}")
    after = status(name)
    if not after.exists or after.state == "unknown":
        raise RuntimeError(
            f"{name}: Installer lief durch, aber der erwartete Dienst ist nicht nachweisbar "
            f"(Status={after.state}). Container-/systemd-Logs prüfen. "
            "Installation nicht blind wiederholen."
        )
    if not after.ready:
        raise RuntimeError(
            f"{name}: Installation durchgeführt, aber Dienst noch nicht betriebsbereit "
            f"(Status={after.state}, Health={after.health}). "
            "Logs und Abhängigkeiten prüfen; keine automatische Neuinstallation."
        )
    return (f"{name}: installiert und aktiv (Status={after.state}, "
            f"Health={after.health}); externe End-to-End-Prüfung empfohlen")
