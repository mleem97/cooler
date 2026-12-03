"""Read-only Compose security review using Docker Compose's own JSON renderer.

Does not evaluate secrets, export environment values, or claim full CIS compliance.
"""
from __future__ import annotations

from pathlib import Path
import json
from typing import Any

from .audit import Finding
from .runtime import run


def _finding(service: str, rule: str, result: str, summary: str, remediation: str = "") -> Finding:
    return Finding(f"compose.{service}.{rule}", result, summary, "CIS Docker / OWASP Deployment", remediation)


def _source(mount: Any) -> str:
    if isinstance(mount, str):
        return mount.split(":", 1)[0]
    if isinstance(mount, dict):
        return str(mount.get("source", ""))
    return ""


def _target(mount: Any) -> str:
    if isinstance(mount, str):
        segments = mount.split(":")
        return segments[1] if len(segments) >= 2 else ""
    if isinstance(mount, dict):
        return str(mount.get("target", ""))
    return ""


def analyze_compose(data: dict) -> list[Finding]:
    services = data.get("services")
    if not isinstance(services, dict) or not services:
        raise ValueError("Rendered Compose contains no services")
    output = []
    for name, service in sorted(services.items()):
        if not isinstance(service, dict):
            continue
        display = str(name)[:80]
        if service.get("privileged") is True:
            output.append(_finding(display, "privileged", "fail", "Privileged container", "Remove privileged mode; grant only indispensable capabilities"))
        else:
            output.append(_finding(display, "privileged", "pass", "Privileged mode not enabled"))
        if service.get("network_mode") == "host":
            output.append(_finding(display, "host-network", "warn", "Host network namespace in use", "Review isolation and firewall rules"))
        for mount in service.get("volumes", []) or []:
            if _source(mount) in ("/var/run/docker.sock", "/run/docker.sock") or _target(mount) in ("/var/run/docker.sock", "/run/docker.sock"):
                output.append(_finding(display, "docker-socket", "warn", "Docker socket mounted (read-only filesystem flag does not make Docker API read-only)", "Use restrictive socket proxy or remove mount"))
        cap = service.get("cap_add", []) or []
        dangerous = sorted({str(x) for x in cap if str(x).upper() in ("SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "NET_ADMIN", "ALL")})
        if dangerous:
            output.append(_finding(display, "capabilities", "warn", "High-risk Linux capabilities: " + ", ".join(dangerous), "Reduce capabilities"))
        secopts = [str(x) for x in (service.get("security_opt", []) or [])]
        if not any("no-new-privileges" in x for x in secopts):
            output.append(_finding(display, "no-new-privileges", "warn", "no-new-privileges not configured", "Add security_opt: [no-new-privileges:true] where compatible"))
        else:
            output.append(_finding(display, "no-new-privileges", "pass", "Privilege escalation protection configured"))
        if service.get("read_only") is not True:
            output.append(_finding(display, "read-only", "info", "Writable root filesystem", "Consider read_only:true plus explicit writable volumes/tmpfs for stateless workloads"))
        if not service.get("healthcheck"):
            output.append(_finding(display, "healthcheck", "warn", "No service healthcheck", "Add a meaningful readiness check if the image supports it"))
        image = service.get("image")
        if isinstance(image,str) and (image.endswith(":latest") or (":" not in image and "@sha256:" not in image)):
            output.append(_finding(display, "image-tag", "warn", "Image reference is not pinned to a stable version/digest", "Use a reviewed release or immutable digest, with controlled upgrades"))
        for port in service.get("ports", []) or []:
            if isinstance(port, dict):
                published = str(port.get("published", ""))
                host_ip = str(port.get("host_ip", ""))
            else:
                value = str(port)
                pieces = value.split(":")
                host_ip = pieces[0] if len(pieces) > 2 else ""
                published = pieces[-2] if len(pieces) > 1 else pieces[0]
            # This only inspects Compose port values; it never binds a socket.
            if not host_ip or host_ip in ("0.0.0.0", "::"):  # nosec B104
                if published not in ("80", "443"):
                    output.append(_finding(display, "published-port", "warn", f"Potentially public port {published or 'unspecified'}", "Bind private ports to loopback/private networks or restrict at provider firewall"))
    return output


def audit_compose(path: str | Path) -> list[Finding]:
    p = Path(path).expanduser()
    if not p.is_file() or p.is_symlink():
        raise ValueError("Compose file missing or symlink refused")
    # --no-interpolate avoids reading secret values from .env while inspecting the config.
    result = run(["docker", "compose", "-f", str(p.resolve()), "config", "--no-interpolate", "--format", "json"], timeout=30)
    if result.code:
        # Docker/Compose errors can contain expanded secret values; do not echo raw stderr.
        raise RuntimeError(f"Docker Compose config validation failed (exit {result.code}). Check source and permissions locally.")
    try:
        data = json.loads(result.out)
    except (ValueError, TypeError) as exc:
        raise ValueError("Docker Compose config did not return valid JSON") from exc
    return analyze_compose(data)
