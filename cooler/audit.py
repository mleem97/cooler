"""Read-only security inventory. Findings are not a compliance certification."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from pathlib import Path
import socket
import stat

from .runtime import run, command_exists, is_linux
from .services import status


@dataclass(frozen=True)
class Finding:
    id: str
    result: str  # pass, warn, fail, unknown, info
    summary: str
    framework: str
    remediation: str = ""

    def to_dict(self):
        return asdict(self)


def _finding(name, result, summary, framework, remediation=""):
    return Finding(name, result, summary, framework, remediation)


def _sshd_value(name: str, data: str) -> str | None:
    for line in data.splitlines():
        line = line.strip()
        if line.startswith(name + " "):
            return line.split(None, 1)[1].strip().lower()
    return None


def ssh_audit() -> list[Finding]:
    p = run(["sshd", "-T"], timeout=12) if command_exists("sshd") else None
    if not p or p.code != 0:
        return [_finding("ssh.config", "unknown", "Effective SSH settings not available", "CIS Linux SSH", "Run 'sshd -T' as administrator")]
    result = []
    checks = (
        ("passwordauthentication", {"no"}, "Disable password authentication after verifying key-based access"),
        ("pubkeyauthentication", {"yes"}, "Enable public-key authentication"),
        ("permitemptypasswords", {"no"}, "Disallow empty passwords"),
        ("permitrootlogin", {"no", "prohibit-password", "forced-commands-only"}, "Review root SSH access; keep an independent emergency route"),
    )
    for name, valid, advice in checks:
        value = _sshd_value(name, p.out)
        state = "unknown" if value is None else ("pass" if value in valid else "warn")
        result.append(_finding("ssh." + name, state, f"{name}={value or 'unknown'}", "CIS Linux SSH", advice))
    return result


def docker_audit() -> list[Finding]:
    if not command_exists("docker"):
        return [_finding("docker.present", "unknown", "Docker CLI not present", "CIS Docker", "Use on a Docker host")]
    p = run(["docker", "info", "--format", "{{json .}}"], timeout=15)
    if p.code:
        return [_finding("docker.daemon", "unknown", "Docker daemon not accessible", "CIS Docker", "Check Docker context, daemon and rights")]
    try:
        data = json.loads(p.out)
    except (TypeError, ValueError):
        return [_finding("docker.daemon", "unknown", "Cannot parse Docker info", "CIS Docker")]
    sec = [str(x).lower() for x in data.get("SecurityOptions", [])]
    found = []
    found.append(_finding("docker.daemon", "pass", f"Docker {data.get('ServerVersion','unknown')} reachable", "CIS Docker"))
    found.append(_finding("docker.seccomp", "pass" if any("seccomp" in x for x in sec) else "warn", "Default seccomp support detected" if any("seccomp" in x for x in sec) else "Seccomp not reported", "CIS Docker", "Keep seccomp enabled"))
    found.append(_finding("docker.lsm", "pass" if any("apparmor" in x or "selinux" in x for x in sec) else "warn", "Host Linux security module: " + ("enabled" if any("apparmor" in x or "selinux" in x for x in sec) else "not reported"), "CIS Docker", "Enable AppArmor/SELinux where supported"))
    found.append(_finding("docker.logging", "info", "Default log driver: " + str(data.get("LoggingDriver", "unknown")), "CIS Docker", "Check per-container log rotation and retention"))
    return found


def filesystem_audit() -> list[Finding]:
    findings = []
    sock = Path("/var/run/docker.sock")
    if sock.exists():
        meta = sock.stat()
        world = bool(meta.st_mode & stat.S_IWOTH)
        findings.append(_finding("docker.socket.permissions", "fail" if world else "pass", f"Docker socket mode={stat.S_IMODE(meta.st_mode):04o}", "CIS Docker", "Do not expose Docker API or make its socket world-writable"))
    else:
        findings.append(_finding("docker.socket.permissions", "info", "No default Docker socket; may be rootless or remote Docker", "CIS Docker"))
    path = Path("/data/coolify/proxy")
    if path.is_dir():
        st = path.lstat()
        bad = bool(st.st_mode & (stat.S_IWOTH | stat.S_IWGRP))
        findings.append(_finding("coolify.proxy.permissions", "warn" if bad else "pass", f"Proxy data UID={st.st_uid}, GID={st.st_gid}, mode={stat.S_IMODE(st.st_mode):04o}", "CIS Linux", "Review group/other write without recursively changing ownership"))
    return findings


def service_audit() -> list[Finding]:
    names = ("coolify-proxy", "coolify-proxy-crowdsec", "coolify-wazuh", "coolify-bugsink")
    result = []
    for name in names:
        st = status(name)
        state = "pass" if st.ready else ("info" if st.state == "missing" else "warn")
        result.append(_finding("service." + name, state, f"{name}: {st.state}, health={st.health}", "Operations / Monitoring", "Use 'cooler service status' or 'cooler plan'"))
    return result


def host_audit() -> list[Finding]:
    if not is_linux():
        return [_finding("host.platform", "unknown", "Host audit requires Linux", "CIS Linux")]
    data = [_finding("host.identity", "info", f"Hostname: {socket.gethostname()}", "Operations")]
    data += ssh_audit()
    data += docker_audit()
    data += filesystem_audit()
    data += service_audit()
    if command_exists("nft"):
        rule = run(["nft", "list", "ruleset"], timeout=10)
        data.append(_finding("firewall.nftables", "info" if rule.code == 0 else "unknown", "nftables rule set readable" if rule.code == 0 else "Could not inspect nftables", "CIS Linux", "Check actual inbound and container forwarding rules; no automatic firewall changes"))
    else:
        data.append(_finding("firewall.nftables", "unknown", "nft command absent", "CIS Linux"))
    return data


def format_findings(findings: list[Finding], *, json_output: bool = False) -> str:
    if json_output:
        return json.dumps([f.to_dict() for f in findings], indent=2)
    rows = [f"{f.result.upper():7} {f.id:34} {f.summary}" for f in findings]
    summary = {k: sum(1 for f in findings if f.result == k) for k in ("pass", "warn", "fail", "unknown", "info")}
    rows.append("\n" + " | ".join(f"{key}={value}" for key, value in summary.items()))
    rows.append("Hinweis: Orientierungsprüfung, kein OWASP-/CIS-Zertifikat.")
    return "\n".join(rows)
