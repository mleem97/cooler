# SPDX-License-Identifier: Apache-2.0
"""Guarded Debian/Ubuntu updates, Trivy inventories and Coolify CLI rollouts.

Host APT maintenance is scheduled using distribution systemd timers, not a
second cron-based apt-get. Docker scans never mutate Coolify's generated files.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
from urllib.request import Request, urlopen

PACKAGES = (
    "unattended-upgrades", "apt-listchanges", "auditd", "apparmor-utils",
    "needrestart", "debsums", "ca-certificates", "gnupg",
)
TRIVY_KEY_URL = "https://aquasecurity.github.io/trivy-repo/deb/public.key"
TRIVY_FINGERPRINT = "825AD9036F7C850E6A6FED4935B8ACA44FD9CA9F"
TRIVY_REPOSITORY = (
    "deb [signed-by=/usr/share/keyrings/cooler-trivy.gpg] "
    "https://aquasecurity.github.io/trivy-repo/deb generic main\n"
)
APT_CONFIG = """// Managed by Cooler. Preserve distribution-supplied Allowed-Origins.
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
Unattended-Upgrade::Automatic-Reboot "false";
Unattended-Upgrade::Automatic-Reboot-WithUsers "false";
// Docker, containerd and kubernetes upgrades require separate compatibility checks.
Unattended-Upgrade::Package-Blacklist {
  "^docker-ce$"; "^docker-ce-cli$"; "^docker.io$";
  "^containerd$"; "^containerd.io$"; "^runc$";
  "^docker-buildx-plugin$"; "^docker-compose-plugin$";
  "^kubelet$"; "^kubeadm$"; "^kubectl$";
};
"""
IMAGE_SERVICE = """[Unit]
Description=Cooler nightly local Docker and Coolify image vulnerability scan
After=network-online.target docker.service
Wants=network-online.target
ConditionPathExists=/usr/local/bin/cooler

[Service]
Type=oneshot
Environment=TRIVY_CACHE_DIR=/var/lib/cooler/trivy-cache
ExecStart=/usr/local/bin/cooler nightly scan
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=read-only
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
ReadWritePaths=/var/lib/cooler
TimeoutStartSec=2h
Nice=10
IOSchedulingClass=idle
"""
IMAGE_TIMER = """[Unit]
Description=Nightly Cooler Trivy inventory
[Timer]
OnCalendar=*-*-* 03:30:00
RandomizedDelaySec=15m
Persistent=false
Unit=cooler-nightly-images.service
[Install]
WantedBy=timers.target
"""
APT_TIMER = """[Timer]
OnCalendar=
OnCalendar=*-*-* 02:15:00
RandomizedDelaySec=10m
Persistent=false
"""
APT_LIST_TIMER = """[Timer]
OnCalendar=
OnCalendar=*-*-* 01:15:00
RandomizedDelaySec=10m
Persistent=false
"""
FILES = {
    "/etc/apt/apt.conf.d/95cooler-security": APT_CONFIG,
    "/etc/needrestart/conf.d/99-cooler.conf": "$nrconf{restart} = 'l';\n",
    "/etc/systemd/system/apt-daily.timer.d/90-cooler.conf": APT_LIST_TIMER,
    "/etc/systemd/system/apt-daily-upgrade.timer.d/90-cooler.conf": APT_TIMER,
    "/etc/systemd/system/cooler-nightly-images.service": IMAGE_SERVICE,
    "/etc/systemd/system/cooler-nightly-images.timer": IMAGE_TIMER,
}
IMAGE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/@+%-]{0,255}$")
PIN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.:/-]{1,200}@sha256:[0-9a-f]{64}$")
ID = re.compile(r"^[a-zA-Z0-9_-]{8,80}$")
ROOTS = ("/data/coolify/services", "/data/coolify/applications", "/data/coolify/proxy")
COMPOSE_NAMES = {"compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml"}


def distro(root: Path = Path("/")) -> str:
    values = {}
    for line in (root / "etc/os-release").read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            key, value = line.split("=", 1)
            values[key] = value.strip().strip('"')
    name = values.get("ID", "")
    if name not in ("debian", "ubuntu"):
        raise RuntimeError("Only Debian and Ubuntu are supported")
    return name


def snapshot(root: Path = Path("/")) -> dict:
    platform = distro(root)
    changes = []
    for name, after in FILES.items():
        path = root / name.lstrip("/")
        if path.is_symlink() or any(p.is_symlink() for p in path.parents):
            raise PermissionError(f"Refusing symlink target: {name}")
        before = path.read_text() if path.exists() and path.is_file() else None
        if before != after:
            changes.append({"path": name, "before": before, "after": after})
    for name in ("/usr/share/keyrings/cooler-trivy.gpg",
                 "/etc/apt/sources.list.d/cooler-trivy.list"):
        path = root / name.lstrip("/")
        if path.is_symlink():
            raise PermissionError(f"Refusing symlink: {name}")
        if not path.exists():
            changes.append({"path": name, "before": None, "after": "signed Trivy APT repository"})
    basis = {
        "os": platform,
        "packages": list(PACKAGES) + ["trivy"],
        "changes": changes,
        "nightly": {"apt_index": "01:15", "apt_security": "02:15", "images": "03:30"},
        "automatic_reboot": False,
        "automatic_docker_rollout": False,
    }
    basis["approve"] = hashlib.sha256(
        json.dumps(basis, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    return basis


def invoke(argv: list[str], timeout: int = 180, runner=subprocess.run) -> str:
    environment = dict(os.environ)
    if argv and argv[0] == "apt-get":
        environment["DEBIAN_FRONTEND"] = "noninteractive"
    result = runner(argv, capture_output=True, text=True, timeout=timeout,
                    check=False, env=environment)
    if result.returncode:
        # CLI stderr may include credential values: do not log it.
        raise RuntimeError(f"Command failed: {argv[0]} (status {result.returncode})")
    return result.stdout or ""


def safe_write(path: Path, content: bytes, mode: int = 0o644) -> None:
    if path.is_symlink() or any(x.is_symlink() for x in path.parents):
        raise PermissionError(f"Refusing symlink target: {path}")
    if path.exists() and not path.is_file():
        raise PermissionError(f"Not a regular file: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.read_bytes() == content:
        return
    if path.exists():
        backup = path.with_name(path.name + ".cooler-before")
        if not backup.exists():
            shutil.copy2(path, backup)
    fd, temporary = tempfile.mkstemp(prefix=".cooler-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def trivy_key(fetch=None, runner=subprocess.run) -> bytes:
    if fetch is None:
        def fetch(url):
            if url != TRIVY_KEY_URL:
                raise RuntimeError("Unexpected signing-key URL")
            with urlopen(Request(url, headers={"User-Agent": "Cooler"}), timeout=30) as reply:  # nosec B310: pinned HTTPS vendor URL, fingerprint verified
                return reply.read(65_537)
    content = fetch(TRIVY_KEY_URL)
    if len(content) > 65_536 or not content.startswith(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"):
        raise RuntimeError("Invalid Trivy public key response")
    with tempfile.TemporaryDirectory(prefix="cooler-trivy-key-") as dirname:
        folder = Path(dirname)
        source = folder / "public.asc"
        source.write_bytes(content)
        fingerprints = invoke([
            "gpg", "--no-default-keyring", "--homedir", dirname,
            "--import-options", "show-only", "--with-colons",
            "--import", str(source),
        ], runner=runner)
        # Match exactly one primary key; allowed cryptographic subkeys have
        # their own fpr records and do not constitute a second primary key.
        primary = []
        awaiting = False
        for line in fingerprints.splitlines():
            if line.startswith("pub:"):
                awaiting = True
            elif line.startswith("sub:"):
                awaiting = False
            elif line.startswith("fpr:") and awaiting:
                primary.append(line.split(":")[9].upper())
                awaiting = False
        if primary != [TRIVY_FINGERPRINT]:
            raise RuntimeError("Trivy signing key fingerprint mismatch")
        keyring = folder / "keyring.gpg"
        invoke(["gpg", "--batch", "--yes", "--dearmor", "-o",
                str(keyring), str(source)], runner=runner)
        return keyring.read_bytes()


def install(*, approve: str, yes: bool, root: Path = Path("/"),
            runner=subprocess.run, fetch=None, privileged: bool | None = None) -> str:
    if not yes:
        raise PermissionError("Explicit --yes required")
    if privileged is None:
        privileged = os.geteuid() == 0
    if not privileged:
        raise PermissionError("Root required")
    if root != Path("/"):
        raise RuntimeError("Installation only supported on the actual host")
    if not Path("/run/systemd/system").is_dir():
        raise RuntimeError("A systemd-managed host is required")
    latest = snapshot(root)
    if approve != latest["approve"]:
        raise RuntimeError("The host changed since preview; generate a new plan")
    if not Path("/usr/local/bin/cooler").exists():
        raise RuntimeError("System-installed Cooler required for timers")
    invoke(["apt-get", "update"], timeout=600, runner=runner)
    invoke(["apt-get", "install", "-y", "--no-install-recommends", *PACKAGES],
           timeout=900, runner=runner)
    keyring = trivy_key(fetch=fetch, runner=runner)
    safe_write(Path("/usr/share/keyrings/cooler-trivy.gpg"), keyring)
    safe_write(Path("/etc/apt/sources.list.d/cooler-trivy.list"),
               TRIVY_REPOSITORY.encode())
    invoke(["apt-get", "update"], timeout=600, runner=runner)
    invoke(["apt-get", "install", "-y", "--no-install-recommends", "trivy"],
           timeout=900, runner=runner)
    for name, text in FILES.items():
        safe_write(Path(name), text.encode())
    for name in ("/var/lib/cooler/reports", "/var/lib/cooler/trivy-cache"):
        folder = Path(name)
        if folder.is_symlink():
            raise PermissionError("Unsafe report/cache directory")
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        folder.chmod(0o700)
    invoke(["systemctl", "daemon-reload"], runner=runner)
    invoke(["systemctl", "enable", "--now",
            "apt-daily.timer", "apt-daily-upgrade.timer",
            "cooler-nightly-images.timer"], runner=runner)
    return "Debian/Ubuntu unattended-upgrades and nightly Trivy timers enabled; no reboot or Docker rollout"


def discover_images(runner=subprocess.run, roots=ROOTS, max_images: int = 60) -> tuple[list[str], list[str]]:
    images, issues = set(), []
    for argv in (["docker", "ps", "--format", "{{.Image}}"],
                 ["docker", "image", "ls", "--format", "{{.Repository}}:{{.Tag}}"]):
        output = invoke(argv, timeout=40, runner=runner)
        for ref in output.splitlines():
            if IMAGE.fullmatch(ref.strip()) and "<none>" not in ref:
                images.add(ref.strip())
    count = 0
    for root in roots:
        base = Path(root)
        if not base.exists():
            # Coolify is optional on public Debian/Ubuntu hosts.
            continue
        if base.is_symlink() or not base.is_dir():
            issues.append(f"Unsafe inventory directory: {root}")
            continue
        for path in base.rglob("*"):
            if path.name not in COMPOSE_NAMES:
                continue
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 512_000:
                issues.append(f"Skipped invalid Compose: {path}")
                continue
            count += 1
            if count > 100:
                issues.append("Compose inventory reached 100-file limit")
                return sorted(images)[:max_images], issues
            try:
                output = invoke(["docker", "compose", "--project-directory",
                                 str(path.parent), "-f", str(path),
                                 "config", "--images"], timeout=45, runner=runner)
            except RuntimeError:
                issues.append(f"Compose resolution failed: {path}")
                continue
            for ref in output.splitlines():
                ref = ref.strip()
                if IMAGE.fullmatch(ref):
                    images.add(ref)
    if len(images) > max_images:
        issues.append("Image scan inventory exceeded configured limit")
    return sorted(images)[:max_images], issues


def scan_image(ref: str, runner=subprocess.run) -> dict:
    if not IMAGE.fullmatch(ref):
        raise ValueError("Invalid image reference")
    try:
        data = json.loads(invoke([
            "trivy", "image", "--image-src", "docker,remote",
            "--scanners", "vuln", "--severity", "HIGH,CRITICAL",
            "--format", "json", "--exit-code", "0", "--no-progress", ref,
        ], timeout=480, runner=runner))
    except (RuntimeError, ValueError):
        return {"image": ref, "status": "scan-failed"}
    if not isinstance(data, dict) or not isinstance(data.get("Results"), list):
        return {"image": ref, "status": "scan-failed"}
    counts = {"HIGH": 0, "CRITICAL": 0}
    for result in data["Results"]:
        if not isinstance(result, dict):
            return {"image": ref, "status": "scan-failed"}
        vulnerabilities = result.get("Vulnerabilities") or []
        if not isinstance(vulnerabilities, list):
            return {"image": ref, "status": "scan-failed"}
        for vuln in vulnerabilities:
            if not isinstance(vuln, dict):
                return {"image": ref, "status": "scan-failed"}
            if vuln.get("Severity") in counts:
                counts[vuln["Severity"]] += 1
    return {"image": ref, "status": "scanned", "high": counts["HIGH"],
            "critical": counts["CRITICAL"]}


def nightly_scan(*, report: Path = Path("/var/lib/cooler/reports/latest.json"),
                 runner=subprocess.run, roots=ROOTS) -> dict:
    refs, issues = discover_images(runner=runner, roots=roots)
    results = [scan_image(ref, runner=runner) for ref in refs]
    result = {
        "scanned": len(results),
        "failed": sum(x["status"] != "scanned" for x in results),
        "critical": sum(x.get("critical", 0) for x in results),
        "high": sum(x.get("high", 0) for x in results),
        "issues": issues, "images": results,
        "note": "Inventory and scan only. No live Coolify services updated.",
    }
    if report.is_symlink():
        raise PermissionError("Report symlink rejected")
    safe_write(report, (json.dumps(result, indent=2, sort_keys=True) + "\n").encode(), 0o600)
    return result


def rollout_plan(policy: Path) -> dict:
    if policy.is_symlink() or not policy.is_file() or policy.stat().st_mode & 0o022:
        raise PermissionError("Rollout policy must be a protected regular file")
    data = json.loads(policy.read_text())
    if not isinstance(data, dict) or set(data) != {"schema", "targets"} or data["schema"] != 1:
        raise ValueError("Invalid rollout policy")
    entries = data["targets"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= 25:
        raise ValueError("Expected 1-25 rollout targets")
    steps = []
    for item in entries:
        if not isinstance(item, dict) or set(item) != {"service_uuid", "application_uuid", "current_image", "target_image", "stateless", "backup_verified"}:
            raise ValueError("Invalid rollout item")
        if any(not isinstance(item[f], str) or not ID.fullmatch(item[f])
               for f in ("service_uuid", "application_uuid")):
            raise ValueError("Unsafe identifier")
        if not all(isinstance(item[f], str) and PIN.fullmatch(item[f])
                   for f in ("current_image", "target_image")):
            raise ValueError("Only immutable sha256 images are permitted")
        if item["current_image"] == item["target_image"]:
            raise ValueError("No version change")
        if item["stateless"] is not True or item["backup_verified"] is not True:
            raise ValueError("Only stateless services with tested backups can be approved")
        steps.append(item)
    digest = hashlib.sha256(json.dumps(steps, sort_keys=True).encode()).hexdigest()
    return {"steps": steps, "approve": digest,
            "note": "Deploy through official Coolify CLI after scan and explicit approval"}


def rollout_apply(policy: Path, approved_hash: str, *, yes: bool,
                  runner=subprocess.run) -> list[str]:
    proposal = rollout_plan(policy)
    if not yes or proposal["approve"] != approved_hash:
        raise PermissionError("Rollout requires a fresh approved plan hash and --yes")
    if not shutil.which("coolify"):
        raise RuntimeError("Official Coolify CLI is required")
    invoke(["coolify", "context", "verify"], timeout=50, runner=runner)
    outcomes = []
    for item in proposal["steps"]:
        target = item["target_image"]
        findings = scan_image(target, runner=runner)
        if (findings["status"] != "scanned" or
                findings.get("critical") or findings.get("high")):
            raise RuntimeError("Candidate scan failed or has fixable HIGH/CRITICAL findings")
        service, app = item["service_uuid"], item["application_uuid"]
        current = json.loads(invoke(["coolify", "--format", "json", "service",
                                     "application", "get", service, app],
                                    timeout=70, runner=runner))
        if isinstance(current, dict) and isinstance(current.get("data"), dict):
            current = current["data"]
        if not isinstance(current, dict) or current.get("image") != item["current_image"]:
            raise RuntimeError("Coolify inventory drift detected; no mutation")
        invoke(["coolify", "service", "application", "update", service, app,
                "--image", target], timeout=140, runner=runner)
        invoke(["coolify", "service", "application", "start", service, app,
                "--latest"], timeout=360, runner=runner)
        # Async Coolify starts are not guaranteed healthy at command return.
        outcomes.append(f"{service}/{app}: requested {target}; verify deployment health")
    return outcomes


def register(sub) -> None:
    cmd = sub.add_parser("nightly", help="Debian/Ubuntu unattended-upgrades and Trivy maintenance")
    actions = cmd.add_subparsers(dest="nightly_command", required=True)
    actions.add_parser("plan", help="Preview managed host changes")
    install_cmd = actions.add_parser("install", help="Install an approved host baseline")
    install_cmd.add_argument("--approve", required=True)
    install_cmd.add_argument("--yes", action="store_true")
    scan_cmd = actions.add_parser("scan", help="Scan Docker/Compose images without updates")
    scan_cmd.add_argument("--report", default="/var/lib/cooler/reports/latest.json")
    actions.add_parser("timers", help="List scheduled security timers")
    rp = actions.add_parser("rollout-plan", help="Review a fixed, immutable Coolify rollout")
    rp.add_argument("--policy", required=True)
    ra = actions.add_parser("rollout", help="Apply a separately approved Coolify image rollout")
    ra.add_argument("--policy", required=True)
    ra.add_argument("--approve", required=True)
    ra.add_argument("--yes", action="store_true")


def execute(options) -> str:
    op = options.nightly_command
    if op == "plan":
        return json.dumps(snapshot(), indent=2)
    if op == "install":
        return install(approve=options.approve, yes=options.yes)
    if op == "scan":
        results = nightly_scan(report=Path(options.report))
        if results["failed"] or results["issues"]:
            raise RuntimeError("Incomplete image scan; inspect the local report")
        return f"Scanned {results['scanned']} images. HIGH: {results['high']}, CRITICAL: {results['critical']}"
    if op == "timers":
        return invoke(["systemctl", "list-timers", "--all", "apt-daily.timer",
                       "apt-daily-upgrade.timer", "cooler-nightly-images.timer"])
    if op == "rollout-plan":
        return json.dumps(rollout_plan(Path(options.policy)), indent=2)
    if op == "rollout":
        return "\n".join(rollout_apply(Path(options.policy), options.approve, yes=options.yes))
    raise RuntimeError("Unsupported nightly operation")
