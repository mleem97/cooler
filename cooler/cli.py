"""Public CLI entrypoint. Read-only by default; mutations require explicit approval."""
from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import shutil
import sys

from . import __version__, DEFAULT_RELEASE_REPO
from .audit import host_audit, format_findings
from .completions import generate
from .manager import plan, PROFILES, format_plan
from .runtime import command_exists, is_linux, is_coolify_host, require_root, run, service_manager_available
from .services import BY_NAME, all_status, status, operate, logs, install_service, repair_edge
from .updater import do_rollback, update, diagnose_installation


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cooler", description="Cooler: public, local-first Coolify maintenance and security manager")
    p.add_argument("--version", action="version", version=f"cooler {__version__}")
    sub = p.add_subparsers(dest="command")
    sub.add_parser("version", help="Print Cooler version")
    stat = sub.add_parser("status", help="Inspect known Coolify, edge and security services")
    stat.add_argument("--json", action="store_true", help="Machine-readable output")
    sub.add_parser("tui", help="Open interactive terminal dashboard")
    metrics = sub.add_parser("metrics", help="Local host/Docker resource statistics")
    metrics.add_argument("--json", action="store_true")
    metrics.add_argument("--no-docker", action="store_true")
    sub.add_parser("doctor", help="Check prerequisites without modifying system")
    ca = sub.add_parser("audit-compose", help="Check Docker Compose security without changing it")
    ca.add_argument("file", help="Path to compose.yml or docker-compose.yml")
    ca.add_argument("--json", action="store_true")
    audit = sub.add_parser("audit", help="Read-only CIS/OWASP-oriented security inventory")
    audit.add_argument("--json", action="store_true")
    audit.add_argument("--strict", action="store_true", help="Exit with 1 if findings include warnings or failures")
    plan_cmd = sub.add_parser("plan", help="Preview actions, no changes")
    plan_cmd.add_argument("--profile", choices=tuple(PROFILES), default="edge")
    plan_cmd.add_argument("--json", action="store_true")
    apply = sub.add_parser("apply", help="Apply selected maintenance profile (explicit opt-in)")
    apply.add_argument("--profile", choices=tuple(PROFILES), required=True)
    apply.add_argument("--yes", action="store_true", help="Approve actions")
    apply.add_argument("--experimental", action="store_true", help="Allow bundled beta provisioning adapters")
    apply.add_argument("--manager", help="Existing Wazuh manager FQDN/IP")
    repair = sub.add_parser("repair", help="Restart only stopped known edge services; no installers")
    repair.add_argument("--yes", action="store_true")
    repair.add_argument("--restart-unhealthy", action="store_true", help="Explicitly restart unhealthy containers")
    verify = sub.add_parser("verify", help="Verify configured service state")
    verify.add_argument("--profile", choices=tuple(PROFILES), default="edge")
    verify.add_argument("--json", action="store_true")

    services = sub.add_parser("service", help="Inspect/install/manage known local services")
    serv = services.add_subparsers(dest="operation", required=True)
    serv.add_parser("list")
    ss = serv.add_parser("status"); ss.add_argument("name", choices=tuple(BY_NAME))
    for action in ("start", "restart", "stop"):
        a = serv.add_parser(action); a.add_argument("name", choices=tuple(BY_NAME)); a.add_argument("--yes", action="store_true")
    l = serv.add_parser("logs"); l.add_argument("name", choices=tuple(BY_NAME)); l.add_argument("--lines", type=int, default=100)
    from .setup import CATALOG
    installer_names = tuple(sorted(set(BY_NAME) | set(CATALOG) | {x.service for x in CATALOG.values()}))
    si = serv.add_parser("install", help="Preview and approve a service or module installation")
    si.add_argument("name", choices=installer_names)
    si.add_argument("--config", default="/etc/cooler/setup.json")
    si.add_argument("--approve", help="Exact plan SHA-256 from the preview")
    si.add_argument("--yes", action="store_true")
    si.add_argument("--experimental", action="store_true", help="Permit separately reviewed host installers")
    si.add_argument("--manager", help="Wazuh manager (configured through the wizard)")

    cli = sub.add_parser("coolify", help="Pass through complete official Coolify CLI (no token interception)", add_help=False)
    cli.add_argument("coolify_args", nargs=argparse.REMAINDER)

    upd = sub.add_parser("update", help="Update Cooler from a published stable GitHub release")
    upd.add_argument("--check", action="store_true", help="Only query available version")
    upd.add_argument("--diagnose", action="store_true", help="Offline, read-only diagnosis of version, Python, installer and signature verifier")
    upd.add_argument("--repo", default=DEFAULT_RELEASE_REPO, help="Trusted GitHub owner/repository; explicit override")
    upd.add_argument("--require-attestation", action="store_true", help="Compatibility option; provenance verification is always required")
    roll = sub.add_parser("rollback", help="Switch back to previous installed Cooler version")
    roll.add_argument("--yes", action="store_true")
    comp = sub.add_parser("completion", help="Print completion script")
    comp.add_argument("shell", choices=("bash", "zsh", "fish"))
    from .sharing_cli import register as register_sharing
    register_sharing(sub)
    from .runners_cli import register as register_runners
    register_runners(sub)
    from .actionsrunner import register as register_actionsrunner
    register_actionsrunner(sub)
    from .security import register as register_security
    from .backup import register as register_backup
    from .observability import register as register_observability
    from .provision import add_cli
    register_security(sub)
    register_backup(sub)
    register_observability(sub)
    add_cli(sub)
    from .compliance import register as register_compliance
    register_compliance(sub)
    from .setup import register as register_setup
    register_setup(sub)
    from .nightly import register as register_nightly
    register_nightly(sub)
    from .stack import register as register_stack
    register_stack(sub)
    boot = sub.add_parser("boot", help="Manage optional systemd stopped-edge recovery (no provisioning)")
    boot.add_argument("operation", choices=("install", "remove", "status"))
    boot.add_argument("--yes", action="store_true")
    return p


def confirm(message: str, approved: bool) -> bool:
    if approved:
        return True
    if not sys.stdin.isatty():
        raise RuntimeError("Destructive changes require --yes in non-interactive mode")
    print(message)
    return input("Type 'yes' to continue: ").strip() == "yes"


def doctor() -> str:
    items = (
        ("Platform", "Linux" if is_linux() else "unsupported for host actions"),
        ("Python", sys.version.split()[0]),
        ("Coolify host", "detected" if is_coolify_host() else "not detected (remote CLI still supported)"),
        ("Docker", "available" if command_exists("docker") else "missing"),
        ("systemd", "available" if service_manager_available() else "not detected"),
        ("Official Coolify CLI", "available" if command_exists("coolify") else "not installed (see https://coolify.io/docs/cli/installation)"),
        ("Privilege", "root" if __import__('os').geteuid() == 0 else "unprivileged (use sudo only for host changes)"),
    )
    return "\n".join(f"{k:23} {v}" for k, v in items)


def _status(json_output: bool) -> str:
    values = all_status()
    if json_output:
        return json.dumps([asdict(x) for x in values], indent=2)
    return "\n".join(f"{x.name:26} {x.state:13} {x.health:10} {x.detail[:70]}" for x in values)


def official_coolify(args: list[str]) -> int:
    argv = args[1:] if args and args[0] == "--" else args
    # One explicit Cooler-managed convenience command installs the official binary.
    if argv and argv[0] == "install-cli":
        installer = argparse.ArgumentParser(prog="cooler coolify install-cli")
        group=installer.add_mutually_exclusive_group()
        group.add_argument("--user", action="store_true", help="Install for current user")
        group.add_argument("--system", action="store_true", help="Install in /usr/local/bin (default)")
        installer.add_argument("--yes", action="store_true", help="Allow installation without a prompt")
        installer.add_argument("--check", action="store_true", help="Show latest release and digest, no changes")
        opts=installer.parse_args(argv[1:])
        if not opts.check and not confirm("Install the official Coolify CLI from its verified GitHub release?", opts.yes):
            return 2
        from .coolify_cli import install
        print(install(user=opts.user,check=opts.check))
        return 0
    if not command_exists("coolify"):
        raise RuntimeError("Official Coolify CLI missing. Use 'cooler coolify install-cli --user --yes' or https://coolify.io/docs/cli/installation")
    # The remaining argv is handed unchanged to the official binary; it owns contexts/token storage.
    return __import__('subprocess').call(["coolify", *(argv or ["--help"])])


def do_apply(profile: str, *, experimental: bool, manager: str | None) -> str:
    require_root("der Profilinstallation")
    actions = plan(profile)
    # All preflight validation must happen before stopping/starting even a single service.
    if any(x.action == "install-beta" for x in actions) and not experimental:
        raise RuntimeError("Selected profile needs beta provisioning. Review 'cooler plan' and pass --experimental explicitly.")
    if any(x.service == "coolify-wazuh" and x.action == "install-beta" for x in actions) and not manager:
        raise RuntimeError("This profile needs an existing Wazuh Manager: --manager HOST")
    output = []
    processed_edge = False
    for action in actions:
        if action.action == "none":
            output.append(f"{action.service}: healthy, unchanged")
        elif action.action == "start":
            output.append(operate(action.service, "start"))
        elif action.action == "install-beta":
            if action.service.startswith("coolify-proxy") and processed_edge:
                output.append(f"{action.service}: edge installer already invoked")
                continue
            if action.service.startswith("coolify-proxy"):
                processed_edge = True
            output.append(install_service(action.service, manager=manager, experimental=experimental))
        else:
            output.append(f"{action.service}: requires review, no modification")
    return "\n".join(output)


def _boot(operation: str) -> str:
    require_root("der systemd-Boot-Konfiguration")
    if not service_manager_available():
        raise RuntimeError("systemd is not running")
    path = Path("/etc/systemd/system/cooler-recover.service")
    if operation == "status":
        p = run(["systemctl", "is-enabled", "cooler-recover.service"])
        return "cooler-recover.service: " + (p.out.strip() or "not installed")
    if operation == "remove":
        run(["systemctl", "disable", "--now", "cooler-recover.service"], timeout=30)
        if path.is_file() and not path.is_symlink():
            path.unlink()
        p = run(["systemctl", "daemon-reload"], timeout=30)
        if p.code:
            raise RuntimeError(p.err.strip())
        return "Boot recovery disabled"
    if path.exists() or path.is_symlink():
        raise RuntimeError("Existing systemd unit will not be overwritten. Use boot remove after reviewing it")
    source = Path(__file__).resolve().parent.parent / "systemd" / "cooler-recover.service"
    if not source.is_file():
        raise RuntimeError("systemd unit not included in package")
    target = Path("/usr/local/bin/cooler")
    if not target.is_file() and not target.is_symlink():
        raise RuntimeError("Install Cooler system-wide before enabling boot recovery")
    path.write_text(source.read_text())
    path.chmod(0o644)
    for argv in (["systemctl", "daemon-reload"], ["systemctl", "enable", "cooler-recover.service"]):
        p = run(argv, timeout=30)
        if p.code:
            raise RuntimeError(p.err.strip())
    return "Boot recovery enabled; stops are repaired only, no installations or overwrites"


def _launch_tui() -> int:
    """Prefer the compiled Go TUI; retain curses fallback for source checkouts."""
    import os
    import subprocess
    binary = Path(__file__).resolve().parent.parent / "bin" / "cooler-tui"
    launcher = Path(__file__).resolve().parent.parent / "launcher.py"
    if binary.exists():
        if binary.is_symlink() or not binary.is_file() or not os.access(binary, os.X_OK):
            raise RuntimeError("Untrusted native TUI binary; refusing to execute")
        environment = os.environ.copy()
        environment["COOLER_PYTHON"] = sys.executable
        environment["COOLER_LAUNCHER"] = str(launcher)
        return subprocess.call([str(binary)], env=environment)
    # Installed 0.7+ releases must ship the compiled UI. Falling back to
    # curses here silently hides a broken or incomplete signed installation.
    release_root = Path(__file__).resolve().parent.parent
    if release_root.parent.name == "releases":
        raise RuntimeError(
            "Native Go TUI is missing from this Cooler installation. "
            "The source-only 'main' bootstrap does not include compiled binaries. "
            "Install the signed stable release using "
            "'scripts/bootstrap.sh --ref latest' after fixing the Sigstore "
            "Python venv dependency; see 'cooler update --diagnose'. "
            "No legacy UI was started."
        )
    from .ui import run_tui
    run_tui()
    return 0


def main(argv: list[str] | None = None) -> int:
    try:
        options = parser().parse_args(argv)
        if options.command is None:
            if sys.stdin.isatty() and sys.stdout.isatty():
                return _launch_tui()
            parser().print_help()
            return 0
        if options.command == "version":
            print("cooler " + __version__)
        elif options.command == "metrics":
            from .telemetry import metrics_json
            result = metrics_json(include_docker=not options.no_docker)
            if options.json:
                print(json.dumps(result, indent=2))
            else:
                host = result["host"]
                print("Host CPU={0}%; RAM={1}%; DISK={2}%".format(host["cpu"], host["memory"], host["disk"]))
                if result["docker"] is not None:
                    print("Docker: " + (result["docker"]["error"] or str(result["docker"]["summary"])))
                    for container in result["docker"]["containers"]:
                        print("{name:30} {state:12} {health:12} CPU={cpu} RAM={ram}".format(**container))
        elif options.command == "doctor":
            print(doctor())
        elif options.command == "status":
            print(_status(options.json))
        elif options.command == "tui":
            return _launch_tui()
        elif options.command == "audit-compose":
            from .compose_audit import audit_compose
            print(format_findings(audit_compose(options.file), json_output=options.json))
        elif options.command == "audit":
            findings = host_audit()
            print(format_findings(findings, json_output=options.json))
            if options.strict and any(x.result in ("warn", "fail") for x in findings):
                return 1
        elif options.command == "plan":
            print(format_plan(plan(options.profile), json_output=options.json))
        elif options.command == "apply":
            print(format_plan(plan(options.profile)))
            if not confirm("Apply profile to this host?", options.yes):
                print("Aborted")
                return 2
            print(do_apply(options.profile, experimental=options.experimental, manager=options.manager))
        elif options.command == "repair":
            if not confirm("Repair only known existing edge services?", options.yes):
                return 2
            reports = repair_edge(restart_unhealthy=options.restart_unhealthy)
            print("\n".join(reports))
            if any("Abbruch" in line for line in reports):
                return 1
        elif options.command == "verify":
            values = [(name, status(name)) for name in PROFILES[options.profile]]
            checks = [{"service": name, "ready": state.ready, "state": state.state} for name, state in values]
            print(json.dumps(checks, indent=2) if options.json else "\n".join(f"{x['service']}: {x['state']} ({'OK' if x['ready'] else 'NOT READY'})" for x in checks))
            return 0 if all(x["ready"] for x in checks) else 1
        elif options.command == "service":
            action = options.operation
            if action == "list":
                print("\n".join(f"{x.name:27} {x.description} [{x.kind}]" for x in BY_NAME.values()))
            elif action == "status":
                print(json.dumps(asdict(status(options.name)), indent=2))
            elif action == "logs":
                print(logs(options.name, options.lines))
            elif action in ("start", "restart", "stop"):
                if not confirm(f"{action} {options.name}?", options.yes):
                    return 2
                print(operate(options.name, action))
            elif action == "install":
                from .setup import (CATALOG, read_config, build_plan, display,
                                    plan_digest, apply as apply_setup)
                aliases = {
                    "coolify-proxy": "edge",
                    "coolify-proxy-socket": "edge",
                    "coolify-proxy-crowdsec": "edge",
                }
                slug = aliases.get(options.name)
                if slug is None:
                    slug = (options.name if options.name in CATALOG else
                            next((k for k, v in CATALOG.items()
                                  if v.service == options.name), None))
                if slug is None:
                    raise RuntimeError(
                        f"{options.name}: Coolify core services must be repaired from "
                        "their owner-managed Compose; cannot create arbitrary replacements."
                    )
                config_path = Path(options.config).expanduser()
                if not config_path.is_file():
                    raise RuntimeError(
                        f"No setup configuration at {config_path}. "
                        f"Run 'cooler setup init --config {config_path}' first."
                    )
                config = read_config(config_path)
                if slug == "wazuh" and options.manager:
                    config.setdefault("specialized", {})["wazuh_manager"] = options.manager
                if not config["modules"].get(slug, {}).get("enabled", False):
                    raise RuntimeError(
                        f"{slug}: module is disabled in {config_path}; "
                        "enable it in 'cooler setup init' and review the plan."
                    )
                modules = (slug,)
                steps = build_plan(config, modules, experimental_host=options.experimental)
                print(display(steps))
                eligible = any(x.action in ("install", "install-specialized") for x in steps)
                if not eligible:
                    print(f"{slug}: no eligible missing service to install; "
                          "review blockers or existing configuration above.")
                else:
                    approved_hash = options.approve
                    if not approved_hash:
                        if not sys.stdin.isatty() or options.yes:
                            raise PermissionError(
                                "Service installation requires --approve PLAN_SHA256 "
                                "shown above; --yes alone does not bypass preview."
                            )
                        approved_hash = input("Type exact plan SHA-256 to apply: ").strip()
                    if not confirm(f"Install exact approved module {slug}?", options.yes):
                        return 2
                    print("\n".join(apply_setup(
                        config, modules, approved_hash, approved=True,
                        experimental_host=options.experimental)))
        elif options.command == "coolify":
            return official_coolify(options.coolify_args)
        elif options.command == "completion":
            sys.stdout.write(generate(options.shell))
        elif options.command == "update":
            if options.diagnose:
                print(diagnose_installation())
            else:
                print(update(repo=options.repo, check=options.check, require_attestation=options.require_attestation))
        elif options.command == "nightly":
            from .nightly import execute as execute_nightly
            print(execute_nightly(options))
        elif options.command == "stack":
            from .stack import execute as execute_stack
            print(execute_stack(options))
        elif options.command == "rollback":
            if not confirm("Switch Cooler to the previous version?", options.yes):
                return 2
            print(do_rollback())
        elif options.command == "sharing":
            from .sharing_cli import execute
            print(execute(options, confirm))
        elif options.command == "actionsrunner":
            from .actionsrunner import execute as execute_actionsrunner
            print(execute_actionsrunner(options))
        elif options.command == "runners":
            from .runners_cli import execute as execute_runners
            print(execute_runners(options))
        elif options.command == "security":
            from .security import execute as execute_security
            print(execute_security(options))
        elif options.command == "backup":
            from .backup import execute as execute_backup
            print(execute_backup(options))
        elif options.command == "observability":
            from .observability import execute as execute_observability
            print(execute_observability(options))
        elif options.command == "provision-vm":
            from .provision import execute_cli as execute_vm
            print(execute_vm(options))
        elif options.command == "compliance":
            from .compliance import execute as execute_compliance
            print(execute_compliance(options))
        elif options.command in ("setup", "wizard"):
            from .setup import execute as execute_setup
            print(execute_setup(options))
        elif options.command == "boot":
            if options.operation != "status" and not confirm(f"Change systemd boot recovery: {options.operation}?", options.yes):
                return 2
            print(_boot(options.operation))
        return 0
    except (ValueError, RuntimeError, PermissionError, OSError) as exc:
        print(f"cooler: ERROR: {exc}", file=sys.stderr)
        return 1
