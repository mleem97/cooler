# SPDX-License-Identifier: Apache-2.0
"""Guided, read-only-first setup for Coolify services.

One-click services use the *official Coolify CLI*. Existing resources are
never overwritten. A preview fingerprint must match a fresh inventory at
apply-time. Host agents and the Coolify-owned proxy need separate installers.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, asdict
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Callable

from .runtime import Result, run, command_exists


@dataclass(frozen=True)
class Module:
    slug: str
    label: str
    driver: str
    service: str
    note: str


MODULES = (
    Module("edge", "Traefik + CrowdSec + socket-proxy", "legacy", "coolify-proxy", "Use the dedicated Coolify proxy setup/rollback"),
    Module("bugsink", "Bugsink error tracking", "legacy", "coolify-bugsink", "Requires persistent database and app SDK configuration"),
    Module("wazuh", "Wazuh host agent", "agent", "coolify-wazuh", "Native host agent and an existing Wazuh manager required"),
    Module("actionsrunner", "GitHub ARC / Forgejo controller", "controller", "coolify-actionsrunner", "Needs scoped Kubernetes credentials and a runner policy"),
    Module("authentik", "Authentik SSO", "coolify", "coolify-authentik", "Configure TLS, domain, MFA, backups and recovery"),
    Module("infisical", "Infisical", "coolify", "coolify-infisical", "Protect encryption keys, recovery data and databases"),
    Module("grafana", "Grafana dashboards", "coolify", "coolify-grafana", "Protect dashboard access and state"),
    Module("loki", "Loki logs", "coolify", "coolify-loki", "Restrict ingress, retention and sensitive fields"),
    Module("victoriametrics", "VictoriaMetrics", "coolify", "coolify-victoriametrics", "Private metrics and retention"),
    Module("alertmanager", "Alertmanager", "coolify", "coolify-alertmanager", "Receivers and notification deduplication required"),
    Module("probes", "Blackbox probes", "coolify", "coolify-probes", "Restrict target networks"),
    Module("falco", "Falco runtime detection", "manual", "coolify-falco", "Needs explicit eBPF/kernel privilege review"),
    Module("trivy", "Trivy scanning", "manual", "coolify-trivy", "Prefer CI or one-shot scans; never grant a broad Docker socket"),
    Module("backup", "Restic backups", "manual", "coolify-backup", "Requires offsite repository and verified restore test"),
    Module("greggorpages", "Greggorpages gateway", "coolify", "coolify-greggorpages", "Provide a verified Coolify template"),
)
CATALOG = {m.slug: m for m in MODULES}
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,100}$")
UUID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9-]{7,80}$")
TYPE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,100}$")
ENV_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,70}$")


def _field(value: object, pattern: re.Pattern, label: str, *, optional: bool = False) -> str:
    if optional and value in ("", None):
        return ""
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError(f"Invalid or missing {label}")
    return value


def sample_config() -> dict:
    enabled = {"edge", "bugsink", "wazuh", "actionsrunner", "authentik", "infisical",
               "grafana", "loki", "victoriametrics", "alertmanager", "probes"}
    return {
        "schema": 1,
        "specialized": {"wazuh_manager": "", "runner_kube_context": "",
                        "runner_kubeconfig": "/etc/cooler/kubeconfig",
                        "runner_policy": "/etc/cooler/runners.json"},
        "coolify": {"context": "", "project_uuid": "", "server_uuid": "",
                    "environment": "production", "destination_uuid": ""},
        "modules": {key: {"enabled": key in enabled, "name": m.service, "template_type": "",
                          "description": f"Managed by Cooler ({key})"}
                    for key, m in CATALOG.items()},
    }


def _config(conf: dict) -> dict:
    if not isinstance(conf, dict) or conf.get("schema") != 1:
        raise ValueError("Setup configuration requires schema 1")
    cool = conf.get("coolify")
    modules = conf.get("modules")
    if not isinstance(cool, dict) or not isinstance(modules, dict):
        raise ValueError("Setup configuration must contain coolify and modules")
    if set(modules) - set(CATALOG):
        raise ValueError("Unknown module(s): " + ", ".join(sorted(set(modules) - set(CATALOG))))
    specialized = conf.get("specialized", {})
    if not isinstance(specialized, dict):
        raise ValueError("Invalid specialized host settings")
    _field(specialized.get("wazuh_manager", ""), NAME_RE, "wazuh_manager", optional=True)
    _field(specialized.get("runner_kube_context", ""), NAME_RE, "runner_kube_context", optional=True)
    for key in ("runner_kubeconfig", "runner_policy"):
        value = specialized.get(key, "")
        if value and (not isinstance(value, str) or not Path(value).is_absolute() or ".." in Path(value).parts):
            raise ValueError(f"Invalid absolute credential/policy reference: {key}")
    _field(cool.get("context", ""), NAME_RE, "Coolify context", optional=True)
    for name in ("project_uuid", "server_uuid", "destination_uuid"):
        _field(cool.get(name, ""), UUID_RE, name, optional=True)
    _field(cool.get("environment", "production"), ENV_RE, "environment")
    for name, options in modules.items():
        if not isinstance(options, dict) or not isinstance(options.get("enabled", False), bool):
            raise ValueError("Invalid module settings: " + name)
        _field(options.get("name", CATALOG[name].service), NAME_RE, name + ".name")
        if CATALOG[name].driver == "coolify":
            _field(options.get("template_type", ""), TYPE_RE, name + ".template_type", optional=True)
        desc = options.get("description", "")
        if not isinstance(desc, str) or len(desc) > 255 or "\n" in desc:
            raise ValueError("Invalid module description")
    if re.search(r'"(?:password|token|secret|api_key|private_key)"\s*:', json.dumps(conf, sort_keys=True).lower()):
        raise ValueError("Inline secrets are forbidden; configure provider credentials separately")
    return conf


def read_config(path: Path) -> dict:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Missing/unsafe setup config: {path}")
    if path.stat().st_size > 250_000:
        raise ValueError("Oversized setup config")
    return _config(json.loads(path.read_text(encoding="utf-8")))


def preview_config(path: Path, conf: dict) -> str:
    _config(conf)
    before = path.read_text(encoding="utf-8") if path.exists() and not path.is_symlink() else ""
    after = json.dumps(conf, indent=2) + "\n"
    return "".join(difflib.unified_diff(before.splitlines(keepends=True),
                                         after.splitlines(keepends=True),
                                         fromfile="current config",
                                         tofile="requested config")) or "No changes"


def save_config(path: Path, conf: dict, *, approved: bool) -> str:
    _config(conf)
    if not approved:
        raise PermissionError("Configuration change requires approval")
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise RuntimeError("Unsafe configuration destination")
    if any(p.is_symlink() for p in (path.parent, *path.parent.parents)):
        raise RuntimeError("Setup configuration path has symlinked parents")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temp = tempfile.mkstemp(prefix=".cooler-setup-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            file.write(json.dumps(conf, indent=2) + "\n")
            file.flush()
            os.fsync(file.fileno())
        os.chmod(temp, 0o600)
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
    return f"Saved private setup config: {path}"


def _coolify_argv(conf: dict, *args: str) -> list[str]:
    context = conf["coolify"].get("context", "")
    return ["coolify", *(["--context", context] if context else []), "--format", "json", *args]


def _coolify_json(conf: dict, *args: str, executor: Callable = run):
    result = executor(_coolify_argv(conf, *args), timeout=55)
    if result.code:
        raise RuntimeError(
            "Coolify inventory unavailable (exit %s). Verify the SAME user/context used by "
            "Cooler: 'coolify context list' and 'coolify context verify'. "
            "When using sudo, root has a different Coolify CLI configuration. "
            "No installation attempted." % result.code
        )
    try:
        return json.loads(result.out)
    except (ValueError, TypeError) as error:
        raise RuntimeError("Coolify CLI did not return JSON; upgrade official CLI") from error


def _list_services(obj) -> list[dict]:
    if isinstance(obj, list):
        values = obj
    elif isinstance(obj, dict) and isinstance(obj.get("services"), list):
        values = obj["services"]
    elif isinstance(obj, dict) and isinstance(obj.get("data"), list):
        values = obj["data"]
    else:
        raise RuntimeError("Unrecognized Coolify services inventory. Refusing duplicate install")
    if not all(isinstance(s, dict) and isinstance(s.get("name"), str) for s in values):
        raise RuntimeError("Incomplete Coolify inventory; refusing duplicate install")
    return values


def _list_apps(obj) -> list[dict]:
    """Fail closed on unreadable app inventory; do not duplicate Coolify apps."""
    if isinstance(obj, list):
        values = obj
    elif isinstance(obj, dict):
        values = obj.get("applications", obj.get("data", []))
    else:
        raise RuntimeError("Unrecognized Coolify app inventory; cannot safely install")
    if not isinstance(values, list) or not all(
        isinstance(item, dict) and isinstance(item.get("name"), str)
        for item in values
    ):
        raise RuntimeError("Incomplete Coolify app inventory; cannot safely install")
    return values


def available_types(conf: dict, *, executor: Callable = run) -> set[str]:
    """Discover one-click types from current official Coolify CLI output.

    The upstream `service create --list-types` command prints human-readable
    lines even with a global `--format json` flag. Keep a strict parser for
    that format, while tolerating structured output in future CLI versions.
    A failed or unfamiliar response never authorizes provisioning.
    """
    result = executor(_coolify_argv(conf, "service", "create", "--list-types"), timeout=45)
    if result.code or not result.out.strip():
        return set()
    try:
        entries = json.loads(result.out)
    except (ValueError, TypeError):
        lines = result.out.splitlines()
        marker = next((idx for idx, line in enumerate(lines)
                       if line.strip() == "Available one-click service types:"), None)
        if marker is None:
            return set()
        names = set()
        for line in lines[marker + 1:]:
            stripped = line.strip()
            if stripped and line[:1].isspace() and TYPE_RE.fullmatch(stripped):
                names.add(stripped)
            elif stripped:
                # The human-readable CLI output contains nothing other than
                # a heading and indented service types. Stop at other text.
                break
        return names
    if isinstance(entries, dict):
        entries = entries.get("types", entries.get("data", entries.get("services", [])))
    if not isinstance(entries, list):
        return set()
    names = set()
    for entry in entries:
        if isinstance(entry, str):
            name = entry
        elif isinstance(entry, dict):
            name = (entry.get("type") or entry.get("slug") or
                    entry.get("service_type") or entry.get("name") or "")
        else:
            name = ""
        if isinstance(name, str) and TYPE_RE.fullmatch(name):
            names.add(name)
    return names


@dataclass(frozen=True)
class Step:
    module: str
    state: str
    action: str
    before: dict
    desired: dict
    explanation: str


def build_plan(conf: dict, modules: tuple[str, ...], *, executor: Callable = run, local_status=None, experimental_host: bool = False) -> list[Step]:
    _config(conf)
    if any(name not in CATALOG for name in modules):
        raise ValueError("Unknown module")
    needs_remote = any(CATALOG[key].driver == "coolify"
                       and conf["modules"].get(key, {}).get("enabled", False) for key in modules)
    resources, applications, templates = [], [], set()
    if needs_remote:
        if executor is run and not command_exists("coolify"):
            raise RuntimeError("Official Coolify CLI is missing. Use 'cooler coolify install-cli'")
        resources = _list_services(_coolify_json(conf, "service", "list", executor=executor))
        # Do not silently duplicate a Compose-backed Coolify app with the same name.
        applications = _list_apps(_coolify_json(conf, "app", "list", executor=executor))
        templates = available_types(conf, executor=executor)
    if local_status is None:
        from .services import status as local_status

    output = []
    for key in modules:
        module = CATALOG[key]
        options = conf["modules"].get(key, {"enabled": False})
        target = options.get("name", module.service)
        desired = {"name": target, "driver": module.driver}
        if module.driver == "coolify":
            desired.update(template_type=options.get("template_type", ""),
                           description=options.get("description", ""),
                           project_uuid=conf["coolify"].get("project_uuid", ""),
                           server_uuid=conf["coolify"].get("server_uuid", ""),
                           environment=conf["coolify"].get("environment", "production"))
        if not options.get("enabled", False):
            output.append(Step(key, "disabled", "skip", {}, desired, "Not selected"))
            continue
        if module.driver == "coolify":
            matching = [resource for resource in resources if resource.get("name") == target]
            matching_apps = [app for app in applications if app.get("name") == target]
            if matching_apps:
                output.append(Step(
                    key, "existing", "review",
                    {"name": target, "kind": "coolify-application",
                     "matches": len(matching_apps)},
                    desired, "Matching Coolify application exists; review its project, "
                    "server, ownership and Compose rather than creating a duplicate one-click service"))
            elif len(matching) > 1:
                output.append(Step(key, "ambiguous", "blocked", {}, desired, "Duplicate service names; resolve scope manually"))
            elif matching:
                resource = matching[0]
                before = {"name": resource["name"],
                          "template_type": resource.get("service_type") or resource.get("type") or ""}
                diff = bool(desired["template_type"] and before["template_type"]
                            and desired["template_type"] != before["template_type"])
                output.append(Step(key, "existing", "review" if diff or not before["template_type"] else "keep",
                                   before, desired, "Unverified/mismatched template; inspect source Compose and credentials"
                                   if diff or not before["template_type"] else
                                   "Exists. Verify TLS, domain, environment, state and backups before changing"))
            else:
                required = all(desired.get(k) for k in ("template_type", "project_uuid", "server_uuid"))
                ready = required and desired["template_type"] in templates
                if ready:
                    reason = "Create an eligible one-click service via official Coolify CLI after approval"
                elif not desired.get("project_uuid") or not desired.get("server_uuid"):
                    reason = "Select an authorized Coolify project and server in the guided configuration"
                elif not desired.get("template_type"):
                    reason = "Choose a one-click template from the advertised Coolify type list"
                elif desired["template_type"] not in templates:
                    reason = (
                        f"One-click template '{desired['template_type']}' is not supported by this "
                        "Coolify CLI/instance. Requires a separate vetted app/Compose deployment adapter; "
                        "no unsafe fallback to arbitrary containers."
                    )
                else:
                    reason = "Missing prerequisite; inspect Coolify CLI context and template catalog"
                output.append(Step(key, "missing", "install" if ready else "blocked", {},
                                   desired, reason))
        elif module.driver in ("legacy", "agent", "controller"):
            state = local_status(module.service)
            specialized = conf.get("specialized", {})
            prerequisites = (key != "wazuh" or bool(specialized.get("wazuh_manager"))) and (
                key != "actionsrunner" or bool(specialized.get("runner_kube_context")))
            if state.state == "unknown":
                action = "blocked"
            elif state.exists:
                action = "keep" if state.ready else "review"
            elif experimental_host:
                action = "install-specialized" if prerequisites else "blocked"
            else:
                action = "manual"
            if not state.exists and experimental_host:
                desired["operator_warning"] = "Specialized privileged host installation; outages possible. Verify backups and an independent management route."
                if key == "wazuh":
                    desired["manager"] = specialized.get("wazuh_manager", "")
                if key == "actionsrunner":
                    desired["kube_context"] = specialized.get("runner_kube_context", "")
            output.append(Step(key, state.state, action,
                               {"state": state.state, "health": state.health} if state.exists else {},
                               desired, "Existing service unchanged" if state.exists else
                               "Missing Wazuh manager or Kubernetes context" if not prerequisites else
                               "Specialized opt-in installer; verify host capabilities before applying"))
        else:
            output.append(Step(key, "external", "manual", {}, desired, module.note))
    return output


def plan_digest(steps: list[Step]) -> str:
    return hashlib.sha256(json.dumps([asdict(s) for s in steps],
                                     sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def display(steps: list[Step], *, json_output: bool = False) -> str:
    if json_output:
        return json.dumps({"digest": plan_digest(steps),
                           "steps": [asdict(step) for step in steps]}, indent=2)
    lines = ["Cooler Setup · Read-only change proposal", ""]
    for step in steps:
        lines.append(f"{step.module:17} {step.state:12} {step.action:8} {step.explanation}")
        if step.action in ("review", "install", "install-specialized"):
            lines.extend(line.rstrip("\n") for line in difflib.unified_diff(
                json.dumps(step.before, sort_keys=True, indent=2).splitlines(keepends=True),
                json.dumps(step.desired, sort_keys=True, indent=2).splitlines(keepends=True),
                fromfile="actual", tofile="requested"))
    lines.extend(["", "Approve only INSTALL entries with this exact SHA-256 after reviewing the diff:", plan_digest(steps)])
    return "\n".join(lines)


def _deploy(conf: dict, step: Step, executor: Callable = run) -> str:
    """Create exactly once, then verify the resource UUID via Coolify itself.

    An HTTP/CLI timeout can happen after server-side creation, so NEVER retry
    create automatically when the result or inventory is uncertain.
    """
    target, config = step.desired, conf["coolify"]
    argv = _coolify_argv(conf, "service", "create", target["template_type"],
                        "--name", target["name"], "--project-uuid", config["project_uuid"],
                        "--server-uuid", config["server_uuid"], "--environment-name",
                        config.get("environment", "production"), "--description",
                        target["description"], "--instant-deploy")
    if config.get("destination_uuid"):
        argv.extend(["--destination-uuid", config["destination_uuid"]])
    result = executor(argv, timeout=180)
    if result.code:
        raise RuntimeError(
            f"{step.module}: creation status uncertain/failed (exit {result.code}). "
            "Check 'coolify service list' and recent deployments before any retry; "
            "the remote request might already have succeeded."
        )
    try:
        response = json.loads(result.out)
    except (ValueError, TypeError) as error:
        raise RuntimeError(
            f"{step.module}: create returned success but no readable JSON. "
            "The remote resource may already exist; inspect Coolify manually, "
            "do not retry blindly."
        ) from error
    if isinstance(response, dict) and isinstance(response.get("data"), dict):
        response = response["data"]
    if isinstance(response, dict) and isinstance(response.get("service"), dict):
        response = response["service"]
    uuid = response.get("uuid", "") if isinstance(response, dict) else ""
    if not isinstance(uuid, str) or not UUID_RE.fullmatch(uuid):
        raise RuntimeError(
            f"{step.module}: create returned an unexpected resource identifier. "
            "Check the Coolify service list before retrying."
        )
    # A successful CLI exit is not proof of a running container.
    try:
        created = _coolify_json(conf, "service", "get", uuid, executor=executor)
    except RuntimeError as error:
        raise RuntimeError(
            f"{step.module}: Coolify accepted service UUID {uuid} but the "
            "post-create read failed. Do not retry creation; verify this UUID "
            "and its deployment in Coolify."
        ) from error
    if isinstance(created, dict) and isinstance(created.get("data"), dict):
        created = created["data"]
    if isinstance(created, dict) and isinstance(created.get("service"), dict):
        created = created["service"]
    if not isinstance(created, dict) or created.get("uuid") != uuid:
        raise RuntimeError(
            f"{step.module}: created UUID {uuid} but service details did not match. "
            "Creation may have succeeded; reconcile manually before retry."
        )
    if created.get("name") not in (None, target["name"]):
        raise RuntimeError(
            f"{step.module}: created UUID {uuid} has an unexpected name; review "
            "the service in Coolify before deploying anything else."
        )
    state = str(created.get("status", "unknown"))
    return (f"{step.module}: created Coolify service {uuid}, status={state}; "
            "deployment requested. Check health, domain, credentials, backups "
            "and TLS in Coolify before considering this service ready")


def apply(conf: dict, modules: tuple[str, ...], digest: str, *, approved: bool,
          executor: Callable = run, local_status=None, experimental_host: bool = False) -> list[str]:
    if not approved:
        raise PermissionError("Explicit approval required")
    steps = build_plan(conf, modules, executor=executor, local_status=local_status, experimental_host=experimental_host)
    if not re.fullmatch(r"[a-f0-9]{64}", digest) or digest != plan_digest(steps):
        raise RuntimeError("Inventory/configuration changed since preview. Re-run setup plan; nothing applied")
    results = []
    for step in steps:
        if step.action == "install":
            results.append(_deploy(conf, step, executor=executor))
        elif step.action == "install-specialized":
            if not experimental_host:
                raise PermissionError("Host-level installation requires --experimental-host")
            specialized = conf.get("specialized", {})
            if step.module == "actionsrunner":
                from .actionsrunner import install as install_controller
                results.append(install_controller(
                    policy=Path(specialized.get("runner_policy", "/etc/cooler/runners.json")),
                    kubeconfig=Path(specialized.get("runner_kubeconfig", "/etc/cooler/kubeconfig")),
                    context=specialized["runner_kube_context"], approved=True, experimental=True))
            else:
                from .services import install_service
                results.append(install_service(CATALOG[step.module].service,
                                               manager=specialized.get("wazuh_manager") if step.module == "wazuh" else None,
                                               experimental=True))
        else:
            results.append(f"{step.module}: unchanged ({step.action}); {step.explanation}")
    return results


def selected(module: str, conf: dict) -> tuple[str, ...]:
    if module == "all":
        return tuple(CATALOG)
    if module not in CATALOG:
        raise ValueError("Unknown module: " + module)
    return (module,)


def execute(args) -> str:
    path = Path(args.config).expanduser()
    if args.operation == "catalog":
        return "\n".join(f"{m.slug:17} {m.driver:12} {m.label} — {m.note}" for m in MODULES)
    if args.operation == "init":
        data = sample_config()
        if sys.stdin.isatty():
            print("Cooler Setup · Guided configuration (no deployment)")
            ctx = input("Coolify CLI context [default]: ").strip()
            data["coolify"]["context"] = ctx
            types = available_types(data) if command_exists("coolify") else set()
            project = input("Project UUID (blank for later): ").strip()
            server = input("Server UUID (blank for later): ").strip()
            data["coolify"].update(project_uuid=project, server_uuid=server)
            requested = input("Modules (all or comma-separated names) [all]: ").strip() or "all"
            enabled = set(CATALOG) if requested == "all" else {x.strip() for x in requested.split(",")}
            if enabled - set(CATALOG):
                raise ValueError("Unknown modules: " + ",".join(sorted(enabled - set(CATALOG))))
            for key, options in data["modules"].items():
                options["enabled"] = key in enabled
                if options["enabled"] and CATALOG[key].driver == "coolify":
                    proposal = key if key in types else ""
                    options["template_type"] = input(f"{key} one-click type [{proposal or 'none'}]: ").strip() or proposal
                if options["enabled"] and key == "wazuh":
                    data["specialized"]["wazuh_manager"] = input("Existing Wazuh manager hostname (blank = later): ").strip()
                if options["enabled"] and key == "actionsrunner":
                    data["specialized"]["runner_kube_context"] = input("Existing Kubernetes context (blank = later): ").strip()
        _config(data)
        proposed = preview_config(path, data)
        if path.exists():
            if path.is_symlink() or not path.is_file():
                raise RuntimeError("Unsafe configuration path")
            print(proposed, file=sys.stderr)
            if proposed == "No changes":
                return "Configuration unchanged"
            if not sys.stdin.isatty() or input("Type 'approve' to overwrite local config: ").strip() != "approve":
                raise PermissionError("Configuration update not approved")
        elif not sys.stdin.isatty() and not args.yes:
            raise PermissionError("Noninteractive init needs --yes to write a new example")
        return save_config(path, data, approved=True) + f"; next: cooler setup plan --config {path}"
    conf = read_config(path)
    modules = selected(args.module, conf)
    specialized = getattr(args, "experimental_host", False)
    plan = build_plan(conf, modules, experimental_host=specialized)
    if args.operation in ("plan", "review"):
        return display(plan, json_output=args.json)
    if args.operation == "apply":
        print(display(plan))
        fingerprint = args.approve
        if not fingerprint or not args.yes:
            if not sys.stdin.isatty():
                raise PermissionError("Noninteractive apply requires --yes and --approve PLAN_SHA256")
            fingerprint = input("Type full SHA-256 of the displayed plan: ").strip()
        return "\n".join(apply(conf, modules, fingerprint, approved=True, experimental_host=specialized))
    raise ValueError("Unknown setup operation")


def register(sub):
    for name in ("setup", "wizard"):
        parser = sub.add_parser(name, help="Guided missing-service provisioning, preview and explicit approval")
        operations = parser.add_subparsers(dest="operation", required=True)
        for action in ("catalog", "init", "plan", "review", "apply"):
            option = operations.add_parser(action)
            option.add_argument("--config", default="/etc/cooler/setup.json")
            option.add_argument("--module", choices=("all", *CATALOG), default="all")
            option.add_argument("--json", action="store_true")
            if action in ("plan", "review", "apply"):
                option.add_argument("--experimental-host", action="store_true",
                                    help="Include missing host-level services in approved preview (may interrupt traffic)")
            if action in ("init", "apply"):
                option.add_argument("--yes", action="store_true")
            if action == "apply":
                option.add_argument("--approve", help="Exact SHA-256 of the reviewed plan")
