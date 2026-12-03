# SPDX-License-Identifier: Apache-2.0
"""Structured, read-only-first stack API for the native Cooler TUI.

No Docker database rewrites and no implicit installs. Existing applications
are assessed independently; an unverified inventory is *unknown*, not missing.
All writes require a preview fingerprint and fresh pre-apply inspection.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import re
from typing import Any

from . import setup

CONFIG = Path("/etc/cooler/setup.json")
ALLOWED_FIELDS = frozenset({
    "context", "project_uuid", "server_uuid", "environment",
    "template_type", "wazuh_manager", "runner_kube_context",
})
REDACT = re.compile(r"(?i)(password|token|secret|private.?key|api.?key)")


def _config_file(path: Path) -> tuple[dict, str]:
    if path.exists() or path.is_symlink():
        data = setup.read_config(path)
        # Keep the fingerprint tied to the exact on-disk bytes, including
        # comments/format, to detect intervening edits before replace.
        return data, hashlib.sha256(path.read_bytes()).hexdigest()
    data = setup.sample_config()
    for module in data["modules"].values():
        module["enabled"] = False
    return data, "not-created"


def _clean(text: Any, limit: int = 500) -> str:
    value = str(text or "").replace("\n", " ").replace("\r", " ")[:limit]
    return re.sub(r"(?i)\b(bearer\s+\S+|(?:token|secret|password|api[_-]?key)\s*[:=]\s*\S+)",
                  "[redacted]", value)


def _category(item: setup.Module) -> str:
    if item.slug in ("edge", "authentik", "infisical", "greggorpages"):
        return "Access & security"
    if item.slug in ("loki", "grafana", "victoriametrics", "alertmanager", "probes", "bugsink"):
        return "Observability"
    if item.slug in ("wazuh", "falco", "trivy"):
        return "Threat detection"
    if item.slug in ("backup",):
        return "Recovery"
    return "Automation"


def _base_item(item: setup.Module, conf: dict) -> dict:
    settings = conf["modules"].get(item.slug, {})
    return {
        "slug": item.slug, "name": item.service, "label": item.label,
        "category": _category(item), "driver": item.driver,
        "enabled": bool(settings.get("enabled", False)),
        "template_type": settings.get("template_type", ""),
        "note": item.note, "state": "not-evaluated", "action": "inspect",
        "explanation": "Status not yet evaluated", "recommendations": [],
    }


def _findings(item: dict, resource: dict | None = None) -> list[dict]:
    """Only make evidence-backed claims; missing fields are NOT vulnerabilities."""
    results: list[dict] = []
    def add(code: str, level: str, text: str, evidence: str = "not assessed"):
        results.append({"id": code, "level": level, "text": text,
                        "evidence": _clean(evidence), "auto_apply": False})

    state, action = item["state"], item["action"]
    if action == "blocked":
        add("prerequisites", "blocked", item["explanation"])
    elif action == "manual":
        add("adapter", "review", "This module needs a specialized host/CI adapter.")
    if state == "unknown":
        add("inventory", "unknown", "Unable to verify the current state; never reinstall blindly.")
    if state == "existing" and item["driver"] == "coolify":
        add("health", "review", "Check service deployment state and active healthchecks.")
        add("backup", "unknown", "Backup coverage and restore tests are not established by this inventory.")
        add("secrets", "unknown", "Confirm persistent secrets, access controls and secret rotation.")
        if item["slug"] in ("grafana", "authentik", "infisical", "bugsink"):
            add("identity", "review", "Confirm protected UI, MFA/SSO and exposed ports.")
        if resource:
            state_value = str(resource.get("status", "")).lower()
            if state_value and not any(word in state_value for word in ("running", "healthy")):
                add("service-status", "review", "Service is not reported healthy.",
                    state_value)
            fqdn = resource.get("fqdn")
            if isinstance(fqdn, str) and fqdn.startswith("http://"):
                add("tls", "review", "Public HTTP endpoint should use HTTPS or a trusted TLS proxy.",
                    fqdn.split("://", 1)[0] + "://[host redacted]")
            image = resource.get("image")
            if isinstance(image, str) and image.endswith(":latest"):
                add("image", "review", "Mutable :latest image needs an explicit update/rollback policy.",
                    "image uses mutable latest tag")
    if item["driver"] == "coolify" and not item["template_type"]:
        add("template", "blocked", "Select an advertised Coolify one-click service type before installation.")
    if state == "missing" and item["action"] in ("install", "install-specialized"):
        add("deploy", "ready", "Only the missing module is eligible for an approved install.")
    return results


def overview(path: Path = CONFIG, *, module: str = "all", detail: bool = False) -> dict:
    conf, fingerprint = _config_file(path)
    chosen = setup.selected(module, conf)
    items = [_base_item(setup.CATALOG[slug], conf) for slug in chosen]
    # The desired-enabled switch is not an installation inventory. Inspect all
    # catalog entries, including modules the user has not configured yet.
    probe = json.loads(json.dumps(conf))
    for slug in chosen:
        probe["modules"][slug]["enabled"] = True
    errors: list[str] = []
    # The complete view must remain usable without a Coolify CLI/context.
    # Run an inventory once, not separately for every list entry.
    try:
        steps = setup.build_plan(probe, chosen)
    except (RuntimeError, ValueError, OSError, PermissionError) as exc:
        errors.append(_clean(exc, 350))
        # Non-Coolify components are independently inventoried, even when
        # remote Coolify is unavailable.
        steps = []
        for slug in chosen:
            if setup.CATALOG[slug].driver == "coolify":
                continue
            try:
                steps.extend(setup.build_plan(probe, (slug,)))
            except (RuntimeError, ValueError, OSError, PermissionError) as err:
                errors.append(f"{slug}: {_clean(err, 250)}")
    by_slug = {s.module: s for s in steps}
    for item in items:
        step = by_slug.get(item["slug"])
        if step:
            item.update(state=step.state, action=step.action,
                        explanation=step.explanation)
        elif item["driver"] == "coolify":
            item.update(state="unknown", action="blocked",
                        explanation="Coolify CLI inventory/context unavailable. Configure CLI and a scoped project first.")
        else:
            item.update(state="unknown", action="blocked",
                        explanation="Local service inventory unavailable.")
        item["recommendations"] = _findings(item)
    result = {
        "schema": 1, "configured": fingerprint != "not-created",
        "config_path": str(path), "config_fingerprint": fingerprint,
        "module": module, "items": items, "errors": errors,
        "summary": {
            "total": len(items),
            "existing": sum(i["state"] == "existing" for i in items),
            "ready_to_install": sum(i["action"] in ("install", "install-specialized") for i in items),
            "review": sum(i["action"] == "review" for i in items),
            "blocked": sum(i["action"] == "blocked" for i in items),
        },
    }
    if detail and module != "all":
        selected = items[0]
        if selected["driver"] == "coolify" and selected["state"] == "existing":
            # Never render an unfiltered raw Coolify resource: it may contain
            # credentials, sensitive environment variables or private Compose.
            try:
                services = setup._list_services(setup._coolify_json(conf, "service", "list"))
                resources = [x for x in services if x.get("name") == selected["name"]]
                if not resources:
                    applications = setup._list_apps(setup._coolify_json(conf, "app", "list"))
                    resources = [x for x in applications if x.get("name") == selected["name"]]
                if len(resources) == 1:
                    selected["recommendations"] = _findings(selected, resources[0])
            except (ValueError, RuntimeError, OSError):
                pass
        result["settings"] = {
            "coolify": {
                key: conf["coolify"].get(key, "")
                for key in ("context", "project_uuid", "server_uuid", "environment")
            },
            "module": {
                key: conf["modules"].get(module, {}).get(key, "")
                for key in ("enabled", "template_type", "name", "description")
            },
            "specialized": {
                key: conf.get("specialized", {}).get(key, "")
                for key in ("wazuh_manager", "runner_kube_context")
            },
        }
    return result


def _patch(conf: dict, module: str, changes: dict) -> dict:
    if module not in setup.CATALOG:
        raise ValueError("Unknown Cooler stack module")
    if not isinstance(changes, dict) or set(changes) - ALLOWED_FIELDS:
        raise ValueError("Unsupported configuration field")
    cloned = json.loads(json.dumps(conf))
    cloned["modules"][module]["enabled"] = True
    for key, value in changes.items():
        if not isinstance(value, str) or "\n" in value or REDACT.search(key):
            raise ValueError("Unexpected configuration value")
        if key == "template_type":
            cloned["modules"][module]["template_type"] = value
        elif key in ("wazuh_manager", "runner_kube_context"):
            cloned.setdefault("specialized", {})[key] = value
        else:
            cloned["coolify"][key] = value
    setup._config(cloned)
    return cloned


def _approval(before_sha: str, conf: dict, module: str) -> str:
    payload = json.dumps({
        "previous": before_sha, "module": module, "configuration": conf
    }, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(payload).hexdigest()


def config_plan(path: Path, module: str, changes: dict) -> dict:
    conf, previous = _config_file(path)
    updated = _patch(conf, module, changes)
    return {
        "schema": 1, "module": module,
        "fingerprint": _approval(previous, updated, module),
        "diff": setup.preview_config(path, updated),
        "updated_configuration": {
            "coolify": {
                key: updated["coolify"].get(key, "")
                for key in ("context", "project_uuid", "server_uuid", "environment")
            },
            "module": updated["modules"][module],
        },
        "warning": "Only configuration is saved. No container will be deployed.",
    }


def config_apply(path: Path, module: str, changes: dict, approval: str,
                 *, yes: bool = False) -> dict:
    if not yes:
        raise PermissionError("Config write requires explicit approval")
    current = config_plan(path, module, changes)
    if not re.fullmatch(r"[a-f0-9]{64}", approval) or current["fingerprint"] != approval:
        raise RuntimeError("Configuration changed since preview. No files written.")
    conf, _ = _config_file(path)
    updated = _patch(conf, module, changes)
    saved = setup.save_config(path, updated, approved=True)
    return {"ok": True, "message": saved, "module": module}


def install_plan(path: Path, module: str, experimental: bool = False) -> dict:
    conf, _ = _config_file(path)
    chosen = setup.selected(module, conf)
    steps = setup.build_plan(conf, chosen, experimental_host=experimental)
    return {
        "schema": 1, "module": module, "fingerprint": setup.plan_digest(steps),
        "steps": [asdict(step) for step in steps],
        "diff": setup.display(steps), "eligible": any(
            x.action in ("install", "install-specialized") for x in steps
        ), "warning": "No changes until the exact fingerprint is approved.",
    }


def install_apply(path: Path, module: str, approval: str, *,
                  experimental: bool = False, yes: bool = False) -> dict:
    if not yes:
        raise PermissionError("Installation requires explicit confirmation")
    conf, _ = _config_file(path)
    result = setup.apply(
        conf, setup.selected(module, conf), approval,
        approved=True, experimental_host=experimental,
    )
    return {"ok": True, "module": module, "results": result,
            "warning": "Creation is not proof of health. Review deployment and backups."}


def field_choices(path: Path, field: str, *, module: str = "all") -> dict:
    """Safe labels and identifiers only; never expose tokens or private resource fields."""
    if field not in ("context", "project_uuid", "server_uuid", "template_type"):
        raise ValueError("This setting has no safe remote selection list")
    conf, _ = _config_file(path)
    options = []
    if field == "template_type":
        if module not in setup.CATALOG or setup.CATALOG[module].driver != "coolify":
            return {"field": field, "choices": [], "note": "No one-click template for this module"}
        values = sorted(setup.available_types(conf))
        return {"field": field,
                "choices": [{"label": value, "value": value} for value in values],
                "note": "Only currently advertised official Coolify one-click types are listed"}
    resource = {"context": "context", "project_uuid": "project",
                "server_uuid": "server"}[field]
    response = setup._coolify_json(conf, resource, "list")
    if isinstance(response, list):
        rows = response
    elif isinstance(response, dict):
        rows = response.get("data", response.get({
            "context": "instances", "project": "projects", "server": "servers"
        }[resource], []))
    else:
        raise RuntimeError("Unexpected Coolify selection inventory")
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise RuntimeError("Invalid Coolify selection list; cannot select a resource")
    for item in rows:
        identity = item.get("name") if field == "context" else item.get("uuid")
        label = item.get("name", "")
        if not isinstance(identity, str) or not isinstance(label, str):
            raise RuntimeError("Incomplete Coolify resource identity; cannot select")
        if field == "context":
            valid = setup.NAME_RE.fullmatch(identity)
        else:
            valid = setup.UUID_RE.fullmatch(identity)
        if not valid:
            continue
        options.append({"label": f"{label} [{identity}]" if label != identity else label,
                        "value": identity})
    return {"field": field, "choices": options,
            "note": "Only resource labels and IDs are returned; credentials are not displayed"}


def _change_args(options: argparse.Namespace) -> dict:
    return {key: value for key, value in {
        "context": options.context, "project_uuid": options.project_uuid,
        "server_uuid": options.server_uuid, "environment": options.environment,
        "template_type": options.template_type,
        "wazuh_manager": options.wazuh_manager,
        "runner_kube_context": options.runner_kube_context,
    }.items() if value is not None}


def register(sub):
    p = sub.add_parser("stack", help="Modular coolify-* stack management for native TUI")
    commands = p.add_subparsers(dest="stack_action", required=True)
    for name in ("overview", "inspect", "choices", "plan", "apply",
                 "config-preview", "config-save"):
        cmd = commands.add_parser(name)
        cmd.add_argument("--config", type=Path, default=CONFIG)
        cmd.add_argument("--module", choices=("all", *setup.CATALOG),
                         default="all" if name == "overview" else None,
                         required=name != "overview")
        if name == "choices":
            cmd.add_argument("--field", choices=("context", "project_uuid",
                                                  "server_uuid", "template_type"), required=True)
        if name in ("plan", "apply"):
            cmd.add_argument("--experimental-host", action="store_true")
        if name in ("apply", "config-save"):
            cmd.add_argument("--approve", required=True)
            cmd.add_argument("--yes", action="store_true")
        if name in ("config-preview", "config-save"):
            for field in sorted(ALLOWED_FIELDS):
                cmd.add_argument("--" + field.replace("_", "-"))


def execute(args) -> str:
    path, module = args.config, args.module
    if args.stack_action == "overview":
        result = overview(path, module=module)
    elif args.stack_action == "inspect":
        result = overview(path, module=module, detail=True)
    elif args.stack_action == "choices":
        result = field_choices(path, args.field, module=module)
    elif args.stack_action == "plan":
        result = install_plan(path, module, experimental=args.experimental_host)
    elif args.stack_action == "apply":
        result = install_apply(path, module, args.approve,
                               experimental=args.experimental_host, yes=args.yes)
    elif args.stack_action == "config-preview":
        result = config_plan(path, module, _change_args(args))
    elif args.stack_action == "config-save":
        result = config_apply(path, module, _change_args(args), args.approve, yes=args.yes)
    else:
        raise ValueError("Unsupported stack operation")
    return json.dumps(result, indent=2, ensure_ascii=False)
