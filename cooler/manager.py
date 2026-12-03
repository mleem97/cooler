"""Declarative maintenance plan and safe preflight helpers."""
from __future__ import annotations
from dataclasses import asdict, dataclass
import json

from .services import BY_NAME, EDGE_ORDER, all_status, status

PROFILES = {
    "edge": ("coolify-proxy-socket", "coolify-proxy-crowdsec", "coolify-proxy"),
    "observability": ("coolify-bugsink", "coolify-wazuh"),
    "all": ("coolify-proxy-socket", "coolify-proxy-crowdsec", "coolify-proxy", "coolify-bugsink", "coolify-wazuh"),
}

@dataclass(frozen=True)
class PlannedAction:
    service: str
    state: str
    action: str
    explanation: str


def plan(profile: str) -> list[PlannedAction]:
    if profile not in PROFILES:
        raise ValueError(f"Unknown profile: {profile}")
    output = []
    for name in PROFILES[profile]:
        state = status(name)
        if not state.exists:
            action = "install-beta"
            why = "Installer exists locally but needs --experimental and explicit approval"
        elif state.ready:
            action = "none"
            why = "Healthy; leave unchanged"
        elif state.state in ("created", "exited", "dead"):
            action = "start"
            why = "Existing container stopped; start without reinstall"
        else:
            action = "review"
            why = "Inspect logs, state and health; do not loop restarts blindly"
        output.append(PlannedAction(name, state.state, action, why))
    return output


def format_plan(actions: list[PlannedAction], *, json_output: bool = False) -> str:
    if json_output:
        return json.dumps([asdict(x) for x in actions], indent=2)
    return "\n".join(f"{a.service:27} {a.state:13} {a.action:13} {a.explanation}" for a in actions)
