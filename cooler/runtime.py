"""Conservative process execution and host identification."""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import subprocess
import sys


@dataclass(frozen=True)
class Result:
    code: int
    out: str = ""
    err: str = ""


def run(cmd: list[str], *, timeout: int = 20, capture: bool = True, env: dict | None = None) -> Result:
    if not cmd or not all(isinstance(item, str) and item for item in cmd):
        raise ValueError("Invalid argv")
    try:
        p = subprocess.run(cmd, check=False, text=True, capture_output=capture, timeout=timeout, env=env)
        return Result(p.returncode, p.stdout or "", p.stderr or "")
    except subprocess.TimeoutExpired as e:
        return Result(124, (e.stdout or b"").decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or ""),
                      (e.stderr or b"").decode(errors="replace") if isinstance(e.stderr, bytes) else (e.stderr or "") + "Timeout")
    except OSError as e:
        return Result(127, "", f"{type(e).__name__}: {e}")


def require_root(reason: str = "dieser Aktion") -> None:
    if os.geteuid() != 0:
        raise PermissionError(f"Für {reason} werden Root-Rechte benötigt (sudo cooler ...).")


def command_exists(command: str) -> bool:
    return shutil.which(command) is not None


def is_linux() -> bool:
    return sys.platform.startswith("linux")


def is_coolify_host() -> bool:
    """Only an observable hint; not a claim of fully valid installation."""
    return Path("/data/coolify/source").is_dir() or Path("/data/coolify/proxy").is_dir()


def service_manager_available() -> bool:
    return command_exists("systemctl") and Path("/run/systemd/system").exists()
