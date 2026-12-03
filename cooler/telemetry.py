# SPDX-License-Identifier: Apache-2.0
"""Local-only, read-only host and Docker telemetry. No Docker secret inspection."""
from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass
import json
import math
import os
from pathlib import Path
import shutil
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

from .runtime import run
from .services import BY_NAME

MAX_CONTAINERS = 500
BARS = "▁▂▃▄▅▆▇█"


@dataclass(frozen=True)
class Container:
    name: str
    image: str
    state: str
    health: str
    status: str
    cpu: float | None = None
    ram: float | None = None
    memory: str = "-"
    net: str = "-"
    pids: str = "-"
    managed: bool = False
    category: str = "other"

    @property
    def ready(self):
        return self.state == "running" and self.health in ("healthy", "none")


@dataclass(frozen=True)
class Inventory:
    containers: tuple[Container, ...]
    error: str = ""
    warning: str = ""
    wazuh: str = "unknown"


def _num(value):
    try:
        v = float(str(value).strip().rstrip("%"))
        return round(v, 2) if math.isfinite(v) and v >= 0 else None
    except (TypeError, ValueError):
        return None


def _health(state, description):
    lower = description.lower()
    if "unhealthy" in lower:
        return "unhealthy"
    if "healthy" in lower:
        return "healthy"
    if "health: starting" in lower:
        return "starting"
    return "none" if state == "running" else "unknown"


def _jsonlines(source, maximum=MAX_CONTAINERS):
    rows = []
    for line in source.splitlines():
        if not line.strip():
            continue
        if len(rows) >= maximum:
            return rows, True
        try:
            row = json.loads(line)
            if isinstance(row, dict):
                rows.append(row)
        except ValueError:
            pass
    return rows, False


def inventory(*, runner=run):
    """Two bounded Docker subprocesses, never docker inspect Config.Env."""
    listing = runner(["docker", "ps", "-a", "--format", "{{json .}}"], timeout=7)
    if listing.code:
        return Inventory((), error="Docker unavailable or permission denied")
    entries, limited = _jsonlines(listing.out)
    if listing.out.strip() and not entries:
        return Inventory((), error="Docker inventory cannot be parsed")
    warning = "Container listing limited to 500" if limited else ""
    stats_map = {}
    if any(str(x.get("State", "")).lower() == "running" for x in entries):
        metrics = runner(["docker", "stats", "--no-stream", "--format", "{{json .}}"], timeout=9)
        if metrics.code:
            warning = "Docker resource statistics unavailable"
        else:
            samples, clipped = _jsonlines(metrics.out)
            if clipped:
                warning = "Container statistics limited to 500"
            for item in samples:
                name = str(item.get("Name") or item.get("Container") or "")
                if name:
                    stats_map[name] = item
    items = []
    for entry in entries:
        name = str(entry.get("Names") or "")
        if not name or len(name) > 256:
            continue
        state = str(entry.get("State") or "unknown").lower()
        status = str(entry.get("Status") or "")[:160]
        sample = stats_map.get(name, {})
        managed = BY_NAME.get(name)
        items.append(Container(
            name, str(entry.get("Image") or "")[:160], state,
            _health(state, status), status,
            _num(sample.get("CPUPerc")), _num(sample.get("MemPerc")),
            str(sample.get("MemUsage") or "-")[:72],
            str(sample.get("NetIO") or "-")[:72],
            str(sample.get("PIDs") or "-")[:16],
            bool(managed and managed.kind == "docker"),
            managed.category if managed and managed.kind == "docker" else "other"))
    host_agent = runner(["systemctl", "is-active", "wazuh-agent.service"], timeout=3)
    wazuh = host_agent.out.strip() if not host_agent.code else "not-active"
    if wazuh not in ("active", "inactive", "failed", "activating", "not-active"):
        wazuh = "unknown"
    return Inventory(tuple(items), warning=warning, wazuh=wazuh)


def _read(filename):
    return Path(filename).read_text(encoding="utf-8", errors="replace")


def _cpu(text):
    fields = text.splitlines()[0].split()
    if fields[0] != "cpu" or len(fields) < 5:
        raise ValueError("invalid cpu counters")
    values = list(map(int, fields[1:9]))
    return sum(values), values[3] + (values[4] if len(values) > 4 else 0)


def _memory(text):
    entries = {}
    for line in text.splitlines():
        key, sep, body = line.partition(":")
        fields = body.split()
        if sep and fields and fields[0].isdigit():
            entries[key] = int(fields[0]) * (1024 if fields[1:2] == ["kB"] else 1)
    total = entries.get("MemTotal", 0)
    available = entries.get("MemAvailable")
    if available is None:
        available = sum(entries.get(key, 0) for key in ("MemFree", "Cached", "Buffers"))
    return round(100 * (total - max(0, min(total, available))) / total, 1) if total else None, total - available, total


def _interface(routes):
    for line in routes.splitlines()[1:]:
        fields = line.split()
        if len(fields) >= 4 and fields[1] == "00000000":
            try:
                if int(fields[3], 16) & 1:
                    return fields[0]
            except ValueError:
                continue
    return None


def _net(devices, interface):
    if not interface:
        return None
    for line in devices.splitlines():
        name, sep, body = line.partition(":")
        if sep and name.strip() == interface:
            values = body.split()
            if len(values) >= 16:
                return int(values[0]), int(values[8])
    return None


class HostSampler:
    """CPU and network are delta-based; the first sample reports N/A."""
    def __init__(self, *, reader=_read, clock=time.monotonic):
        self.reader, self.clock = reader, clock
        self.previous = None

    def sample(self):
        stamp = self.clock()
        try:
            total, idle = _cpu(self.reader("/proc/stat"))
        except (OSError, ValueError, IndexError):
            total = idle = 0
        try:
            mem, mem_used, mem_total = _memory(self.reader("/proc/meminfo"))
        except (OSError, ValueError):
            mem, mem_used, mem_total = None, None, None
        try:
            disk = shutil.disk_usage("/")
            disk_pct = round(100 * (disk.total - disk.free) / disk.total, 1) if disk.total else None
            free = disk.free
        except OSError:
            disk_pct = free = None
        try:
            loads = tuple(round(v, 2) for v in os.getloadavg())
        except (AttributeError, OSError):
            loads = (None, None, None)
        try:
            uptime = float(self.reader("/proc/uptime").split()[0])
        except (ValueError, OSError, IndexError):
            uptime = None
        try:
            nic = _interface(self.reader("/proc/net/route"))
            traffic = _net(self.reader("/proc/net/dev"), nic)
        except (OSError, ValueError):
            nic, traffic = None, None
        cpu = rx = tx = None
        if self.previous:
            old_at, old_total, old_idle, old_nic, old_traffic = self.previous
            elapsed = stamp - old_at
            delta = total - old_total
            if delta > 0 and idle >= old_idle:
                cpu = round(max(0, min(100, 100 * (delta - (idle - old_idle)) / delta)), 1)
            if elapsed > 0 and nic == old_nic and traffic and old_traffic:
                if traffic[0] >= old_traffic[0]:
                    rx = (traffic[0] - old_traffic[0]) / elapsed
                if traffic[1] >= old_traffic[1]:
                    tx = (traffic[1] - old_traffic[1]) / elapsed
        self.previous = (stamp, total, idle, nic, traffic)
        return {"cpu": cpu, "memory": mem, "memory_used": mem_used, "memory_total": mem_total,
                "disk": disk_pct, "disk_free": free, "load": loads, "uptime": uptime,
                "network_interface": nic, "rx_rate": rx, "tx_rate": tx}


def sparkline(values, width=30):
    if width <= 0:
        return ""
    data = list(values)[-width:]
    return "".join("·" if x is None else BARS[min(7, max(0, int(x / 100 * 7)))]
                   for x in data) if data else "·" * min(10, width)


def bytes_display(value):
    if value is None:
        return "-"
    number = float(value)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(number) < 1024 or unit == "TiB":
            return f"{number:.1f}{unit}"
        number /= 1024
    return "-"


class BackgroundInventory:
    """One bounded worker; no subprocess waits on the curses redraw path."""
    def __init__(self, seconds=6.0, collect=inventory):
        self.seconds = max(3, seconds)
        self.collect = collect
        self.pool = None
        self.future = None
        self.last = None
        self.next = 0.0

    def tick(self, now=None):
        timestamp = time.monotonic() if now is None else now
        if self.future and self.future.done():
            try:
                self.last = self.future.result()
            except Exception:
                self.last = Inventory((), error="Docker polling failed")
            self.future = None
        if self.future is None and timestamp >= self.next:
            if self.pool is None:
                self.pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="cooler-inventory")
            self.future = self.pool.submit(self.collect)
            self.next = timestamp + self.seconds
        return self.last

    def refresh(self):
        self.next = 0.0

    def close(self):
        if self.pool is not None:
            self.pool.shutdown(wait=False, cancel_futures=True)


def rows(data, query="", mode="all", sort="name"):
    if mode not in ("all", "running", "attention", "managed"):
        raise ValueError("invalid inventory filter")
    if sort not in ("name", "cpu", "ram"):
        raise ValueError("invalid inventory sort")
    q = query.casefold()
    items = [c for c in data if (q in c.name.casefold() or q in c.image.casefold())
             and (mode == "all" or mode == "running" and c.state == "running"
                  or mode == "attention" and (c.state != "running" or c.health == "unhealthy")
                  or mode == "managed" and c.managed)]
    if sort == "name":
        return sorted(items, key=lambda x: x.name.casefold())
    field = "cpu" if sort == "cpu" else "ram"
    return sorted(items, key=lambda x: (getattr(x, field) is None,
                                       -(getattr(x, field) or 0), x.name.casefold()))


def summary(data):
    items = data.containers
    return {"total": len(items), "running": sum(c.state == "running" for c in items),
            "unhealthy": sum(c.health == "unhealthy" for c in items),
            "stopped": sum(c.state != "running" for c in items),
            "managed": sum(c.managed for c in items)}


def metrics_json(include_docker=True):
    import time as _time
    host = HostSampler()
    host.sample()
    _time.sleep(0.25)
    result = {"host": host.sample(), "docker": None}
    if include_docker:
        data = inventory()
        result["docker"] = {"error": data.error, "warning": data.warning, "wazuh": data.wazuh,
                             "summary": summary(data),
                             "containers": [asdict(c) for c in data.containers]}
    return result
