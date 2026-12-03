# SPDX-License-Identifier: Apache-2.0
"""Interactive Cooler live dashboard. Existing TUI sub-panels remain available."""
from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime
import curses
import platform
import re
import time

from . import __version__
from .runtime import run as command_run, command_exists
from .services import BY_NAME, SERVICES, operate, logs, repair_edge
from .telemetry import (BackgroundInventory, Container, HostSampler, bytes_display,
                        rows, sparkline, summary)

TABS = ("SERVICES", "CONTAINERS", "ATTENTION", "HOST")
FILTERS = ("all", "running", "attention", "managed")
SORTS = ("name", "cpu", "ram")
SAFE_CONTAINER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,255}$")


def clean(value, size=1200):
    """Strip terminal escapes, bidi control characters, CR and tabs."""
    source = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", str(value)[:size])
    bidi = "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
    return "".join(" " if ch in "\n\r\t" else ch if ch.isprintable() else ""
                   for ch in source if ch not in bidi)


def _line(screen, row, text, attr=0):
    h, w = screen.getmaxyx()
    if 0 <= row < h and w > 2:
        try:
            screen.addnstr(row, 1, clean(text, 1600), w - 2, attr)
        except curses.error:
            pass


def _color(which):
    try:
        return curses.color_pair(which) if curses.has_colors() else 0
    except curses.error:
        return 0


def _init_colors():
    try:
        if curses.has_colors():
            curses.start_color()
            try:
                curses.use_default_colors()
                bg = -1
            except curses.error:
                bg = curses.COLOR_BLACK
            for number, foreground in ((1, curses.COLOR_GREEN), (2, curses.COLOR_YELLOW),
                                       (3, curses.COLOR_RED), (4, curses.COLOR_CYAN)):
                curses.init_pair(number, foreground, bg)
    except curses.error:
        pass


def _popup(screen, title, text):
    from .ui import _detail
    screen.timeout(-1)
    try:
        lines = "\n".join(clean(x, 1000) for x in str(text).splitlines()[:3000])
        _detail(screen, title, lines)
    finally:
        screen.timeout(250)


def _yes(screen, question):
    from .ui import _ask
    screen.timeout(-1)
    try:
        return _ask(screen, question)
    finally:
        screen.timeout(250)


def _prompt(screen, question):
    from .ui import _input
    screen.timeout(-1)
    try:
        return _input(screen, question)
    finally:
        screen.timeout(250)


def _panel(screen, func):
    screen.timeout(-1)
    try:
        func(screen)
    finally:
        screen.timeout(250)


def _modules(screen):
    from . import ui
    choices = (
        ("Guided setup", ui._setup_panel),
        ("Host security", ui._security_panel),
        ("Nightly maintenance / Trivy", ui._nightly_panel),
        ("Team capacity sharing", ui._sharing_panel),
        ("CI runner controller", ui._runners_panel),
        ("Backups / Restic", ui._backup_panel),
        ("Observability stack", ui._observability_panel),
    )
    _popup(screen, "COOLER · MODULES",
           "\n".join(f"{i + 1}  {name}" for i, (name, _) in enumerate(choices)) +
           "\n\nClose this view and enter the module number.")
    choice = _prompt(screen, "Module number (1-7): ")
    if choice.isdigit() and 1 <= int(choice) <= len(choices):
        _panel(screen, choices[int(choice) - 1][1])


def installable_module(name: str) -> str | None:
    """Map only registered module/managed container names to guided installers."""
    from .setup import CATALOG
    if name in CATALOG:
        return name
    if name in ("coolify-proxy", "coolify-proxy-crowdsec",
                "coolify-proxy-socket"):
        return "edge"
    return next((key for key, module in CATALOG.items()
                 if module.service == name), None)


def safe_error(error: Exception) -> str:
    """Display actual reasons without reflecting obvious credential values."""
    text = str(error)
    text = re.sub(r"(?i)\\b(bearer)\\s+\\S+", r"\\1 [redacted]", text)
    text = re.sub(r"(?i)\\b(token|secret|password|api[_-]?key)\\s*[:=]\\s*\\S+",
                  r"\\1=[redacted]", text)
    return clean(type(error).__name__ + ": " + text, 1200)


def known_rows(data):
    all_by_name = {c.name: c for c in data.containers} if data and not data.error else {}
    output = []
    for svc in SERVICES:
        if svc.kind == "systemd":
            code = data.wazuh if data else "unknown"
            state = "running" if code == "active" else "unknown" if code in ("unknown", "not-active") else code
            output.append(Container(svc.name, "systemd: wazuh-agent", state,
                                    "none" if code == "active" else "unknown",
                                    "Host service · " + code, managed=True, category=svc.category))
        else:
            detected = all_by_name.get(svc.name)
            if detected:
                output.append(detected)
            else:
                available = data is not None and not data.error
                output.append(Container(svc.name, "not installed" if available else "unavailable",
                                        "missing" if available else "unknown", "unknown",
                                        "Not detected" if available else "Docker inventory unavailable",
                                        managed=True, category=svc.category))
    return output


def visible(tab, data, query="", mode="all", sort="name"):
    if tab not in range(4):
        raise ValueError("Invalid tab")
    if tab == 0:
        candidates = known_rows(data)
    elif tab == 2:
        known = known_rows(data)
        extra = [c for c in (data.containers if data else ()) if not c.managed]
        candidates = [c for c in known + extra if c.state not in ("running", "unknown")
                      or c.health == "unhealthy"]
    else:
        candidates = list(data.containers if data else ())
    if tab == 3:
        candidates = sorted(candidates, key=lambda x: (x.cpu is None, -(x.cpu or 0)))[:25]
    query = query.casefold()
    candidates = [c for c in candidates if query in c.name.casefold() or query in c.image.casefold()]
    if tab != 2:
        if mode not in FILTERS:
            raise ValueError("Invalid filter")
        if mode == "running":
            candidates = [c for c in candidates if c.state == "running"]
        elif mode == "attention":
            candidates = [c for c in candidates if c.state != "running" or c.health == "unhealthy"]
        elif mode == "managed":
            candidates = [c for c in candidates if c.managed]
    if sort not in SORTS:
        raise ValueError("Invalid sort")
    if sort == "name":
        if tab == 0:
            order = {svc.name: i for i, svc in enumerate(SERVICES)}
            candidates.sort(key=lambda c: order.get(c.name, len(SERVICES)))
        else:
            candidates.sort(key=lambda c: c.name.casefold())
    else:
        candidates.sort(key=lambda c: (getattr(c, sort) is None,
                                       -(getattr(c, sort) or 0), c.name.casefold()))
    return candidates


def _pct(number):
    return "--.-%" if number is None else f"{number:5.1f}%"


def _progress(number, length=10):
    if number is None:
        return "[" + "·" * length + "]"
    count = int(max(0, min(100, number)) * length / 100)
    return "[" + "█" * count + "░" * (length-count) + "]"


def _logs(item):
    if item.name in BY_NAME:
        return logs(item.name, 120)
    if not SAFE_CONTAINER.fullmatch(item.name):
        raise ValueError("Unexpected container name")
    # Inventory-derived name, fixed argv; not a lifecycle action.
    result = command_run(["docker", "logs", "--timestamps", "--tail", "120",
                          item.name], timeout=15)
    if result.code:
        raise RuntimeError("Unable to read container logs")
    return (result.out + "\n" + result.err)[-24000:]


def _help():
    return """COOLER LIVE · keyboard controls

1..4 / Tab / Left / Right    Change tab
Up / Down / j / k            Select row
PgUp / PgDn / g / G          Scroll / jump
/                           Search name or image; blank clears
f                           Filter all / running / attention / managed
o                           Sort name / CPU / memory
Enter / d                   Details and CPU history
l                           Logs (may include application secrets)
s / r / x                   Start / restart / stop only known services (confirmation)
i / h                       Open guided setup for selected service / repair existing edge
m                           Open module picker (setup, security, runners, nightly, etc)
W S N R B O t               Existing dedicated panels
a / p                       Read-only host audit / edge plan
c                           Coolify CLI resources
u / U                       Check stable release / explicitly approved update
[ / ]                       Docker refresh rate 3, 6, 10 or 20 seconds
Space                       Pause / resume live telemetry
? / q                       Help / quit

Graphs are session-only. No secret values or Docker environment data read.
Other application containers remain read-only; use Coolify for their lifecycle.
"""


def draw(screen, *, tab, selected, data, host, history, message, query="",
         mode="all", sort="name", paused=False, seconds=6):
    h, w = screen.getmaxyx()
    screen.erase()
    if h < 13 or w < 62:
        _line(screen, 0, "COOLER  ·  Expand terminal")
        _line(screen, 2, f"Minimum 62x13  |  current {w}x{h}")
        _line(screen, h-1, "q quit   ? help")
        screen.refresh()
        return []
    _line(screen, 0, f"COOLER {__version__}  |  {platform.node()[:28]}  |  "
                     f"{datetime.now().strftime('%H:%M:%S')}  "
                     f"{'[PAUSED]' if paused else f'[LIVE {seconds}s]'}",
          curses.A_BOLD | _color(4))
    labels = "   ".join(f"[{i+1} {x}]" if tab == i else f" {i+1} {x} "
                         for i,x in enumerate(TABS))
    _line(screen, 1, labels, curses.A_BOLD)
    _line(screen, 2, "─" * (w-3))
    _line(screen, 3,
          f"CPU {_pct(host['cpu'])} {_progress(host['cpu'])}   "
          f"RAM {_pct(host['memory'])} {_progress(host['memory'])}   "
          f"DISK {_pct(host['disk'])}", curses.A_BOLD)
    _line(screen, 4,
          "CPU " + sparkline(history["cpu"], min(42, max(10, w//3))) +
          "    MEM " + sparkline(history["memory"], min(42, max(10, w//3))),
          _color(4))
    counts = summary(data) if data else None
    if tab == 3:
        load = host["load"]
        _line(screen, 5, f"Load: {load}  Uptime: {int((host['uptime'] or 0)/3600)}h  "
              f"Interface: {host['network_interface'] or '-'}  "
              f"RX: {bytes_display(host['rx_rate'])}/s  "
              f"TX: {bytes_display(host['tx_rate'])}/s  Free: {bytes_display(host['disk_free'])}")
    else:
        _line(screen, 5, (f"Docker: {counts['running']}/{counts['total']} running  "
                          f"{counts['unhealthy']} unhealthy  {counts['stopped']} stopped  "
                          f"{counts['managed']} managed") if counts else "Docker: collecting...")
    if data is None:
        _line(screen, 6, "Docker: background first sample in progress", _color(2))
    elif data.error:
        _line(screen, 6, "Docker: " + data.error, _color(3))
    else:
        _line(screen, 6, "Wazuh agent: " + data.wazuh +
              ("  ·  " + data.warning if data.warning else "  ·  local read-only snapshot"))
    candidates = visible(tab, data, query, mode, sort)
    selected = min(max(selected, 0), max(0,len(candidates)-1))
    _line(screen, 7, f"{TABS[tab]}  Filter={mode}  Sort={sort}  Search={query or '-'}  [{len(candidates)}]",
          curses.A_BOLD | _color(4))
    _line(screen, 8, f"{'NAME':26} {'STATE':11} {'HEALTH':11} {'CPU':8} {'MEM':8} {'PIDS':6}", curses.A_BOLD)
    visible_height = max(1, h-12)
    start = max(0, min(selected - visible_height//2, len(candidates)-visible_height))
    for offset, item in enumerate(candidates[start:start+visible_height]):
        index = start + offset
        signal = ">" if index == selected else " "
        line = (f"{signal}{clean(item.name,26):26} {item.state[:11]:11} "
                f"{item.health[:11]:11} {_pct(item.cpu):>7} {_pct(item.ram):>7} {item.pids[:5]:>5}")
        color = 3 if item.health == "unhealthy" or item.state in ("dead", "exited") else 2 if item.state != "running" else 1
        attr = curses.A_REVERSE | curses.A_BOLD if index == selected else _color(color)
        _line(screen, 9+offset, line, attr)
    if not candidates:
        _line(screen, 9, "No matching services or containers")
    _line(screen, h-3, "─" * (w-3))
    _line(screen, h-2, "1-4 tabs  ↑↓ select  / search  f filter  o sort  Enter detail  "
                      "l logs  m modules  s/r/x service  ? help  q quit")
    _line(screen, h-1, message, _color(4))
    screen.refresh()
    return candidates


def run(screen):
    _init_colors()
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    screen.keypad(True)
    screen.timeout(250)
    sampler = HostSampler()
    collector = BackgroundInventory()
    tab = selected = 0
    search = ""
    mode = sort = "all"
    sort = "name"
    paused = False
    last = "Read-only live dashboard. Every mutation requires confirmation."
    history = {"cpu": deque(maxlen=90), "memory": deque(maxlen=90)}
    history_by_name = defaultdict(lambda: deque(maxlen=90))
    old_data = None
    next_host = 0.0
    host = sampler.sample()
    try:
        while True:
            now = time.monotonic()
            if not paused and now >= next_host:
                host = sampler.sample()
                next_host = now + 2.0
                history["cpu"].append(host["cpu"])
                history["memory"].append(host["memory"])
            data = collector.last if paused else collector.tick(now)
            if data is not None and data is not old_data:
                old_data = data
                for item in data.containers:
                    history_by_name[item.name].append(item.cpu)
            items = draw(screen, tab=tab, selected=selected, data=data, host=host,
                         history=history, message=last, query=search, mode=mode,
                         sort=sort, paused=paused, seconds=int(collector.seconds))
            selected = min(selected, max(0,len(items)-1))
            key = screen.getch()
            if key in (-1, curses.KEY_RESIZE):
                continue
            if key in (ord("q"), 27):
                return
            if key == ord("?"):
                _popup(screen, "Cooler help", _help())
            elif key in (ord("1"),ord("2"),ord("3"),ord("4")):
                tab, selected = key-ord("1"), 0
            elif key in (9, curses.KEY_RIGHT, curses.KEY_LEFT):
                tab, selected = (tab + (-1 if key == curses.KEY_LEFT else 1)) % 4, 0
            elif key in (curses.KEY_DOWN,ord("j")):
                selected = min(len(items)-1,selected+1) if items else 0
            elif key in (curses.KEY_UP,ord("k")):
                selected = max(0,selected-1)
            elif key == curses.KEY_NPAGE:
                selected = min(len(items)-1, selected+12) if items else 0
            elif key == curses.KEY_PPAGE:
                selected = max(0,selected-12)
            elif key == ord("g"):
                selected=0
            elif key == ord("G"):
                selected=max(0,len(items)-1)
            elif key == ord("/"):
                search, selected = _prompt(screen, "Search name/image (blank=clear): ")[:120], 0
            elif key == ord("f"):
                mode,selected = FILTERS[(FILTERS.index(mode)+1)%len(FILTERS)],0
            elif key == ord("o"):
                sort,selected = SORTS[(SORTS.index(sort)+1)%len(SORTS)],0
            elif key == ord(" "):
                paused = not paused
                last = "Paused" if paused else "Sampling resumed"
            elif key in (ord("["),ord("]")):
                options=(3,6,10,20)
                current=min(range(len(options)),key=lambda i:abs(options[i]-collector.seconds))
                collector.seconds=options[max(0,min(3,current+(-1 if key==ord("[") else 1)))]
                last=f"Docker polling every {collector.seconds}s"
            else:
                item = items[selected] if items else None
                try:
                    if key in (10,13,ord("d")) and item:
                        lines = [
                            f"{item.name}  ·  {'Managed' if item.managed else 'Unmanaged / read-only'}",
                            f"Image:   {item.image}", f"Status:  {item.status}",
                            f"Health:  {item.health}",f"CPU: {_pct(item.cpu)} (multi-core >100% possible)",
                            f"RAM: {_pct(item.ram)} ({item.memory})",
                            f"Network totals: {item.net}",f"PIDs: {item.pids}",
                            "", "CPU history (this session):",
                            sparkline(history_by_name[item.name], 55),
                        ]
                        _popup(screen, "Container details", "\n".join(lines))
                    elif key == ord("l") and item:
                        _popup(screen, f"Local logs · {item.name} (may contain app secrets)", _logs(item))
                    elif key in (ord("s"),ord("r"),ord("x")) and item:
                        if item.name not in BY_NAME:
                            last = "Unmanaged containers are read-only; use Coolify CLI for lifecycle."
                        else:
                            action={ord("s"):"start",ord("r"):"restart",ord("x"):"stop"}[key]
                            if _yes(screen,f"{action.upper()} {item.name}? May interrupt service"):
                                last=operate(item.name,action)
                                collector.refresh()
                    elif key == ord("i") and item:
                        module = installable_module(item.name)
                        if module is None:
                            _popup(screen, "No safe installer for " + item.name,
                                   "Coolify core and unknown containers are not automatically "
                                   "recreated. Use the official Coolify UI or the guided "
                                   "module setup (m / W).")
                        else:
                            from . import ui
                            _panel(screen, lambda scr: ui._setup_panel(scr, initial=module))
                            collector.refresh()
                            last = f"Setup wizard for {module} closed; refreshed Docker inventory."
                    elif key == ord("h") and _yes(screen,"Recover stopped edge components?"):
                        _popup(screen,"Edge recovery","\n".join(repair_edge()))
                        collector.refresh()
                    elif key == ord("m"):
                        _modules(screen)
                    elif key in (ord("t"),ord("R"),ord("S"),ord("B"),ord("O"),ord("W"),ord("N")):
                        from . import ui
                        pages={ord("t"):ui._sharing_panel,ord("R"):ui._runners_panel,
                               ord("S"):ui._security_panel,ord("B"):ui._backup_panel,
                               ord("O"):ui._observability_panel,ord("W"):ui._setup_panel,
                               ord("N"):ui._nightly_panel}
                        _panel(screen,pages[key])
                    elif key == ord("a"):
                        from .audit import host_audit, format_findings
                        _popup(screen,"Host security audit",format_findings(host_audit()))
                    elif key == ord("p"):
                        from .manager import plan,format_plan
                        _popup(screen,"Edge plan",format_plan(plan("edge")))
                    elif key == ord("c"):
                        if command_exists("coolify"):
                            report=command_run(["coolify","resource","list"],timeout=20)
                            _popup(screen,"Official Coolify inventory",(report.out+"\n"+report.err)[-18000:])
                        else:
                            _popup(screen,"Coolify CLI","Install via cooler coolify install-cli --check")
                    elif key in (ord("u"),ord("U")):
                        from .updater import update
                        if key == ord("u"):
                            _popup(screen,"Stable release",update(check=True))
                        elif _yes(screen,"Install verified Cooler release? No Docker services modified"):
                            last=update()
                except Exception as exc:
                    last = safe_error(exc)
                    _popup(screen, "Action failed — reason / next steps", last)
    finally:
        collector.close()
