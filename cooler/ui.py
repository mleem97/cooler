"""Curses TUI. Uses the exact service backend as the CLI."""
from __future__ import annotations

import curses
import subprocess
import sys
from .services import SERVICES, status, operate, logs, install_service, repair_edge
from .audit import host_audit, format_findings
from .manager import plan, format_plan
from .runtime import command_exists


def _safe_add(window, y: int, x: int, text: str, attr=0):
    height, width = window.getmaxyx()
    if 0 <= y < height and 0 <= x < width - 1:
        try:
            window.addnstr(y, x, text, max(0, width - x - 1), attr)
        except curses.error:
            pass


def _detail(stdscr, title: str, body: str):
    lines = body.splitlines() or ["(empty)"]
    offset = 0
    while True:
        h, w = stdscr.getmaxyx()
        stdscr.erase()
        _safe_add(stdscr, 0, 1, title, curses.A_BOLD)
        _safe_add(stdscr, 1, 1, "↑/↓ scroll · q/Enter close")
        for i, line in enumerate(lines[offset:offset+max(0, h-4)]):
            _safe_add(stdscr, i+3, 1, line)
        stdscr.refresh()
        key = stdscr.getch()
        if key in (ord('q'), 10, 13, 27):
            return
        if key in (curses.KEY_DOWN, ord('j')):
            offset = min(max(0, len(lines)-(h-4)), offset+1)
        if key in (curses.KEY_UP, ord('k')):
            offset = max(0, offset-1)


def _ask(stdscr, message: str) -> bool:
    h, _ = stdscr.getmaxyx()
    _safe_add(stdscr, h-1, 1, message + "  [y] Yes / other No", curses.A_REVERSE)
    stdscr.refresh()
    return stdscr.getch() in (ord('y'), ord('Y'))


def _input(stdscr, label: str) -> str:
    h, w = stdscr.getmaxyx()
    stdscr.move(h-1, 0)
    stdscr.clrtoeol()
    _safe_add(stdscr, h-1, 0, label)
    stdscr.refresh()
    curses.echo()
    try:
        curses.curs_set(1)
        value = stdscr.getstr(h-1, min(len(label), w-2), max(1, w-len(label)-3)).decode(errors='replace')
    finally:
        curses.noecho()
        curses.curs_set(0)
    return value.strip()


def _run(stdscr):
    curses.curs_set(0)
    stdscr.keypad(True)
    choice = 0
    last = "Read-only dashboard. Changes require confirmation."
    while True:
        h, w = stdscr.getmaxyx()
        stdscr.erase()
        _safe_add(stdscr, 0, 1, "COOLER · Coolify Maintenance & Security", curses.A_BOLD)
        _safe_add(stdscr, 1, 1, "↑↓ select  s start  r restart  x stop  l logs  i install(beta)  h recover  a audit  p plan  c Coolify  u updates  q quit")
        first = max(0, min(choice-5, len(SERVICES)-max(1,h-5)))
        if h < 8 or w < 60:
            _safe_add(stdscr, 3, 1, "Enlarge terminal (minimum 60x8)")
        else:
            for k, entry in enumerate(SERVICES[first:first+max(1,h-5)]):
                idx = first + k
                st = status(entry.name)
                marker = "●" if st.ready else "○"
                row = f"{marker} {entry.name:28} {st.state:13} {st.health:10} {entry.description[:25]}"
                _safe_add(stdscr, 3+k, 1, row, curses.A_REVERSE if idx == choice else 0)
        _safe_add(stdscr, h-1, 1, last[:max(1,w-2)])
        stdscr.refresh()
        key = stdscr.getch()
        if key in (ord('q'), 27): return
        if key in (curses.KEY_DOWN, ord('j')): choice = min(len(SERVICES)-1, choice+1); continue
        if key in (curses.KEY_UP, ord('k')): choice = max(0, choice-1); continue
        target = SERVICES[choice].name
        try:
            if key == ord('l'):
                _detail(stdscr, f"Logs · {target}", logs(target, 100))
            elif key in (ord('s'), ord('r'), ord('x')):
                act = {ord('s'): 'start', ord('r'): 'restart', ord('x'): 'stop'}[key]
                if _ask(stdscr, f"{act} {target}?"):
                    last = operate(target, act)
            elif key == ord('i'):
                if _ask(stdscr, f"Run beta installer for {target}? May interrupt services"):
                    manager = _input(stdscr, "Existing Wazuh manager: ") if target == 'coolify-wazuh' else None
                    last = install_service(target, manager=manager, experimental=True)
            elif key == ord('h'):
                if _ask(stdscr, "Start stopped edge services? No provisioning"):
                    _detail(stdscr, "Edge recovery", "\n".join(repair_edge()))
            elif key == ord('a'):
                _detail(stdscr, "Host security audit (read-only)", format_findings(host_audit()))
            elif key == ord('p'):
                _detail(stdscr, "Edge plan (read-only)", format_plan(plan('edge')))
            elif key == ord('c'):
                if command_exists('coolify'):
                    p = subprocess.run(['coolify', 'resource', 'list'], capture_output=True, text=True, timeout=45)
                    _detail(stdscr, 'Coolify resources · official CLI', (p.stdout + '\n' + p.stderr)[-18000:])
                else:
                    _detail(stdscr, 'Coolify CLI', 'Not installed. See https://coolify.io/docs/cli/installation')
            elif key == ord('u'):
                from .updater import update
                _detail(stdscr, 'Published stable Cooler update', update(check=True))
            elif key == ord('U'):
                if _ask(stdscr, 'Update Cooler from GitHub with verified provenance? Requires gh CLI'):
                    from .updater import update
                    last = update(require_attestation=True)
        except Exception as exc:
            last = f"Error: {exc}"


def run_tui():
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise RuntimeError("TUI needs an interactive terminal")
    curses.wrapper(_run)
