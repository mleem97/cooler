# Cooler Live TUI (v0.6.0)

The refreshed interactive dashboard runs locally inside a terminal and needs
no cloud credentials, exposed ports or external Python UI packages.
Start it using the cooler or cooler tui command. Recommended terminal: 90x24 or
larger; below 62x13 a resize notice is shown.

## Interface

The four tabs (keys 1-4, Tab, Left or Right) are Services, Containers,
Attention and Host. The first focuses on known Coolify, Traefik, CrowdSec,
Wazuh, Bugsink and actionsrunner services; the second shows all Docker
containers, not just Cooler-managed names. Attention highlights
unhealthy/stopped/missing components; Host shows the 1/5/15-minute load,
uptime, disk and one default-route interface's receive/transmit rates. A missing
Docker daemon is an error, not proof that every service was uninstalled.

Use Up/Down, j/k, PgUp/PgDn or g/G to navigate. Press / to search by
name or image, f to cycle filters, o to sort by CPU/RAM/name, Enter to view
resource details and a session-only CPU graph, l to read recent logs,
and ? for the full keyboard guide. Space pauses live refresh and [ / ]
change polling frequency (3, 6, 10 or 20 seconds). The m module picker
provides access to guided setup, security, nightly updates, team sharing,
runner controller, backup and observability submenus. Existing
W S N t R B O shortcuts also continue working.

The named-service shortcuts s/r/x/i/h are only allowed after confirmation
and use Cooler's existing allowlisted service management backend. They
cannot start, stop, restart or install arbitrary Docker application
containers; use the official Coolify CLI for those. Unknown containers
may be inspected and their local logs read.

## Metrics

* CPU uses /proc/stat deltas (first sample displays N/A).
* RAM uses /proc/meminfo MemAvailable; root filesystem usage and load
  averages come from the host.
* Docker reads docker ps -a and docker stats --no-stream using JSON templates;
  percentages, status and PIDs are displayed. Docker CPU can exceed 100%
  on multicore hosts.
* Wazuh is tracked as a native systemd host agent, not a container.
* Sampling is limited to 500 containers; a single bounded thread fetches
  Docker readings so the UI does not wait on a stalled daemon.
* In-memory sparklines do not persist data to disk or create monitoring
  databases. Network throughput comes from one default-route interface
  rather than double-counting Docker bridges.

Read-only CLI snapshots:

    cooler metrics --json
    cooler metrics --no-docker

Metrics do not read Docker environment variables, credentials, Docker socket
contents or image secrets. The terminal may display sensitive application
messages when the l shortcut opens logs, so restrict console/session access.

No container health or resource statistics are invented if Docker is
unreachable. This release's telemetry and keyboard logic are covered by
mocked regression tests. Validate the live UI against your Coolify server
before treating it as production-validated.

## Installing a missing module

Select a managed service and press `i`. Cooler opens its focused wizard.
Press `n` to configure required settings, then `p` to preview.
Press `a` to request installation only after reviewing the exact diff and
confirming it. Use `m` to open the full module catalog. Unknown containers and
Coolify core containers cannot be installed by arbitrary Docker image names.
When an installation fails, Cooler displays a redacted diagnostic message;
use the CLI `cooler service install ...` to capture more information.
