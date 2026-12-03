# Debian / Ubuntu nightly security baseline

Status: v0.5.0 developer preview. Live host rollout not yet validated across
Debian/Ubuntu versions. Run on a staging VM first.

## Scope

Cooler installs and configures distribution-managed unattended-upgrades,
auditd, AppArmor support utilities, debsums and needrestart. It deliberately
does not enable third-party repositories for unattended upgrading, reboot
hosts, or replace Docker/SSH/firewall configuration. It excludes Docker and
Kubernetes runtime packages from blanket unattended upgrades.

The two existing APT systemd timers perform nightly index refresh (01:15) and
package updates (02:15). Separate nightly Trivy scans are triggered at 03:30
by cooler-nightly-images.timer. Timers use jitter and Persistent=false to
avoid unexpected catch-up work immediately after a reboot. Times use the
host's timezone; configure it explicitly to get local-night behavior.

Official source: Ubuntu Server unattended-upgrades and Debian PeriodicUpdates.
Trivy package source: https://aquasecurity.github.io/trivy-repo/deb
The Trivy signing key must equal the vendor's current pinned fingerprint
825AD9036F7C850E6A6FED4935B8ACA44FD9CA9F. Key rotation fails closed
until the code/fingerprint is reviewed and changed.

## Install after inspection

System-install Cooler, then review the exact planned filesystem changes:

~~~bash
cooler nightly plan
# Inspect every before/after entry and copy the plan's approve field.
sudo cooler nightly install --approve YOUR_SHA256_PLAN_HASH --yes
cooler nightly timers
~~~

Install is not performed by merely starting Cooler or by cooler update.
Existing APT configuration remains in place. If an origin is already
configured to install non-security packages unattended, Cooler does not
replace it with an invented origin list; review 50unattended-upgrades and
other host drop-ins. Package installation and systemd activation require
root and may briefly hold APT locks.

A copy of each replaced managed configuration file is kept once alongside
the original as a .cooler-before backup. Verify these backups before a
host-level rollback; automatic full-system rollback is NOT implemented.
Trivy's cache is explicitly directed to /var/lib/cooler/trivy-cache, the only
writable subtree in the hardened scanner unit. Other host paths remain read-only.

The systemd unit is intentionally one-shot and no new service is exposed
on a public network port.

## Image inventory and scan

~~~bash
sudo cooler nightly scan
sudo cat /var/lib/cooler/reports/latest.json
journalctl -u cooler-nightly-images.service --since yesterday
~~~

Image references come from Docker inventory and bounded local Coolify Compose
files under /data/coolify/{services,applications,proxy}; the generated Compose
files are never rewritten. Symlinks and oversized/invalid files are skipped.
Trivy runs on the host. A scan failure is reported; it is not treated as an
empty result or a successful security assessment. Private registry images
require compatible credentials on the scanning host.

Use a separate monitoring server or alert integration to monitor the timer's
last successful run and failure count. Wazuh / Loki / Bugsink have different
responsibilities; scan results can feed observability once configured.

## Approved Coolify rollouts

This is deliberately NOT a general unattended image auto-upgrader. A
configuration file must list specific immutable current and target digests,
a stateless service-component UUID, and a verified backup. No mutable
latest tags, databases, proxies, or unreviewed host Compose updates.

Example policy (replace all UUIDs and digest placeholders with actual values):

~~~json
{
  "schema": 1,
  "targets": [
    {
      "service_uuid": "service_12345678",
      "application_uuid": "app_12345678",
      "current_image": "ghcr.io/example/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "target_image": "ghcr.io/example/app@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "stateless": true,
      "backup_verified": true
    }
  ]
}
~~~

~~~bash
cooler nightly rollout-plan --policy /etc/cooler/rollouts.json
sudo cooler nightly rollout --policy /etc/cooler/rollouts.json --approve PLAN_SHA256 --yes
~~~

The official Coolify CLI must be authenticated as the intended team and
context. A clean HIGH/CRITICAL Trivy scan is required before changes.
Cooler checks the current service image against the approved old digest,
updates the image through Coolify, and requests a new start. **A queued or
accepted command is not evidence that the deployment is healthy.** Verify
the resulting application routes, health checks and logs before marking
the upgrade successful; a generic automatic rollback is not promised.

## Platform compatibility and limitations

Only rootful Debian/Ubuntu hosts with systemd are eligible for the host
installation. Other distributions can use Cooler for inspection but should
not run this APT baseline. On Incus/Proxmox hosts, apply OS patches via their
respective maintenance procedures; do not make a hypervisor guest share the
host Docker daemon.

Do not use the initial v0.5.0 implementation for automatic stateful
migrations or broad self-hosted application updates. These require explicit
per-application safety checks and integration testing.
