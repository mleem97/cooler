# Cooler architecture

Cooler is a Python-stdlib CLI/TUI. Read-only inspection and local service
management are separate from privileged mutation and cloud/remote operations.

```
Operator via cooler CLI / curses TUI
  ├─ Local read-only audit / inventory
  ├─ Fixed allow-listed Docker + systemd service operations
  ├─ Experimental legacy installers (explicit --experimental + --yes)
  ├─ cooler coolify ... → official Coolify CLI/context → Coolify API
  ├─ sharing controller → root-only SQLite approval ledger
  │    └─ (approved dedicated VM) → official Coolify CLI 'server add'
  └─ versioned update/rollback → stable attested GitHub release
```

Persistence: `/var/lib/cooler/sharing.db` on host for operator-only share
inventory (mode 0600, parent 0700); this is separate from application install
path `/opt/cooler` and root-owned Coolify/host configuration. It contains team
IDs, operator metadata and VM addresses, **never** API keys. Coolify API tokens
remain exclusively with the official Coolify CLI's own context store.

No network service or public self-service request endpoint is supplied.
Sharing request submission is currently **operator-entered metadata**. A future
service would need authenticated identities, CSRF, rate limits, explicit roles,
replay protection and auditable approval authorization before exposing requests
remotely.

Cooler does **not** create VMs in the current release. Teams can share capacity
on the same physical KVM/Incus/Proxmox host only with independently secured VMs
that are each represented as a separate Coolify server assigned to one team.
See `docs/SERVER_SHARING.md` for the process and isolation preconditions.
