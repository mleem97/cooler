# Safe capacity sharing for multiple Coolify teams

## Limitation of native Coolify

Coolify treats teams as resource boundaries and the maintainers have warned
that multiple teams sharing one Docker host with deployment write permissions
can bypass isolation through volumes and privileged containers. In particular,
a team-scoped API token with `write` is **not** a host security boundary.
Cooler does not change `servers.team_id`, create duplicate records targeting
the same daemon, or alter Coolify policies. References:

- https://github.com/coollabsio/coolify/discussions/1820
- https://coolify.io/docs/api/permissions
- https://coolify.io/docs/core/team/members/overview

## Supported architecture

One physical server pool can host multiple **distinct virtual machines**.
Each VM must have its own kernel isolation boundary, Docker daemon/socket,
filesystem/dedicated volumes, SSH keys, firewall/network policies and resource
limits. Register each VM once, exclusively for one Coolify team. Keep hypervisor
and management credentials with the provider, never tenant Coolify contexts.

Supported endpoint kinds are `proxmox-vm`, `incus-vm`, `kvm-vm`, `vm`. Unisolated
LXC containers and multiple SSH users sharing one Docker daemon are not
accepted as equivalent isolation. Operator validation of VM boundaries is
required; Cooler cannot verify that from a hostname alone.

## Operator-managed request → approval → assignment

```bash
# First verify an isolated VM exists; do not use the Proxmox/Incus host IP.
sudo cooler sharing pool pve-east --name 'PVE Capacity East' --platform proxmox --yes
sudo cooler sharing endpoint team42-vm01 --pool pve-east \
  --kind proxmox-vm --address 10.77.24.42 --ssh-user root --port 22 \
  --attested-by operator --isolation-attested --yes

# Record a user's request, manually, as an operator. This is NOT a
# cryptographically authenticated public self-service request.
sudo cooler sharing request --team-id 42 --pool pve-east \
  --requested-by 'team-owner' --purpose 'isolated production apps' --yes
sudo cooler sharing list --json  # inspect request UUID
sudo cooler sharing approve REQUEST_UUID --endpoint team42-vm01 \
  --reviewer operator --yes

# In official Coolify CLI under the same administrator context:
# a) create a CLI context using a token associated with team 42,
# b) import the VM-only SSH private key into THAT team and get its UUID,
# c) verify VM SSH host key/transport and test backup before validation.
# Contexts must be available to the OS user executing cooler (usually root).
sudo cooler sharing assign REQUEST_UUID --context team42 \
  --key-uuid COOLIFY_PRIVATE_KEY_UUID --yes
```

`assign` queries `coolify --context team42 --format json teams current` and
requires `id == 42`. Only then it issues `coolify ... server add ... --validate`
for the **dedicated VM**, recording the resulting Coolify UUID. Validation may
install/restart Docker *inside that VM*. If add/validation fails after a
potential remote side effect, request state is `needs-review`; verify Coolify's
actual server inventory before using explicit reconciliation:

```bash
sudo cooler sharing reconcile REQUEST_UUID --context team42 \
  --server-uuid REMOTE_COOLIFY_SERVER_UUID --yes
```

The reconciliation verifies the team ID, returned server UUID and VM address.
Never force assignment to bypass this check.

## Rejection and revocation

```bash
sudo cooler sharing deny REQUEST_UUID --reason 'No capacity' --yes
sudo cooler sharing revoke REQUEST_UUID --yes
# Separately migrate/remove remote Coolify resources and server record,
# revoke team SSH key, inspect storage/snapshots, confirm absence of access.
sudo cooler sharing finalize-revoke REQUEST_UUID \
  --confirmed-remote-disabled --yes
```

`revoke` only marks intent; **it does not disable remote access**. Do not mark
finalized until actual remote offboarding and data handling are verified.

## Remaining work

Native VM provisioning now has a local-only `cooler provision-vm` adapter (see [VM Provisioning](VM_PROVISIONING.md));
 automated network/guest hardening, quotas across hypervisors, tenant network
policies, external identity-backed request submission, approval RBAC,
notifications, automated offboarding, real platform attestation and live E2E
are future milestones. Their absence must never be represented as installed
or fully isolated capacity sharing. A single physical host also remains a
shared availability/failure domain for its VMs.
