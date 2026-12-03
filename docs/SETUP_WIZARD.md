# Cooler guided module setup

Cooler can discover services and configure missing Coolify one-click modules
from the actual connected instance. It uses the official Coolify CLI, not
Coolify database writes or unmanaged `docker compose up`.

## Commands

1. `cooler setup catalog` displays the supported modules.
2. `sudo cooler setup init --config /etc/cooler/setup.json` guides selection,
   Coolify context, project/server UUID, and available one-click template
   types. This does not deploy anything.
3. `sudo cooler setup plan --module all --config /etc/cooler/setup.json`
   displays existing state, requested state, a unified diff and a plan SHA-256.
4. `sudo cooler setup apply --module all --config /etc/cooler/setup.json
   --yes --approve PLAN_SHA256` rechecks inventory, validates the same hash,
   and creates **only currently missing supported services**.
5. `sudo cooler setup review --module all --config /etc/cooler/setup.json`
   identifies surviving discrepancies. Existing services cannot be silently
   overwritten; review the requested changes and modify them separately with
   an authenticated, documented Coolify operation.

The TUI `W` page uses the same inventory and preview engine. It also offers a
local setup-config wizard and previews changes before saving a config file.

## Boundaries

Coolify must expose its API, and an authorized official Coolify CLI context
must be configured. Cooler calls `coolify --format json service list` and
`coolify service create --list-types`, and verifies that the selected
one-click type is currently advertised by Coolify. If inventory is
unavailable, malformed, or ambiguous, installation is **blocked**, not
interpreted as a fresh server.

`edge` (Traefik/CrowdSec/socket proxy), `bugsink` legacy installer,
`wazuh` native host agent, and `actionsrunner` Kubernetes controller have
dedicated privileged installers and are not ordinary Coolify one-click
services. `falco`, `trivy` and `backup` need host/CI-specific review.
These entries are included in the unified plan but require a specialized
preflight. Configuring a type does not imply the type is installed.

**After an accepted create call**, verify deployment health, TLS, domain,
MFA, credentials, persistent volumes, backups and notification receivers.
Service creation alone is not proof of a hardened working deployment.

Do not place secrets in setup JSON or commands. Coolify generates template
secrets where supported. After an ambiguous CLI timeout, inspect the remote
service list before retrying; no blind retries. No existing instance is
silently changed.

## Optional specialized host provisioning

Run `cooler setup plan --module all --experimental-host` to include eligible
missing Traefik/CrowdSec, legacy Bugsink, native Wazuh host agent, and
`coolify-actionsrunner`. The diff includes an explicit outage/privilege warning.
Configure `specialized.wazuh_manager` and (for runners) the Kubernetes
context and private policy/kubeconfig file paths. Apply only after a **fresh**
preview using `--experimental-host --approve HASH --yes`. The same explicit
choice is offered in TUI `W`.

Existing services remain unchanged, and unsupported/unconfigured services are
reported instead of silently skipped. Root privileges, actual Kubernetes
RBAC, Wazuh enrollment and host compatibility remain hard prerequisites.
A green dry run is not proof of a functioning external Wazuh manager or
Kubernetes deployment. Test in staging before production.

## Reliable service installation from the CLI/TUI

To install a service, first open `cooler`, select its managed entry and press `i`.
Cooler now opens the matching module's guided setup. Press `n` to configure the
Coolify context, project UUID, server UUID and supported one-click template.
The current user's official `coolify` CLI context must already be configured.
The TUI then shows the entire desired/actual diff; press `a` to install after
checking the proposed changes. Nothing is installed without approval.

For automation, run `cooler setup plan --module grafana --config /etc/cooler/setup.json`
then `cooler service install coolify-grafana --config /etc/cooler/setup.json
--approve PLAN_SHA256 --yes`. Host installers additionally require
`--experimental`; their infrastructure requirements remain separate.

A successful Coolify CLI exit now **is not** shown as installation success.
Cooler requires the created UUID, then re-reads `coolify service get UUID`.
If verification fails, it reports the UUID and **does not retry** creation.
Inspect its status/logs in Coolify and reconcile before attempting another
installation. A created but non-running service needs its own health review.

If the Coolify CLI inventory cannot be read, use `coolify context list` and
`coolify context verify` as the **same Unix user** who runs Cooler. `sudo`
uses the root account and does not inherit the ordinary user's Coolify CLI
configuration. To install the official public CLI use
`cooler coolify install-cli --system --yes` after reviewing the release.
A real API context still requires a server-issued, authorized token; Cooler
must never read or synthesize one from internal Coolify data.
