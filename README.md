# Cooler

**Cooler** is a public, local-first **Coolify Maintenance & Security Manager** for Linux hosts. It provides a small terminal UI, a scriptable CLI, security inventory, guarded Docker/systemd operations, and a pass-through to the **official Coolify CLI**.

> **Status: developer preview (see `VERSION` and published GitHub Releases).** This package is a repository-ready preview, not a certified CIS/OWASP implementation or a production-validated universal installer. Test in staging before using it on a live server. No existing host was changed while building this package.

## Design principles

- **Read-only by default:** `cooler`, `cooler status`, `cooler audit`, `cooler doctor`, `cooler plan` do not modify the host.
- **No lockouts:** never change SSH access, firewall, Docker daemon or network backend without an operator-approved, separately tested migration.
- **No implicit provisioning:** missing services are reported; `cooler apply` and `cooler service install` require explicit approval. Bundled legacy install adapters require `--experimental`.
- **Keep Coolify authoritative:** Coolify application/service lifecycle is managed through its official API/CLI, not by rewriting runtime containers behind Coolify's back.
- **Least privilege:** inspect without sudo where possible; use sudo only for host changes. Do **not** export API tokens into shell history or install scripts.
- **Preserve data:** `cooler update` changes only Cooler itself. It does not update Coolify or any container.
- **Portable:** no server-specific domains, IPs, email addresses, credentials or user names are shipped.

## Requirements

Linux, Python 3.10+ and Bash. Docker Engine and Compose are needed only for local Docker actions. systemd is needed only for host agent and boot recovery. The **official `coolify` CLI** is optional for local operations but necessary for `cooler coolify ...` and Coolify Cloud/remote instance administration.

## Install the verified release

Use the [latest stable GitHub Release](https://github.com/mleem97/cooler/releases/latest).
Choose the custom `cooler-vX.Y.Z.tar.gz` asset, not GitHub's generated “Source code”
archive. The custom archive includes the native Linux TUI for x86-64 and ARM64.

- **Verify before using sudo:** Follow [Verify the published download](docs/RELEASE.md#verify-the-published-download)
  with an already trusted verifier. Extract and run the verified installer as
  your own user with `bash ./install.sh --user`, or use
  `sudo bash ./install.sh --system` only if you need a system-wide install.
- **No GitHub account or `gh`:** Use the [reviewed bootstrap](scripts/bootstrap.sh)
  from the exact release tag and an explicit `--ref vX.Y.Z`. Run
  `bash ./bootstrap.sh --user --ref vX.Y.Z` (replace the placeholder with the chosen tag).
  The bootstrap and `cooler update` need Python 3.11+ with working
  `venv`/ensurepip (on Debian/Ubuntu, the matching `pythonX.Y-venv`
  package). The isolated verifier needs direct access to public PyPI and
  Sigstore trust services; if the host requires an outbound proxy, verify
  the archive on a trusted machine first. The installed CLI runs on Python 3.10+.

Start with a user install in staging. Neither installation mode updates Coolify
or rewrites its containers.

## Developer checkout (not a release)

If you intentionally want the mutable `main` source, review your checkout before
running `bash ./install.sh --user`. It does not provide the signed native TUI.

## Local install (from the release or source checkout)

```bash
# After reviewing a locally obtained release/source tree:
sudo bash ./install.sh --system
cooler version
cooler doctor
cooler audit
cooler tui
```

Unprivileged installation (remote Coolify CLI and diagnostics):

```bash
bash ./install.sh --user
~/.local/bin/cooler version
```

Bash, Zsh and Fish completion files are installed automatically. A new interactive shell session may be needed. Generate completion scripts manually with `cooler completion bash|zsh|fish`.

## Common commands

```bash
cooler                        # TUI in a real terminal, help otherwise
cooler status --json           # Docker/systemd inventory
cooler doctor                  # dependencies, permissions, integration status
cooler audit --json            # read-only host security findings
cooler audit-compose compose.yaml --json # read-only Compose checks
# Safe pooled capacity across Coolify teams (dedicated VMs only):
sudo cooler sharing pool my-host --name 'PVE shared capacity' --platform proxmox --yes
sudo cooler sharing list --json  # local operator inventory and requests
# See docs/SERVER_SHARING.md for full audited request->approve->assign->revoke workflow.
cooler plan --profile all      # proposed operations; nothing is changed
cooler verify --profile edge   # exit nonzero if an edge service is not ready
sudo cooler repair --yes       # start existing stopped edge containers
sudo cooler service restart coolify-proxy --yes
sudo cooler service logs coolify-proxy --lines 150

# Experimental bundled provisioning modules; explicit opt-in:
sudo cooler service install coolify-bugsink --experimental --yes
sudo cooler service install coolify-wazuh --manager YOUR-MANAGER --experimental --yes
sudo cooler apply --profile edge --experimental --yes

# Official Coolify CLI, with its own API contexts and user credentials:
cooler coolify install-cli --check # official release/version metadata (read-only)
cooler coolify install-cli --user --yes  # install official CLI (current user)
cooler coolify version
cooler coolify context verify
cooler coolify resource list
cooler coolify app list
cooler coolify server list
cooler coolify update             # updates official Coolify CLI, NOT Cooler

cooler update --check             # stable Cooler release metadata only
sudo cooler update --require-attestation
sudo cooler rollback --yes
sudo cooler boot install --yes    # optional one-shot recovery after host boot
```

`cooler coolify` delegates arguments unchanged to the official binary, except `install-cli`, which installs the official Linux binary from its verified stable GitHub release and does not run remote shell scripts. Install it following <https://coolify.io/docs/cli/installation>, and authenticate your user account with the official context commands. Do not expect a `sudo cooler coolify ...` invocation to have the unprivileged user's saved contexts.

## What the UI can currently manage

Known Coolify core containers, the Traefik/CrowdSec/socket-proxy edge components, Bugsink, and the native Wazuh host agent. Missing core services are **not** reconstructed from an arbitrary image; use Coolify's saved configuration for that. Wazuh requires a real manager and agent enrollment; no central manager is silently created.

`h` starts existing stopped edge containers. `i` offers an **explicit beta installation** for a selected service. `c` shows official Coolify CLI resource inventory when its CLI is installed.

**Important:** Bundled beta installers originated from an earlier single-host Coolify prototype. They require a separate security review and a staging run on the target distribution, especially for Docker socket permissions, Wazuh enrollment, rootful/rootless behavior, and keeping Coolify's stored proxy Compose in sync. They are **not** run by `install.sh`, `cooler update`, or boot recovery.

## New infrastructure features in v0.4.0 (developer preview)

| Feature | Commands | Boundaries |
| --- | --- | --- |
| GitHub ARC runner scaling | `cooler runners validate/plan/render/bootstrap/install-controller/deploy` | Kubernetes + pinned chart/image + existing App credentials required |
| Two or more Forgejo instances | `cooler runners forgejo`, `cooler runners autoscale`, `cooler runners timer` | Experimental ephemeral one-job runner on Kubernetes, explicit namespace and egress policy |
| Multi-team VM provisioning | `cooler provision-vm --backend incus|proxmox` | Local hypervisor only; manual guest/network hardening and team assignment |
| Reversible host subset | `cooler security audit/plan/apply/rollback` | Limited sysctl changes; **never** automatic firewall, SSH or Docker-daemon rewrites |
| Compliance evidence | `cooler compliance report` | Partial control inventory, **not** a CIS/OWASP certification |
| Restic | `cooler backup plan/run/check/snapshots/restore` | Requires a real repository/password, DB dumps and off-site retention configuration |
| Observability | `cooler observability plan/render` | Digest-pinned private stack scaffolding; not a live installed monitoring service |

Additional TUI panels: `R` runners, `S` kernel security, `B` Restic and `O` observability. All mutating functions require explicit confirmation.

```bash
# Local, read-only smoke tests
cooler security plan
cooler compliance report
cooler runners --policy examples/runners.json validate
cooler runners --policy examples/runners.json plan
cooler observability --config examples/observability.json plan
cooler provision-vm --backend incus --name tenant42 --template images:debian/13 \
  --cpus 2 --ram-mib 4096 --disk-gib 30

# System mutations must be separately reviewed and explicitly authorized.
# See docs/RUNNERS.md, HOST_SECURITY.md, VM_PROVISIONING.md, RESTIC_BACKUPS.md and OBSERVABILITY.md.
```

**Sample policies use nonfunctional placeholder image digests, fake hostnames and
password paths, never real access credentials.** Replace them before any live
installation. The Forgejo autoscaler relies on each instance's supported
repository runner API; the instance version and Kubernetes network isolation
must be verified in staging first.

## GitHub distribution / updates

This copy is prepared for a dedicated **public repository named `cooler`**, with the release repo identifier currently set to `mleem97/cooler`. **That repository now exists publicly.** Until a stable release is published, `cooler update` will correctly report a missing release rather than download unknown code.

The repository includes GitHub Actions for CI and tagged-release archives. A stable release is `vMAJOR.MINOR.PATCH`, with `cooler-vMAJOR.MINOR.PATCH.tar.gz`, a CycloneDX source SBOM, `SHA256SUMS`, and build provenance. The updater uses GitHub HTTPS, validates asset repo/tag/path and GitHub asset SHA-256 digests, verifies SHA256SUMS and rejects unsafe archive members. All stable updates require cryptographically verified Sigstore/SLSA provenance. Cooler provisions a private, version-pinned Sigstore verifier as needed (Python 3.11+ and Python venv required). **No GitHub CLI, login or API token is required** for public releases. The verifier checks the exact release workflow identity, tag and archive digest; failure leaves the existing version active. `--require-attestation` is retained as a compatibility alias; verification is mandatory. SHA256 integrity checks alone are not a guarantee against a compromised publishing account.

## Multi-team capacity sharing (beta)

Cooler includes an operator-controlled **physical host pool → dedicated VM per
team** workflow with user request metadata, approval, mapping to an isolated
VM, official Coolify CLI registration, and auditable revocation.
It does **not** make one Docker daemon a safe multi-team deployment target, does
**not** create VMs, and does **not** expose an authenticated public request API.
Use `cooler sharing --help`, TUI `t`, and [sharing guide](docs/SERVER_SHARING.md).
See [Coolify's warning about cross-team hosts](https://github.com/coollabsio/coolify/discussions/1820).

## AI agents, CI, security and public contributions

Start with [AGENTS.md](AGENTS.md), then [architecture](docs/ARCHITECTURE.md),
[threat model](docs/THREAT_MODEL.md), [test strategy](docs/TESTING.md),
[contributor guide](CONTRIBUTING.md), and [license](LICENSE). GitHub and Forgejo
run separate CI/security workflows; the Forgejo runner must be configured by
the operator and never have production mounts. For an offline gate:

```bash
python3 scripts/self_check.py
```

German quickstart: [Deutsch](docs/QUICKSTART.de.md).

More: [Release guide](docs/RELEASE.md), [Security model](docs/SECURITY.md), [Hardening guidance](docs/HARDENING.md) and [Compatibility](docs/COMPATIBILITY.md).

## Public project policy

License: Apache License 2.0. See [LICENSE](LICENSE), [NOTICE](NOTICE), [CONTRIBUTING](CONTRIBUTING.md), [SECURITY](SECURITY.md) and [AGENTS.md](AGENTS.md). Contributions welcome after repository creation. No affiliation, endorsement or certification by Coolify, OWASP, CIS, Wazuh, CrowdSec or Bugsink is implied. Coolify trademarks remain with their owners.

## `coolify-actionsrunner` controller service

Cooler includes an experimental **`coolify-actionsrunner`** Docker Compose
stack (same container name). It can be installed from the TUI or CLI after
preparing `/etc/cooler/runners.json`, private Forgejo API tokens and a scoped
Kubernetes kubeconfig. The controller handles Forgejo reconciliation; the
*official GitHub ARC operator remains in Kubernetes*. This split is intentional.

```bash
cooler actionsrunner plan
sudo cooler actionsrunner install --kube-context YOUR_CLUSTER_CONTEXT --yes --experimental
cooler actionsrunner status
cooler actionsrunner logs
```

See [Controller setup and security requirements](docs/ACTIONSRUNNER.md).

## Guided module setup (preview before approval)

The official Coolify CLI remains authoritative. Select one supported module
or `all` in the TUI using **W**, or use the CLI:

```bash
sudo cooler setup init --config /etc/cooler/setup.json
sudo cooler setup catalog
sudo cooler setup plan --module all --config /etc/cooler/setup.json
sudo cooler setup apply --module all --config /etc/cooler/setup.json --yes --approve PLAN_SHA256
sudo cooler setup review --module all --config /etc/cooler/setup.json
```

Only **missing** services with types confirmed against the connected Coolify
instance are installed. Existing resource drift is shown but never silently
overwritten. The system rechecks inventory before applying a plan SHA-256; a
different inventory blocks the operation. Native host agents and proxy services
keep separate, privilege-aware installers. See [guided setup](docs/SETUP_WIZARD.md).

## Automatic promotion of branches, PRs and Dependabot

Eligible owner branches are opened as PRs by a scheduled workflow. Only safe,
noncritical PR changes with all current-head CI and security checks passing
are auto-merged. Dependabot is limited to tested minor/patch SHA-pinned
GitHub Actions upgrades. Drafts, forks, critical paths and unknown checks
remain manual; no bypass of branch protection. Repository-level Actions PR
creation permission and a scoped App token may require setup. See
[promotion policy](docs/PROMOTION.md).

### Optional host-specific installers in the same assistant

```bash
sudo cooler setup plan --module all --experimental-host
# Review the entire plan and fingerprint before applying:
sudo cooler setup apply --module all --experimental-host --approve PLAN_SHA256 --yes
```

This explicit opt-in permits eligible missing dedicated host services to use
their guarded installers (Traefik/CrowdSec, Bugsink, Wazuh agent, runner
controller). Provide a real Wazuh manager and scoped Kubernetes config first.
An unavailable dependency is blocked rather than fabricated; only eligible
installations proceed. Existing services are never blindly overwritten.


### Automated verified releases

An ordinary PR does not publish. After promotion into `main`, the release promoter requires **both** successful `Cooler CI` and `Static security and supply-chain checks` **push** workflows for the exact current commit, and consistent `VERSION`, Python package and CLI versions. Only increasing stable versions are tagged. The tag is dispatched to the attested build workflow; a successful candidate produces the archive, SBOM, checksums and provenance bundle. Branch-protection and tag-protection rules should also be configured in GitHub Settings. See [Release guide](docs/RELEASE.md).


## Debian / Ubuntu nightly security maintenance (v0.5)

Cooler uses the distribution's supported APT timers (not conflicting cron
jobs) for unattended package-security updates. The managed policy prevents
automatic host reboots and excludes the Docker/Kubernetes runtime from blind
package upgrades. It installs Trivy only from a repository whose signing key
matches the vendor-published fingerprint, and scans running and Compose-linked
images every night. This **does not automatically deploy** new container tags.

```bash
cooler nightly plan                           # complete before/after preview + SHA-256
sudo cooler nightly install --approve PLAN_SHA256 --yes
sudo cooler nightly timers
sudo cooler nightly scan                       # local JSON vulnerability report
cooler nightly rollout-plan --policy /etc/cooler/rollouts.json
sudo cooler nightly rollout --policy /etc/cooler/rollouts.json --approve PLAN_SHA256 --yes
```

The explicit rollout mode requires verified backups, stateless service
components, immutable image digests, clean Trivy scans and the official Coolify
CLI. It only requests deployments, and **does not claim application health**
until deployment status is checked in Coolify. Never edit generated Coolify
Compose files to force new images. [Operational guide](docs/NIGHTLY_HARDENING.md).


### Updates without `gh` or GitHub tokens

```bash
cooler update --check               # read-only, no dependencies installed
sudo cooler update                  # verified public release, no gh login/token
cooler version
```

On Debian/Ubuntu, the initial verification requires Python 3.11+ with `venv` and network access to public PyPI/Sigstore services. Cooler installs `sigstore-python` in a private `/opt/cooler/verifiers/` environment (or the user prefix for `--user` installs), never system-wide. No GitHub secret is stored or read. The separate `coolify` command for managing a Coolify instance still uses that application's own scoped credentials.


## Interactive live terminal dashboard (v0.6.0)

`cooler` / `cooler tui` now opens a multi-tab, responsive operations console:
CPU/RAM/disk/network usage, Docker CPU/RAM statistics and health, in-memory
sparklines, searchable/sortable containers and a problems queue. Docker polls
use a bounded background worker; a stalled daemon does not block redraws.
Containers not explicitly managed by Cooler are shown **read-only**. Lifecycle
operations retain confirmation and Cooler service allowlists. No Docker
configuration secrets or environment variables are inspected, and telemetry
isn't transmitted or persisted.

```bash
cooler                         # interactive live TUI
cooler metrics --json          # one read-only host/Docker snapshot
cooler metrics --no-docker     # host-only (Docker not required)
```

Press `?` for keyboard help, `1`–`4` for tabs, `/` to search, `f` to
filter, `o` to sort, and `m` for a menu of the existing setup/security/CI
modules. See [Live dashboard guide](docs/TUI_LIVE.md).

## Service install and update diagnostics (v0.6.1)

The TUI `i` key opens a **targeted** setup assistant instead of blindly invoking
one of the legacy shell scripts. Newly created Coolify service UUIDs are checked
with `coolify service get`; unverified or unhealthy installations are not marked
ready. The exact proposed changes are displayed before SHA-256 approval.

```bash
cooler service install coolify-grafana --config /etc/cooler/setup.json
cooler service install coolify-grafana --config /etc/cooler/setup.json \\
  --approve YOUR_PREVIEW_SHA256 --yes
cooler update --diagnose            # offline diagnostics, no GitHub token
cooler update --check               # latest stable release
cooler update                       # signature-verified update
```

If no Coolify context is configured, first install the official CLI and configure
its scoped context with a legitimate Coolify API token. Cooler never accesses
internal Coolify database credentials. `sudo` uses root's separate CLI context.
For detailed instructions see [the guided setup guide](docs/SETUP_WIZARD.md).


## Native Go stack interface (v0.7.0)
**Public one-liner (signed native Go release):**

```bash
curl -fsSL https://raw.githubusercontent.com/mleem97/cooler/main/scripts/bootstrap.sh | sudo bash -s -- --ref latest
```

This path downloads the published stable tarball and verifies its Sigstore/SLSA
attestation before executing the release installer. It includes the prebuilt
Linux amd64/arm64 native TUI. Unlike the public release flow, `--ref main` is
an unverified developer source checkout and may use the old curses fallback.
An anonymous Sigstore verifier requires Python 3.11+ and `python3-venv`.


The default terminal UI is now a **compiled Go/Bubble Tea v2 application**
distributed in signed Linux amd64/arm64 release archives. Public users do
**not** need Go/Node.js on their servers. The existing Python CLI remains the
privileged maintenance backend, and curses only runs when a native binary is
not available in a source checkout.

Each \`coolify-*\` app is separately selectable from the **Stack Apps** view:

- \`Enter\` / \`r\`: inspect an existing service and review evidence-backed
  status, access, backup and image recommendations; unknown values are explicitly
  marked unassessed.
- \`c\`: guided configuration with non-secret fields (Coolify context, project,
  server, environment and official one-click template).
- \`p\`: view the installation plan and its exact fingerprint. **Type INSTALL**
  to authorize only the selected missing module. Changes in inventory abort.
- \`Tab\` / \`2\`: switch to **Operations** for update checks, nightly scans,
  backups, security and runner status. Mutating actions show confirmation.
- \`/\` search, \`f\` filter, \`R\` refresh, \`?\` help.

Existing apps are **not** silently overwritten. Not every module is safely
deployable without a native adapter; the UI identifies unsupported prerequisites.
No token or key is collected in the TUI: use an authorized official Coolify CLI
context. A missing CLI or unreadable inventory is never treated as proof of
missing services.

For headless automation, the same backend is available as JSON:

\`\`\`bash
cooler stack overview
cooler stack inspect --module grafana
cooler stack config-preview --module grafana --context YOUR_CONTEXT \
  --project-uuid PROJECT_UUID --server-uuid SERVER_UUID \
  --template-type grafana
cooler stack plan --module grafana
\`\`\`

See [native TUI and stack guide](docs/NATIVE_TUI.md) for the approval flow,
limited automation and build architecture.
