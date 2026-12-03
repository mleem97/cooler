# Cooler

**Cooler** is a public, local-first **Coolify Maintenance & Security Manager** for Linux hosts. It provides a small terminal UI, a scriptable CLI, security inventory, guarded Docker/systemd operations, and a pass-through to the **official Coolify CLI**.

> **Status: v0.1.0 beta.** This package is a repository-ready preview, not a certified CIS/OWASP implementation or a production-validated universal installer. Test in staging before using it on a live server. No existing host was changed while building this package.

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

## GitHub distribution / updates

This copy is prepared for a dedicated **public repository named `cooler`**, with the release repo identifier currently set to `mleem97/cooler`. **That repository has not yet been created or published in this task.** Until a stable release is published there, `cooler update` will correctly report a missing release rather than download unknown code.

The repository includes GitHub Actions for CI and tagged-release archives. A stable release is `vMAJOR.MINOR.PATCH`, with `cooler-vMAJOR.MINOR.PATCH.tar.gz`, `SHA256SUMS`, and build provenance. The updater uses GitHub HTTPS, validates asset repo/tag/path and GitHub asset SHA-256 digests, verifies SHA256SUMS and rejects unsafe archive members. To enforce stronger release provenance, use `cooler update --require-attestation` with the GitHub CLI installed; release workflow generates an attestation. SHA256 integrity checks alone are not a guarantee against a compromised publishing account.

German quickstart: [Deutsch](docs/QUICKSTART.de.md).

More: [Release guide](docs/RELEASE.md), [Security model](docs/SECURITY.md), [Hardening guidance](docs/HARDENING.md) and [Compatibility](docs/COMPATIBILITY.md).

## Public project policy

License: MIT (change before publication if another license is preferred). Contributions welcome after repository creation. No affiliation, endorsement or certification by Coolify, OWASP, CIS, Wazuh, CrowdSec or Bugsink is implied. Coolify trademarks remain with their owners.
