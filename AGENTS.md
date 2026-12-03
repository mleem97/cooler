# AGENTS.md — Cooler autonomous development contract

Applies to the entire repository. Read this file, `docs/ARCHITECTURE.md`,
`docs/THREAT_MODEL.md`, `docs/SERVER_SHARING.md`, and `docs/TESTING.md` before
modifying host-privileged logic. Deeper AGENTS.md files, if added, may narrow
rules but may not relax these security boundaries.

## Project and mission

Cooler is an **independent**, Apache-2.0, local-first CLI/TUI for maintaining
Coolify-associated Linux infrastructure. Python 3.10+ runtime, stdlib-only;
`cooler coolify` delegates to the **official** Coolify CLI. Experimental legacy
scripts run only after an operator opts in. Do not copy upstream Coolify code.

## Hard boundaries — fail closed

1. `cooler status`, `doctor`, `audit`, `plan`, `sharing list`, and `update --check`
   must remain read-only (no creating local DBs/dirs on inspect).
2. No hidden network requests, installations, host reboots, or firewall/SSH changes
   at startup, in unit tests, or from user-facing TUI status views.
3. Never change `/data/coolify` ownership recursively. Coolify owns application
   lifecycle and its stored Traefik Compose. Do not edit Coolify DB internals.
4. **Never assign the same unisolated Docker host to different Coolify teams.**
   Coolify team's write/deploy permissions are not a host security boundary.
   Physical capacity may be pooled; each tenant needs an independent VM, SSH
   identity, Docker daemon, storage and network. Coolify CLI API contexts are
   scoped per team; verify the team ID before registering a server.
5. Permission to share is operator-controlled. `--requested-by` is *metadata*,
   not a verified user principal. No unauthenticated public approval endpoint.
6. All mutating operations require explicit confirmation/`--yes` and appropriate
   local privilege. Do not echo tokens, credentials, or customer data in logs.
7. On ambiguous remote mutation (e.g. network timeout after `server add`), **do
   not retry**. Move request to `needs-review`, require an explicit reconciliation.
8. Revoke does not imply remote access is gone; release the endpoint only after
   separately verified deprovisioning. Keep independent administrator access.
9. Never execute arbitrary user strings through `shell=True`, `eval`, `exec`,
   script strings, or unsafe YAML deserializers. Use argv arrays for subprocesses.
10. Release and update require stable tags, checksum/provenance validation and
    atomic rollback. Never silently update Coolify or container images with Cooler.
11. Do not overstate CI: mock/offline tests are **not** live production validation
    or an OWASP/CIS certification.

## Development workflow

1. Identify the affected trust boundary and mark the new action read-only or
   mutating before coding. Document any incompatibility with supported hosts.
2. Edit the smallest module; keep source changes deterministic and modular.
3. Add positive **and** negative tests, especially authorization, traversal,
   identity mismatch, concurrency, rollback, secrets and partial failure.
4. Run `python3 scripts/self_check.py`; when available also run `ruff check .`,
   `bandit -r cooler scripts -ll -ii`, `shellcheck install.sh uninstall.sh`,
   and `coverage run --source=cooler -m unittest discover -s tests`.
5. Review the security impact of any new privileged service/install adapter.
6. Update README, relevant docs, CHANGELOG, and tests for public CLI behavior.
7. Prefer Conventional Commits (`feat:`, `fix:`, `test:`, `security:`, `docs:`).
8. Automatic PR promotion has been explicitly authorized only under the
   narrow policy in docs/PROMOTION.md. Never use admin bypass, PR-target
   privileged checkout, or automatic release tagging.

## New security boundaries (v0.3)

12. `cooler/runners.py`, `forgejo_runners.py`, `autoscale.py` MUST preserve
    per-instance and per-repository quotas, no privilege escalation, one-job
    ephemeral Forgejo registration, digest-pinned images and no host Docker socket.
    Github ARC only applies to GitHub; Forgejo requires its own controller.
13. No token, API key, Kubernetes Secret or authentication credential in
    source, examples, subprocess argv when avoidable, logs or CI artifacts.
    Fake hex digests are NOT valid image artifacts. Validate actual release
    digests and each GitHub/Forgejo instance capability in staging.
14. Do not treat `runs-on` labels as trusted release authorization. Release
    pools must have independently verified workflow/branch protection and
    separate isolation; default policy rejects trusted-release.
15. `cooler/security.py` may only change its fixed, reversible sysctl allowlist;
    never silently touch SSH, firewall, Docker daemon or hypervisor services.
16. `cooler/backup.py` must never overwrite production restore locations.
    Ensure database-consistent dumps, remote retention and offsite restore tests.
17. Cloud/Kubernetes/Forgejo/Proxmox/Incus actions require real infrastructure
    integration tests; do not claim a feature production-ready based on mocks.

## Useful files

- `cooler/cli.py`: parser and command routing
- `cooler/ui.py`: curses TUI
- `cooler/services.py`: fixed-name Docker/systemd operations
- `cooler/sharing.py`, `cooler/sharing_cli.py`: isolated-VM sharing workflow
- `cooler/updater.py`, `scripts/package.py`, `install.sh`: release trust path
- `cooler/runners.py`, `cooler/forgejo_runners.py`, `cooler/autoscale.py`: runner controller and quotas
- `cooler/security.py`, `cooler/backup.py`, `cooler/observability.py`: host controls
- `cooler/provision.py`: local hypervisor VM actions
- `legacy/`: opt-in, unverified host-provisioning adapters (do not promote silently)
- `tests/`: offline mocks; no external host mutation
- `.github/workflows/` and `.forgejo/workflows/`: separate CI paths

## Deliverable contract for agents

Provide a concise change summary; changed file list; passing/failing tests;
untested integration assumptions; rollback path; security implications; and
manual steps required. Never claim a remote change when the command was not run.

## `coolify-actionsrunner` (additional policy)

- GitHub ARC operates in Kubernetes; the `coolify-actionsrunner` container is a
  local controller for Forgejo ephemeral workers and a unified management surface.
- Never mount `/var/run/docker.sock` into a controller or untrusted CI runner.
- Never use privileged jobs or make runner labels equivalent to authorization.
- Validate remote instance APIs, cluster network policies, namespace quotas and
  scoped credentials before invoking reconciliation on actual hosts.
- Any change to controller Compose, auth handling, command construction or
  quota code requires unit regression tests and review of docs/ACTIONSRUNNER.md.

## Guided provisioning invariants

- No remote mutation without an old/new preview and explicit approval.
- Recheck service inventory against the exact SHA-256 plan fingerprint before
  each approved installation; missing inventory is not an empty server.
- Never silently rewrite existing Coolify source Compose, Docker state or
  internal database relationships.
- Public one-click templates must be verified against the connected Coolify CLI.
- Wazuh host agent, CrowdSec/Traefik proxy, Docker, backup and Kubernetes
  controllers have separate privileged setup paths.
- Never put secrets into diff previews, installer logs, command line arguments
  or committed example files.

## Nightly host security and image maintenance

- `cooler/nightly.py`: Debian/Ubuntu APT/systemd baseline, signed Trivy
  package source, read-only inventory, and explicit approved Coolify changes.
- Never introduce overlapping cron jobs for `apt-get upgrade`; retain native
  `unattended-upgrades` and package-manager locks.
- No automatic reboot, Docker Engine, firewall, SSH, Proxmox or Incus mutation.
- Image scanner output is not authorization for a rollout. Require a reviewed
  sha256-pinned candidate, stateless workload, verified backup and fresh plan hash.
- Never mutate the Coolify-generated Compose or claim an asynchronous deploy is
  healthy merely because the CLI accepted the request.


## Interactive dashboard trust boundary

The `cooler/telemetry.py` and `cooler/live_ui.py` modules must be read-only
collectors. Never read Docker Env, API tokens, credential files or mounted
secrets. Keep Docker polling in a bounded single worker and display failures
without exposing raw stderr. Unknown containers are visible for troubleshooting
but may **not** be controlled by Cooler lifecycle shortcuts. Add tests for CPU
counter resets, Docker unavailable, filters, keyboard input and small terminals.


## Native UI (v0.7.0)

- \`native/\` contains the Go/Bubble Tea v2 frontend; **no privileged Docker or
  Coolify mutations are implemented directly in Go**.
- \`cooler/stack.py\` is the structured JSON contract for module discovery,
  inspect, config-preview/save and plan/apply. All remote operations remain in
  the Python maintenance backend with explicit preview/approval requirements.
- Never allow a UI action to spawn a shell, evaluate user input as code, collect
  secrets or bypass a SHA-256 plan fingerprint. Validate context and reject
  unverified inventory as \`unknown\`, not \`missing\`.
- Go UI releases require Linux amd64 and arm64 binaries built from the same
  release tag, with CI \`go test\` and static checks. Protect Go modules with
  \`go.sum\`; generated binaries are included only after build verification.
- Existing app optimizations must present observed evidence and distinguish
  \`unknown\` from failed. Do not silently rewrite Coolify-owned Compose.
