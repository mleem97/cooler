## [Unreleased]

### Fixed
- Lead installation with the verified stable release and clarify the credential-free updater requirements.
- Fail before downloading a signed release when Python 3.11+ or its matching venv package is unavailable.

## [0.7.1] - 2026-12-03

### Fixed
- Prevent invalid GitHub compare paths from blocking guarded branch/PR promotion.
- Make already-published release versions on newer main commits produce an actionable promotion failure instead of misleading green runs.
- Restore Python 3.10-compatible Sigstore provisioning regression coverage.

### Changed
- Include the new native Go command-center dashboard and explicit missing-native-binary handling from the post-0.7.0 main branch.
- Publish a consistent new stable version so the signed release workflow can build and attest these changes.

## [0.7.0] - 2026-12-03

### Added
- New compiled Go/Bubble Tea v2 terminal interface for modular coolify-* stack management, built on Linux amd64/arm64 and included in signed releases.
- Per-app status, configuration forms, current-state review, evidence-based optimization suggestions and approval-gated installation previews.
- Structured `cooler stack overview/inspect/config-preview/config-save/plan/apply` API used by the native UI.
- Operation switcher for existing maintenance, nightly and updater functions without manually typing shell commands.
- Cross-language regression tests covering privileged boundaries and plan fingerprints.

### Changed
- `cooler` and `cooler tui` prefer the native binary when installed; Python CLI remains authoritative and curses stays as source-build fallback.
- Existing services are never blindly replaced. Unknown/failed Coolify inventory is reported as unknown rather than absent.

### Still experimental
- Some stack modules need additional host-specific installers and external-service checks; review suggestions do not imply a verified automatic hardening or live remediation.

## [0.6.1] - 2026-12-03

### Fixed
- Service Install now routes all registered modules through the guided configuration and SHA-256 approval flow instead of a partial hardcoded Docker list.
- The live TUI opens the selected module's wizard and displays specific, redacted failure reasons.
- A successful Coolify service create now verifies the returned resource UUID and performs a separate read before reporting creation; actual service health still needs verification.
- Existing broken, unknown or inaccessible containers are not blindly reinstalled.
- Added offline `cooler update --diagnose`, readable Sigstore failure reasons, and a real token-free public-release upgrade CI test.

### Security
- Missing, stale, or ambiguous state blocks installation. No fallback to unsigned updates or Docker-socket access for unrelated resources.

## [0.6.0] - 2026-12-03

### Added
- Live curses dashboard: four tabs, CPU/RAM/disk/network statistics, Docker
  resource/health tracking and session-only sparklines.
- Search, filtering, sorting, container detail and logs views, keyboard help,
  module menu and read-only `cooler metrics --json`.
- Bounded asynchronous Docker sampling and small-terminal handling.

### Security
- Lifecycle operations remain restricted to allow-listed services and require
  approval. Unmanaged Docker containers are read-only.
- Never inspect Docker environment variables, credentials or application secrets.

## [0.5.2] - 2026-12-03

### Fixed
- Public stable updates no longer require the GitHub CLI (`gh`) or GitHub credentials.
- GitHub Actions SLSA/Sigstore DSSE bundles are verified with an isolated, pinned Sigstore verifier.
- The verifier is provisioned only when updating, never during read-only checks.
- Reject mismatched archive digests, unexpected workflow identities, incorrect tag references and invalid crypto verification.

### Security
- The update verifier runs with a restricted environment that does not receive GitHub tokens, user Python paths or pip configuration.
- No fallback to checksum-only or unsigned updates.

## [0.5.1] - 2026-12-03

### Fixed
- Explicit writable Trivy cache path for the read-only nightly systemd unit.

## [0.5.0] - 2026-12-03

### Added
- Debian/Ubuntu unattended-upgrades baseline and separate nightly systemd Trivy inventory scanner.
- Preview/hash approval of host changes, vendor-signing-key pinning and no automatic host reboots.
- Explicit Coolify CLI service image rollouts for vetted, immutable, stateless images with backup confirmation.
- Nightly CLI and shell completion; no implicit image or Docker daemon upgrades.

## [0.4.1] - 2026-12-03

### Added
- Verified automatic release promotion after both main-branch CI and security checks pass.
- GitHub workflow dispatch of attestable tag builds, without personal access tokens.

### Fixed
- Initial stable GitHub Releases publication so installed clients can use `cooler update`.

## Unreleased (0.4.0 developer preview)

### Added
- Explicit `--experimental-host` setup planning and approved provisioning of missing host-level services.
- Guided one-click Coolify module setup with inventory, previews, SHA-256 approval and TUI.
- Public one-line source bootstrap and controlled GitHub/Dependabot PR promotion.
- Automatic module type discovery and safe partial setup of only missing services.
- Regression tests for privilege boundaries, changed inventory, and unsafe PR promotion.

# Changelog

All notable changes are documented here; format follows Keep a Changelog.
Versioning follows SemVer, with pre-1.0 APIs subject to change.

## [Unreleased]

- Production hardening and live E2E testing of experimental Kubernetes, Proxmox,
  Incus, Forgejo and security-service provisioning remain open.

## [0.3.0] - 2026-12-03

### Added
- GitHub Actions Runner Controller policy rendering, bootstrap, pinned Helm
  deployment and explicit multi-repository quotas.
- Forgejo ephemeral one-job runner controller and opt-in systemd autoscaler;
  supports independent Forgejo instances and repo-scoped registration.
- Reversible Linux kernel baseline, source-evidence compliance export,
  guarded Restic backups and private Grafana/Loki/metrics scaffold.
- Local-only Incus/Proxmox VM provisioning; project-owned runner examples.
- CycloneDX source SBOM in release artifacts with separate integrity hash.
- Extended TUI panels, Bash/Zsh/Fish completion, AI agent instructions, tests.

### Security
- Reject mutable runner images, unbounded runner pools and unsafe registry URLs.
- Require repository-specific Forgejo runners, root-protected API credentials,
  explicit egress policy and Kubernetes PodSecurity restrictions.
- Refuse trusted-release pools without verified workflow identity restrictions;
  never expose Docker socket or Kubernetes API token to untrusted runner jobs.
- Keep SSH/firewall/Docker mutations outside of automatic kernel hardening.


## [0.2.0] - 2026-12-03

### Added
- Apache-2.0 project documentation, contribution/security policies and AI
  development contract.
- Dedicated physical-capacity sharing request workflow with isolated VM pool,
  explicit approval, team-bound Coolify CLI registration, audit, and offboarding.
- TUI sharing panel and Bash/Zsh/Fish completion for sharing commands.
- Separate GitHub and Forgejo CI, release packaging and offline self-checks.

### Security
- Reject unisolated shared Docker hosts for cross-team deployment.
- Verify Coolify CLI token's team before server registration; block ambiguous
  remote registration retries until reviewed.

## [0.1.0] - 2026-12-03

- Initial local-first CLI/TUI beta, remote official Coolify CLI delegation,
  host inventory, guarded experimental installers and verified release updater.

### Added (unreleased developer preview)

- Docker-managed `coolify-actionsrunner` controller with read-only state,
  opt-in CLI/TUI installation, health monitoring and explicit Kubernetes context.
- Dedicated deployment Compose/Dockerfile, command completion, security preflight,
  and controller regression tests; GitHub ARC remains a separate Kubernetes controller.
