# Cooler native Stack Manager

Cooler 0.7.0 introduces a compiled Go/Bubble Tea v2 terminal interface.\nThe next UI iteration introduces a status-first command center with an attention queue,\nstack health counters, host telemetry and top-level shortcuts. It is an interactive\nfront end for the existing verified commands, not a second installer. The
existing Python CLI remains the maintenance, Coolify API, host and security
backend; Go is a dedicated presentation layer rather than a second insecure
installer.

## Architecture and compatibility

- `native/cmd/cooler-tui`: terminal entry point, built for Linux amd64/arm64
- `native/internal/app`: UI state, responsive navigation and confirmation views
- `native/internal/bridge`: fixed argv subprocess bridge, no shell execution
- `cooler/stack.py`: structured JSON contract, module inventory and approved
  configuration changes
- `cooler/setup.py`: existing Coolify CLI creation and SHA-256 plan verification
- `cooler/services.py`: separate host-native and legacy installers
- `cooler/cli.py`: `cooler` uses the compiled binary from the installed
  version's `bin/cooler-tui`; CLI commands remain available.

On each stable release, GitHub Actions compiles the native binaries before
building the signed Cooler archive. Users do not need Go, Node.js or npm. A
source-only checkout without the native build retains the previous Python
curses UI as a development fallback.

### Keyboard

| Key | Action |
| --- | --- |
| `1`, `2`, `3`, `Tab` | Stack apps / Host metrics / Operations |
| Up / Down, `j` / `k` | Select one module |
| `/` | Search module name / category |
| `f` | Filter all / installable / review / blocked |
| `Enter`, `r` | Read-only detail and optimization review |
| `c` | Guided module configuration |
| `p` | Preview installation only for selected module |
| `R` | Refresh inventory |
| `u` | Check stable public release |
| `U` | Preview and approve signed Cooler update |
| `Esc` | Close details / cancel form |
| `?`, `q` | Help / quit |

Press `?` inside a field to choose a discovered Coolify context, project, server or official template without typing its UUID. Use Enter to proceed between non-secret fields. After the last field, Cooler
shows an exact *local configuration diff* and requires typing SAVE before
writing it. A service installation shows the *remote installation plan* and
requires typing INSTALL. The underlying Python backend recomputes the plan
fingerprint immediately before applying. An inventory change blocks the action.

### Per-app workflow

1. Open Cooler and choose a single coolify-* app.
2. Review whether it exists, is missing, blocked or requires a manual adapter.
3. Press c to configure the approved official Coolify CLI context, project,
   server and one-click type. Never supply root DB credentials or API tokens.
4. Save only after reviewing the diff.
5. Press p to preview missing-service creation. Existing services cannot
   be overwritten by the general installer. Type INSTALL to request creation.
6. Press r to review concrete recommendations for an existing service.
   Unknown TLS, backup or policy settings are *not assessed*, not made-up
   vulnerabilities. Evidence-based suggestions still need a separately
   reviewed change plan.

A one-click template is only installable if the official Coolify CLI reports
it as supported and the active context is authorized. `cooler stack overview`
never treats a failed Coolify inventory request as proof that services are
missing. Falco, backup, Trivy and some other components intentionally have
separate host/CI-specific provisioners, and must not be impersonated by an
arbitrary Docker image.

## Headless JSON commands

```bash
cooler stack overview
cooler stack inspect --module authentik
cooler stack config-preview --module authentik --context team-instance \
  --project-uuid PROJECT_UUID --server-uuid SERVER_UUID \
  --template-type authentik
cooler stack config-save --module authentik --context team-instance \
  --project-uuid PROJECT_UUID --server-uuid SERVER_UUID \
  --template-type authentik --approve PLAN_SHA256 --yes
cooler stack plan --module authentik
cooler stack apply --module authentik --approve PLAN_SHA256 --yes
```

The TUI wraps these commands and handles approval through its own typed dialogs.
All snapshots and plans are machine-readable. This is not a public HTTP API.

## Public development and security

Native Go tests live under native/. Python unit tests for the JSON contract
live in tests/test_stack_ui.py. CI runs both test suites, vets the native
binary and verifies that the signed source archive includes Linux binaries.
The compiled presentation code is not allowed to start/stop arbitrary Docker
containers, parse user secrets, overwrite Coolify's Compose or bypass the
operator's installation approval.

Go dependencies and transitive licenses remain subject to software composition
analysis. The GitHub release includes pinned source, matching binaries,
integrity hashes and Sigstore/SLSA provenance.

## Limits

This is an incremental frontend migration, not a rewrite of all backend code.
Security optimizations for existing services are **read-only recommendations**
until an applicable versioned, reversible configuration adapter exists.
Unverified TLS, MFA and backup controls cannot be marked compliant. Production
Rollouts of Cloud applications need explicit Coolify resource and health checks.

## First install of the compiled interface

```bash
curl -fsSL https://raw.githubusercontent.com/mleem97/cooler/main/scripts/bootstrap.sh | sudo bash -s -- --ref latest
```

The stable path verifies release provenance and installs prebuilt amd64/arm64
binaries; no Go compiler, GitHub token or `gh` is required. Python 3.11+
with `venv` is required for verification; the existing Python CLI remains the
backend. For source-only `--ref main`, no compiled binary is guaranteed.

Official `coolify service create --list-types` emits plain text, so Cooler
parses both the real text format and future JSON formats. The wizard also
checks the application inventory before creating a new one-click service to
avoid duplicate resources. Infisical, Loki and several other modules have no
currently advertised official one-click template and therefore require a
separate vetted deployment adapter rather than an unsafe generic container.
