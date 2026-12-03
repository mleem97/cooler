# Third-party notices and trademarks

Cooler is a separate, independent Apache-2.0 project. Its runtime invokes
external executables (Docker, systemd, the official Coolify CLI) and optional
integrations with CrowdSec, Wazuh, Bugsink and others. Cooler neither bundles
nor relicenses these projects in this source package.

The `legacy/` installers download or configure software from third parties;
each deployed component retains its own license and applicable branding rules.
Before redistribution, review legacy sources and dependency attribution.
Coolify and associated names/marks belong to their respective owners; this
project is not officially endorsed by them.

## Native TUI dependencies

The native CLI interface uses Charm Bubble Tea v2 (MIT license) and its Go
transitive dependencies. See `native/go.mod` and `native/go.sum` for the
resolved version inventory. Apache-2.0 applies to Cooler source; upstream
third-party license and copyright notices remain with their licensors.
