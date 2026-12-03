# Cooler security model

Cooler is a privileged local administration tool. Treat a binary or script that can operate Docker and systemd as root-equivalent. Default read-only commands must never require installing packages, restarting services or fetching code for execution.

## Default trust boundaries

1. `cooler coolify ...` executes the official Coolify CLI as the current user, using its own token/config context. Cooler does not read or forward the token itself.
2. Local Docker service operations use a fixed list of known container names; no arbitrary path, shell or container name is evaluated.
3. Wazuh is a native systemd service. A Wazuh Manager's address must be supplied by an authorized administrator.
4. Coolify remains authoritative for application deployments and proxy configuration. Cooler must not replace a saved Coolify Compose with local changes without reconciling its source of truth.
5. Logs may contain secrets and personal information. Local CLI logs are printed only on request, and are not uploaded to Bugsink.
6. `cooler repair` never installs a missing service or mutates a firewall; `cooler update` never replaces Docker images or Coolify itself.

## Release update trust

- Only HTTPS endpoints under official GitHub hosts; fixed GitHub API repository path and release asset name.
- Stable SemVer tags only; no draft/prerelease/development branch updates.
- GitHub asset digest and release checksum both validated before extraction.
- Tar files may contain only files and directories within the expected top-level version folder (no symlinks, hardlinks, device files, path escapes).
- Offline preflight before activation, prior install retained, `cooler rollback` available.
- For verified build provenance run `cooler update --require-attestation`; requires the `gh` CLI. Recommended for production.

Threat limitation: a malicious maintainer or compromised repository/release signing environment can still publish malicious code that passes checksums. GitHub attestation provides provenance for the build workflow; it does not prove that the source code is safe. Protect release branches/tags, require code review, use pinned Actions dependencies and independent scans. Treat public `install.sh` as executable source code; never pipe unaudited arbitrary network output into a root shell.

## Host remediation requirements

Do not change SSH or firewall remotely unless a separately tested access path and rollback exist. Rootful and rootless Docker require different socket and identity handling. Don't recursively chown `/data/coolify`. Always test backups and recovery with persistent data before automatic migration. Never automatically rotate Wazuh manager and agent versions independently.

## Security reporting

When the public GitHub repository is published, configure a private GitHub Security Advisory reporting channel. Do not post tokens, cookies, log secrets or production configuration into issues.
