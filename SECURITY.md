# Vulnerability Disclosure Policy

## Supported versions

Security fixes target the latest supported stable release and current default
branch. Beta features, especially privileged legacy adapters and the team
sharing workflow, require staging verification before production use.

## Report privately

When the GitHub repository is published, use **GitHub Security Advisories →
Report a vulnerability**. On Forgejo, contact the repository owner privately
through a channel they explicitly publish. Do not post exploits, tokens,
customer names, or identifiable production logs publicly. No public mailbox is
invented by this repository.

Include a minimal reproducer, affected version, potential impact, and (where
possible) recommended mitigation. Maintainers should acknowledge reports and
coordinate a fix and disclosure, but cannot promise a universal response SLA.

## Critical boundaries

- Coolify cannot safely share one Docker daemon across teams with write access.
- `cooler sharing` manages local operator approvals, not authentication of
  public users. VM isolation is attested by an operator, **not automatically
  proved by this software**.
- Docker/socket/systemd privileges can compromise the host; do not run unknown
  installer code as root or paste API keys into CLI arguments.
- An update checksum alone does not establish trusted provenance. Use attested
  release verification where available.
- No automatic firewall/SSH hardening or Wazuh manager deployment on launch.

See `docs/THREAT_MODEL.md` and `docs/SECURITY.md` for defense details.
