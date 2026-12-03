# Instructions for GitHub coding agents

Read `AGENTS.md`, `docs/THREAT_MODEL.md`, and `docs/TESTING.md` before editing.
Cooler is read-only by default. Never silently modify SSH, firewall, Docker
networks or the Coolify database. Mutations require explicit approval.
Multi-team server sharing requires independently isolated deployment VMs;
never share the same privileged Docker daemon across untrusted teams.
Verify limits on GitHub ARC and Forgejo pools independently and fail closed.
Use subprocess argument arrays, never interpolate untrusted values into shell.
Never commit secrets or production kubeconfigs. Include regression tests for
denied access, timeouts, partial failure and rollback.
Run `python3 scripts/self_check.py` before proposing a change.
Do not merge or deploy without an explicit request.
