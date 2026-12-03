# Contributing to Cooler

Cooler is Apache-2.0 licensed; read `AGENTS.md` and `docs/THREAT_MODEL.md`
before altering a privileged operation. Open an issue for behavioral changes.
Use feature branches, small pull requests, Conventional Commits, and add tests
for success and failure paths. Prefer Python standard library runtime code.

Local gate: `python3 scripts/self_check.py`. CI on both GitHub and Forgejo runs
this same gate. For changes to update, installer, auth, Docker privileges,
sharing, or workflows, obtain at least one independent maintainer review and
provide a test plan that does not require production credentials.

Do not submit secrets or host logs containing personal data. Vulnerabilities
belong in private disclosure under `SECURITY.md`, not public issues. By
contributing, you agree to license your contribution under Apache-2.0 and
represent that you have the right to submit it. Existing third-party licenses
must be preserved and noted in `THIRD_PARTY_NOTICES.md`.

Pull requests should provide: change motivation, test evidence, security
impact, rollback plan, and whether the change is operator-visible. Publishing
and direct production deployment are separate, authorized maintainer actions.
