# Testing and release gates

Offline gate (safe on developer workstation):

```bash
python3 scripts/self_check.py
python3 -m unittest discover -s tests -v
# Optional quality tools:
ruff check cooler scripts tests launcher.py --select E4,E7,E9,F63,F7,F82
bandit -r cooler scripts -ll -ii
coverage run --source=cooler -m unittest discover -s tests
coverage report
```

CI runners must be isolated from production, and no workflow should have an
unnecessary Docker socket, host mounts, SSH keys or Coolify tokens. GitHub and
Forgejo run separately; the latter's runner labels and checkout action source
must match the target instance. Only protected, audited tags publish stable
releases.

Security regression tests must cover: input sanitization; safe argv execution;
team-ID mismatch; duplicate VM allocation; authorization; failure after
remote mutation; role/endpoint revocation; rollback and archive traversal;
file-permission safety; no unexpected network or Docker mutations on read-only
commands. Measure real coverage; no claim of 100% just because mocks pass.

The current unit test suite includes mocked Kubernetes job scheduling, ARC Helm
planning, timer policies, constrained kernel changes, Restic/observability
scaffolding and local hypervisor provision plans. These are **not** proof of
successful live deployment. A future release must publish module-specific
coverage with a higher CI gate; do not misrepresent total package coverage.

Before GA, perform live test matrix across supported Docker/rootful/rootless,
Coolify CLI, systemd/non-systemd, Proxmox VM and Incus VM; test upgrade,
rollback and disaster recovery on disposable systems. Never point CI integration
tests at production node1.


## Dashboard telemetry tests

Run `python3 -m unittest discover -s tests -p test_live_dashboard.py -v` in
addition to the full suite. Validate read-only inventory, malformed stats,
CPU counter deltas, filtering/sorting, nonblocking sampling, text sanitization
and resizing. Live validation on representative Coolify/Docker hosts is still
required; a mock test does not constitute production telemetry verification.
