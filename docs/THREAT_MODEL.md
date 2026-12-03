# Cooler threat model (initial, non-exhaustive)

| Asset | Threat | Control | Remaining concern |
|---|---|---|---|
| Coolify host | Arbitrary exec via Docker or systemd | Known service targets, argv lists, confirmation | Root/operator compromise bypasses limits |
| Multi-team capacity | Team A mounts Team B's host paths | Separate VM/Docker/storage/SSH/network per team | Operator attestation is not a technical VM audit |
| Coolify API | Cross-team token/resource access | Separate CLI context + numeric team-ID verification | Root-owned CLI contexts must be secured |
| Remote server creation | CLI timeout after remote side effect | `needs-review`, no blind retry, manual reconciliation | Remote side effects still require UI inspection |
| API tokens | Logging/accidental upload | CLI owns tokens, Cooler never stores them | Logs and shell history need operator protection |
| SSH/firewall | Host lockout | Never change implicitly; independent rescue path | Operator must verify access before manual hardening |
| Package update | Malicious artifact or path traversal | Stable tags, checksum, tar allowlist, optional attestation | Compromised maintainer/CI can still distribute malware |
| Forgejo/GitHub CI | Untrusted PR access to secrets | Read-only test jobs, no privileged runner or host volumes | Maintain safe runner configuration and protected tags |
| Audit database | Tampering or leakage | Root-only file mode, SQLite transactions, event history | Local root can alter the DB; off-host audit export future |

Trust assumptions: Linux/root access is controlled, Docker and the official
Coolify CLI are authentic, operator has verified VM isolation, network is
reachable, and remote Coolify team tokens have least privilege. Rootless vs
rootful Docker is host-specific; no global automatic migration is attempted.

Recommended assurance ladder: OWASP ASVS 5.0.0 L2 for user-facing apps (L3 for
high-risk auth), CIS Linux/Docker L1 with tested exceptions, CIS Controls v8.1
IG1→IG2 and OWASP CI/CD guidance. `cooler audit` covers **selected controls**;
not a certification or exhaustive security assessment.
