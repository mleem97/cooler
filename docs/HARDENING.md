# Host hardening baseline (advisory; read-only in v0.2.0)

The host audit (`cooler audit`) and Compose check (`cooler audit-compose FILE`) are aligned with *selected* CIS Linux/CIS Docker controls, CIS Controls v8.1, and OWASP ASVS 5.0.0 concepts. It is not a full scan, an automatic remediator, or proof of compliance.

Recommended phased policy:

| Area | Baseline | Risk and safeguards |
|---|---|---|
| SSH | Key auth, no empty passwords, narrow root access, MFA on sensitive consoles | Verify alternate administrative connection before any config change |
| Network | Private management plane, default-deny inbound, explicit public 80/443 | Docker-published ports may bypass naïve UFW rules; test from outside |
| Docker | Current stable daemon, seccomp/AppArmor, minimal capabilities, no exposed Docker socket | Coolify-specific networking and socket access must remain functional |
| Authentication | SSO+MFA for protected dashboards; project/role policies | Fail closed for protected apps; keep independent emergency access |
| Runtime security | CrowdSec for edge signals, Wazuh for host, optional Falco | Avoid duplicate active responders and alert storms |
| Images | SBOM and vulnerability scans; stable upgrades under test | Pinned digest/release, health and HTTP route probes, rollback |
| Logs | Retention, timestamp sync, redaction, centralized security audit | Prevent API token leakage, define privacy retention |
| Backups | Encrypted off-host, periodic verified restore | Never destroy persistent volumes in routine remediation |

## Intended next implementation phases

- Policy-engine for host-specific baselines and reversible, reviewed changes.
- Pluggable Linux distributions and Proxmox/Incus-aware rules.
- Integrated Coolify image scan reporting and predeploy gates.
- Metrics/logging: Loki/Grafana/Alertmanager exporters with bounded retention.
- Active response playbooks with alert correlation and forensic preservation.
- Externally reachable health checks and restore drills.

Do **not** auto-apply CIS L2 system-wide to a virtualization or container host. Individual rules can break Docker, Proxmox, Incus, container storage, cgroups, DNS or your VPN/SSH. Add evidence and exception tracking.
