# Host hardening and compliance evidence

## Supported behavior

- `cooler audit --json` inventories SSH, Docker, file permissions, availability and firewall evidence without mutation.
- `cooler security audit` includes kernel controls; `cooler security plan` describes differences.
- `sudo cooler security apply --yes` configures only the documented reversible kernel subset. Original values and file state are recorded privately at `/var/lib/cooler/security-state.json`, allowing `sudo cooler security rollback --yes`.
- `cooler compliance report` exports evidence with pass/warn/unknown/not-assessed status. It is not a CIS compliance certification or full OWASP ASVS assessment.
- **SSH, firewall, Docker daemon, iptables/nftables, bridge settings, user namespaces, Proxmox and Incus isolation are never modified by the security baseline.** Such changes require independent rollback access and OS/provider-specific review.

Kernel settings currently managed: `fs.protected_hardlinks`, `fs.protected_symlinks`, `kernel.dmesg_restrict`, `kernel.kptr_restrict`, and IPv4/IPv6 `accept_redirects` for `all` and `default`.

## Operator checklist (not automatically implemented)

Before changes: verify separate console/VPN/SSH administration; inventory public ports on *both* host and provider firewalls; backup important data and recovery codes; test restore; review Docker/iptables forwarding behavior and Coolify's saved proxy configuration. Test AppArmor, Seccomp and systemd service restrictions one component at a time.

For Wazuh: the host agent requires a **real** Wazuh Manager and enrollment, including verified TLS/keys. For CrowdSec: verify parser, real client IP, bouncer decision, and API routes. For Falco: deployment requires a compatible driver/eBPF/kernel profile; do not blindly grant the host capabilities from unreviewed code.

Reference standards: [OWASP ASVS 5.0.0](https://asvs.owasp.org/), [CIS Controls v8.1](https://www.cisecurity.org/controls/v8-1), [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks), and [Docker Engine security](https://docs.docker.com/engine/security/).
