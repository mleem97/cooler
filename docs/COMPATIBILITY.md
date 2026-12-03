# Compatibility and support

| Feature | v0.2.0 support | Limit |
|---|---|---|
| Local CLI/TUI | Linux + Python 3.10+, stdlib | Requires interactive terminal for curses |
| Docker services | Docker Engine + Compose | Docker context and permissions must be correct |
| Coolify | Official `coolify` CLI pass-through | CLI must be installed and context/token configured separately |
| Edge repair | Existing `coolify-proxy*` containers | Does not reconstruct missing source-of-truth Compose |
| Beta proxy installer | Bundled local script | Stage/test before use; Coolify config sync required |
| Beta Bugsink installer | Local-only Bugsink + DB | Initial admin setup and Sentry DSNs still required |
| Beta Wazuh installer | Debian/Ubuntu native agent | Requires compatible existing Wazuh manager |
| Security audit | Read-only subset of checks | No compliance certification |
| Update | GitHub stable release assets | Release repository must exist; optional gh attestation verification |
| Autostart | systemd edge recovery | Does not install missing services on boot |

No credentials or changes are applied to a live server by creating this release bundle.

## Team capacity sharing (beta)

Cooler allows operator-managed approval of **pre-provisioned VM endpoints**
from one physical pool across distinct team-scoped Coolify contexts. It does
not support native single-Docker-host sharing, automatic VM provisioning or
authenticated public user requests. See [SERVER_SHARING.md](SERVER_SHARING.md).
