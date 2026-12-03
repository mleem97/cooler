# Restic backup adapter

The adapter **never creates backup credentials automatically for an unknown provider** and never prints credentials. Configure `examples/backup.json` as `/etc/cooler/backup.json` (0600), supply your Restic password as a separate 0600 file and set the actual repository URI.

```bash
cooler backup plan
sudo cooler backup init --yes         # once for a NEW repository only
sudo cooler backup run --yes
cooler backup snapshots
sudo cooler backup check --yes
mkdir -m 0700 /var/tmp/cooler-restore-test
sudo cooler backup restore --snapshot latest --target /var/tmp/cooler-restore-test --yes
```

**Database backups need application-specific consistent dumps or snapshots** in addition to filesystem backups. Do not assume a live PostgreSQL, MySQL, Redis or Coolify database directory is transactionally consistent. Configure off-site encrypted retention, remote immutability and periodic automated restore tests. The adapter will not delete/overwrite production restore targets or prune unknown repository history.
