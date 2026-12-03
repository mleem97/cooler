# Observability stack scaffolding

The CLI renders an operator-owned, private Docker Compose stack containing Grafana, Loki, VictoriaMetrics, Alertmanager and Blackbox Exporter. The renderer is not an installer and does not change Docker by itself.

```bash
# Replace EVERY dummy image hash in examples/observability.json with a real, vetted digest.
cooler observability --config /etc/cooler/observability.json plan
sudo cooler observability --config /etc/cooler/observability.json render \
  --output /opt/cooler/observability-stack --yes
```

The rendered stack uses an internal Docker network, a loopback-only Grafana port (`127.0.0.1:13000`), least-privilege container settings and a random Grafana admin password stored under `secrets/`. Check volume ownership for the runtime UID (especially with rootless Docker) **before** `docker compose -f compose.json config` and deployment. The sample alert receiver is intentionally unconfigured: alerts are NOT delivered until an actual receiver and monitoring rules are configured.

Metrics, logs and errors need source instrumentation: configure Loki scraping/forwarders, exporter scrape targets, Alertmanager receiver and Bugsink Sentry DSNs per application. Cooler does not silently mount the Docker socket or wire application credentials for you. Wazuh remains responsible for host security telemetry; Bugsink for Sentry-compatible exceptions; Loki for searchable operational logs. Grafana should be exposed only behind a correctly configured authenticated reverse proxy if remote access is needed.
