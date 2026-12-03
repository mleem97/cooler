# `coolify-actionsrunner` — local Controller + GitHub ARC + Forgejo pools

**Status: developer preview, not production-validated.** The `coolify-actionsrunner`
container is the single Docker-managed control service on a Coolify host. It is
**not** the GitHub ARC operator itself. GitHub ARC runs in Kubernetes and scales
its own runner sets, while the Cooler controller periodically reconciles
approved Forgejo pools in Kubernetes. Each Forgejo instance is independent.

## Security boundaries

- The controller has **no exposed ports**, no host Docker socket, all Linux
  capabilities dropped, read-only root filesystem, a bounded writable state
  mount, and a private read-only kubeconfig/token directory.
- It needs a dedicated, minimally scoped Kubernetes identity (never a cluster
  admin kubeconfig) with access only to the Forgejo runner namespaces. Protect
  the host paths as `root:root` / `0600` and their directories as `0700`.
- GitHub authentication belongs in per-namespace Kubernetes Secrets and in
  the official GitHub ARC controller, never inside this Docker service.
- A Forgejo API token must be restricted to the relevant repo/instance, with a
  file under `/etc/cooler/secrets/`. The container reads those values but does
  not include them in logs. Each Forgejo endpoint **must support the required
  queue/registration API** on its own tested version; if not, reconciliation
  reports a failure. No global runner fallback is allowed.
- Never permit arbitrary workflow code to use the controller's kubeconfig,
  host mounts, network management plane, or secret directory. Runner Pods use
  per-namespace restricted PodSecurity/egress policies and quotas.
- The bundled Dockerfile uses an Alpine version track, not a fully digest-pinned
  base: pin and scan dependencies in a reviewed release before production.

## Prepare a Coolify host

Create a real policy (see `examples/runners.json`) at `/etc/cooler/runners.json`.
Supply actual digest-pinned runner images rather than example placeholder
digests. Each Forgejo pool's `token_file` should live in `/etc/cooler/secrets/`.
Install a dedicated Kubernetes kubeconfig to `/etc/cooler/kubeconfig`.
All secret files must be regular files owned by root and `0600` (or stricter).
Verify network policy and resource quotas in Kubernetes first; Cooler will not
silently open the cluster or create a broadly privileged kubeconfig.

```bash
sudo cooler runners --policy /etc/cooler/runners.json validate
sudo cooler actionsrunner plan
sudo cooler actionsrunner install --kube-context YOUR_KUBERNETES_CONTEXT --yes --experimental
cooler actionsrunner status
cooler actionsrunner logs
```

The `install` command builds and starts the `coolify-actionsrunner` Compose
stack from the source bundled in Cooler. It refuses to modify the Coolify
`coolify-proxy` Compose or any existing Coolify database/container. Coolify's
dedicated `coolify-actionsrunner-net` bridge network is created by Compose and does not join the existing `coolify` app network. Installation
will fail if the required credentials, Kubernetes context or Compose V2 are
missing. **No automatic installation of Kubernetes or Forgejo** is attempted.

The controller writes a heartbeat to `/var/lib/cooler/actionsrunner`. A failed
poll sets status to `degraded`, so it is observable rather than silently
considered healthy. The Docker healthcheck reads only local heartbeat state.

```bash
sudo cooler actionsrunner restart --yes
sudo cooler actionsrunner stop --yes
sudo cooler actionsrunner remove --yes
```

Removing the controller stops and deletes only its Compose stack. It does **not**
delete local secrets, Kubernetes Jobs, GitHub scale sets, or cluster resources.

## GitHub ARC setup (separate Kubernetes deployment)

Use the official Helm charts, a pinned chart version, GitHub App credentials in
per-namespace Kubernetes Secrets, and runner pod namespaces separated from
ARC operator pods. Cooler provides `cooler runners install-controller`,
`bootstrap`, `render`, and `deploy`. Ensure allowed egress is enforced before
running arbitrary workflow content. See [`RUNNERS.md`](RUNNERS.md).

## Forgejo limitations and required acceptance tests

Queue and repo registration-token endpoints used by the experimental adapter
may not be available in the deployed Forgejo version. Confirm via `/api/swagger`
for **each Forgejo instance** and run a test repository with ephemeral jobs.
The autoscaler is fail-closed if the API is missing; a token from a broader
scope is never silently substituted.

Required tests before production: token scope, per-repo max concurrency,
Kubernetes quotas, PodSecurity/egress enforcement, job cleanup, malicious PRs,
Forgejo API failures, node restart, and stale-secret removal. The automated
unit suite tests policy and controller logic, **not** actual Kubernetes or
Forgejo behavior.

References: [GitHub ARC deployment](https://docs.github.com/en/actions/how-tos/manage-runners/use-actions-runner-controller/deploy-runner-scale-sets),
[Forgejo Actions security](https://forgejo.org/docs/latest/admin/actions/security/).
