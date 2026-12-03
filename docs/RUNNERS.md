# Cooler Runners — GitHub ARC and Forgejo (experimental integration)

**Security status: Kubernetes adapters are experimental until validated against your
Kubernetes distribution, GitHub organization, BOTH Forgejo API versions, and
admission/network policy.** Unit tests do not establish remote isolation.

## Architecture

- GitHub: official [Actions Runner Controller (ARC)](https://docs.github.com/en/actions/concepts/runners/actions-runner-controller) and `gha-runner-scale-set` Helm chart. **Each repository/workflow class has its own scale set** and `runs-on` label, with `minRunners: 0`, `maxRunners: N`.
- Forgejo: separate instances and repository-specific one-job ephemeral runners. The controller polls `GET /api/v1/repos/{owner}/{repo}/actions/runners/jobs`, registers **repository-scoped** runner tokens and creates short-lived Kubernetes jobs running `forgejo-runner one-job`. The API endpoint must be confirmed through each instance's `/api/swagger`.
- Shared global and per-instance maximum runners/CPU/RAM enforced by policy validation, namespace ResourceQuota and Kubernetes admission. `max_runners` reserves worst-case workload capacity, not just currently running jobs.
- **No host Docker socket, DinD, privileged runner or Kubernetes service-account token** enters runner pods. Build jobs requiring Docker should use a separately reviewed builder/worker architecture (isolated VMs or dedicated build services) instead of mounting the host daemon.
- **Release/deployment credentials are NOT supported for untrusted jobs.** The current renderer rejects `trusted-release`; add verified GitHub runner-group/workflow restrictions and separate infrastructure before enabling it.

## Configuration

Copy [sample policy](../examples/runners.json) to `/etc/cooler/runners.json`, replace all **example-only sha256 values** with actual image digests from their verified releases, and set real URLs and per-repository quotas. Example digests `aaaa...` / `bbbb...` are **not real usable digests**. This policy supports any number of GitHub and Forgejo instances; the sample shows one GitHub account and two Forgejo instances.

Use independent root-only Forgejo API token files, each limited to the required repository (or least-privileged group of repositories):

```bash
sudo install -d -m 0700 /etc/cooler/secrets
sudo install -m 0600 -o root -g root /dev/null /etc/cooler/secrets/forgejo-main-api-token
# Provision the actual token through your secret manager; do not put it in shell history.
sudo chmod 0600 /etc/cooler/runners.json
cooler runners --policy /etc/cooler/runners.json validate
cooler runners --policy /etc/cooler/runners.json plan
```

The `token_file` paths are **references**, never token values. In production, the fixed configuration must be root-owned and protected. Use per-instance API credentials and least privilege.

## GitHub ARC

Use a Kubernetes cluster and choose an explicit current context. A GitHub App Kubernetes Secret (`githubConfigSecret`) must exist **in the target runner namespace** with credentials scoped to the intended repo/org. Never include a PAT in a values file. Review [GitHub runner scale set examples](https://docs.github.com/en/actions/how-tos/manage-runners/use-actions-runner-controller/deploy-runner-scale-sets).

```bash
cooler runners --policy /etc/cooler/runners.json bootstrap --instance github
# Review the namespace, quota and ingress template.
cooler runners --policy /etc/cooler/runners.json bootstrap --instance github \
  --apply --kube-context YOUR_CLUSTER --yes
# Install controller; chart version must be confirmed against current official release.
cooler runners --policy /etc/cooler/runners.json install-controller \
  --version PINNED_CHART_VERSION --kube-context YOUR_CLUSTER --yes
# Configure GH App Kubernetes Secret and explicit egress policy.
cooler runners --policy /etc/cooler/runners.json render \
  --instance github --repo example-org/project --class test
cooler runners --policy /etc/cooler/runners.json deploy \
  --instance github --repo example-org/project --class test \
  --kube-context YOUR_CLUSTER --yes
```

The generated ARC values enforce a runner Pod without Docker socket/DinD. If the job requires a Docker build or job container, it will not work until a safe separate build isolation is configured. Do not silently disable the job-container requirement.

## Forgejo ephemeral runners

Both Forgejo instances receive *separate Kubernetes namespaces*. The `bootstrap` command creates a restrictive PodSecurity policy, a ResourceQuota and deny-ingress NetworkPolicy in a **new empty namespace only**. Configure `cooler-egress-approved` separately to permit HTTPS to the target Forgejo instance, required action dependencies, DNS where necessary, and **deny access to the hypervisor, private management planes, cloud metadata and other tenants**. Plain Kubernetes NetworkPolicy cannot match domains. Use a CNI supporting FQDN policies, explicit trusted IP ranges, or a controlled outbound proxy. Cooler refuses to create runner Jobs unless the named egress NetworkPolicy exists and contains Egress rules; actual policy isolation must also be tested.

```bash
cooler runners --policy /etc/cooler/runners.json bootstrap --instance forgejo-main
cooler runners --policy /etc/cooler/runners.json bootstrap --instance forgejo-main \
  --apply --kube-context YOUR_CLUSTER --yes
# Create and verify restricted network policy cooler-egress-approved.
cooler runners --policy /etc/cooler/runners.json forgejo \
  --instance forgejo-main --repo example-org/project --class test \
  --token-file /etc/cooler/secrets/forgejo-main-api-token \
  --kube-context YOUR_CLUSTER
# Explicitly reconcile queued jobs:
cooler runners --policy /etc/cooler/runners.json forgejo \
  --instance forgejo-main --repo example-org/project --class test \
  --token-file /etc/cooler/secrets/forgejo-main-api-token \
  --kube-context YOUR_CLUSTER --apply --experimental --yes
```

The runner is ephemeral (`--ephemeral`, `one-job`), with no host Docker socket. This mode supports the `runs-on` labels mapped to the `host` executor **inside the isolated container**, and is not equivalent to a full Docker job environment. Jobs run arbitrary repository code; dedicated cluster/node isolation is preferable when trust boundaries differ. Runner Jobs have a one-hour active deadline and use a temporary registration-token Secret; unused credentials must be reviewed and cleaned if a controller crash interrupts provisioning.

### Periodic reconciliation

```bash
sudo cooler runners timer install --kube-context YOUR_CLUSTER --yes
sudo cooler runners timer status
sudo cooler runners timer remove --yes
```

For timer installation, `/etc/cooler/kubeconfig` must already exist, be mode 0600 and contain credentials limited to the dedicated runner namespaces. The timer never installs Kubectl, Helm or Kubernetes itself. A foreground read-only test is preferable before timer activation. Every one-minute run requires that both Forgejo token files exist and match their respective instances. Use `journalctl -u cooler-runner-reconcile.service` for errors (never print tokens).

## Mandatory integration tests before exposure

1. Verify context and credentials for every repository/instance and that each token cannot access another tenant.
2. Verify Kube PodSecurity, CNI egress isolation, no Docker host socket and no inherited environment secrets.
3. Test scale-to-zero, max 1, max N, a burst exceeding quota and multiple simultaneous reconciliations.
4. Test unauthenticated API, expired token, network loss, repo deleted, no runner label, long job and Kubernetes quota full.
5. Test waiting/active/failed runner cleanup including stale registration Secrets.
6. Test malicious PR attempts to select release/deployment pools; these must never receive production credentials.

**Sources:** [GitHub ARC](https://docs.github.com/en/actions/how-tos/manage-runners/use-actions-runner-controller/deploy-runner-scale-sets), [Forgejo ephemeral runner security](https://forgejo.org/docs/latest/admin/actions/security/), [Forgejo runner guide](https://forgejo.org/docs/latest/admin/actions/), [Forgejo Actions REST API](https://forgejo.org/docs/latest/user/api-usage/).
