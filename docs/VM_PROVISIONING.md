# Isolated VM provisioning (operator only)

`cooler provision-vm` supports local Incus **VMs** or local Proxmox `qm` clones from an explicitly chosen template. It does NOT share a Docker daemon between Coolify teams or automatically grant team access to a hypervisor.

```bash
# Plan command (no --yes):
sudo cooler provision-vm --backend incus --name tenant42 \
  --template images:debian/13 --profile default --cpus 2 --ram-mib 4096 --disk-gib 30
# Apply after image/profile and network review:
sudo cooler provision-vm --backend incus --name tenant42 \
  --template images:debian/13 --profile default --cpus 2 --ram-mib 4096 --disk-gib 30 --yes
# Proxmox template VMID 9000 -> new VMID 5100:
sudo cooler provision-vm --backend proxmox --name 5100 \
  --template 9000 --cpus 2 --ram-mib 4096 --disk-gib 30 --yes
```

**Proxmox disk sizes inherit from the source template**; the supplied disk quota is a policy input and not a promise that `qm clone` resized storage. Verify storage, cloud-init, IP, guest-agent, SSH keys, firewall, OS patches and tenant isolation before adding an endpoint to `cooler sharing`. Cooler never deletes a VM on partial failure, which requires operator reconciliation. Provisioning must be executed on the actual local hypervisor with its own audited privileges.
