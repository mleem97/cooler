"""Embedded completion templates, so cooler completion works from any install."""
from __future__ import annotations

WORDS = "status tui metrics doctor audit audit-compose plan apply repair verify service coolify update rollback boot sharing runners actionsrunner security backup observability provision-vm compliance setup wizard nightly completion version"
SERVICES = "coolify coolify-db coolify-redis coolify-sentinel coolify-proxy-socket coolify-proxy-crowdsec coolify-proxy coolify-bugsink coolify-wazuh coolify-actionsrunner"

def generate(shell: str) -> str:
    if shell == "bash":
        return r'''# cooler Bash completion
_cooler_complete() {
  local current="${COMP_WORDS[COMP_CWORD]}"
  local rootcmd="${COMP_WORDS[1]:-}"
  local words="status tui metrics doctor audit audit-compose plan apply repair verify service coolify update rollback boot sharing runners actionsrunner security backup observability provision-vm compliance setup wizard nightly completion version"
  case "$rootcmd" in
    service)
      if ((COMP_CWORD == 2)); then words="list status install start stop restart logs";
      elif ((COMP_CWORD == 3)); then words="coolify coolify-db coolify-redis coolify-sentinel coolify-proxy-socket coolify-proxy-crowdsec coolify-proxy coolify-bugsink coolify-wazuh coolify-actionsrunner";
      else words="--yes --experimental --manager --lines"; fi ;;
    plan|apply) words="--profile edge observability all --json --yes --experimental --manager" ;;
    sharing)
      if ((COMP_CWORD == 2)); then words="list pool endpoint request approve deny assign reconcile revoke finalize-revoke";
      else words="--yes --json --pool --name --platform --team-id --requested-by --purpose --endpoint --reviewer --context --key-uuid --address --ssh-user --port --kind --isolation-attested --attested-by --server-uuid --confirmed-remote-disabled"; fi ;;
    compliance) words="report" ;;
    security) words="audit plan apply rollback --yes" ;;
    backup) words="plan snapshots init run check restore --yes --config --target --snapshot" ;;
    observability) words="plan render apply --config --output --directory --yes" ;;
    provision-vm) words="--backend --name --template --cpus --ram-mib --disk-gib --profile --yes" ;;
    runners)
      if ((COMP_CWORD == 2)); then words="validate list plan render bootstrap install-controller deploy forgejo autoscale timer";
      else words="--policy --instance --repo --class --kube-context --token-file --yes --experimental --apply --json"; fi ;;
    setup|wizard) words="catalog init plan review apply --module --config --yes --approve --json" ;;
    actionsrunner) words="plan install status logs start stop restart remove --kube-context --policy --kubeconfig --interval --yes --experimental" ;;
    nightly) words="plan install scan timers rollout-plan rollout --approve --yes --policy --report" ;;
    update) words="--check --diagnose --repo --require-attestation" ;;
    coolify) words="app context database service server project resource deployment integration-token audit settings team update version config completion" ;;
    metrics) words="--json --no-docker" ;;
    audit-compose) words="--json" ;;
    repair) words="--yes --restart-unhealthy" ;;
    boot) words="install remove status --yes" ;;
    completion) words="bash zsh fish" ;;
    *) if ((COMP_CWORD > 1)); then words="--help --json --yes"; fi ;;
  esac
  COMPREPLY=( $(compgen -W "$words" -- "$current") )
}
complete -F _cooler_complete cooler
'''
    if shell == "zsh":
        return '''#compdef cooler
local -a commands
commands=(status tui metrics doctor audit audit-compose plan apply repair verify service coolify update rollback boot sharing runners actionsrunner security backup observability provision-vm compliance setup wizard nightly completion version)
if (( CURRENT == 2 )); then
  _describe 'cooler commands' commands
elif [[ "${words[2]}" == "sharing" ]]; then
  if (( CURRENT == 3 )); then _values 'operation' list pool endpoint request approve deny assign reconcile revoke finalize-revoke; fi
elif [[ "${words[2]}" == "setup" || "${words[2]}" == "wizard" ]]; then
  if (( CURRENT == 3 )); then _values "operation" catalog init plan review apply; fi
elif [[ "${words[2]}" == "actionsrunner" ]]; then
  if (( CURRENT == 3 )); then _values 'operation' plan install status logs start stop restart remove; fi
elif [[ "${words[2]}" == "runners" ]]; then
  if (( CURRENT == 3 )); then _values 'operation' validate list plan render bootstrap install-controller deploy forgejo autoscale timer; fi
elif [[ "${words[2]}" == "nightly" ]]; then
  if (( CURRENT == 3 )); then _values "operation" plan install scan timers rollout-plan rollout; fi
elif [[ "${words[2]}" == "security" ]]; then
  if (( CURRENT == 3 )); then _values 'operation' audit plan apply rollback; fi
elif [[ "${words[2]}" == "backup" ]]; then
  if (( CURRENT == 3 )); then _values 'operation' plan snapshots init run check restore; fi
elif [[ "${words[2]}" == "observability" ]]; then
  if (( CURRENT == 3 )); then _values 'operation' plan render apply; fi
elif [[ "${words[2]}" == "service" ]]; then
  if (( CURRENT == 3 )); then _values 'operation' list status install start stop restart logs;
  elif (( CURRENT == 4 )); then _values 'service' coolify coolify-db coolify-redis coolify-sentinel coolify-proxy-socket coolify-proxy-crowdsec coolify-proxy coolify-bugsink coolify-wazuh coolify-actionsrunner; fi
else
  _values 'options' --help --json --yes --check --diagnose --experimental --require-attestation
fi
'''
    if shell == "fish":
        return '''# cooler Fish completion
complete -c cooler -f
complete -c cooler -n '__fish_use_subcommand' -a 'status tui metrics doctor audit audit-compose plan apply repair verify service coolify update rollback boot sharing runners actionsrunner security backup observability provision-vm compliance setup wizard nightly completion version'
complete -c cooler -n '__fish_seen_subcommand_from setup wizard' -a 'catalog init plan review apply --module --config --yes --approve'
complete -c cooler -n '__fish_seen_subcommand_from actionsrunner' -a 'plan install status logs start stop restart remove'
complete -c cooler -n '__fish_seen_subcommand_from runners' -a 'validate list plan render bootstrap install-controller deploy forgejo autoscale timer'
complete -c cooler -n '__fish_seen_subcommand_from nightly' -a 'plan install scan timers rollout-plan rollout --approve --yes --policy --report'
complete -c cooler -n '__fish_seen_subcommand_from security' -a 'audit plan apply rollback'
complete -c cooler -n '__fish_seen_subcommand_from backup' -a 'plan snapshots init run check restore'
complete -c cooler -n '__fish_seen_subcommand_from observability' -a 'plan render apply'
complete -c cooler -n '__fish_seen_subcommand_from sharing' -a 'list pool endpoint request approve deny assign reconcile revoke finalize-revoke'
complete -c cooler -n '__fish_seen_subcommand_from service' -a 'list status install start stop restart logs'
complete -c cooler -n '__fish_seen_subcommand_from coolify' -a 'app context database service server project resource deployment update version config completion'
complete -c cooler -n '__fish_seen_subcommand_from plan apply' -a '--profile edge observability all --json --yes --experimental --manager'
complete -c cooler -n '__fish_seen_subcommand_from metrics' -a '--json --no-docker'
complete -c cooler -n '__fish_seen_subcommand_from update' -a '--check --diagnose --repo --require-attestation'
'''
    raise ValueError("Unsupported shell. Expected bash, zsh or fish")
