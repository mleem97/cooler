"""Embedded completion templates, so cooler completion works from any install."""
from __future__ import annotations

WORDS = "status tui doctor audit audit-compose plan apply repair verify service coolify update rollback boot completion version"
SERVICES = "coolify coolify-db coolify-redis coolify-sentinel coolify-proxy-socket coolify-proxy-crowdsec coolify-proxy coolify-bugsink coolify-wazuh"

def generate(shell: str) -> str:
    if shell == "bash":
        return r'''# cooler Bash completion
_cooler_complete() {
  local current="${COMP_WORDS[COMP_CWORD]}"
  local rootcmd="${COMP_WORDS[1]:-}"
  local words="status tui doctor audit audit-compose plan apply repair verify service coolify update rollback boot completion version"
  case "$rootcmd" in
    service)
      if ((COMP_CWORD == 2)); then words="list status install start stop restart logs";
      elif ((COMP_CWORD == 3)); then words="coolify coolify-db coolify-redis coolify-sentinel coolify-proxy-socket coolify-proxy-crowdsec coolify-proxy coolify-bugsink coolify-wazuh";
      else words="--yes --experimental --manager --lines"; fi ;;
    plan|apply) words="--profile edge observability all --json --yes --experimental --manager" ;;
    update) words="--check --repo --require-attestation" ;;
    coolify) words="app context database service server project resource deployment integration-token audit settings team update version config completion" ;;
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
commands=(status tui doctor audit audit-compose plan apply repair verify service coolify update rollback boot completion version)
if (( CURRENT == 2 )); then
  _describe 'cooler commands' commands
elif [[ "${words[2]}" == "service" ]]; then
  if (( CURRENT == 3 )); then _values 'operation' list status install start stop restart logs;
  elif (( CURRENT == 4 )); then _values 'service' coolify coolify-db coolify-redis coolify-sentinel coolify-proxy-socket coolify-proxy-crowdsec coolify-proxy coolify-bugsink coolify-wazuh; fi
else
  _values 'options' --help --json --yes --check --experimental --require-attestation
fi
'''
    if shell == "fish":
        return '''# cooler Fish completion
complete -c cooler -f
complete -c cooler -n '__fish_use_subcommand' -a 'status tui doctor audit audit-compose plan apply repair verify service coolify update rollback boot completion version'
complete -c cooler -n '__fish_seen_subcommand_from service' -a 'list status install start stop restart logs'
complete -c cooler -n '__fish_seen_subcommand_from coolify' -a 'app context database service server project resource deployment update version config completion'
complete -c cooler -n '__fish_seen_subcommand_from plan apply' -a '--profile edge observability all --json --yes --experimental --manager'
complete -c cooler -n '__fish_seen_subcommand_from update' -a '--check --repo --require-attestation'
'''
    raise ValueError("Unsupported shell. Expected bash, zsh or fish")
