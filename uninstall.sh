#!/usr/bin/env bash
set -Eeuo pipefail
case ${1:-} in
  --system|'') PREFIX=/opt/cooler; BIN=/usr/local/bin/cooler; BASHC=/usr/share/bash-completion/completions/cooler; ZSHC=/usr/local/share/zsh/site-functions/_cooler; FISHC=/usr/share/fish/vendor_completions.d/cooler.fish;;
  --user) PREFIX="$HOME/.local/share/cooler"; BIN="$HOME/.local/bin/cooler"; BASHC="$HOME/.local/share/bash-completion/completions/cooler"; ZSHC="$HOME/.local/share/zsh/site-functions/_cooler"; FISHC="$HOME/.config/fish/completions/cooler.fish";;
  *) echo 'Usage: bash uninstall.sh [--system|--user] --yes' >&2; exit 2;;
esac
[[ " ${*} " == *" --yes "* ]] || { echo 'Explicit --yes required' >&2; exit 2; }
[[ "$PREFIX" != /opt/cooler || "$EUID" -eq 0 ]] || { echo 'Root required' >&2; exit 1; }
[[ -f "$BIN" ]] && grep -q '^# Managed by Cooler installer$' "$BIN" || { echo 'Cooler-owned binary not found. Refusing deletion.' >&2; exit 1; }
rm -f -- "$BIN" "$BASHC" "$ZSHC" "$FISHC"
[[ "$PREFIX" == /opt/cooler || "$PREFIX" == "$HOME/.local/share/cooler" ]] || exit 1
[[ ! -L "$PREFIX" ]] || exit 1
rm -rf -- "$PREFIX"
echo 'Cooler uninstalled. No Coolify containers, volumes or user credentials were deleted.'
