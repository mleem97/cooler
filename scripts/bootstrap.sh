#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Public source bootstrap (main is mutable developer preview, not attested release).
set -Eeuo pipefail
umask 077
usage() {
  cat <<'HELP'
Cooler source installer:
  curl -fsSL https://raw.githubusercontent.com/mleem97/cooler/main/scripts/bootstrap.sh | sudo bash -s -- --ref main
  curl -fsSL https://raw.githubusercontent.com/mleem97/cooler/main/scripts/bootstrap.sh | bash -s -- --user --ref main
Options: --system (default), --user, --ref main|vX.Y.Z, --help
HELP
}
mode=system
ref=main
while (($#)); do
  case "$1" in
    --system|--user) mode=${1#--}; shift ;;
    --ref) (($# >= 2)) || { echo 'Missing --ref value' >&2; exit 2; }; ref=$2; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unexpected argument: $1" >&2; exit 2 ;;
  esac
done
if [[ ! "$ref" =~ ^main$|^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
  echo 'Only main or a stable vMAJOR.MINOR.PATCH tag can be installed' >&2
  exit 2
fi
if [[ "$mode" == system && $EUID -ne 0 ]]; then
  echo 'System installation requires root. Use sudo or --user.' >&2; exit 1
fi
if [[ "$mode" == user && $EUID -eq 0 ]]; then
  echo 'Do not install --user as root.' >&2; exit 1
fi
for tool in git python3 bash mktemp; do
  command -v "$tool" >/dev/null 2>&1 || { echo "Missing dependency: $tool" >&2; exit 1; }
done
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)' || {
  echo 'Python 3.10+ is required' >&2; exit 1;
}
work=$(mktemp -d "${TMPDIR:-/tmp}/cooler-bootstrap.XXXXXXXX")
cleanup() { rm -rf -- "$work"; }
trap cleanup EXIT
# No execution of arbitrary PR code. Source installation explicitly trusts
# GitHub TLS and selected mutable source ref. Prefer immutable release attestations.
git clone --quiet --depth 1 --branch "$ref" https://github.com/mleem97/cooler.git "$work/source"
if [[ "$ref" == v* ]]; then
  test "$(cat "$work/source/VERSION")" = "${ref#v}" || { echo 'Ref and version disagree' >&2; exit 1; }
fi
python3 "$work/source/scripts/self_check.py" --no-tests --no-packaging
bash "$work/source/install.sh" "--$mode"
printf 'Installed Cooler from %s at %s\n' "$ref" "$(git -C "$work/source" rev-parse --short=12 HEAD)"
