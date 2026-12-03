#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Public source bootstrap (main is mutable developer preview, not attested release).
set -Eeuo pipefail
umask 077
usage() {
  cat <<'HELP'
Cooler source installer:
  curl -fsSL https://raw.githubusercontent.com/mleem97/cooler/main/scripts/bootstrap.sh | sudo bash -s -- --ref latest
  curl -fsSL https://raw.githubusercontent.com/mleem97/cooler/main/scripts/bootstrap.sh | bash -s -- --user --ref latest
Options: --system (default), --user, --ref latest|main|vX.Y.Z, --help
  latest: signed public release including the prebuilt native Go TUI
  main: source checkout developer mode; native TUI might not be available
HELP
}
mode=system
ref=latest
while (($#)); do
  case "$1" in
    --system|--user) mode=${1#--}; shift ;;
    --ref) (($# >= 2)) || { echo 'Missing --ref value' >&2; exit 2; }; ref=$2; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unexpected argument: $1" >&2; exit 2 ;;
  esac
done
if [[ ! "$ref" =~ ^(main|latest)$|^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
  echo 'Only latest, main, or a stable vMAJOR.MINOR.PATCH tag can be installed' >&2
  exit 2
fi
if [[ "$mode" == system && $EUID -ne 0 ]]; then
  echo 'System installation requires root. Use sudo or --user.' >&2; exit 1
fi
if [[ "$mode" == user && $EUID -eq 0 ]]; then
  echo 'Do not install --user as root.' >&2; exit 1
fi
for tool in git python3 bash mktemp curl; do
  command -v "$tool" >/dev/null 2>&1 || { echo "Missing dependency: $tool" >&2; exit 1; }
done
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)' || {
  echo 'Python 3.10+ is required' >&2; exit 1;
}
if [[ "$ref" == latest ]]; then
  release_url=$(curl -fsSIL -o /dev/null -w '%{url_effective}' \
    'https://github.com/mleem97/cooler/releases/latest')
  prefix='https://github.com/mleem97/cooler/releases/tag/'
  [[ "$release_url" == "$prefix"* ]] || {
    echo 'Unexpected stable-release redirect; install aborted' >&2; exit 1;
  }
  ref="${release_url#"$prefix"}"
  [[ "$ref" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || {
    echo 'Invalid stable-release tag; install aborted' >&2; exit 1;
  }
fi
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
if [[ "$ref" == main ]]; then
  echo 'Development source checkout: no signed native TUI binary is included.' >&2
  bash "$work/source/install.sh" "--$mode"
else
  # The tagged release archive and the prebuilt Go UI are verified against
  # GitHub Actions/Sigstore provenance before running their installer.
  python3 "$work/source/scripts/verified_bootstrap.py" "$ref" "$mode"
fi
printf 'Installed Cooler from %s at %s\n' "$ref" "$(git -C "$work/source" rev-parse --short=12 HEAD)"
