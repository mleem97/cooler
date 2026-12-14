#!/usr/bin/env bash
# Cooler - install the verified local source/release. Never fetch or execute remote scripts.
set -Eeuo pipefail
umask 022
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
mode=system
case ${1:-} in
  --system|'') mode=system;;
  --user) mode=user;;
  -h|--help) echo 'Usage: bash install.sh [--system|--user]'; exit 0;;
  *) echo 'Unknown installer option' >&2; exit 2;;
esac
if [[ "$mode" == system ]]; then
  [[ ${EUID} -eq 0 ]] || { echo 'System installation requires root: sudo bash install.sh' >&2; exit 1; }
  PREFIX=/opt/cooler
  BIN_DIR=/usr/local/bin
  COMPLETION_BASH=/usr/share/bash-completion/completions
  COMPLETION_ZSH=/usr/local/share/zsh/site-functions
  COMPLETION_FISH=/usr/share/fish/vendor_completions.d
else
  [[ ${EUID} -ne 0 ]] || { echo 'Do not install --user as root; use --system' >&2; exit 1; }
  PREFIX="$HOME/.local/share/cooler"
  BIN_DIR="$HOME/.local/bin"
  COMPLETION_BASH="$HOME/.local/share/bash-completion/completions"
  COMPLETION_ZSH="$HOME/.local/share/zsh/site-functions"
  COMPLETION_FISH="$HOME/.config/fish/completions"
fi
command -v python3 >/dev/null || { echo 'python3 is required' >&2; exit 1; }
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)' || { echo 'Cooler requires Python 3.10+' >&2; exit 1; }
[[ -f "$HERE/VERSION" && -f "$HERE/launcher.py" && -d "$HERE/cooler" ]] || { echo 'Not a Cooler source/release tree' >&2; exit 1; }
VERSION=$(<"$HERE/VERSION")
[[ "$VERSION" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || { echo 'Invalid stable version' >&2; exit 1; }
[[ ! -L "$PREFIX" && ! -L "$PREFIX/releases" && ! -L "$BIN_DIR" ]] || { echo 'Unexpected symlink in install target' >&2; exit 1; }
# Never switch the active release if a foreign binary would block the install.
if [[ -f "$BIN_DIR/cooler" ]] && ! grep -q '^# Managed by Cooler installer$' "$BIN_DIR/cooler"; then
  echo "Refusing to overwrite an unrelated command: $BIN_DIR/cooler" >&2; exit 1
fi
install -d -m 0755 "$PREFIX/releases" "$BIN_DIR" "$COMPLETION_BASH" "$COMPLETION_ZSH" "$COMPLETION_FISH"
if [[ "$mode" == system ]]; then
  # Reject replacing a system program through directories writable by arbitrary users.
  for dir in /opt "$PREFIX" "$PREFIX/releases" "$BIN_DIR"; do
    [[ -d "$dir" && ! -L "$dir" ]] || { echo "Bad directory: $dir" >&2; exit 1; }
    stat -c '%a %u' "$dir" | awk '{ if ($2 != 0) exit 1 }' || { echo "Unexpected owner: $dir" >&2; exit 1; }
    # Directories such as /opt/cooler and /usr/local/bin may not be world-writable.
    python3 - "$dir" <<'PY'
import os,stat,sys
p=os.stat(sys.argv[1])
if p.st_mode & (stat.S_IWGRP|stat.S_IWOTH): raise SystemExit('Install directory is group/world writable: '+sys.argv[1])
PY
  done
fi
DEST="$PREFIX/releases/v$VERSION"
STAGE=''
cleanup() { if [[ -n "$STAGE" && -d "$STAGE" ]]; then rm -rf -- "$STAGE"; fi; }
trap cleanup EXIT
if [[ ! -d "$DEST" ]]; then
  STAGE=$(mktemp -d "$PREFIX/releases/.staging.XXXXXXXX")
  # Never include unknown symlinks in a root-installed release.
  if [[ -n $(find "$HERE/cooler" "$HERE/legacy" "$HERE/systemd" "$HERE/docs" "$HERE/examples" "$HERE/deploy" -type l -print -quit) ]]; then
    echo 'Symlink found in release sources' >&2; exit 1
  fi
  cp -R "$HERE/cooler" "$HERE/legacy" "$HERE/systemd" "$HERE/docs" "$HERE/examples" "$HERE/deploy" "$STAGE/"
  cp "$HERE/LICENSE" "$HERE/NOTICE" "$HERE/README.md" "$HERE/AGENTS.md" "$HERE/SECURITY.md" "$HERE/CHANGELOG.md" "$STAGE/"
  cp "$HERE/launcher.py" "$HERE/VERSION" "$STAGE/"
  cp "$HERE/install.sh" "$STAGE/"
  # Use a prebuilt native Go TUI from the same signed release archive.
  # A source checkout without binaries retains the existing curses fallback.
  if [[ -d "$HERE/bin" && ! -L "$HERE/bin" ]]; then
    [[ -z $(find "$HERE/bin" -type l -print -quit) ]] || { echo 'Untrusted TUI symlink' >&2; exit 1; }
    cp -R "$HERE/bin" "$STAGE/"
    case "$(uname -m)" in
      x86_64|amd64) tui_arch=amd64;;
      aarch64|arm64) tui_arch=arm64;;
      *) tui_arch=unsupported;;
    esac
    tui_source="$STAGE/bin/cooler-tui-linux-$tui_arch"
    if [[ -f "$tui_source" && ! -L "$tui_source" ]]; then
      cp "$tui_source" "$STAGE/bin/cooler-tui"
    fi
  fi
  python3 "$STAGE/launcher.py" version | grep -Fx "cooler $VERSION" >/dev/null || { echo 'Offline preflight failed' >&2; exit 1; }
  # Persist release before switching the active symlink.
  # Releases contain executable source, not secrets. Make them readable by
  # unprivileged users while preserving root-owned, non-writable directories.
  find "$STAGE" -type d -exec chmod 0755 {} +
  find "$STAGE" -type f -exec chmod 0644 {} +
  chmod 0755 "$STAGE/launcher.py" "$STAGE/install.sh" "$STAGE/legacy/setup-coolify-proxy.sh" "$STAGE/legacy/install-observability.sh"
  if [[ -f "$STAGE/bin/cooler-tui" ]]; then
    chmod 0755 "$STAGE/bin/cooler-tui"
    "$STAGE/bin/cooler-tui" --version | grep -Fx "cooler-tui $VERSION" >/dev/null || {
      echo 'Native TUI version does not match release; installation refused' >&2; exit 1;
    }
  fi
  mv -- "$STAGE" "$DEST"
  STAGE=''
else
  [[ -f "$DEST/launcher.py" && ! -L "$DEST" ]] || { echo 'Existing release directory is invalid' >&2; exit 1; }
  # Immutable releases: never silently reuse stale source under an unchanged version.
  # Important for the one-line source bootstrap and repeat installs.
  for relative in VERSION launcher.py cooler/cli.py cooler/__init__.py cooler/setup.py; do
    if [[ -f "$HERE/$relative" ]]; then
      [[ -f "$DEST/$relative" && ! -L "$DEST/$relative" ]] || {
        echo "Existing version v$VERSION lacks $relative; publish a new version" >&2; exit 1;
      }
      cmp -s -- "$HERE/$relative" "$DEST/$relative" || {
        echo "Version v$VERSION is installed with different source; bump VERSION instead of overwriting" >&2
        exit 1
      }
    fi
  done
  # A signed package must never report success with an incomplete
  # pre-existing source installation of this same immutable version.
  if [[ -d "$HERE/bin" && ! -L "$HERE/bin" ]]; then
    case "$(uname -m)" in
      x86_64|amd64) reuse_arch=amd64;;
      aarch64|arm64) reuse_arch=arm64;;
      *) reuse_arch=unsupported;;
    esac
    expected_tui="$HERE/bin/cooler-tui-linux-$reuse_arch"
    if [[ -f "$expected_tui" && ! -L "$expected_tui" ]]; then
      active_tui="$DEST/bin/cooler-tui"
      if [[ -L "$DEST/bin" || ! -f "$active_tui" || -L "$active_tui" || ! -x "$active_tui" ]] ||
         ! cmp -s -- "$expected_tui" "$active_tui"; then
        echo "Existing version v$VERSION lacks the verified native TUI; use a newer signed release. Existing install unchanged." >&2
        exit 1
      fi
    fi
  fi
  echo "Identical release v$VERSION already installed; reusing it."
fi
if [[ -e "$PREFIX/current" && ! -L "$PREFIX/current" ]]; then
  echo 'Refusing to overwrite non-symlink current' >&2; exit 1
fi
OLD=""
if [[ -L "$PREFIX/current" ]]; then OLD=$(readlink -f -- "$PREFIX/current" 2>/dev/null || true); fi
NEW="$DEST"
if [[ -n "$OLD" && "$OLD" != "$NEW" ]]; then
  [[ "$OLD" == "$PREFIX"/releases/v* && -d "$OLD" ]] || { echo 'Unexpected current release path' >&2; exit 1; }
  ln -s -- "$OLD" "$PREFIX/.previous-next"
  mv -Tf -- "$PREFIX/.previous-next" "$PREFIX/previous"
fi
ln -s -- "$NEW" "$PREFIX/.current-next"
mv -Tf -- "$PREFIX/.current-next" "$PREFIX/current"
WRAPPER="$BIN_DIR/cooler"
if [[ -e "$WRAPPER" && ! -f "$WRAPPER" ]]; then
  echo "Refusing to replace non-regular file: $WRAPPER" >&2; exit 1
fi
if [[ -f "$WRAPPER" ]] && ! grep -q '^# Managed by Cooler installer$' "$WRAPPER"; then
  echo "Refusing to overwrite an unrelated command: $WRAPPER" >&2; exit 1
fi
TMP_WRAPPER=$(mktemp "$BIN_DIR/.cooler.XXXXXX")
{
  echo '#!/usr/bin/env sh'
  echo '# Managed by Cooler installer'
  printf 'exec python3 "%s/current/launcher.py" "$@"\n' "$PREFIX"
} > "$TMP_WRAPPER"
chmod 0755 "$TMP_WRAPPER"
mv -f -- "$TMP_WRAPPER" "$WRAPPER"
python3 "$PREFIX/current/launcher.py" completion bash > "$COMPLETION_BASH/cooler"
python3 "$PREFIX/current/launcher.py" completion zsh > "$COMPLETION_ZSH/_cooler"
python3 "$PREFIX/current/launcher.py" completion fish > "$COMPLETION_FISH/cooler.fish"
chmod 0644 "$COMPLETION_BASH/cooler" "$COMPLETION_ZSH/_cooler" "$COMPLETION_FISH/cooler.fish"
"$WRAPPER" version
printf 'Installed at %s. Shell completion files deployed.\n' "$PREFIX"
printf 'If command not found, add %s to PATH.\n' "$BIN_DIR"
