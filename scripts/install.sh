#!/usr/bin/env bash
# install.sh — put the freshly built vmcrate binary on PATH so it is callable
# from anywhere, docker-style. Re-running the script replaces the installed
# binary: the new version is picked up without any extra steps.
#
# Usage:
#   scripts/install.sh [options] [DEST_DIR]
#
# Options:
#   --user       install into $HOME/.local/bin (no sudo needed)
#   --no-build   skip the build, install the existing release binary as-is
#   --src PATH   install this existing binary instead of building
#   --replace    also remove a shadowing vmcrate found earlier on PATH
#   --uninstall  remove the installed binary from DEST_DIR
#   -h, --help   this help
#
# The build always runs before installing — a reinstall is guaranteed to
# pick up the new version. --no-build/--src are the explicit escape hatches.
#
# DEST_DIR defaults to /usr/local/bin (docker-style); pass any writable
# directory if sudo is not an option.

set -euo pipefail

BIN_NAME="vmcrate"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC_DEFAULT="$REPO_ROOT/target/release/$BIN_NAME"
USER_DIR="${HOME}/.local/bin"
DEFAULT_DIR="/usr/local/bin"

mode="install"; want_user=0; no_build=0; replace=0; src=""; dest=""

usage() {
  sed -n '2,19p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    --user) want_user=1 ;;
    --no-build) no_build=1 ;;
    --src)
      [ $# -ge 2 ] || { echo "--src needs a path"; exit 1; }
      src="$2"; shift ;;
    --replace) replace=1 ;;
    --uninstall) mode="uninstall" ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "unknown option: $1" >&2; usage; exit 1 ;;
    *)
      if [ -n "$dest" ]; then echo "DEST_DIR given twice: $dest and $1" >&2; exit 1; fi
      dest="$1" ;;
  esac
  shift
done

if [ "$want_user" = 1 ] && [ -z "$dest" ]; then dest="$USER_DIR"; fi
[ -n "$dest" ] || dest="$DEFAULT_DIR"

echo "==> destination: $dest"

if [ "$mode" = uninstall ]; then
  target="$dest/$BIN_NAME"
  if [ -f "$target" ]; then
    rm -f "$target"
    echo "==> removed $target"
  else
    echo "==> nothing to remove at $target"
  fi
  echo "    (if it is still on PATH from another directory, remove that copy too)"
  exit 0
fi

# resolve the binary to install
if [ -n "$src" ]; then
  [ -x "$src" ] || { echo "not executable: $src" >&2; exit 1; }
else
  if [ "$no_build" = 1 ]; then
    [ -x "$SRC_DEFAULT" ] || { echo "no binary at $SRC_DEFAULT — drop --no-build to build" >&2; exit 1; }
    echo "==> --no-build: installing the existing binary as-is"
  else
    # a reinstall must pick up the new version: always rebuild
    echo "==> building (cargo build --release)"
    (cd "$REPO_ROOT" && cargo build --release --locked)
    [ -x "$SRC_DEFAULT" ] || { echo "build did not produce $SRC_DEFAULT" >&2; exit 1; }
  fi
  src="$SRC_DEFAULT"
fi

echo "==> source: $src ($("$src" --version))"
head="$(git -C "$REPO_ROOT" rev-parse --short HEAD 2>/dev/null || echo '?')"
echo "==> built from commit: $head"

# the destination must be writable BEFORE we touch anything
mkdir -p "$dest" 2>/dev/null || true
if [ ! -w "$dest" ]; then
  echo "✗ $dest is not writable — run with sudo:" >&2
  echo "    sudo scripts/install.sh $dest" >&2
  exit 1
fi

# atomic-ish replace: same-directory temp copy, then rename over the target
# (a running vmcrate keeps the old inode — replacing is always safe)
tmp="$dest/$BIN_NAME.tmp.$$"
cp "$src" "$tmp"
chmod 0755 "$tmp"
mv -f "$tmp" "$dest/$BIN_NAME"

installed="$dest/$BIN_NAME"
echo "==> installed: $installed ($("$installed" --version))"
cmp -s "$src" "$installed" && echo "==> verified: byte-identical copy"

# PATH visibility
case ":$PATH:" in
  *":$dest:"*) : ;;
  *)
    echo "⚠ $dest is not on PATH — add to your shell profile (~/.zshrc, ~/.bashrc):"
    echo "    export PATH=\"$dest:\$PATH\""
    ;;
esac

# a shadowing vmcrate earlier on PATH would hide the fresh one
resolved="$(command -v "$BIN_NAME" 2>/dev/null || true)"
if [ -n "$resolved" ] && [ "$resolved" != "$installed" ]; then
  echo "⚠ 'vmcrate' resolves to $resolved — it shadows the fresh one"
  if [ "$replace" = 1 ]; then
    case "$resolved" in
      "$HOME/.cargo/bin/"*)
        cargo uninstall "$BIN_NAME" >/dev/null 2>&1 \
          && echo "==> removed via cargo uninstall" \
          || { rm -f "$resolved"; echo "==> removed $resolved"; } ;;
      *)
        rm -f "$resolved"
        echo "==> removed $resolved" ;;
    esac
  else
    echo "   PATH order decides which one runs; to drop the old copy:"
    case "$resolved" in
      "$HOME/.cargo/bin/"*) echo "    cargo uninstall $BIN_NAME" ;;
      *) echo "    rm -f $resolved" ;;
    esac
    echo "   ...or re-run with --replace"
  fi
fi

echo "==> done: vmcrate is callable from anywhere ($installed)"
