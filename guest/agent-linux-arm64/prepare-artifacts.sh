#!/usr/bin/env bash
set -euo pipefail

readonly PROFILE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
readonly CODEX_URL="https://github.com/openai/codex/releases/download/rust-v0.175.0/codex-package-aarch64-unknown-linux-musl.tar.gz"
readonly CODEX_SHA256="6eae104bf6fe9db0ab2549bd24153433e3cd85072a8f9a608de4071d49992c98"
readonly OPENCODE_URL="https://github.com/anomalyco/opencode/releases/download/v2.5.1/opencode-linux-arm64.tar.gz"
readonly OPENCODE_SHA256="6afc1b953127381518082622e338aec53d4f11f4840d99c3123e3b8845f23372"
readonly TART_AGENT_URL="https://github.com/openai/tart-guest-agent/releases/download/v0.15.0/tart-guest-agent_0.15.0_linux_arm64.deb"
readonly TART_AGENT_SHA256="13e7f91eb327f7e8db126826dafa89269da808f3b5199390980742e2cbff1163"

fail() { printf 'profile artifacts: %s\n' "$*" >&2; exit 1; }
[[ "$(uname -s)" == Darwin && "$(uname -m)" == arm64 ]] \
  || fail 'profile artifacts are admitted only on macOS arm64'
[[ $# -eq 0 || ( $# -eq 1 && "$1" == --bundle ) ]] \
  || fail 'usage: prepare-artifacts.sh [--bundle]'

cache_root=${XDG_CACHE_HOME:-"${HOME}/.cache"}
cache_dir=${VMCRATE_AGENT_CACHE_DIR:-"$cache_root/vmcrate/agent-linux-arm64"}
mkdir -p "$cache_dir"
chmod 700 "$cache_dir"

cache_asset() {
  local url="$1" digest="$2" filename="$3" destination temp
  destination="$cache_dir/$filename"
  if [[ -f "$destination" ]]; then
    printf '%s  %s\n' "$digest" "$destination" | shasum -a 256 --check --status \
      && return 0
  fi
  temp=$(mktemp "$cache_dir/.download.XXXXXXXX")
  if ! curl --fail --location --silent --show-error --proto '=https' "$url" -o "$temp"; then
    rm -f -- "$temp"
    fail "download failed: $filename"
  fi
  if ! printf '%s  %s\n' "$digest" "$temp" | shasum -a 256 --check --status; then
    rm -f -- "$temp"
    fail "checksum mismatch: $filename"
  fi
  mv -f -- "$temp" "$destination"
  chmod 600 "$destination"
}

cache_asset "$CODEX_URL" "$CODEX_SHA256" codex-package-aarch64-unknown-linux-musl.tar.gz
cache_asset "$OPENCODE_URL" "$OPENCODE_SHA256" opencode-linux-arm64.tar.gz
cache_asset "$TART_AGENT_URL" "$TART_AGENT_SHA256" tart-guest-agent_0.15.0_linux_arm64.deb
cat >"$cache_dir/verified-artifacts.txt" <<EOF_MANIFEST
# Downloaded by profile prepare-artifacts.sh; kept in the invoking user's cache.
# The Tart Guest Agent FSL-1.1-Apache-2.0 artifact is not vendored or redistributed.
codex-package-aarch64-unknown-linux-musl.tar.gz sha256:$CODEX_SHA256 source:$CODEX_URL
opencode-linux-arm64.tar.gz sha256:$OPENCODE_SHA256 source:$OPENCODE_URL
tart-guest-agent_0.15.0_linux_arm64.deb sha256:$TART_AGENT_SHA256 source:$TART_AGENT_URL
EOF_MANIFEST
chmod 600 "$cache_dir/verified-artifacts.txt"

if [[ "${1:-}" == --bundle ]]; then
  stage=$(mktemp -d)
  trap 'rm -rf -- "$stage"' EXIT
  cp "$PROFILE_DIR/profile.toml" "$PROFILE_DIR/bootstrap.sh" "$PROFILE_DIR/bridge.py" "$PROFILE_DIR/ready-probe.sh" \
    "$PROFILE_DIR/install-private-docker.sh" "$PROFILE_DIR/trusted-bake.sh" "$stage/"
  cp "$cache_dir/codex-package-aarch64-unknown-linux-musl.tar.gz" "$stage/"
  cp "$cache_dir/opencode-linux-arm64.tar.gz" "$stage/"
  tar -czf - -C "$stage" .
else
  printf 'verified profile assets cached at %s\n' "$cache_dir" >&2
fi
