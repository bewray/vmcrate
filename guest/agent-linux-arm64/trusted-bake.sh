#!/usr/bin/env bash
set -euo pipefail

readonly PROFILE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
fail() { printf 'trusted profile bake: %s\n' "$*" >&2; exit 1; }
with_docker=0
if [[ "${1:-}" == "--with-docker" && $# == 1 ]]; then
  with_docker=1
elif [[ $# -ne 0 ]]; then
  fail 'usage: trusted-bake.sh [--with-docker]'
fi
[[ "$(id -u)" -eq 0 ]] || fail 'run as root in a disposable trusted profile builder'
[[ -r /etc/os-release ]] || fail 'cannot identify guest OS'
# shellcheck disable=SC1091
source /etc/os-release
[[ "${ID:-}" == ubuntu && "${VERSION_ID:-}" == 24.04 && "$(uname -m)" == aarch64 ]] \
  || fail 'requires Ubuntu 24.04/aarch64 guest'
agent_version=$(dpkg-query -W -f='${Version}' tart-guest-agent 2>/dev/null) \
  || fail 'Tart Guest Agent is absent; tart exec bootstrap cannot proceed'
[[ "$agent_version" == 0.15.0 ]] || fail "requires Tart Guest Agent 0.15.0; found $agent_version"

# Run only in a disposable builder with no project checkout or user credentials.
# This step needs the builder's separately approved host network path for APT.
readonly UBUNTU_SNAPSHOT="20261211T000000Z"
apt-get -S "$UBUNTU_SNAPSHOT" update
DEBIAN_FRONTEND=noninteractive apt-get -y -S "$UBUNTU_SNAPSHOT" install \
  ca-certificates curl git gnupg python3 tmux

if (( with_docker )); then
  "$PROFILE_DIR/install-private-docker.sh" --install-trusted-bake
fi
printf 'trusted package bake complete; do not use this VM as the safe run guest until isolated and promoted\n'
