#!/usr/bin/env bash
set -euo pipefail

readonly PROFILE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
readonly CODEX_VERSION="0.175.0"
readonly CODEX_SHA256="6eae104bf6fe9db0ab2549bd24153433e3cd85072a8f9a608de4071d49992c98"
readonly OPENCODE_VERSION="2.5.1"
readonly OPENCODE_SHA256="6afc1b953127381518082622e338aec53d4f11f4840d99c3123e3b8845f23372"

fail() { printf 'agent profile: %s\n' "$*" >&2; exit 1; }
with_docker=0
while (($#)); do
  case "$1" in
    --with-docker) with_docker=1 ;;
    --agent) shift; [[ $# -gt 0 && ( "$1" == codex || "$1" == opencode ) ]] || fail '--agent requires codex or opencode' ;;
    *) fail 'usage: bootstrap.sh [--agent codex|opencode] [--with-docker]' ;;
  esac
  shift
done

[[ "$(id -u)" -eq 0 ]] || fail 'run as root through tart exec after profile files are staged'
[[ -r /etc/os-release ]] || fail 'cannot identify guest OS'
# shellcheck disable=SC1091
source /etc/os-release
[[ "${ID:-}" == ubuntu && "${VERSION_ID:-}" == 24.04 ]] || fail 'requires Ubuntu 24.04'
[[ "$(uname -m)" == aarch64 ]] || fail 'requires Linux aarch64 guest'
[[ "$(nproc)" -ge 2 ]] || fail 'requires at least 2 vCPUs'
mem_mib=$(awk '/^MemTotal:/ { print int($2 / 1024) }' /proc/meminfo)
[[ "$mem_mib" -ge 4096 ]] || fail 'requires at least 4096 MiB RAM'
minimum_free_gib=8
if (( with_docker )); then minimum_free_gib=24; fi
free_kib=$(df -Pk / | awk 'NR == 2 { print $4 }')
[[ "$free_kib" -ge $((minimum_free_gib * 1024 * 1024)) ]] \
  || fail "requires at least ${minimum_free_gib} GiB free on guest root filesystem"

agent_version=$(dpkg-query -W -f='${Version}' tart-guest-agent 2>/dev/null) \
  || fail 'Tart Guest Agent is not installed in the base image; cannot bootstrap via tart exec'
[[ "$agent_version" == 0.15.0 ]] \
  || fail "requires Tart Guest Agent 0.15.0 in the base image; found $agent_version"
for tool in git python3 tmux; do
  command -v "$tool" >/dev/null || fail "required guest package is missing: $tool (prepare a trusted profile image first)"
done

workdir=$(mktemp -d)
trap 'rm -rf -- "$workdir"' EXIT
for spec in "codex codex-package-aarch64-unknown-linux-musl.tar.gz bin/codex $CODEX_SHA256 /usr/local/bin/codex" \
            "opencode opencode-linux-arm64.tar.gz opencode $OPENCODE_SHA256 /usr/local/bin/opencode"; do
  read -r name archive_name member digest destination <<<"$spec"
  archive="$PROFILE_DIR/$archive_name"
  [[ -r "$archive" ]] || fail "$name archive missing from host-staged profile bundle"
  printf '%s  %s\n' "$digest" "$archive" | sha256sum --check --status || fail "$name archive checksum mismatch"
  tar -tzf "$archive" >/dev/null || fail "$name archive is not a valid gzip tar archive"
  tar -tzf "$archive" | grep -Fxq "$member" || fail "$name archive lacks expected member $member"
  agent_dir="$workdir/$name"
  mkdir -p "$agent_dir"
  tar -xzf "$archive" -C "$agent_dir" "$member"
  install -o root -g root -m 0755 "$agent_dir/$member" "$destination"
done
install -d -o root -g root -m 0755 /var/lib/vmcrate/workspaces

if (( with_docker )); then
  "$PROFILE_DIR/install-private-docker.sh" --verify-installed
fi

printf 'profile bootstrap complete: Ubuntu 24.04/aarch64, Codex %s and OpenCode %s\n' "$CODEX_VERSION" "$OPENCODE_VERSION"
