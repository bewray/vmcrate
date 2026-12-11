#!/usr/bin/env bash
set -euo pipefail

fail() { printf 'agent readiness: %s\n' "$*" >&2; exit 1; }
with_docker=0
selected=codex
while (($#)); do
  case "$1" in
    --with-docker) with_docker=1 ;;
    --agent) shift; [[ $# -gt 0 && ( "$1" == codex || "$1" == opencode ) ]] || fail '--agent requires codex or opencode'; selected="$1" ;;
    *) fail 'usage: ready-probe.sh [--agent codex|opencode] [--with-docker]' ;;
  esac
  shift
done
[[ -r /etc/os-release ]] || fail 'cannot identify guest OS'
# shellcheck disable=SC1091
source /etc/os-release
[[ "${ID:-}" == ubuntu && "${VERSION_ID:-}" == 24.04 ]] || fail 'requires Ubuntu 24.04'
[[ "$(uname -m)" == aarch64 ]] || fail 'requires aarch64 guest'
agent_version=$(dpkg-query -W -f='${Version}' tart-guest-agent 2>/dev/null) \
  || fail 'Tart Guest Agent package is missing'
[[ "$agent_version" == 0.15.0 ]] || fail "unexpected Tart Guest Agent version: $agent_version"
for tool in git python3 tmux; do
  command -v "$tool" >/dev/null || fail "required guest package is missing: $tool"
done
[[ -x /usr/local/bin/codex ]] || fail 'Codex executable is missing'
codex_version=$(/usr/local/bin/codex --version 2>/dev/null) || fail 'Codex version probe failed'
[[ "$codex_version" == *0.175.0* ]] || fail "unexpected Codex version: $codex_version"
[[ -x /usr/local/bin/opencode ]] || fail 'OpenCode executable is missing'
opencode_version=$(/usr/local/bin/opencode --version 2>/dev/null) || fail 'OpenCode version probe failed'
[[ "$opencode_version" == *2.5.1* ]] || fail "unexpected OpenCode version: $opencode_version"
if (( with_docker )); then
  command -v docker >/dev/null || fail 'private Docker CLI is missing'
  docker info >/dev/null 2>&1 || fail 'private Docker daemon is not ready'
fi
if [[ "$selected" == codex ]]; then selected_version="$codex_version"; else selected_version="$opencode_version"; fi
printf 'ready: guest=ubuntu-24.04/aarch64 tart-agent=%s agent=%s:%s tmux=%s python=%s\n' \
  "$agent_version" "$selected" "$selected_version" "$(tmux -V)" "$(python3 --version)"
