#!/bin/zsh
set -euo pipefail

REPO="$(cd "$(dirname "$0")" && pwd)/.."
BIN="$REPO/target/release/vmcrate"
DEMO_ROOT="$(mktemp -d "${TMPDIR:-/private/tmp}/vmcrate-terminal-demo.XXXXXX")"
NAME="demo-$RANDOM"
FULL_NAME="sandbox-$NAME"
CREATED=0
RUNNING=0

pause() {
  sleep 3
}

wait_for_ssh_port() {
  local ip
  ip="$("$BIN" ip "$NAME")"
  printf '[demo] waiting for the SSH port...'
  for _ in {1..90}; do
    if nc -z -w 2 "$ip" 22 >/dev/null 2>&1; then
      printf ' ready\n'
      return 0
    fi
    sleep 2
  done
  printf ' timed out\n' >&2
  return 1
}

cleanup() {
  if [[ "$CREATED" == 1 ]]; then
    if [[ "$RUNNING" == 1 ]]; then
      "$BIN" stop "$NAME" >/dev/null 2>&1 || true
    fi
    "$BIN" rm "$NAME" -f >/dev/null 2>&1 || true
    # Be defensive if vmcrate cannot reconcile state after an interrupted CLI
    # command: never leave a demo clone running in Tart.
    if tart list --quiet | grep -Fx "$FULL_NAME" >/dev/null; then
      tart stop "$FULL_NAME" >/dev/null 2>&1 || true
      tart delete "$FULL_NAME" >/dev/null 2>&1 || true
    fi
  fi
  rm -rf "$DEMO_ROOT"
}
trap cleanup EXIT INT TERM

mkdir -p "$DEMO_ROOT/home"
export HOME="$DEMO_ROOT/home"
export VMCRATE_STATE_DIR="$DEMO_ROOT/state"
export VMCRATE_ALLOWED_MOUNT_ROOTS="$DEMO_ROOT"
export VMCRATE_LOCALE=en

run() {
  local shown="$1"
  local rc=0
  shift
  printf '\n\033[1;36m$ %s\033[0m\n' "$shown"
  # Keep the demo useful while removing host-specific network details.
  "$@" 2>&1 | sed -E 's/[0-9]{1,3}(\.[0-9]{1,3}){3}/<ip hidden>/g' || rc=$?
  printf '\033]0;vmcrate · Tart demo\007'
  pause
  if (( rc != 0 )); then
    printf '\033[1;31mDemo command failed (%s); cleaning up.\033[0m\n' "$rc" >&2
    cleanup
    trap - EXIT INT TERM
    exit "$rc"
  fi
  return "$rc"
}

clear
printf '\033]0;vmcrate · Tart demo\007'
printf '\033[1;36mvmcrate — real Tart terminal demo\033[0m\n'
pause
run "vmcrate init" "$BIN" init
run "vmcrate create $NAME --os macos" "$BIN" create "$NAME" --os macos
CREATED=1
run "vmcrate start $NAME" "$BIN" start "$NAME"
RUNNING=1
wait_for_ssh_port
run "vmcrate keyinstall $NAME" env VMCRATE_SSH_READY_TIMEOUT_SECONDS=0 "$BIN" keyinstall "$NAME"
printf 'vmcrate SSH copy check\n' > "$DEMO_ROOT/hello.txt"
cd "$DEMO_ROOT"
run "vmcrate cp ./hello.txt $NAME:/tmp/vmcrate-demo.txt" "$BIN" cp "$DEMO_ROOT/hello.txt" "$NAME:/tmp/vmcrate-demo.txt"
run "vmcrate exec $NAME cat /tmp/vmcrate-demo.txt" "$BIN" exec "$NAME" cat /tmp/vmcrate-demo.txt
run "vmcrate stop $NAME" "$BIN" stop "$NAME"
RUNNING=0
run "vmcrate rm $NAME -f" "$BIN" rm "$NAME" -f
CREATED=0

if tart list | grep -F "$NAME" >/dev/null; then
  print -u2 "Demo VM remains in Tart: $NAME"
  exit 1
fi
printf '\n\033[1;32mDemo VM removed; temporary state will be cleaned on exit.\033[0m\n'
pause
printf 'Press any key to close this demo window...'
read -k 1 -s REPLY
