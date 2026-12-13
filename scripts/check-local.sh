#!/usr/bin/env bash
set -u

run_step() {
    label=$1
    shift
    printf '==> %s\n' "$label"
    if "$@"; then
        printf 'PASS: %s\n' "$label"
    else
        status=$?
        printf 'FAIL: %s (exit %s)\n' "$label" "$status" >&2
        exit "$status"
    fi
}

run_shell_step() {
    label=$1
    command=$2
    printf '==> %s\n' "$label"
    if bash -c "$command"; then
        printf 'PASS: %s\n' "$label"
    else
        status=$?
        printf 'FAIL: %s (exit %s)\n' "$label" "$status" >&2
        exit "$status"
    fi
}

run_step 'cargo fmt --all -- --check' cargo fmt --all -- --check
run_step 'cargo clippy --all-targets --locked -- -D warnings' cargo clippy --all-targets --locked -- -D warnings
run_step 'cargo check --locked --target x86_64-pc-windows-msvc --all-targets' cargo check --locked --target x86_64-pc-windows-msvc --all-targets
run_step 'cargo test --locked' cargo test --locked
run_shell_step 'RUSTDOCFLAGS=-D warnings cargo doc --no-deps' 'RUSTDOCFLAGS="-D warnings" cargo doc --no-deps'
run_step 'cargo deny check' cargo deny check
run_step 'cargo audit' cargo audit
run_step 'typos' typos
run_step 'vale English Markdown docs' vale docs/*.md README.md

if command -v harper >/dev/null 2>&1 || [ -x "$HOME/.local/bin/harper" ]; then
    harper_bin=$(command -v harper || printf '%s' "$HOME/.local/bin/harper")
    # Harper has no ignore-file support and flags project terms, code
    # identifiers and Russian text; its output is review-only, never a gate.
    printf 'INFO: harper findings (review-only, not a gate):\n'
    for file in docs/*.md README.md; do
        "$harper_bin" lint "$file" || true
    done
else
    printf 'SKIP: harper (not installed)\n'
fi

run_shell_step 'compile guest bridge.py' 'PYTHONDONTWRITEBYTECODE=1 python3 -c '\''from pathlib import Path; compile(Path("guest/agent-linux-arm64/bridge.py").read_text(), "guest/agent-linux-arm64/bridge.py", "exec")'\'''
