#!/usr/bin/env python3
"""Bounded Tart Guest Agent command, argv, environment, and stdio checks."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import pathlib
import select
import subprocess
import sys
import time


SENTINEL = "vmcrate-poc-only-synthetic-sentinel-20261211"


def host_env() -> dict[str, str]:
    return {
        "PATH": "/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        "HOME": str(pathlib.Path.home()),
        "VMCRATE_POC_HOST_SECRET": SENTINEL,
    }


def run_capture(vm: str, command: list[str], *, input_bytes: bytes | None = None, timeout: int = 30) -> subprocess.CompletedProcess:
    argv = ["tart", "exec"]
    if input_bytes is not None:
        argv.append("-i")
    argv.extend([vm, *command])
    return subprocess.run(
        argv,
        input=input_bytes,
        capture_output=True,
        timeout=timeout,
        env=host_env(),
        check=False,
    )


def require_success(result: subprocess.CompletedProcess, label: str) -> None:
    if result.returncode != 0:
        raise RuntimeError(f"{label} failed with exit {result.returncode}; full private logs retained")


def interactive_stream(vm: str) -> dict:
    guest_code = (
        "import sys,json,hashlib\n"
        "for line in sys.stdin.buffer:\n"
        " d=json.loads(line)\n"
        " b=d['payload'].encode()\n"
        " print(json.dumps({'id':d['id'],'len':len(b),'sha256':hashlib.sha256(b).hexdigest()}),flush=True)\n"
    )
    argv = ["tart", "exec", "-i", vm, "/usr/bin/python3", "-u", "-c", guest_code]
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        close_fds=True,
        env=host_env(),
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    expected = []
    raw_buffer = bytearray()
    responses = []
    try:
        for request_id, payload in [(1, "alpha"), (2, "binary-safe-λ")]:
            encoded = payload.encode()
            request = json.dumps({"id": request_id, "payload": payload}, ensure_ascii=False).encode() + b"\n"
            proc.stdin.write(request)
            proc.stdin.flush()
            expected.append({"id": request_id, "len": len(encoded), "sha256": hashlib.sha256(encoded).hexdigest()})
            deadline = time.monotonic() + 30
            while b"\n" not in raw_buffer:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("timed out waiting for Tart exec bidirectional stream response")
                ready, _, _ = select.select([proc.stdout], [], [], remaining)
                if not ready:
                    continue
                chunk = os.read(proc.stdout.fileno(), 65536)
                if not chunk:
                    raise EOFError("Tart exec stdout closed before the guest response")
                raw_buffer.extend(chunk)
            line, _, remainder = raw_buffer.partition(b"\n")
            raw_buffer = bytearray(remainder)
            responses.append(json.loads(line))
        proc.stdin.close()
        returncode = proc.wait(timeout=30)
        stderr = proc.stderr.read()
        if returncode != 0:
            raise RuntimeError("interactive Tart exec process failed; full private logs retained")
        return {"expected": expected, "responses": responses, "exit_code": returncode, "stderr_bytes": len(stderr)}
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--vm", required=True)
    parser.add_argument("--output", required=True, type=pathlib.Path)
    args = parser.parse_args()
    os.umask(0o077)
    results: dict = {"vm": args.vm, "started_utc": dt.datetime.now(dt.timezone.utc).isoformat()}

    argv_values = ["two words", "semi;colon", "quote'and\"double", "$HOME", "λ"]
    argv_code = "import json,sys; print(json.dumps(sys.argv[1:],ensure_ascii=False))"
    argv_result = run_capture(args.vm, ["/usr/bin/python3", "-c", argv_code, *argv_values])
    require_success(argv_result, "literal argv roundtrip")
    actual_argv = json.loads(argv_result.stdout)
    results["literal_argv"] = {"expected": argv_values, "actual": actual_argv, "passed": actual_argv == argv_values}

    sentinel_code = (
        "import os; v=os.environ.get('VMCRATE_POC_HOST_SECRET'); "
        f"print('absent' if v is None else ('exact_synthetic_sentinel' if v == {SENTINEL!r} else 'other_value_present'))"
    )
    sentinel_result = run_capture(args.vm, ["/usr/bin/python3", "-c", sentinel_code])
    require_success(sentinel_result, "host environment sentinel probe")
    sentinel_state = sentinel_result.stdout.decode().strip()
    results["host_environment_sentinel"] = {
        "host_tart_process_received_only_named_synthetic_secret": True,
        "guest_result": sentinel_state,
        "passed": sentinel_state == "absent",
        "host_secret_value_logged": False,
    }

    payload = bytes((i * 31 + 7) % 256 for i in range(1024 * 1024))
    expected_hash = hashlib.sha256(payload).hexdigest()
    input_code = "import sys,hashlib,json; b=sys.stdin.buffer.read(); print(json.dumps({'len':len(b),'sha256':hashlib.sha256(b).hexdigest()}))"
    input_result = run_capture(args.vm, ["/usr/bin/python3", "-c", input_code], input_bytes=payload, timeout=60)
    require_success(input_result, "binary stdin roundtrip")
    input_report = json.loads(input_result.stdout)
    results["binary_stdin"] = {"bytes": len(payload), "expected_sha256": expected_hash, "guest_report": input_report, "passed": input_report == {"len": len(payload), "sha256": expected_hash}}

    output_code = (
        "import sys; sys.stdout.buffer.write(bytes((i*31+7)%256 for i in range(1024*1024)))"
    )
    output_result = run_capture(args.vm, ["/usr/bin/python3", "-c", output_code], timeout=60)
    require_success(output_result, "binary stdout roundtrip")
    output_hash = hashlib.sha256(output_result.stdout).hexdigest()
    results["binary_stdout"] = {"bytes": len(output_result.stdout), "expected_sha256": expected_hash, "actual_sha256": output_hash, "passed": len(output_result.stdout) == len(payload) and output_hash == expected_hash}

    results["bidirectional_persistent_stdio"] = interactive_stream(args.vm)
    results["finished_utc"] = dt.datetime.now(dt.timezone.utc).isoformat()
    results["all_passed"] = all(
        results[k]["passed"]
        for k in ("literal_argv", "host_environment_sentinel", "binary_stdin", "binary_stdout")
    ) and results["bidirectional_persistent_stdio"]["responses"] == results["bidirectional_persistent_stdio"]["expected"]
    args.output.write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n")
    os.chmod(args.output, 0o600)
    print(json.dumps({"all_passed": results["all_passed"], "literal_argv": results["literal_argv"]["passed"], "host_env_sentinel": results["host_environment_sentinel"]["guest_result"], "binary_stdin": results["binary_stdin"]["passed"], "binary_stdout": results["binary_stdout"]["passed"], "interactive_responses": len(results["bidirectional_persistent_stdio"]["responses"])}))
    return 0 if results["all_passed"] else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"egress-poc Tart exec check failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1)
