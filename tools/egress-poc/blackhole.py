#!/usr/bin/env python3
"""Tart --net-fd blackhole: count and discard frames, never forward them."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import selectors
import shutil
import signal
import socket
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def write_json(path: Path, value: dict) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(value, sort_keys=True) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def frame_kind(frame: bytes) -> str:
    if len(frame) < 14:
        return "short"
    ether_type = int.from_bytes(frame[12:14], "big")
    if ether_type == 0x0800:
        if len(frame) < 34:
            return "ipv4_short"
        return {1: "ipv4_icmp", 6: "ipv4_tcp", 17: "ipv4_udp"}.get(
            frame[23], "ipv4_other"
        )
    if ether_type == 0x86DD:
        if len(frame) < 54:
            return "ipv6_short"
        return {6: "ipv6_tcp", 17: "ipv6_udp", 58: "ipv6_icmp"}.get(
            frame[20], "ipv6_other"
        )
    if ether_type == 0x0806:
        return "arp"
    return "other_ethertype"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--vm", required=True)
    parser.add_argument("--status", required=True, type=Path)
    parser.add_argument("--log", required=True, type=Path)
    parser.add_argument("--interval", type=float, default=2.0)
    args = parser.parse_args()

    os.umask(0o077)
    status_path = args.status.resolve()
    log_path = args.log.resolve()
    status_path.parent.mkdir(parents=True, exist_ok=True)
    log_fd = os.open(log_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    log = os.fdopen(log_fd, "w", buffering=1)

    host_socket, tart_socket = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    child_fd = tart_socket.fileno()
    peer_address = tart_socket.getpeername()
    socket_type = tart_socket.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE)
    if socket_type != socket.SOCK_DGRAM:
        raise RuntimeError("socketpair peer is not SOCK_DGRAM")

    tart_bin = shutil.which("tart")
    if not tart_bin:
        raise RuntimeError("tart not found; refusing to start without the FD path")

    argv = [
        tart_bin,
        "run",
        "--no-graphics",
        "--no-audio",
        "--no-clipboard",
        f"--net-fd={child_fd}",
        args.vm,
    ]
    spawn_env = {
        "PATH": os.environ.get("PATH", "/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"),
        "HOME": str(Path.home()),
    }
    tart_run_log_path = log_path.with_name(f"{log_path.stem}-tart-run.log")
    tart_run_log_fd = os.open(tart_run_log_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    tart_run_log = os.fdopen(tart_run_log_fd, "w", buffering=1)
    tart_process = subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=tart_run_log,
        stderr=subprocess.STDOUT,
        close_fds=True,
        pass_fds=(child_fd,),
        start_new_session=True,
        env=spawn_env,
    )
    tart_pid = tart_process.pid
    tart_socket.close()  # The peer FD exists only in Tart after spawn.
    tart_run_log.close()
    host_socket.setblocking(False)
    selector = selectors.DefaultSelector()
    selector.register(host_socket, selectors.EVENT_READ)

    totals: Counter[str] = Counter()
    stop_requested = False
    last_status = 0.0

    def request_stop(_signum, _frame) -> None:
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)

    write_json(
        status_path,
        {
            "started_utc": utc_now(),
            "vm": args.vm,
            "helper_pid": os.getpid(),
            "tart_pid": tart_pid,
            "fd": child_fd,
            "fd_peer_address": peer_address,
            "fd_socket_type": socket_type,
            "socket_type": "AF_UNIX/SOCK_DGRAM",
            "forwarding": False,
            "nat_fallback": False,
            "tart_argv": ["tart", "run", "--no-graphics", "--no-audio", "--no-clipboard", f"--net-fd={child_fd}", args.vm],
        },
    )
    log.write(json.dumps({"event": "started", "utc": utc_now(), "tart_pid": tart_pid, "fd": child_fd, "tart_run_log": str(tart_run_log_path)}) + "\n")

    exit_status: int | None = None
    stop_requested_at: float | None = None
    try:
        while True:
            if stop_requested:
                if stop_requested_at is None:
                    stop_requested_at = time.monotonic()
                    try:
                        tart_process.terminate()
                    except ProcessLookupError:
                        pass

            for key, _mask in selector.select(timeout=0.25):
                while True:
                    try:
                        frame = key.fileobj.recv(65535)
                    except BlockingIOError:
                        break
                    except OSError as exc:
                        totals["socket_error"] += 1
                        log.write(json.dumps({"event": "socket_error", "error": str(exc), "utc": utc_now()}) + "\n")
                        stop_requested = True
                        break
                    totals[frame_kind(frame)] += 1
                    totals["frames_dropped"] += 1
                    totals["bytes_dropped"] += len(frame)
                    # Deliberately discard every datagram. No host IP sockets,
                    # forwarding, ARP replies, DHCP replies, or DNS answers.

            now = time.monotonic()
            if now - last_status >= args.interval:
                state = {
                    "updated_utc": utc_now(),
                    "vm": args.vm,
                    "helper_pid": os.getpid(),
                    "tart_pid": tart_pid,
                    "fd": child_fd,
                    "fd_socket_type": socket_type,
                    "fd_peer_address": peer_address,
                    "forwarding": False,
                    "nat_fallback": False,
                    "frames": dict(totals),
                }
                write_json(status_path, state)
                log.write(json.dumps({"event": "frame_totals", "utc": state["updated_utc"], "frames": state["frames"]}) + "\n")
                last_status = now

            exit_status = tart_process.poll()
            if exit_status is not None:
                break

            if stop_requested_at is not None:
                if time.monotonic() - stop_requested_at > 10:
                    try:
                        tart_process.kill()
                    except ProcessLookupError:
                        pass

        log.write(json.dumps({"event": "tart_exit", "utc": utc_now(), "exit_status": exit_status, "frames": dict(totals)}) + "\n")
        write_json(
            status_path,
            {
                "stopped_utc": utc_now(),
                "vm": args.vm,
                "helper_pid": os.getpid(),
                "tart_pid": tart_pid,
                "fd": child_fd,
                "fd_socket_type": socket_type,
                "fd_peer_address": peer_address,
                "tart_exit_status": exit_status,
                "forwarding": False,
                "nat_fallback": False,
                "frames": dict(totals),
            },
        )
    finally:
        selector.close()
        host_socket.close()
        log.close()

    return 0 if exit_status in (0, None) else exit_status


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"egress-poc blackhole helper failed closed: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1)
