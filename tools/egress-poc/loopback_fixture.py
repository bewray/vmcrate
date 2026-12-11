#!/usr/bin/env python3
"""Private loopback-only TCP/UDP fixture. It never binds a host NIC."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import signal
import socket
import socketserver
import threading
import time
from pathlib import Path


counts = {"tcp_hits": 0, "udp_hits": 0, "tcp_bytes": 0, "udp_bytes": 0}
counts_lock = threading.Lock()
stop_event = threading.Event()


class TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data = self.request.recv(4096)
        with counts_lock:
            counts["tcp_hits"] += 1
            counts["tcp_bytes"] += len(data)
        self.request.sendall(b"fixture-ok\n")


class UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        with counts_lock:
            counts["udp_hits"] += 1
            counts["udp_bytes"] += len(data)
        sock.sendto(b"fixture-ok\n", self.client_address)


class TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = False
    daemon_threads = True


class UDPServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = False
    daemon_threads = True


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ready", required=True, type=Path)
    parser.add_argument("--stats", required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    args.ready.parent.mkdir(parents=True, exist_ok=True)
    tcp = TCPServer(("127.0.0.1", 0), TCPHandler)
    udp = UDPServer(("127.0.0.1", 0), UDPHandler)
    tcp_thread = threading.Thread(target=tcp.serve_forever, daemon=True)
    udp_thread = threading.Thread(target=udp.serve_forever, daemon=True)
    tcp_thread.start()
    udp_thread.start()

    def stop(_sig, _frame):
        stop_event.set()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    args.ready.write_text(
        json.dumps(
            {
                "bind": "127.0.0.1",
                "tcp_port": tcp.server_address[1],
                "udp_port": udp.server_address[1],
                "ready_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
            },
            sort_keys=True,
        )
        + "\n"
    )
    os.chmod(args.ready, 0o600)
    while not stop_event.wait(0.25):
        with counts_lock:
            snapshot = dict(counts)
        snapshot["updated_utc"] = dt.datetime.now(dt.timezone.utc).isoformat()
        tmp = args.stats.with_name(args.stats.name + ".tmp")
        tmp.write_text(json.dumps(snapshot, sort_keys=True) + "\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, args.stats)
    tcp.shutdown()
    udp.shutdown()
    tcp.server_close()
    udp.server_close()
    with counts_lock:
        final = dict(counts)
    final["stopped_utc"] = dt.datetime.now(dt.timezone.utc).isoformat()
    args.stats.write_text(json.dumps(final, sort_keys=True) + "\n")
    os.chmod(args.stats, 0o600)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
