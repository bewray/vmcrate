#!/usr/bin/env python3
"""Loopback-only HTTP/SSE bridge over Tart Guest Agent stdio.

The bridge forwards opaque Responses request bytes to the host broker. It does
not receive provider credentials or a direct network route. Generic CONNECT is
host-authorized per exact destination; the guest never supplies policy grants.
"""
import argparse
import base64
import errno
import json
import os
import queue
import re
import socket
import socketserver
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = 1
MAX_FRAME = 1024 * 1024
MAX_CHUNK = 48 * 1024
MAX_BODY = 4 * 1024 * 1024
ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
MODEL_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
write_lock = threading.Lock()
pending = {}
pending_lock = threading.Lock()
port_slots = threading.BoundedSemaphore(8)
counter = 0
model_id = ""


def trace(msg):
    sys.stderr.write(f"bridge: {time.monotonic():.3f} {msg}\n")
    sys.stderr.flush()


def send_frame(frame):
    payload = json.dumps(frame, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    if not payload or len(payload) > MAX_FRAME:
        raise ValueError("frame bound")
    with write_lock:
        sys.stdout.buffer.write(struct.pack("!I", len(payload)) + payload)
        sys.stdout.buffer.flush()


def read_exact(n):
    chunks = bytearray()
    while len(chunks) < n:
        data = sys.stdin.buffer.read(n - len(chunks))
        if not data:
            raise EOFError()
        chunks.extend(data)
    return bytes(chunks)


def read_frame():
    size = struct.unpack("!I", read_exact(4))[0]
    if size < 2 or size > MAX_FRAME:
        raise ValueError("frame bound")
    frame = json.loads(read_exact(size).decode("utf-8"), object_pairs_hook=reject_duplicate_keys)
    if not isinstance(frame, dict) or frame.get("v") != VERSION or not isinstance(frame.get("type"), str):
        raise ValueError("invalid envelope")
    return frame


def reject_duplicate_keys(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate JSON key")
        out[key] = value
    return out


def dispatch_loop():
    try:
        while True:
            frame = read_frame()
            key = frame.get("request_id") or frame.get("stream_id")
            if frame["type"] == "hello":
                if frame.get("bridge_version") != VERSION:
                    raise ValueError("bridge version mismatch")
                continue
            if frame["type"] == "port_open":
                start_port_stream(frame)
                continue
            if not isinstance(key, str) or not ID_RE.fullmatch(key):
                raise ValueError("invalid response id")
            with pending_lock:
                target = pending.get(key)
            if target is None:
                raise ValueError("orphan host frame")
            target.put(frame)
            if frame["type"] in ("provider_end", "close", "port_close", "error"):
                with pending_lock:
                    pending.pop(key, None)
    except EOFError:
        pass
    except Exception:
        # Keep diagnostics free of guest request bodies and host response data.
        pass
    finally:
        with pending_lock:
            channels = list(pending.values())
        for ch in channels:
            ch.put({"type": "error", "code": "bridge_closed"})


def start_port_stream(frame):
    if set(frame) != {"v", "type", "stream_id", "guest_port"}:
        raise ValueError("invalid port-open frame")
    stream_id = frame.get("stream_id")
    port = frame.get("guest_port")
    if not isinstance(stream_id, str) or not ID_RE.fullmatch(stream_id):
        raise ValueError("invalid port stream id")
    if not isinstance(port, int) or port < 1 or port > 65535 or not port_slots.acquire(blocking=False):
        send_frame({"v": VERSION, "type": "port_ready", "stream_id": stream_id, "ok": False})
        return
    channel = queue.Queue(maxsize=8)
    with pending_lock:
        if stream_id in pending:
            port_slots.release()
            raise ValueError("duplicate port stream id")
        pending[stream_id] = channel

    def run():
        sock = None
        try:
            sock = socket.create_connection(("127.0.0.1", port), timeout=5)
            sock.settimeout(0.2)
            send_frame({"v": VERSION, "type": "port_ready", "stream_id": stream_id, "ok": True})
            guest_seq = 0
            host_seq = 0
            stopped = threading.Event()

            def from_guest():
                nonlocal guest_seq
                try:
                    while not stopped.is_set():
                        try:
                            data = sock.recv(MAX_CHUNK)
                        except socket.timeout:
                            continue
                        if not data:
                            send_frame({"v": VERSION, "type": "port_half_close", "stream_id": stream_id, "direction": "guest"})
                            return
                        send_frame({"v": VERSION, "type": "port_data", "stream_id": stream_id,
                                    "seq": guest_seq, "data_b64": base64.b64encode(data).decode("ascii")})
                        guest_seq += 1
                except Exception:
                    pass

            threading.Thread(target=from_guest, daemon=True).start()
            while True:
                try:
                    frame_in = channel.get(timeout=0.2)
                except queue.Empty:
                    continue
                kind = frame_in.get("type")
                if kind == "port_data":
                    if frame_in.get("seq") != host_seq:
                        raise ValueError("host port sequence mismatch")
                    data = base64.b64decode(frame_in.get("data_b64", ""), validate=True)
                    if not data or len(data) > MAX_CHUNK:
                        raise ValueError("host port data chunk exceeds limit")
                    sock.sendall(data)
                    host_seq += 1
                elif kind == "port_half_close" and frame_in.get("direction") == "host":
                    sock.shutdown(socket.SHUT_WR)
                elif kind in ("port_close", "error"):
                    break
        except Exception:
            try:
                send_frame({"v": VERSION, "type": "port_close", "stream_id": stream_id})
            except Exception:
                pass
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            with pending_lock:
                pending.pop(stream_id, None)
            port_slots.release()

    threading.Thread(target=run, daemon=True).start()


def next_id(prefix):
    global counter
    with pending_lock:
        counter += 1
        return "%s_%x" % (prefix, counter)


def send_chunks(frame_type, ident, data, field):
    for seq, offset in enumerate(range(0, len(data), MAX_CHUNK)):
        piece = data[offset:offset + MAX_CHUNK]
        send_frame({"v": VERSION, "type": frame_type, field: ident, "seq": seq,
                    "data_b64": base64.b64encode(piece).decode("ascii")})


class BrokerServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def server_bind(self):
        # HTTPServer.server_bind resolves socket.getfqdn(host) — a reverse
        # DNS lookup that blocks for tens of seconds on GitHub macOS runners
        # for 127.0.0.1. Bind directly and derive the server name from the
        # bound address; the bridge serves loopback clients only.
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = host
        self.server_port = port


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "vmcrate-agent-bridge"
    sys_version = ""

    def log_message(self, _fmt, *_args):
        return

    def do_GET(self):
        if self.path != "/v1/models":
            self.send_error(404)
            return
        body = json.dumps({"object": "list", "data": [{"id": model_id, "object": "model", "owned_by": "vmcrate-host"}]}, separators=(",", ":")).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_POST(self):
        if self.path != "/v1/responses":
            self.send_error(404)
            return
        try:
            size = int(self.headers.get("Content-Length", "-1"))
            if size < 0 or size > MAX_BODY:
                self.send_error(413)
                return
            body = self.rfile.read(size)
            if len(body) != size:
                self.send_error(400)
                return
            # JSON syntax is checked here; host re-parses with duplicate-key
            # rejection and reconstructs a bounded provider request.
            parsed = json.loads(body.decode("utf-8"), object_pairs_hook=reject_duplicate_keys)
            if not isinstance(parsed, dict) or not isinstance(parsed.get("model"), str):
                self.send_error(400)
                return
        except Exception:
            self.send_error(400)
            return
        request_id = next_id("r")
        channel = queue.Queue(maxsize=256)
        with pending_lock:
            pending[request_id] = channel
        try:
            # Guest Authorization is intentionally ignored. The host sends a
            # fixed provider credential only after validating this request.
            send_frame({"v": VERSION, "type": "provider_request", "request_id": request_id,
                        "route": "/v1/responses", "body_len": len(body), "stream": True})
            send_chunks("provider_body", request_id, body, "request_id")
            first = channel.get(timeout=130)
            if first.get("type") == "error":
                self.send_error(502)
                return
            if first.get("type") != "provider_response" or first.get("request_id") != request_id:
                self.send_error(502)
                return
            status = first.get("status")
            if not isinstance(status, int) or status < 200 or status > 599:
                self.send_error(502)
                return
            self.send_response(status)
            self.send_header("Content-Type", "text/event-stream" if status == 200 else "application/json")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            total = 0
            while True:
                frame = channel.get(timeout=130)
                kind = frame.get("type")
                if kind == "provider_end":
                    break
                if kind == "error":
                    break
                if kind != "provider_data" or frame.get("request_id") != request_id:
                    break
                piece = base64.b64decode(frame.get("data_b64", ""), validate=True)
                if len(piece) > MAX_CHUNK or total + len(piece) > 64 * 1024 * 1024:
                    break
                total += len(piece)
                self.wfile.write(piece)
                self.wfile.flush()
        except Exception:
            try:
                self.close_connection = True
            except Exception:
                pass
        finally:
            with pending_lock:
                pending.pop(request_id, None)

    def do_CONNECT(self):
        try:
            host, sep, raw_port = self.path.rpartition(":")
            if not sep or not host or not raw_port.isdigit() or len(host) > 253:
                self.send_error(400)
                return
            port = int(raw_port)
            if port < 1 or port > 65535 or any(c in host for c in "[]%/"):
                self.send_error(400)
                return
            host = host.lower()
            stream_id = next_id("s")
            channel = queue.Queue(maxsize=256)
            with pending_lock:
                pending[stream_id] = channel
            send_frame({"v": VERSION, "type": "connect_open", "stream_id": stream_id,
                        "grant_id": "", "hostname": host, "port": port})
            ready = channel.get(timeout=30)
            if ready.get("type") != "connect_ready":
                self.send_error(403)
                return
            self.send_response(200, "Connection Established")
            self.end_headers()
            self.close_connection = True
            conn = self.connection
            writer_done = threading.Event()

            def from_guest():
                seq = 0
                try:
                    while True:
                        chunk = conn.recv(MAX_CHUNK)
                        if not chunk:
                            break
                        send_frame({"v": VERSION, "type": "data", "stream_id": stream_id,
                                    "seq": seq, "data_b64": base64.b64encode(chunk).decode("ascii")})
                        seq += 1
                except Exception:
                    pass
                finally:
                    writer_done.set()
                    try:
                        send_frame({"v": VERSION, "type": "close", "stream_id": stream_id})
                    except Exception:
                        pass

            threading.Thread(target=from_guest, daemon=True).start()
            while not writer_done.is_set():
                frame = channel.get(timeout=120)
                if frame.get("type") in ("close", "error"):
                    break
                if frame.get("type") != "data":
                    break
                piece = base64.b64decode(frame.get("data_b64", ""), validate=True)
                if len(piece) > MAX_CHUNK:
                    break
                conn.sendall(piece)
        except Exception:
            try:
                self.send_error(502)
            except Exception:
                pass
        finally:
            if "stream_id" in locals():
                with pending_lock:
                    pending.pop(stream_id, None)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--model", required=True)
    args = parser.parse_args()
    trace("argv parsed")
    if args.port < 1 or args.port > 65535 or not MODEL_RE.fullmatch(args.model):
        raise SystemExit("invalid bridge listener settings")
    global model_id
    model_id = args.model
    # Bind first: the host's hello handshake then also proves that the local
    # provider/proxy listener has successfully claimed its loopback socket.
    bind_deadline = time.monotonic() + 3.0
    while True:
        try:
            server = BrokerServer(("127.0.0.1", args.port), Handler)
            trace("bind succeeded port=%d" % args.port)
            break
        except OSError as error:
            if error.errno != errno.EADDRINUSE or time.monotonic() >= bind_deadline:
                raise
            time.sleep(min(0.05, bind_deadline - time.monotonic()))
    send_frame({"v": VERSION, "type": "hello", "bridge_version": VERSION})
    trace("hello sent")
    threading.Thread(target=dispatch_loop, daemon=True).start()
    server.serve_forever(poll_interval=0.5)


if __name__ == "__main__":
    main()
