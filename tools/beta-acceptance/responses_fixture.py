#!/usr/bin/env python3
"""Local deterministic Responses SSE fixture for the Codex beta acceptance run.

Binds only to 127.0.0.1 and never invokes subprocesses or executes provider
requests. With --tool-call, Codex receives a synthetic exec_command call that
writes a marker in its current guest workspace; the next Responses request
receives a completed assistant turn. The host fixture itself never touches the
workspace or executes that command.

The event/item shapes follow the official Codex v0.175.0 Responses test helpers
and Responses streaming/function-calling documentation:
- https://github.com/openai/codex/blob/rust-v0.175.0/codex-rs/core/tests/common/responses.rs
- https://developers.openai.com/api/docs/guides/streaming-responses
- https://developers.openai.com/api/docs/guides/function-calling
"""
from __future__ import annotations

import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CALL_ID = "vmcrate-beta-marker-call"
MARKER_COMMAND = "printf 'vmcrate-beta-marker-ok\\n' > .vmcrate-beta-marker"


def event(kind: str, **fields: object) -> dict[str, object]:
    return {"type": kind, **fields}


def sse(events: list[dict[str, object]]) -> bytes:
    chunks = []
    for item in events:
        kind = item["type"]
        chunks.append(f"event: {kind}\ndata: {json.dumps(item, separators=(',', ':'))}\n\n")
    return "".join(chunks).encode("utf-8")


def response_created(response_id: str) -> dict[str, object]:
    return event("response.created", response={"id": response_id})


def response_completed(response_id: str) -> dict[str, object]:
    return event(
        "response.completed",
        response={
            "id": response_id,
            "usage": {
                "input_tokens": 1,
                "input_tokens_details": None,
                "output_tokens": 1,
                "output_tokens_details": None,
                "total_tokens": 2,
            },
        },
    )


def tool_call_events() -> list[dict[str, object]]:
    arguments = json.dumps({"cmd": MARKER_COMMAND}, separators=(",", ":"))
    return [
        response_created("resp-vmcrate-tool"),
        event(
            "response.output_item.done",
            item={
                "type": "function_call",
                "call_id": CALL_ID,
                "name": "exec_command",
                "arguments": arguments,
            },
        ),
        response_completed("resp-vmcrate-tool"),
    ]


def final_events() -> list[dict[str, object]]:
    return [
        response_created("resp-vmcrate-final"),
        event(
            "response.output_item.done",
            item={
                "type": "message",
                "role": "assistant",
                "id": "msg-vmcrate-final",
                "content":[
                    {"type": "output_text", "text": "The beta marker command completed."}
                ],
            },
        ),
        response_completed("resp-vmcrate-final"),
    ]


class FixtureState:
    def __init__(self, tool_call: bool) -> None:
        self.tool_call = tool_call
        self.lock = threading.Lock()
        self.call_sent = False

    def choose(self, body: dict[str, object]) -> bytes:
        inputs = body.get("input", [])
        received_output = isinstance(inputs, list) and any(
            isinstance(item, dict)
            and item.get("type") == "function_call_output"
            and item.get("call_id") == CALL_ID
            for item in inputs
        )
        with self.lock:
            if self.tool_call and not self.call_sent:
                self.call_sent = True
                return sse(tool_call_events())
        return sse(final_events()) if received_output or self.tool_call else sse(
            [
                response_created("resp-vmcrate-plain"),
                event(
                    "response.output_item.done",
                    item={
                        "type": "message",
                        "role": "assistant",
                        "id": "msg-vmcrate-plain",
                        "content":[
                            {"type": "output_text", "text": "Local Responses fixture ready."}
                        ],
                    },
                ),
                response_completed("resp-vmcrate-plain"),
            ]
        )


class FixtureServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, address: tuple[str, int], tool_call: bool) -> None:
        super().__init__(address, Handler)
        self.fixture_state = FixtureState(tool_call)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "vmcrate-local-responses-fixture"
    sys_version = ""

    def log_message(self, _format: str, *_args: object) -> None:
        return

    def do_POST(self) -> None:
        if self.path != "/v1/responses":
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("Content-Length", "-1"))
            if length < 0 or length > 4 * 1024 * 1024:
                self.send_error(413)
                return
            raw = self.rfile.read(length)
            if len(raw) != length:
                self.send_error(400)
                return
            body = json.loads(raw)
            if not isinstance(body, dict) or body.get("stream") is not True:
                self.send_error(400)
                return
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
            self.send_error(400)
            return
        payload = self.server.fixture_state.choose(body)  # type: ignore[attr-defined]
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)
        self.wfile.flush()
        self.close_connection = True


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=0, help="loopback port; 0 selects an ephemeral port")
    parser.add_argument("--tool-call", action="store_true", help="emit one deterministic guest marker tool call")
    args = parser.parse_args()
    if args.port < 0 or args.port > 65535:
        parser.error("port must be between 0 and 65535")
    server = FixtureServer(("127.0.0.1", args.port), args.tool_call)
    print(f"READY 127.0.0.1:{server.server_address[1]}", flush=True)
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
