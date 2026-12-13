# Broker and guest bridge contract

> **Historical design note:** the OpenVMM microVM session and serial transport
> described below were removed from vmcrate. MicroVM runtime is maintained in
> the separate `vmicro` repository and consumed as a pinned binary.

**Status:** source protocol, host stores, bounded broker pump, local and OpenAI Responses adapters, generic egress worker, and runtime port-listener code are present. Focused broker/policy tests and all-target offline locked compilation passed. This document separates source behavior from remaining beta acceptance gates. The baseline is host-mediated access over persistent Tart Guest Agent stdio, with host-side drop-only guest NIC enforcement. A guest firewall or `iptables` rule is not a security boundary.

## Provider configuration

Provider configuration is stored beneath `state/broker/providers/` in a private host-only directory. `<name>.json` contains the provider kind, model allowlist (currently one model), token cap and schema. `<name>.credential` contains an explicitly supplied OpenAI API key. These files are separate from `state/secrets/<vm>/`, so generic VM secret commands cannot reach them. Keys are accepted by the store API only as explicit bytes from the CLI's stdin path; environment variables, Codex `auth.json`, subscription OAuth and guest files are not consulted.

The CLI-facing library API is `ProviderStore::new(state_dir)`, `configure(id, ProviderConfig, credential)`, `inspect`, `list`, and `remove`. Listing reports only kind/model/key-present. `ProviderKind::OpenAi` is pinned to `https://api.openai.com/v1/responses`, HTTPS certificate validation, fixed POST, no redirects, host configured bearer auth and `wire_api = "responses"`. `ProviderKind::LocalResponses { port }` is an explicit host configured loopback service at `http://127.0.0.1:<port>/v1/responses`; it stores no key and is intended for local Responses-compatible servers and acceptance fixtures. The guest cannot provide or change provider kind, URL, port, model or key.

Codex custom provider settings use `base_url = http://127.0.0.1:<guest bridge port>/v1`, `wire_api = "responses"`, `requires_openai_auth = false`, and `supports_websockets = false`. Codex receives only a throwaway dummy key through the documented `env_key`; the host API key never crosses the stdio boundary. The UI's `/v1/models` response is generated from the host-bound model. The only accepted provider operation is POST `/v1/responses`, streamed using SSE. Responses API errors must be replaced by a generic host error and must not echo raw upstream error bodies. Request JSON is parsed without duplicate object keys, reconstructed, bound to the selected model, and capped by the host `max_output_tokens`.

Codex's current configuration reference defines `wire_api = "responses"` as the only supported custom-provider protocol and exposes `supports_websockets` as a boolean. The implementation sets WebSockets off and must preserve SSE semantics. API references: [Codex configuration reference](https://developers.openai.com/codex/config-reference) and [Responses streaming guide](https://developers.openai.com/api/docs/guides/streaming-responses).

## Frame protocol

Frames are `u32` big-endian byte length followed by one UTF-8 JSON object. Version 1 has a 1 MiB maximum frame; typed structures deny unknown fields and serde rejects duplicate keys. Data is base64 with decoded chunks at most 48 KiB. Requests are limited to 4 MiB, responses to 64 MiB, provider request concurrency to eight, and provider wall time to 120 seconds. Sequence numbers are monotonic per stream/request and mismatched IDs or sequence numbers terminate that operation.

Types currently defined in `WireMessage`:

- `hello { bridge_version }`
- `provider_request { request_id, route: "/v1/responses", body_len, stream: true }`
- `provider_body { request_id, seq, data_b64 }`
- `provider_response { request_id, status, body_len, stream: true }`, `provider_data`, `provider_end`
- `connect_open { stream_id, hostname, port }`, `connect_ready`, `data`, `close`
- host-originated `port_open { stream_id, guest_port }`, `port_ready`, `port_data`, half-close and close frames
- generic, value-free `error` codes

The guest can open only destination streams. It has no frame that changes policy, reads or configures a provider, or selects provider endpoints. Grant lookup is host-side by exact normalized hostname and port; the guest does not get a grant authority token. A grant is temporary permission to open new TCP streams; DNS resolution and connecting a pinned IP happen host-side. After resolve, the same grant is rechecked before connect. Revocation and expiry close established streams for the matching grant. DNS lookups use a bounded worker pool and deadline; they do not block the central frame/control loop. Private, loopback, link-local, metadata, reserved, multicast and IPv4-mapped private addresses are rejected regardless of user grants.

Generic CONNECT authorizes the requested hostname and port, checks the active exact grant, resolves and pins a public socket address, and relays opaque TCP bytes. TLS contents, SNI and HTTP Host/path/method are not parsed or enforced; this is not a TLS MITM and does not provide full DLP. An approved destination can itself relay data. Granting a destination intentionally gives the guest data access to that destination. Provider requests use a separate host-controlled route that pins the provider URL/path/model/headers and retains the credential on the host.

## Microvm sessions (NIC-less credential gate)

A microvm session (task B3.3, the OpenVMM machine-profile path) has **no guest NIC**: the vmcrate serial control channel (`guest_transport::OpenVmmSerialRpc`, protocol v1) is the only guest path, so there is no IP/ssh route to police. The session factory (`sandbox_runtime::microvm_session::provision`) clones a fresh instance named `<prefix><run_id>`, boots it through the per-VM RPC supervisor, waits for a bounded serial ping, and tears it down through the backend's `stop_checked`/`delete_checked_timeout` (with the existing run-record phase semantics). Evidence: `implemented (shim-tested)` against a fake `openvmm` binary and a fake serial relay — no live OpenVMM run speaks the protocol yet.

Credential handling for these sessions goes through the host-side provider store only: `sandbox_broker::microvm_credential_gate` reads the provider summary host-side and then **fails closed**, because the serial control protocol v1 carries one-shot PING/EXEC frames but no persistent duplex stream, and the broker bridge pump (in-guest `bridge.py` hello/SSE route and CONNECT relays) requires exactly such a stream. Until the serial protocol gains a stream operation and the live serial hop is verified, a microvm session cannot receive the provider bridge — no credential bytes ever cross the transport (shim-tested: the relay records zero frames during a gate attempt). Generic egress grants and loopback port publishing stay unavailable for microvm sessions for the same reason.

## Limits and unfinished work

Focused checks passed for Python bridge HTTP → production host broker pump/provider worker → local Responses SSE fixture → guest HTTP SSE response, host-originated guest-port loopback relay/half-close, and generic tunnel denial, allowed test-injected local-fixture data relay, DNS recheck, and active revocation closing the established tunnel. Provider key literal masking, guest rejection of host grant IDs, and generic upstream error replacement are also tested. The broker/policy suites pass 12/12 and 5/5; all-target offline locked compilation passes. The Python bridge binds its loopback service before the host hello handshake. These source tests do not prove the VM/network boundary or Codex startup/tool execution in a live guest.

Before beta, complete and prove all of these pieces:

1. Exercise the integrated Codex tool-call fixture through the actual product CLI and a live guest stdio transport. Confirm the marker appears only in the guest fixture workspace.
2. Repeat drop-only root-bypass and allowed/denied network proofs on the exact runtime path, including host reverse-port listener lifecycle and cleanup.
3. Validate live Docker-private guest profile behavior and ensure no Docker socket forwarding.
4. Exercise provider timeout/cancellation and credential rotation/deletion during active request handling. Remote OpenAI calls remain unproven until a user explicitly configures a provider and approves its cost.

Failure, revocation, corrupt frames, full queues and lost runtime streams must close only the owned bridge/worker processes and their sockets; they must not leave a credentialed guest route or a host listener. Temporary grants are not included in stable sandbox identity. Provider ID and nonsecret provider config fingerprint are bound to the run identity.
