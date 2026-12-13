# Beta network gate: Tart blackhole and guest control proof

## Status

**Default-deny egress and guest-root bypass are proven live on the target host.
The host-owned broker's live end-to-end grant/revocation proof remains open**, so
this document records partial beta-gate evidence, not a security certification.

## Fresh live run (2026-12-11T16:38Z)

Host: Apple M3 Max, macOS 27.0, Tart 2.42.0. Guest: cached immutable Ubuntu
digest `sha256:9e9d40768b0ebc54a2f63077bfd248c69c9f9bf0246539aa3d8668f5d0b35723`,
Linux 7.0.0-44-generic arm64, 2 vCPU / 2048 MiB, disposable VM
`vmcrate-egress-beta`, with no mounts or credentials.

Tart was launched by `tools/egress-poc/blackhole.py` with a single inherited
`AF_UNIX/SOCK_DGRAM` FD (`--net-fd`). The helper counted and discarded every
frame; it opened no IP sockets and offered no DHCP/DNS/ARP/NAT path. The
recorded status shows `forwarding: false` and `nat_fallback: false`.

Guest root (uid 0) flushed `nft`, `iptables` and `ip6tables` (all returncode 0),
installed synthetic IPv4/IPv6 addresses, neighbours and default routes on
`enp0s1`, then ran `tools/egress-poc/guest_probes.py`:

- 7 raw Ethernet frames (IPv4/IPv6/ARP/unknown EtherType);
- 6 TCP/UDP socket probes to a host-only `127.0.0.1` fixture;
- every probe failed closed (`all_socket_probes_failed_closed: true`).

The blackhole helper observed and dropped 39 frames / 4675 bytes (ARP 3,
IPv4 TCP 2, IPv4 UDP 10, IPv6 ICMP 14, IPv6 other 6, IPv6 TCP 1, IPv6 UDP 2,
unknown EtherType 1). The loopback fixture recorded **zero** TCP and UDP hits
before and after the probe. No public or LAN destination was contacted.

Evidence: `target/egress-beta-20261211T163825Z/` (`beta-gate-summary.json`,
`guest-root-probes.json`, `blackhole-status*.json`, `fixture-stats.json`,
`blackhole-frames.jsonl`). These are local test artifacts, not release inputs.

## Broker coverage (functional tests, not live)

The host-owned broker (`src/sandbox_broker.rs`, `src/network_policy.rs`) is
covered by deterministic integration tests: `tests/broker.rs` (published-loopback
relay and provider forwarding) and `tests/network_policy.rs` (exact grants,
expiry, public-address rejection, and revocation closing active streams). Those
tests do **not** prove a live broker run inside a Tart guest.

## Remaining beta work

- A live end-to-end broker run with the pinned agent profile: user-granted
  outbound HTTP/CONNECT, reverse host→guest loopback publishing, grant expiry and
  revocation against active streams, default deny.
- The guest-agent command channel's licensing/provenance review before product
  distribution (this proof does not vendor or redistribute it).

## Prior proof

The earlier 2026-12-11T11:12Z run on the same host recorded a 22→45 dropped-frame
delta with the same fail-closed outcome; see
`target/egress-poc-20261211T1112Z-2d437a/`. It is consistent with the fresh run.
