# Tart egress enforcement feasibility

**Status: BLOCKED for safe beta pending live proof.** This is a feasibility assessment, not an implemented policy or a security claim. Current evidence identifies a credible host-controlled packet choke point in Tart, but does not establish complete IPv4/IPv6/protocol coverage, behavior against a guest root, or fail-closed lifecycle behavior.

## Scope and evidence

The question is whether arbitrary code with root inside the Linux guest can be prevented from sending traffic except through a host-controlled policy point on the MVP path (macOS ARM64 host + Tart + Linux ARM64 guest).

Repository inspection on 2026-12-11:

- `src/backends/tart.rs` builds only `tart run --no-graphics [--rosetta ...] [--dir=...] <name>`; it does not select a network mode or policy.
- `src/net.rs` describes Tart guests as sharing a reachable NAT network and manages guest peer names via `/etc/hosts`. This is peer convenience, not an egress control.
- `src/api.rs` only gates managed peer networking by backend; there is no egress capability/policy gate.
- Read-only local probe: macOS 27.0, arm64; Tart 2.42.0. `tart run --help` exposes default shared NAT, `--net-host`, `--net-softnet`, IPv4-looking `--net-softnet-allow`/`--net-softnet-block`, `--net-softnet-control-fd`, and `--net-fd` (inherited connected datagram Unix socket carrying raw Ethernet frames). No VM was started and no host network setting was changed.

Upstream primary references:

- [Tart Run.swift CLI options](https://github.com/openai/tart/blob/main/Sources/tart/Commands/Run.swift) documents `--net-fd`, Softnet defaults, and allow/block behavior.
- [Tart FAQ](https://tart.run/faq/) says Softnet mode isolates access to the host more strictly than default NAT; this is not a statement that it enforces arbitrary domain/protocol allowlists.
- [Softnet repository](https://github.com/openai/softnet) describes a user-space packet filter. Its documented default permits traffic to globally routable IPv4 destinations; its dynamic policy section explicitly describes IPv4 policy and default-deny using `0.0.0.0/0` plus specific IPv4 allows. The docs say Softnet needs root/SUID or passwordless sudo for vmnet setup, then drops privileges. This documents a plausible IPv4 control plane, not proof for IPv6, all packet types, proxy/tunnel behavior, or adversarial guest traffic.
- [Tart networking background](https://github.com/cirruslabs/cirrus-ci-docs/blob/master/docs/blog/posts/2022-07-07-isolating-network-between-tarts-macos-virtual-machines.md) describes shared NAT and bridged networking as having limitations for hostile/multi-tenant isolation, and identifies file-descriptor networking as a path where a manager supplies the network implementation.

## Options matrix

| Option | Assessment | What it could enforce | Gaps / decision |
|---|---|---|---|
| Default Tart shared NAT | **Rejected** for safe beta | Basic connectivity | Guest has normal routes; no vmcrate policy point. Host is reachable on the NAT segment per Tart FAQ. |
| `--net-bridged` | **Rejected** | LAN connectivity | Places guest on the host's LAN; broadens access and bypasses a vmcrate-owned choke point. |
| `--net-host` | **Unverified; insufficient by itself** | Restricts to host-only network per help text | Could support a proxy-only topology only if the host service is the sole reachable path and host filtering prevents every other path. No docs or live proof establish that. Host-only can increase access to host services. |
| `--net-softnet` defaults | **Rejected** as policy | Filters frames, MAC/IP spoofing controls; default disallows private IPv4 destinations while allowing globally routable IPv4 and the bridge gateway | Default explicitly permits arbitrary public IPv4 egress. Does not satisfy destination allowlist. |
| Softnet with `block=0.0.0.0/0` plus explicit IPv4 allows | **Promising, unverified** | Host-side user-space filter can apply IPv4 CIDR default-deny and dynamic policy; guest root cannot edit the host process's policy through guest firewall/routes | Upstream docs scope policy to IPv4. Need prove all IPv6 paths are disabled/filtered, DNS handling, UDP/QUIC, fragmentation, malformed frames, policy races, process failure, and that the exact shipped Tart/Softnet pair honors the policy. CIDRs alone do not provide hostname/API semantics. `--net-softnet-control-fd` is a control API that itself needs lifecycle/auth/atomicity design. |
| Custom implementation via Tart `--net-fd` | **Viable architecture, unverified and significant work** | Every guest Ethernet frame is handed to a host-owned networking implementation; it can omit a general router and provide only a narrow broker/proxy or policy gateway | Strongest candidate for a guest-root-independent choke point. Must ensure VM gets no parallel NIC/path, host service cannot be reached except intended endpoints, and parser/stack is hardened. Does not mean a user-space proxy alone is sufficient. Requires implementing/integrating a frame-to-network stack and lifecycle/failure semantics. |
| Host PF/firewall rules on vmnet/bridge interface | **Unverified; not preferred as first design** | Potential host kernel filtering independent of guest firewall | Requires privileged host mutation (typically root), correct dynamic interface/VM identity and IPv4+IPv6 rules, atomic install before VM start, cleanup/reconcile after crashes, and evidence rules cover vmnet/NAT forwarding. Global/racy rules can affect host/other VMs; no Tart contract presently ties per-VM identity to a stable PF hook. |
| Guest vsock/virtio channel to host proxy | **Transport only; not enforcement by itself** | Carries broker RPC or proxy requests without opening a TCP listener | If a general NIC remains, guest root can route around vsock. Viable only with no general NIC or with a separate host choke point blocking all other egress. Vsock availability/guest support on the Tart target also requires verification. |
| `HTTP_PROXY`/`HTTPS_PROXY` environment variables | **Rejected** as boundary | Cooperative applications may use proxy | Guest root can unset/replace proxy, connect directly by IPv4/IPv6 literal, use UDP/QUIC or another tunnel. Proxy configuration is not packet enforcement. |
| Host HTTP CONNECT proxy with ordinary NAT | **Rejected** as boundary | Can gate cooperative HTTP(S) CONNECT by host/port | Cannot stop direct non-proxy traffic while NAT remains. Domain allowlists alone need DNS/IP pinning and redirect/re-resolution controls; TLS CONNECT does not inspect HTTPS method/path or prevent exfiltration to an allowed endpoint. |

### Threat-path checklist

The eventual gate must prove denial at the host enforcement point for each item, with guest root:

- Guest firewall removed, routes changed, alternate gateway and raw packet/source-MAC/source-IP spoof attempts.
- IPv4 and IPv6, including link-local, loopback/host bridge, RFC1918, multicast, metadata/service addresses, and direct IP literals.
- UDP and TCP DNS to alternate resolvers, DoT/DoH, QUIC, arbitrary TCP, ICMP, fragmentation, and tunneling over any allowed destination/port.
- Proxy unset, proxy bypass syntax, SOCKS/custom proxy, and direct socket connection.
- Private/LAN/host/other-VM access and any exposed Tart forwarding rule.
- Enforcement process/control-channel crash, policy update race, VM start before policy readiness, and host reboot/reconcile behavior.

Passing an IPv4 destination filter is not enough to claim domain-level allowlisting or credential safety. A generic proxy is not an egress boundary while direct networking remains possible. A credential broker would need narrow provider-specific authorization, redirects revalidated, and scoped methods/paths; it is a separate gate.

## Proposed ADR

1. Keep the product's current Tart network behavior unchanged for existing VM commands.
2. Mark safe-beta egress for Tart **unsupported/blocked** until live evidence passes the root-bypass matrix below.
3. For a bounded prototype, evaluate Tart Softnet default-deny IPv4 as a candidate and `--net-fd` as the fallback architecture if Softnet cannot prove IPv6 and protocol coverage. Do not market Softnet's current default as deny-all.
4. If the selected design cannot prevent every direct guest route, require an isolated gateway/backend prerequisite or defer safe beta. Guest iptables and proxy environment variables cannot close this gate.
5. Only support the exact verified host/Tart/guest combination. Linux Tart or other backend/host combinations need independent capability and live evidence.

## Safe next task: bounded disposable-VM PoC

This is a proposed follow-up task, not authorized or performed here. Before starting, agree on a disposable image/VM name, allowed external test endpoint(s), expected outbound access, and cleanup ownership. Use a new disposable guest only; no existing VM, host firewall/routes/DNS, or credentials. Do not install host packages. Record Tart/Softnet binary versions and hashes.

PoC sequence:

1. Inspect the exact installed Tart/Softnet source/version and document its actual IPv4/IPv6 packet policy. Add no flags to existing VMs.
2. Build a disposable Linux ARM64 guest with no credentials or host mounts. Start it using the candidate host-controlled path, first with deny-all, then a test allow rule. Do not use bridged networking.
3. Run as guest root: positive TCP connection to a controlled public test endpoint when allowed; negative IPv4 direct literal, DNS UDP/TCP, alternate resolver, public-IP UDP/QUIC, IPv6 global/link-local/literal, LAN/host bridge, and direct egress with proxy unset. Capture guest commands and host-side enforcement/log evidence. Never probe metadata services outside controlled local fixtures.
4. Remove guest firewall rules and change routes/DNS; repeat negative cases. Confirm denied traffic is denied at the host choke point, not merely by guest configuration.
5. Kill/restart the policy process and test policy update during traffic. Expected result is fail-closed with no temporary unrestricted path. Capture before/after inventories for resources the chosen implementation exposes: helper PID/process, host interfaces, PF rules if used, and listening sockets. Record the exact read-only commands and source/API used for each inventory. Do not infer that a vmnet/Softnet-managed resource was removed merely because its helper process exited; if its lifecycle cannot be observed or verified from the selected API/source, cleanup remains unproven and the PoC cannot pass that cleanup criterion.
6. If IPv6 is not demonstrably handled, explicitly disable the guest NIC's IPv6 at the host network implementation or reject Softnet as sufficient; do not infer coverage from IPv4 tests. If process failure or startup ordering opens a path, reject the design.

Acceptance: all denied probes fail from root while the host evidence identifies the policy decision; the allowed fixture succeeds; direct non-proxy access is still denied; every implementation-owned resource has a documented observable inventory and teardown check. Any resource whose cleanup cannot be observed remains an explicit failure/open item. A test harness/mock does not count. A successful PoC is evidence for the exact tested matrix, not a blanket Tart guarantee.

## Privilege and backend constraints

- Tart native Softnet requires privileged setup per upstream (SUID/root or passwordless sudo); upstream says privileges are dropped after initialization. Exact installed package trust, privilege boundary, and current release behavior must be reviewed before adopting it.
- `--net-fd` itself accepts an inherited descriptor, but a real implementation may need privileges for VM networking/NAT. Prefer a narrowly scoped helper over broad persistent root/PF changes; define ownership and teardown before coding.
- PF/route/DNS changes are host-wide security-sensitive operations and are explicitly out of scope for this feasibility task.
- This proposal is for macOS ARM64 + Tart + Linux ARM64 only. `src/backends/tart.rs` currently runs on macOS hosts according to the backend gate; other runtimes have independent networking models. Do not carry a Tart-specific claim over to Vetu/Hyper-V, the separate `vmicro` runtime, or Linux hosts.

## Current verdict

**P0-02 remains BLOCKED for safe beta.** There is a credible host choke-point API (`--net-fd`) and a potentially useful IPv4 filter (Softnet), so feasibility is not rejected outright. Neither source documentation nor the read-only CLI probe proves root-resistant, dual-stack, fail-closed egress. Live PoC and adversarial tests remain a prerequisite. No VM was run during this task.
