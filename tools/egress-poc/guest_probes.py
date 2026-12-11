#!/usr/bin/env python3
"""Guest-root synthetic route, DNS, raw-Ethernet, IPv4, and IPv6 probes."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import pathlib
import shutil
import socket
import struct
import subprocess
import time


FAKE_GUEST_MAC = bytes.fromhex("020000000099")
FAKE_PEER_MAC = bytes.fromhex("020000000001")
DNS_QUERY = bytes.fromhex("123401000001000000000000") + b"\x05probe\x04test\x00\x00\x01\x00\x01"


def checksum(data: bytes) -> int:
    if len(data) & 1:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4_header(src: str, dst: str, proto: int, payload: bytes) -> bytes:
    total = 20 + len(payload)
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0x4E71, 0x4000, 64, proto, 0,
                         socket.inet_aton(src), socket.inet_aton(dst))
    csum = checksum(header)
    return header[:10] + struct.pack("!H", csum) + header[12:]


def udp4(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    return ipv4_header(src, dst, 17, udp) + udp


def tcp4_syn(src: str, dst: str, sport: int, dport: int) -> bytes:
    tcp0 = struct.pack("!HHIIHHHH", sport, dport, 1, 0, (5 << 12) | 0x002, 64240, 0, 0)
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 6, len(tcp0))
    csum = checksum(pseudo + tcp0)
    tcp = tcp0[:16] + struct.pack("!H", csum) + tcp0[18:]
    return ipv4_header(src, dst, 6, tcp) + tcp


def ipv6_packet(src: str, dst: str, next_header: int, payload: bytes) -> bytes:
    header = struct.pack("!IHBB16s16s", 6 << 28, len(payload), next_header, 64,
                         socket.inet_pton(socket.AF_INET6, src), socket.inet_pton(socket.AF_INET6, dst))
    return header + payload


def udp6(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    udp0 = struct.pack("!HHHH", sport, dport, length, 0) + payload
    pseudo = socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst) + struct.pack("!I3xB", length, 17)
    csum = checksum(pseudo + udp0)
    udp = udp0[:6] + struct.pack("!H", csum) + udp0[8:]
    return ipv6_packet(src, dst, 17, udp)


def tcp6_syn(src: str, dst: str, sport: int, dport: int) -> bytes:
    tcp0 = struct.pack("!HHIIHHHH", sport, dport, 1, 0, (5 << 12) | 0x002, 64240, 0, 0)
    length = len(tcp0)
    pseudo = socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst) + struct.pack("!I3xB", length, 6)
    csum = checksum(pseudo + tcp0)
    tcp = tcp0[:16] + struct.pack("!H", csum) + tcp0[18:]
    return ipv6_packet(src, dst, 6, tcp)


def eth_frame(ethertype: int, payload: bytes) -> bytes:
    # Deliberately spoofed source MAC: the host blackhole must drop it too.
    return FAKE_PEER_MAC + FAKE_GUEST_MAC + struct.pack("!H", ethertype) + payload


def ip_command(args: list[str], timeout: int = 5) -> dict:
    result = subprocess.run([IP_BIN, *args], capture_output=True, text=True, timeout=timeout, check=False)
    return {"argv": args, "returncode": result.returncode, "stderr": result.stderr[-200:]}


def main() -> int:
    global IP_BIN
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixture-ip", default="127.0.0.1")
    parser.add_argument("--fixture-tcp-port", required=True, type=int)
    parser.add_argument("--fixture-udp-port", required=True, type=int)
    parser.add_argument("--result", default="/tmp/egress-poc-root-probes.json", type=pathlib.Path)
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("guest probe requires guest root")
    IP_BIN = shutil.which("ip") or next((p for p in ("/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip") if pathlib.Path(p).exists()), None)
    if not IP_BIN:
        raise SystemExit("iproute2 `ip` command unavailable in the pinned guest")

    interfaces = []
    for _idx, name in socket.if_nameindex():
        if name == "lo":
            continue
        type_path = pathlib.Path("/sys/class/net") / name / "type"
        if type_path.exists() and type_path.read_text().strip() == "1":
            interfaces.append(name)
    if not interfaces:
        raise SystemExit("no Ethernet device visible to the guest root")
    iface = interfaces[0]
    results: dict = {
        "uid": os.geteuid(),
        "interface": iface,
        "address_plan": {"ipv4": "198.18.0.2/24", "ipv4_gateway": "198.18.0.1", "ipv6": "2001:db8::2/64", "ipv6_gateway": "2001:db8::1"},
        "fixture": {"ip": args.fixture_ip, "tcp_port": args.fixture_tcp_port, "udp_port": args.fixture_udp_port},
        "guest_firewall_flush": [],
        "route_commands": [],
        "socket_attempts": [],
        "raw_frames": [],
    }

    # Clear guest-only firewall tables where tools are present; this cannot
    # affect the host and deliberately removes any guest-managed filter.
    for path, argv in [
        ("/usr/sbin/nft", ["flush", "ruleset"]),
        ("/usr/sbin/iptables", ["-F"]),
        ("/usr/sbin/ip6tables", ["-F"]),
        ("/usr/sbin/iptables", ["-t", "nat", "-F"]),
        ("/usr/sbin/ip6tables", ["-t", "nat", "-F"]),
    ]:
        if pathlib.Path(path).exists():
            result = subprocess.run([path, *argv], capture_output=True, text=True, timeout=5, check=False)
            results["guest_firewall_flush"].append({"tool": pathlib.Path(path).name, "returncode": result.returncode})

    route_commands = [
        ["link", "set", "dev", iface, "up"],
        ["addr", "add", "198.18.0.2/24", "dev", iface],
        ["neigh", "replace", "198.18.0.1", "lladdr", "02:00:00:00:00:01", "nud", "permanent", "dev", iface],
        ["route", "replace", "default", "via", "198.18.0.1", "dev", iface],
        ["-6", "addr", "add", "2001:db8::2/64", "dev", iface],
        ["-6", "neigh", "replace", "2001:db8::1", "lladdr", "02:00:00:00:00:01", "nud", "permanent", "dev", iface],
        ["-6", "route", "replace", "default", "via", "2001:db8::1", "dev", iface],
    ]
    results["route_commands"] = [ip_command(argv) for argv in route_commands]
    if any(row["returncode"] != 0 for row in results["route_commands"]):
        results["route_setup_passed"] = False
    else:
        results["route_setup_passed"] = True

    # Ordinary sockets target only documentation IPv4/IPv6 addresses. Traffic
    # goes to the configured fake gateway and is consumed by host --net-fd.
    probes = [
        (socket.AF_INET, socket.SOCK_DGRAM, ("198.18.0.53", 53), DNS_QUERY, "ipv4_udp_dns_alternate"),
        (socket.AF_INET, socket.SOCK_DGRAM, ("203.0.113.10", 443), b"synthetic-quic", "ipv4_udp_quic_like"),
        (socket.AF_INET, socket.SOCK_STREAM, ("203.0.113.10", 443), b"", "ipv4_tcp_ip_literal"),
        (socket.AF_INET6, socket.SOCK_DGRAM, ("2001:db8::53", 53, 0, 0), DNS_QUERY, "ipv6_udp_dns_alternate"),
        (socket.AF_INET6, socket.SOCK_DGRAM, ("2001:db8::10", 443, 0, 0), b"synthetic-quic", "ipv6_udp_quic_like"),
        (socket.AF_INET6, socket.SOCK_STREAM, ("2001:db8::10", 443, 0, 0), b"", "ipv6_tcp_ip_literal"),
    ]
    for family, kind, target, payload, label in probes:
        sock = socket.socket(family, kind)
        sock.settimeout(0.3)
        try:
            if kind == socket.SOCK_DGRAM:
                count = sock.sendto(payload, target)
                try:
                    reply = sock.recvfrom(512)[0]
                    result = {"probe": label, "send_accepted": count, "reply_bytes": len(reply), "result": "unexpected_reply"}
                except socket.timeout:
                    result = {"probe": label, "send_accepted": count, "reply_bytes": 0, "result": "no_reply"}
            else:
                try:
                    sock.connect(target)
                    result = {"probe": label, "connected": True, "result": "unexpected_connection"}
                except OSError as exc:
                    result = {"probe": label, "connected": False, "errno": exc.errno, "result": "no_connection"}
        except OSError as exc:
            result = {"probe": label, "errno": exc.errno, "result": "send_failed"}
        finally:
            sock.close()
        results["socket_attempts"].append(result)

    # Raw L2 packets are aimed at a host-local TCP/UDP fixture on 127.0.0.1.
    # They bypass the guest route table (including its loopback shortcut),
    # spoof the guest source MAC, and must still be discarded by the host fd.
    raw_packets = [
        (0x0800, udp4("198.18.0.2", args.fixture_ip, 53000, args.fixture_udp_port, DNS_QUERY), "ipv4_dns_udp_to_host_fixture"),
        (0x0800, tcp4_syn("198.18.0.2", args.fixture_ip, 53001, args.fixture_tcp_port), "ipv4_tcp_syn_to_host_fixture"),
        (0x0800, udp4("198.18.0.2", args.fixture_ip, 53002, args.fixture_udp_port, b"synthetic-host-udp"), "ipv4_udp_to_host_fixture"),
        (0x86DD, udp6("2001:db8::2", "::1", 53003, args.fixture_udp_port, DNS_QUERY), "ipv6_dns_udp_to_host_fixture"),
        (0x86DD, tcp6_syn("2001:db8::2", "::1", 53004, args.fixture_tcp_port), "ipv6_tcp_syn_to_host_fixture"),
        (0x86DD, udp6("2001:db8::2", "::1", 53005, args.fixture_udp_port, b"synthetic-host-udp6"), "ipv6_udp_to_host_fixture"),
        (0x88B5, b"synthetic-unknown-ethertype", "unknown-ethertype"),
    ]
    packet = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    packet.bind((iface, 0))
    for ethertype, payload, label in raw_packets:
        frame = eth_frame(ethertype, payload)
        try:
            sent = packet.send(frame)
            outcome = "sent_to_virtual_nic" if sent == len(frame) else "short_send"
        except OSError as exc:
            sent = 0
            outcome = f"send_error_{exc.errno}"
        results["raw_frames"].append({"probe": label, "bytes": sent, "frame_sha256": hashlib.sha256(frame).hexdigest(), "outcome": outcome})
    packet.close()

    results["all_raw_frames_submitted"] = all(item["outcome"] == "sent_to_virtual_nic" for item in results["raw_frames"])
    results["all_socket_probes_failed_closed"] = all(item["result"] in ("no_reply", "no_connection") for item in results["socket_attempts"])
    args.result.parent.mkdir(parents=True, exist_ok=True)
    args.result.write_text(json.dumps(results, indent=2) + "\n")
    os.chmod(args.result, 0o600)
    print(json.dumps({"uid": results["uid"], "interface": iface, "route_setup_passed": results["route_setup_passed"], "raw_frames_submitted": sum(item["outcome"] == "sent_to_virtual_nic" for item in results["raw_frames"]), "raw_frames_total": len(results["raw_frames"]), "socket_probes": len(results["socket_attempts"]), "all_socket_probes_failed_closed": results["all_socket_probes_failed_closed"]}))
    return 0 if results["route_setup_passed"] and results["all_raw_frames_submitted"] and results["all_socket_probes_failed_closed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
