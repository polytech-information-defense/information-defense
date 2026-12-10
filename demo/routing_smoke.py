#!/usr/bin/env python3
"""Verify NAT, Linux routing, ARP and TAP together in a fresh network namespace."""

import contextlib
import json
import os
import secrets
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from smoke import ROOT, background, require, run, wait_for, wait_for_service

FILTER_SOURCE = ROOT / "traffic-firewall"
MANAGEMENT = ROOT / "fw-management"
sys.path[:0] = [str(FILTER_SOURCE), str(MANAGEMENT)]
from firewall.ipv4 import checksum, decode_frame, is_ipv4  # noqa: E402
from mgmt.accounts import Accounts  # noqa: E402


SRC = "192.0.2.10"
LEFT_IP = "192.0.2.1"
RIGHT_IP = "198.51.100.1"
GATEWAY = "198.51.100.254"
VIRTUAL = "192.0.2.99"
REMOTE = "203.0.113.9"
ARP = struct.Struct("!HHBBH6s4s6s4s")


def ip(*args):
    return run("ip", *args).stdout


def mac(interface):
    return bytes.fromhex(json.loads(ip("-j", "link", "show", "dev", interface))[0]["address"].replace(":", ""))


def udp_frame(eth_src, eth_dst, source, destination, source_port, destination_port, payload, *, ttl=64):
    data = struct.pack("!HHHH", source_port, destination_port, 8 + len(payload), 0) + payload
    header = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(data), 42, 0, ttl, 17, 0,
                                   socket.inet_aton(source), socket.inet_aton(destination)))
    struct.pack_into("!H", header, 10, checksum(header))
    return eth_dst + eth_src + b"\x08\x00" + bytes(header) + data


def socket_for(interface, cleanup):
    channel = cleanup.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)))
    channel.bind((interface, 0))
    return channel


def receive(channel, matches, timeout=4):
    deadline = time.monotonic() + timeout
    while (remaining := deadline - time.monotonic()) > 0:
        if not select.select([channel], [], [], remaining)[0]:
            break
        data, address = channel.recvfrom(65549)
        if address[2] != 4 and matches(data):
            return data
    return None


def answer_arp(channel, target, requester, peer_mac, router_mac):
    def request(data):
        if len(data) < 14 + ARP.size or data[12:14] != b"\x08\x06":
            return False
        _, _, _, _, operation, sender, ip_src, _, ip_dst = ARP.unpack_from(data, 14)
        return (operation == 1 and sender == router_mac and socket.inet_ntoa(ip_src) == requester
                and socket.inet_ntoa(ip_dst) == target)

    require(receive(channel, request) is not None, f"Missing ARP request for {target}")
    reply = ARP.pack(1, 0x0800, 6, 4, 2, peer_mac, socket.inet_aton(target),
                     router_mac, socket.inet_aton(requester))
    channel.send(router_mac + peer_mac + b"\x08\x06" + reply)


def observe_udp(channel, payload, description):
    frame = receive(channel, lambda data: is_ipv4(data) and data[23:24] == b"\x11" and data.endswith(payload))
    require(frame is not None, f"Missing {description}")
    return frame, decode_frame(frame, "port1")


def exercise(temporary):
    python = [sys.executable, "-B"]
    log_sock, filter_sock, admin_sock = (temporary / name for name in ("log.sock", "filter.sock", "admin.sock"))
    accounts, password = temporary / "users.sqlite3", secrets.token_urlsafe(24)
    Accounts.initialize(accounts, password)

    def service(cleanup, command, folder, endpoint):
        log_path = temporary / f"{endpoint.stem}.log"
        process = cleanup.enter_context(background(command, log_path, ROOT / folder))
        wait_for_service(process, endpoint, log_path)

    def cli(*commands):
        invocation = [*python, "-m", "cli.managed", "--socket", str(admin_sock), "--login", "admin", "--json"]
        response = subprocess.run(invocation, cwd=MANAGEMENT, text=True, capture_output=True, check=True,
                                  input="\n".join([password, *commands, "logout", ""]), timeout=15)
        replies = [json.loads(line) for line in response.stdout.splitlines()]
        require(len(replies) == len(commands) + 2 and all(reply["status"] == "ok" for reply in replies),
                f"Management command did not succeed: {replies}")
        return [reply["result"] for reply in replies[1:-1]]

    with contextlib.ExitStack() as cleanup:
        for endpoint, port in (("probe_src", "probe_in"), ("probe_dst", "probe_out")):
            ip("link", "add", endpoint, "type", "veth", "peer", "name", port)
            cleanup.callback(run, "ip", "link", "del", endpoint, check=False)
            ip("link", "set", endpoint, "up")
            ip("link", "set", port, "up")
        service(cleanup, [*python, "-m", "fw_log", "--socket", str(log_sock), "--database",
                          str(temporary / "journal.sqlite3"), "--socket-mode", "0600"], "fw-log", log_sock)
        service(cleanup, [*python, "-m", "firewall.main", "--standalone-lab",
                          "--port", "port1=probe_in", "--port", "port2=probe_out",
                          "--tap", "port1=probe_t1", "--tap", "port2=probe_t2",
                          "--config", str(temporary / "policy.json"), "--api-socket", str(filter_sock),
                          "--log-socket", str(log_sock)], "traffic-firewall", filter_sock)
        service(cleanup, [*python, "-m", "mgmt", "--socket", str(admin_sock), "--database", str(accounts),
                          "--log-socket", str(log_sock), "--filter-socket", str(filter_sock), "--client-gid",
                          str(os.getgid()), "--network-port", "port1=probe_t1", "--network-port", "port2=probe_t2"],
                "fw-management", admin_sock)

        cli(f"interface ip --name port1 --set {LEFT_IP}/24", f"interface ip --name port2 --set {RIGHT_IP}/24",
            f"system route --add 203.0.113.0/24 --port port2 --gw {GATEWAY}",
            f"rule add --type dnat --expected-version 1 --action translate --proto udp --dst-ip {VIRTUAL} "
            f"--dst-port 9000 --to-ip {REMOTE} --to-port 9100-9103",
            f"rule add --expected-version 2 --action pass --in port1 --proto udp --dst-ip {REMOTE} "
            "--dst-port 9100-9103 --out port2 --stateful yes",
            "rule add --type snat --expected-version 3 --action translate --proto udp --in port1 "
            "--out port2 --to-ip iface --to-port 6100-6103",
            f"rule add --expected-version 4 --action pass --in port1 --proto udp --dst-ip {LEFT_IP} "
            "--dst-port 7000 --out local",
            "rule add --expected-version 5 --action pass --in local --proto udp --src-port 7000 --out port1 --out port2",
            "state set --enable yes")
        left, right = mac("probe_in"), mac("probe_out")
        source_mac, gateway_mac = mac("probe_src"), mac("probe_dst")
        require(left == mac("probe_t1") and right == mac("probe_t2"), "Paired port and TAP MAC differ")
        source = socket_for("probe_src", cleanup)
        remote = socket_for("probe_dst", cleanup)

        request = b"routed NAT probe"
        source.send(udp_frame(source_mac, left, SRC, VIRTUAL, 41000, 9000, request))
        answer_arp(remote, GATEWAY, RIGHT_IP, gateway_mac, right)
        wire, passed = observe_udp(remote, request, "routed NAT packet")
        require(wire[:12] == gateway_mac + right and wire[22] == 63, "Routed MACs or TTL were not updated")
        require(passed.src_ip == RIGHT_IP and passed.dst_ip == REMOTE and 6100 <= passed.src_port <= 6103
                and 9100 <= passed.dst_port <= 9103 and wire[40:42] == b"\x00\x00", "Incorrect dynamic NAT")
        states, = cli("state table")
        require(len(states["entries"]) == 1, "NAT state was not installed")

        response = b"routed NAT reply"
        remote.send(udp_frame(gateway_mac, right, REMOTE, RIGHT_IP, passed.dst_port, passed.src_port, response))
        answer_arp(source, SRC, LEFT_IP, source_mac, left)
        wire, returned = observe_udp(source, response, "routed reverse packet")
        require(wire[:12] == source_mac + left and wire[22] == 63, "Reverse MACs or TTL were not updated")
        require((returned.src_ip, returned.dst_ip, returned.src_port, returned.dst_port) ==
                (VIRTUAL, SRC, 9000, 41000), "Stored NAT state did not restore original endpoints")

        source.send(udp_frame(source_mac, left, SRC, VIRTUAL, 41000, 9000, b"expired TTL", ttl=1))
        require(receive(remote, lambda frame: is_ipv4(frame) and frame.endswith(b"expired TTL"), timeout=0.25)
                is None, "A packet with TTL 1 was forwarded")
        wait_for(lambda: cli("log packets --action drop --dst-port 9000")[0]["records"], "expired TTL log")

        ip("neigh", "replace", SRC, "lladdr", source_mac.hex(":"), "nud", "permanent", "dev", "probe_t1")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as own_service:
            own_service.bind((LEFT_IP, 7000))
            own_service.settimeout(4)
            source.send(udp_frame(source_mac, left, SRC, LEFT_IP, 41001, 7000, b"TAP request"))
            data, caller = own_service.recvfrom(1024)
            require(data == b"TAP request" and caller == (SRC, 41001), "Firewall did not deliver to paired TAP")
            own_service.sendto(b"TAP reply", caller)
            _, local = observe_udp(source, b"TAP reply", "local service response")
            require(local.src_ip == LEFT_IP and local.dst_ip == SRC and local.src_port == 7000,
                    "TAP response did not return through its own port")
            require(receive(remote, lambda frame: is_ipv4(frame) and frame.endswith(b"TAP reply"), timeout=0.25)
                    is None, "TAP response escaped through another data port")
        recorded = wait_for(lambda: cli("log packets --action pass --out local")[0]["records"], "TAP packet log")
        return {"gateway": GATEWAY, "forward_ttl": 63, "ttl_one_dropped": True, "snat_address": passed.src_ip,
                "snat_port": passed.src_port, "dnat_port": passed.dst_port, "reverse_nat": True,
                "tap_delivery": True, "tap_reply_only_on_paired_port": True, "tap_logged": bool(recorded)}


def main():
    if sys.platform != "linux" or os.geteuid() != 0:
        raise SystemExit("Run as root on Linux inside a fresh network namespace.")
    if os.path.samestat(os.stat("/proc/self/ns/net"), os.stat("/proc/1/ns/net")):
        raise SystemExit("Use sudo unshare --net -- python3 demo/routing_smoke.py")
    with tempfile.TemporaryDirectory(prefix="fw-routing-") as directory:
        result = exercise(Path(directory))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
