#!/usr/bin/env python3
"""Verify fixed DNAT and SNAT in the forward direction on isolated veth links."""

import contextlib
import json
import shutil
import sys

from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import PcapReader

from smoke import (
    ALLOW_PORT,
    DENY_PORT,
    DESTINATION,
    DESTINATION_MAC,
    ROOT,
    SOURCE,
    background,
    capture_udp,
    main,
    network,
    network_lab,
    require,
    run,
    send_datagrams,
    stop,
    wait_for,
    wait_for_service,
)


VIRTUAL_ADDRESS = "192.0.2.99"
TRANSLATED_SOURCE = "192.0.2.30"
SOURCE_PORT, TRANSLATED_SOURCE_PORT = 49152, 49160
VIRTUAL_ALLOW_PORT, VIRTUAL_DENY_PORT = 8080, 8081


def endpoints(src_ip, src_port, dst_ip, dst_port):
    return {"src_ip": src_ip, "src_port": src_port, "dst_ip": dst_ip, "dst_port": dst_port}


def read_capture(path):
    if path.stat().st_size <= 24:
        return []
    frames = []
    with PcapReader(str(path)) as packets:
        for frame in packets:
            if UDP not in frame or IP not in frame:
                continue
            frames.append(frame)
    return frames


def wire_endpoints(frame):
    return endpoints(frame[IP].src, frame[UDP].sport, frame[IP].dst, frame[UDP].dport)


def verify_checksums(frame):
    require(frame[UDP].chksum != 0, "UDP checksum is missing from the translated frame")
    rebuilt = frame.copy()
    del rebuilt[IP].chksum
    del rebuilt[UDP].chksum
    decoded = Ether(bytes(rebuilt))
    require(decoded[IP].chksum == frame[IP].chksum, "Incorrect IPv4 checksum on the translated frame")
    require(decoded[UDP].chksum == frame[UDP].chksum, "Incorrect UDP checksum on the translated frame")


def nat_smoke(temp):
    python = sys.executable
    filter_socket = temp / "filter.sock"
    log_socket = temp / "log.sock"
    policy_path = temp / "policy.json"
    shutil.copyfile(ROOT / "traffic-firewall/config/default.json", policy_path)
    management = [
        python, "-m", "cli.live", "--json",
        "--filter-socket", str(filter_socket), "--log-socket", str(log_socket),
    ]

    def cli(*args):
        return json.loads(run(*management, *args, cwd=ROOT / "fw-management").stdout)

    with network_lab() as (src, fw, dst, _route), contextlib.ExitStack() as cleanup:
        network(src, "neigh", "replace", VIRTUAL_ADDRESS, "lladdr", DESTINATION_MAC,
                "nud", "permanent", "dev", "src0")
        route = network(src, "route", "get", VIRTUAL_ADDRESS)
        logger = [python, "-m", "fw_log", "--socket", str(log_socket),
                  "--database", str(temp / "log.sqlite3"), "--socket-mode", "0600"]
        firewall = [
            "ip", "netns", "exec", fw, python, "-m", "firewall.main",
            "--port", "port1=fwin0", "--port", "port2=fwout0", "--config", str(policy_path),
            "--api-socket", str(filter_socket), "--log-socket", str(log_socket), "--standalone-lab",
        ]

        def start_service(args, component, name, path):
            service_log = temp / f"{name}.log"
            process = cleanup.enter_context(background(args, service_log, ROOT / component))
            wait_for_service(process, path, service_log)
            return process

        start_service(logger, "fw-log", "logger", log_socket)
        process = start_service(firewall, "traffic-firewall", "filter", filter_socket)

        version = cli("policy", "show")["version"]

        def add(kind, *flags):
            nonlocal version
            added = cli("policy", "add", "--type", kind, "--expected-version", str(version),
                        "--in-port", "port1", "--proto", "udp", *flags)
            require(added["type"] == kind and added["version"] == version + 1,
                    f"Unexpected policy mutation reply: {added}")
            version = added["version"]
            return added["id"]

        dnat_rules = [
            add("dnat", "--dst-ip", VIRTUAL_ADDRESS, "--dst-port", str(public),
                "--action", "translate", "--to-ip", DESTINATION, "--to-port", str(internal))
            for public, internal in ((VIRTUAL_ALLOW_PORT, ALLOW_PORT), (VIRTUAL_DENY_PORT, DENY_PORT))
        ]
        snat_rule = add("snat", "--src-ip", SOURCE, "--dst-ip", DESTINATION, "--out-port", "port2",
                        "--action", "translate", "--to-ip", TRANSLATED_SOURCE,
                        "--to-port", str(TRANSLATED_SOURCE_PORT))
        allow_rule = add("filter", "--src-ip", SOURCE, "--dst-ip", DESTINATION,
                         "--dst-port", str(ALLOW_PORT), "--action", "forward", "--out-port", "port2")
        deny_rule = add("filter", "--src-ip", SOURCE, "--dst-ip", DESTINATION,
                        "--dst-port", str(DENY_PORT), "--action", "drop")
        policy = cli("policy", "show")
        require(policy["version"] == version, "The active policy version differs from the accepted version")
        require([len(policy[kind]) for kind in ("filter", "dnat", "snat")] == [2, 2, 1],
                f"Expected three separate rule tables: {policy}")

        original_allow = endpoints(SOURCE, SOURCE_PORT, VIRTUAL_ADDRESS, VIRTUAL_ALLOW_PORT)
        original_deny = endpoints(SOURCE, SOURCE_PORT, VIRTUAL_ADDRESS, VIRTUAL_DENY_PORT)
        after_allow = endpoints(TRANSLATED_SOURCE, TRANSLATED_SOURCE_PORT, DESTINATION, ALLOW_PORT)
        after_deny = endpoints(SOURCE, SOURCE_PORT, DESTINATION, DENY_PORT)

        def packet_record(action, rule, address_view, address):
            data = cli("log", "packets", "--action", action, "--rule-id", str(rule),
                       "--address-view", address_view, "--dst-ip", address["dst_ip"],
                       "--dst-port", str(address["dst_port"]))
            return data["records"][0] if len(data["records"]) == 1 else None

        ports = (VIRTUAL_ALLOW_PORT, VIRTUAL_DENY_PORT, ALLOW_PORT, DENY_PORT)
        with capture_udp(temp, fw, dst, ports, destinations=(VIRTUAL_ADDRESS, DESTINATION)) as (ingress_path, output_path):
            send_datagrams(src, VIRTUAL_ALLOW_PORT, VIRTUAL_DENY_PORT,
                           destination=VIRTUAL_ADDRESS, source_port=SOURCE_PORT)
            allowed = wait_for(lambda: packet_record("pass", allow_rule, "translated", after_allow),
                               "journal record for the translated allowed packet")
            denied = wait_for(lambda: packet_record("drop", deny_rule, "original", original_deny),
                              "journal record for the packet denied after DNAT")
            wait_for(lambda: len(read_capture(ingress_path)) >= 2, "both ingress datagrams")
            wait_for(lambda: read_capture(output_path), "translated datagram at destination")

        ingress = [wire_endpoints(frame) for frame in read_capture(ingress_path)]
        output = read_capture(output_path)
        require(len(ingress) == 2 and original_allow in ingress and original_deny in ingress,
                f"Unexpected ingress datagrams: {ingress}")
        require(len(output) == 1 and wire_endpoints(output[0]) == after_allow,
                f"Unexpected destination datagrams: {[wire_endpoints(frame) for frame in output]}")
        verify_checksums(output[0])

        for record, original, translated, dnat, snat, output_ports in (
            (allowed, original_allow, after_allow, dnat_rules[0], snat_rule, ["port2"]),
            (denied, original_deny, after_deny, dnat_rules[1], 0, []),
        ):
            expected = {"original": original, "translated": translated, "in_port": "port1",
                        "out_ports": output_ports, "dnat_rule_id": dnat, "snat_rule_id": snat}
            require(all(record.get(key) == value for key, value in expected.items()),
                    f"Journal did not record the correct stage result: {record}")
        require(packet_record("pass", allow_rule, "original", original_allow) == allowed,
                "Original and translated searches should retrieve the same packet")

        def nat_events():
            records = cli("log", "events", "--code", "305")["records"]
            names = {(record["details"]["rule_type"], record["details"]["rule_id"])
                     for record in records if record["success"]}
            return records if names == {("dnat", dnat_rules[0]), ("dnat", dnat_rules[1]), ("snat", snat_rule)} else None

        events = wait_for(nat_events, "audit records for the three NAT rules")
        stop(process)
        start_service(firewall, "traffic-firewall", "filter-restarted", filter_socket)
        require(cli("policy", "show") == policy, "The NAT policy changed after filter restart")

    return {
        "source_route": route,
        "policy_version": version,
        "ingress_packets": ingress,
        "destination_packets": [wire_endpoints(frame) for frame in output],
        "destination_ipv4_udp_checksums_valid": True,
        "packet_log": [allowed, denied],
        "nat_rule_events": [
            {"record_id": record["record_id"], "code": record["code"], **record["details"]}
            for record in reversed(events)
        ],
        "policy_persisted_after_restart": True,
    }


if __name__ == "__main__":
    raise SystemExit(main(nat_smoke, __doc__))
