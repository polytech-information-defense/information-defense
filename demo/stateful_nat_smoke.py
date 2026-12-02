#!/usr/bin/env python3
"""Verify tracked and explicit return NAT on disposable Linux veth links."""

import contextlib
import json
import shutil
import subprocess
import sys
import time

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import PcapReader

from nat_smoke import TRANSLATED_SOURCE, VIRTUAL_ADDRESS, endpoints, read_capture, wire_endpoints
from smoke import (
    ALLOW_PORT,
    DESTINATION,
    DESTINATION_MAC,
    ROOT,
    SOURCE,
    background,
    capture_on_links,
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


UDP_PORTS = (49152, 8080, ALLOW_PORT, 49160)  # client, virtual, server, translated client
TCP_PORTS = (50152, 8180, 9100, 50160)


def reverse(addresses):
    return endpoints(addresses["dst_ip"], addresses["dst_port"], addresses["src_ip"], addresses["src_port"])


def flow_endpoints(ports):
    client, virtual, server, alias = ports
    original = endpoints(SOURCE, client, VIRTUAL_ADDRESS, virtual)
    translated = endpoints(TRANSLATED_SOURCE, alias, DESTINATION, server)
    return original, translated


def verify_checksums(frame, layer):
    if layer is UDP:
        require(frame[UDP].chksum != 0, "UDP checksum is missing after translation")
    rebuilt = frame.copy()
    del rebuilt[IP].chksum
    del rebuilt[layer].chksum
    decoded = Ether(bytes(rebuilt))
    require(decoded[IP].chksum == frame[IP].chksum, "Bad IPv4 checksum after translation")
    require(decoded[layer].chksum == frame[layer].chksum, f"Bad {layer.__name__} checksum after translation")


def stage_rule(cli, kind, in_port, proto, *flags):
    version = cli("policy", "show")["version"]
    reply = cli("policy", "add", "--type", kind, "--in-port", in_port, "--proto", proto,
                "--expected-version", str(version), *flags)
    require(reply["type"] == kind and reply["version"] == version + 1, "Policy update not acknowledged")
    return reply["id"]


def add_forward(cli, proto, ports):
    client, virtual, server, _alias = ports
    dnat = stage_rule(cli, "dnat", "port1", proto, "--src-ip", SOURCE, "--src-port", str(client),
                      "--dst-ip", VIRTUAL_ADDRESS, "--dst-port", str(virtual), "--action", "translate",
                      "--to-ip", DESTINATION, "--to-port", str(server))
    snat = stage_rule(cli, "snat", "port1", proto, "--src-ip", SOURCE, "--src-port", str(client),
                      "--dst-ip", DESTINATION, "--dst-port", str(server), "--out-port", "port2",
                      "--action", "translate", "--to-ip", TRANSLATED_SOURCE, "--to-port", str(ports[-1]))
    rule = stage_rule(cli, "filter", "port1", proto, "--src-ip", SOURCE, "--src-port", str(client),
                      "--dst-ip", DESTINATION, "--dst-port", str(server), "--action", "forward",
                      "--out-port", "port2", "--stateful")
    return {"rule_id": rule, "dnat_rule_id": dnat, "snat_rule_id": snat}


def add_explicit_reverse(cli, ports):
    client, virtual, server, alias = ports
    dnat = stage_rule(cli, "dnat", "port2", "udp", "--src-ip", DESTINATION, "--src-port", str(server),
                      "--dst-ip", TRANSLATED_SOURCE, "--dst-port", str(alias), "--action", "translate",
                      "--to-ip", SOURCE, "--to-port", str(client))
    snat = stage_rule(cli, "snat", "port2", "udp", "--src-ip", DESTINATION, "--src-port", str(server),
                      "--dst-ip", SOURCE, "--dst-port", str(client), "--out-port", "port1",
                      "--action", "translate", "--to-ip", VIRTUAL_ADDRESS, "--to-port", str(virtual))
    rule = stage_rule(cli, "filter", "port2", "udp", "--src-ip", DESTINATION, "--src-port", str(server),
                      "--dst-ip", SOURCE, "--dst-port", str(client), "--action", "forward", "--out-port", "port1")
    return {"rule_id": rule, "dnat_rule_id": dnat, "snat_rule_id": snat}


def packet_log(cli, addresses, in_port):
    return cli("log", "packets", "--in-port", in_port,
               "--src-ip", addresses["src_ip"], "--src-port", str(addresses["src_port"]),
               "--dst-ip", addresses["dst_ip"], "--dst-port", str(addresses["dst_port"]))["records"]


def observe_udp(temp, cli, namespaces, phase, original, translated, ids, *, reply=False, tracked=False):
    src, fw, dst = namespaces
    sender, receiver = (dst, src) if reply else (src, dst)
    in_port, out_port = ("port2", "port1") if reply else ("port1", "port2")
    ingress_iface, recv_iface = ("fwout0", "src0") if reply else ("fwin0", "dst0")
    passed = ids is not None
    previous = packet_log(cli, original, in_port)
    previous_id = previous[0]["record_id"] if previous else 0

    def new_record():
        records = packet_log(cli, original, in_port)
        return records[0] if records and records[0]["record_id"] > previous_id else None

    # Include the potential translated tuple even for a rejected datagram so
    # the receiver capture would detect either translated or unmodified output.
    capture_addresses = tuple(dict.fromkeys((original["dst_ip"], translated["dst_ip"])))
    capture_ports = tuple(dict.fromkeys((original["dst_port"], translated["dst_port"])))
    with capture_udp(temp, fw, receiver, capture_ports, prefix=f"{phase}-", destinations=capture_addresses,
                     ingress_iface=ingress_iface, receiver_iface=recv_iface) as (ingress, destination):
        send_datagrams(sender, original["dst_port"], destination=original["dst_ip"], source_port=original["src_port"])
        record = wait_for(new_record, f"journal record for {phase}")
        wait_for(lambda: read_capture(ingress), f"ingress datagram for {phase}")
        if passed:
            wait_for(lambda: read_capture(destination), f"translated datagram for {phase}")
        else:
            time.sleep(0.35)
    incoming = [wire_endpoints(frame) for frame in read_capture(ingress)]
    outgoing_frames = read_capture(destination)
    outgoing = [wire_endpoints(frame) for frame in outgoing_frames]
    require(incoming == [original] and outgoing == ([translated] if passed else []),
            f"{phase}: wrong wire endpoints: ingress {incoming}, egress {outgoing}")
    for frame in outgoing_frames:
        verify_checksums(frame, UDP)
    expected = {
        "action": "pass" if passed else "drop", "original": original,
        "translated": translated if passed else original, "in_port": in_port,
        "out_ports": [out_port] if passed else [], "connection_state": "established" if tracked else None,
        **(ids or {"rule_id": 0, "dnat_rule_id": 0, "snat_rule_id": 0}),
    }
    require(all(record.get(key) == value for key, value in expected.items()),
            f"{phase}: journal differs from the expected disposition: {record}")
    return {"ingress": incoming, "egress": outgoing, "journal": record}


def require_entry(entry, proto, original, translated, ids):
    expected = {"proto": proto, "original": original, "translated": translated,
                "in_port": "port1", "out_port": "port2", **ids}
    require(all(entry.get(key) == value for key, value in expected.items()), f"Unexpected tracked entry: {entry}")


def tcp_exchange(temp, src, dst, entries, ids, original, translated):
    server_code = """import socket, sys
with socket.socket() as listener:
    listener.settimeout(8)
    listener.bind((sys.argv[1], int(sys.argv[2])))
    listener.listen()
    print("listening", flush=True)
    connection, peer = listener.accept()
    with connection, connection.makefile("rb") as stream:
        connection.settimeout(8)
        if peer != (sys.argv[3], int(sys.argv[4])) or stream.readline() != b"ping\\n":
            raise RuntimeError("unexpected TCP peer or message")
        connection.sendall(b"pong\\n")
        if stream.read():
            raise RuntimeError("expected end of stream")
"""
    client_code = """import socket, sys, time
from pathlib import Path
endpoint = (sys.argv[1], int(sys.argv[2]))
marker = Path(sys.argv[5])
with socket.create_connection(endpoint, timeout=8, source_address=(sys.argv[3], int(sys.argv[4]))) as connection:
    with connection.makefile("rb") as stream:
        connection.sendall(b"ping\\n")
        if stream.readline() != b"pong\\n":
            raise RuntimeError("expected pong")
        print("pong", flush=True)
        deadline = time.monotonic() + 8
        while not marker.exists():
            if time.monotonic() >= deadline:
                raise TimeoutError("waiting for state inspection")
            time.sleep(0.05)
        connection.shutdown(socket.SHUT_WR)
        if stream.read():
            raise RuntimeError("expected end of stream")
"""
    client_port, virtual_port, server_port, alias_port = TCP_PORTS
    server_log, client_log = temp / "nat-tcp-server.log", temp / "nat-tcp-client.log"
    marker = temp / "nat-tcp-close"

    def started(process, pathname, expected):
        require(process.poll() is None, f"TCP endpoint exited before {expected}: {pathname.read_text()}")
        return expected in pathname.read_text()

    with background(["ip", "netns", "exec", dst, sys.executable, "-c", server_code, DESTINATION,
                     str(server_port), TRANSLATED_SOURCE, str(alias_port)], server_log) as server:
        wait_for(lambda: started(server, server_log, "listening"), "TCP server to listen")
        with background(["ip", "netns", "exec", src, sys.executable, "-c", client_code,
                         VIRTUAL_ADDRESS, str(virtual_port), SOURCE, str(client_port), str(marker)], client_log) as client:
            wait_for(lambda: started(client, client_log, "pong"), "TCP ping/pong through both translations")
            active = [entry for entry in entries() if entry["proto"] == "tcp"]
            require(len(active) == 1 and active[0]["tcp_state"] == "ESTABLISHED", f"No established TCP entry: {active}")
            require_entry(active[0], "tcp", original, translated, ids)
            marker.touch()
            require(client.wait(timeout=10) == 0 and server.wait(timeout=10) == 0, "TCP did not close normally")
            wait_for(lambda: not any(entry["proto"] == "tcp" for entry in entries()), "TCP entry to close")
    return active[0]


def tcp_capture(path, *, incoming, outgoing):
    observed = {"incoming": 0, "outgoing": 0}
    with PcapReader(str(path)) as frames:
        for frame in frames:
            if IP not in frame or TCP not in frame:
                continue
            addresses = endpoints(frame[IP].src, frame[TCP].sport, frame[IP].dst, frame[TCP].dport)
            if addresses == incoming:
                observed["incoming"] += 1
            elif addresses == outgoing:
                verify_checksums(frame, TCP)
                observed["outgoing"] += 1
            else:
                raise RuntimeError(f"Unexpected translated TCP segment on {path.name}: {addresses}")
    require(all(observed.values()), f"Missing one TCP direction in {path.name}: {observed}")
    return observed


def stateful_nat_smoke(temp):
    require(shutil.which("ethtool"), "ethtool is required for the temporary veth endpoints")
    python = sys.executable
    filter_socket, log_socket = temp / "filter.sock", temp / "log.sock"
    policy_path = temp / "policy.json"
    shutil.copyfile(ROOT / "traffic-firewall/config/default.json", policy_path)
    management = [python, "-B", "-m", "cli.live", "--json", "--filter-socket", str(filter_socket),
                  "--log-socket", str(log_socket)]

    def cli(*args):
        return json.loads(run(*management, *args, cwd=ROOT / "fw-management").stdout)

    def entries():
        return cli("state", "list")["entries"]

    with network_lab() as (src, fw, dst, _route), contextlib.ExitStack() as cleanup:
        for namespace, interface in ((src, "src0"), (dst, "dst0")):
            run("ip", "netns", "exec", namespace, "ethtool", "-K", interface, "tx", "off")
        src_mac = json.loads(network(src, "-j", "link", "show", "dev", "src0"))[0]["address"]
        network(src, "neigh", "replace", VIRTUAL_ADDRESS, "lladdr", DESTINATION_MAC,
                "nud", "permanent", "dev", "src0")
        network(dst, "neigh", "replace", TRANSLATED_SOURCE, "lladdr", src_mac,
                "nud", "permanent", "dev", "dst0")
        routes = [network(src, "route", "get", VIRTUAL_ADDRESS), network(dst, "route", "get", TRANSLATED_SOURCE)]
        logger = [python, "-B", "-m", "fw_log", "--socket", str(log_socket), "--socket-mode", "0600",
                  "--database", str(temp / "log.sqlite3")]
        firewall = ["ip", "netns", "exec", fw, python, "-B", "-m", "firewall.main", "--port", "port1=fwin0",
                    "--port", "port2=fwout0", "--config", str(policy_path), "--api-socket", str(filter_socket),
                    "--log-socket", str(log_socket), "--standalone-lab"]

        def start(args, component, name, path):
            service_log = temp / f"{name}.log"
            process = cleanup.enter_context(background(args, service_log, ROOT / component))
            wait_for_service(process, path, service_log)
            return process

        log_process = start(logger, "fw-log", "logger", log_socket)
        start(firewall, "traffic-firewall", "filter", filter_socket)
        cli("state", "set", "--enabled", "--udp-timeout", "30")
        udp_ids = add_forward(cli, "udp", UDP_PORTS)
        tcp_ids = add_forward(cli, "tcp", TCP_PORTS)
        original, translated = flow_endpoints(UDP_PORTS)
        reply, restored = reverse(translated), reverse(original)
        namespaces = (src, fw, dst)
        observations = {}

        def observe(phase, expected_original, expected_translated, ids=None, **options):
            observations[phase] = observe_udp(temp, cli, namespaces, phase, expected_original,
                                              expected_translated, ids, **options)

        observe("unsolicited_reply", reply, restored, reply=True)
        require(entries() == [], "Unsolicited return traffic created state")
        observe("udp_initiator", original, translated, udp_ids, tracked=True)
        active = entries()
        require(len(active) == 1, "Expected one tracked UDP entry")
        entry = active[0]
        require_entry(entry, "udp", original, translated, udp_ids)
        observe("incorrect_reply_port", {**reply, "src_port": reply["src_port"] + 1}, restored, reply=True)
        observe("udp_reply", reply, restored, udp_ids, reply=True, tracked=True)
        require([row["entry_id"] for row in entries()] == [entry["entry_id"]], "A new entry was created for the reply")
        require(cli("state", "delete", entry["entry_id"]) == {"removed": 1}, "The UDP state deletion failed")
        require(entries() == [], "Deleted UDP entry is still present")
        observe("reply_after_deletion", reply, restored, reply=True)

        explicit_ids = add_explicit_reverse(cli, UDP_PORTS)
        observe("explicit_reverse_without_state", reply, restored, explicit_ids, reply=True)
        require(entries() == [], "The explicit stateless reverse policy created a state entry")

        tcp_original, tcp_translated = flow_endpoints(TCP_PORTS)
        tcp_filter = "tcp and (" + " or ".join(f"port {port}" for port in TCP_PORTS) + ")"
        captures = ()
        try:
            with capture_on_links(temp, fw, dst, "fwin0", "dst0", tcp_filter, "nat-tcp-") as captures:
                tcp_entry = tcp_exchange(temp, src, dst, entries, tcp_ids, tcp_original, tcp_translated)
        except (RuntimeError, TimeoutError, subprocess.SubprocessError):
            for capture in captures:
                decoded = run("tcpdump", "-Z", "nobody", "-nn", "-vv", "-r", str(capture), check=False)
                (temp / f"{capture.stem}-decoded.log").write_text(decoded.stdout, encoding="utf-8")
            raise
        tcp_wires = {
            "client_side": tcp_capture(captures[0], incoming=tcp_original, outgoing=reverse(tcp_original)),
            "server_side": tcp_capture(captures[1], incoming=reverse(tcp_translated), outgoing=tcp_translated),
        }

        def established_record(before, after, port):
            return next((row for row in packet_log(cli, before, port) if row["connection_state"] == "established"
                         and row["translated"] == after and all(row[name] == value for name, value in tcp_ids.items())), None)

        tcp_logs = [wait_for(lambda: established_record(tcp_original, tcp_translated, "port1"), "forward TCP record"),
                    wait_for(lambda: established_record(reverse(tcp_translated), reverse(tcp_original), "port2"),
                             "return TCP record")]
        audit = cli("log", "events", "--code", "407")["records"]
        require(any(row["success"] and row["details"] == {"entry_id": entry["entry_id"], "removed": 1}
                    for row in audit), "State deletion was not audited")
        stop(log_process)
        start(logger, "fw-log", "logger-restarted", log_socket)
        retained = [value["journal"] for value in observations.values()] + tcp_logs
        require(all(row in packet_log(cli, row["original"], row["in_port"]) for row in retained)
                and cli("log", "events", "--code", "407")["records"] == audit,
                "Packet or event journal changed after logger restart")

    return {
        "routes": routes,
        "udp_entry": entry,
        "udp_observations": observations,
        "udp_ipv4_transport_checksums_valid": True,
        "state_deletion_audit": audit,
        "tcp_exchange": "ping/pong",
        "tcp_entry": tcp_entry,
        "tcp_captures": tcp_wires,
        "tcp_ipv4_transport_checksums_valid": True,
        "tcp_journal": tcp_logs,
        "tcp_entry_removed_after_close": True,
        "journals_persisted_after_restart": True,
    }


if __name__ == "__main__":
    raise SystemExit(main(stateful_nat_smoke, __doc__))
