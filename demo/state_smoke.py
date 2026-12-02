#!/usr/bin/env python3
"""Verify UDP and TCP connection tracking on an isolated Linux lab without NAT."""

import contextlib
import json
import shutil
import sys
import time

from smoke import (
    ALLOW_PORT,
    DESTINATION,
    ROOT,
    SOURCE,
    background,
    capture_on_links,
    capture_ports,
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


CLIENT_PORT = 49152
TCP_PORT = 9100
EXPIRY_SECONDS = 3


def tcp_exchange(temp, src, dst, entries, rule_id):
    server_code = """import socket, sys
with socket.socket() as listener:
    listener.settimeout(8)
    listener.bind((sys.argv[1], int(sys.argv[2])))
    listener.listen()
    print("listening", flush=True)
    connection, _ = listener.accept()
    with connection, connection.makefile("rb") as stream:
        connection.settimeout(8)
        if stream.readline() != b"ping\\n":
            raise RuntimeError("expected ping")
        connection.sendall(b"pong\\n")
        if stream.read():
            raise RuntimeError("expected end of stream")
"""
    client_code = """import socket, sys, time
from pathlib import Path
permit_close = Path(sys.argv[3])
with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=8) as connection:
    with connection.makefile("rb") as stream:
        connection.sendall(b"ping\\n")
        if stream.readline() != b"pong\\n":
            raise RuntimeError("expected pong")
        print("pong", flush=True)
        deadline = time.monotonic() + 8
        while not permit_close.exists():
            if time.monotonic() >= deadline:
                raise TimeoutError("waiting for state inspection")
            time.sleep(0.05)
        connection.shutdown(socket.SHUT_WR)
        if stream.read():
            raise RuntimeError("expected end of stream")
"""
    server_log, client_log = temp / "tcp-server.log", temp / "tcp-client.log"
    permit_close = temp / "close-tcp"

    def started(process, pathname, expected):
        require(process.poll() is None, f"TCP exchange exited before {expected}: {pathname.read_text()}")
        return expected in pathname.read_text()

    with background(["ip", "netns", "exec", dst, sys.executable, "-c", server_code,
                     DESTINATION, str(TCP_PORT)], server_log) as server:
        wait_for(lambda: started(server, server_log, "listening"), "TCP server to listen")
        with background(["ip", "netns", "exec", src, sys.executable, "-c", client_code,
                         DESTINATION, str(TCP_PORT), str(permit_close)], client_log) as client:
            wait_for(lambda: started(client, client_log, "pong"), "TCP application reply")
            table = [entry for entry in entries() if entry["proto"] == "tcp"]
            require(len(table) == 1 and table[0]["rule_id"] == rule_id
                    and table[0]["tcp_state"] == "ESTABLISHED"
                    and table[0]["in_port"] == "port1" and table[0]["out_port"] == "port2",
                    f"Didn't observe the established TCP connection: {table}")
            permit_close.touch()
            require(client.wait(timeout=10) == 0 and server.wait(timeout=10) == 0,
                    "TCP exchange did not close normally")
            wait_for(lambda: not any(entry["proto"] == "tcp" for entry in entries()),
                     "closed TCP entry to disappear")
    return {"exchange": "ping/pong", "active_entry": table[0], "entry_removed_after_close": True}


def state_smoke(temp):
    require(shutil.which("ethtool"), "ethtool is required for the temporary veth endpoints")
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

    def entries():
        return cli("state", "list")["entries"]

    evidence = {}
    with network_lab() as (src, fw, dst, forward_route), contextlib.ExitStack() as cleanup:
        # The userspace relay forwards bytes. A checksum pending in a veth skb
        # would lose that metadata when the frame is sent through AF_PACKET.
        for namespace, interface in ((src, "src0"), (dst, "dst0")):
            run("ip", "netns", "exec", namespace, "ethtool", "-K", interface, "tx", "off")
        source_mac = json.loads(network(src, "-j", "link", "show", "dev", "src0"))[0]["address"]
        network(dst, "neigh", "replace", SOURCE, "lladdr", source_mac, "nud", "permanent", "dev", "dst0")
        reverse_route = network(dst, "route", "get", SOURCE)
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

        settings = cli("state", "set", "--enabled", "--udp-timeout", "20")
        require(settings["enabled"] and settings["timeouts"]["udp"] == 20,
                f"Unexpected connection-tracking settings: {settings}")
        version = cli("policy", "show")["version"]
        rule = cli("policy", "add", "--expected-version", str(version), "--in-port", "port1",
                   "--proto", "udp", "--src-ip", SOURCE, "--dst-ip", DESTINATION,
                   "--dst-port", str(ALLOW_PORT), "--action", "forward", "--out-port", "port2", "--stateful")
        rule_id = rule["id"]

        def observe(phase, *, reverse=False, passed=True, tracked=False, reply_port=ALLOW_PORT):
            if reverse:
                sender, receiver, address = dst, src, SOURCE
                ingress, target_iface, in_port, out_port = "fwout0", "src0", "port2", "port1"
                sport, dport = reply_port, CLIENT_PORT
            else:
                sender, receiver, address = src, dst, DESTINATION
                ingress, target_iface, in_port, out_port = "fwin0", "dst0", "port1", "port2"
                sport, dport = CLIENT_PORT, ALLOW_PORT
            query = ("log", "packets", "--in-port", in_port, "--dst-ip", address,
                     "--src-port", str(sport), "--dst-port", str(dport), "--limit", "1")
            previous = cli(*query)["records"]
            previous_id = previous[0]["record_id"] if previous else 0

            def updated_record():
                records = cli(*query)["records"]
                return records[0] if records and records[0]["record_id"] > previous_id else None

            with capture_udp(temp, fw, receiver, (dport,), prefix=f"{phase}-", destinations=(address,),
                             ingress_iface=ingress, receiver_iface=target_iface) as (incoming, outgoing):
                send_datagrams(sender, dport, destination=address, source_port=sport)
                record = wait_for(updated_record, f"packet log entry for {phase}")
                wait_for(lambda: capture_ports(incoming, address), f"ingress datagram for {phase}")
                if passed:
                    wait_for(lambda: capture_ports(outgoing, address), f"delivered datagram for {phase}")
                else:
                    time.sleep(0.35)
            input_ports = capture_ports(incoming, address)
            output_ports = capture_ports(outgoing, address)
            require(input_ports == [dport] and output_ports == ([dport] if passed else []),
                    f"{phase}: expected ingress and delivery decision, got {input_ports}, {output_ports}")
            expected = {"action": "pass" if passed else "drop", "rule_id": rule_id if passed else 0,
                        "out_ports": [out_port] if passed else [],
                        "connection_state": "established" if tracked else None}
            require(all(record.get(key) == value for key, value in expected.items()),
                    f"{phase}: unexpected journal entry: {record}")
            require(record["original"] == record["translated"]
                    and record["dnat_rule_id"] == 0 and record["snat_rule_id"] == 0,
                    f"{phase}: unexpected translation: {record}")
            evidence[phase] = {
                "ingress_udp_ports": input_ports, "receiver_udp_ports": output_ports,
                "entry": {"record_id": record["record_id"], **expected},
            }

        observe("reply_before_initiation", reverse=True, passed=False)
        require(entries() == [], "Unsolicited return traffic created an entry")
        observe("initiator", tracked=True)
        active = entries()
        require(len(active) == 1, f"Expected one UDP entry: {active}")
        entry = active[0]
        original = {"src_ip": SOURCE, "src_port": CLIENT_PORT, "dst_ip": DESTINATION, "dst_port": ALLOW_PORT}
        require(entry["proto"] == "udp" and entry["original"] == entry["translated"] == original
                and entry["rule_id"] == rule_id and entry["in_port"] == "port1" and entry["out_port"] == "port2"
                and entry["remaining_seconds"] > 0, f"Unexpected UDP entry: {entry}")

        observe("reply_wrong_source_port", reverse=True, passed=False, reply_port=ALLOW_PORT + 1)
        observe("reply_with_entry", reverse=True, tracked=True)
        require([row["entry_id"] for row in entries()] == [entry["entry_id"]],
                "A reply should use the existing entry")
        require(cli("state", "delete", entry["entry_id"])["removed"] == 1 and entries() == [],
                "Explicit deletion failed")
        observe("reply_after_deletion", reverse=True, passed=False)

        settings = cli("state", "set", "--udp-timeout", str(EXPIRY_SECONDS))
        require(settings["enabled"] and settings["timeouts"]["udp"] == EXPIRY_SECONDS,
                "UDP timeout update did not take effect")
        observe("initiator_with_short_timeout", tracked=True)
        require(len(entries()) == 1, "Didn't observe the short-lived entry before expiry")
        wait_for(lambda: entries() == [], "UDP entry to expire")
        observe("reply_after_expiry", reverse=True, passed=False)

        cli("state", "set", "--udp-timeout", "20")
        observe("initiator_before_disable", tracked=True)
        require(len(entries()) == 1, "Didn't observe an active entry before disabling")
        settings = cli("state", "set", "--disabled")
        require(not settings["enabled"] and entries() == [], "Disabling must clear the table")
        observe("initiation_while_disabled")
        require(entries() == [], "Disabled tracking created an entry")
        observe("reply_while_disabled", reverse=True, passed=False)
        require(cli("state", "clear")["removed"] == 0, "Empty state table was not reported as empty")

        settings = cli("state", "set", "--enabled")
        observe("initiator_after_enable", tracked=True)
        require(cli("state", "clear")["removed"] == 1 and entries() == [], "Clearing a live entry failed")
        observe("initiator_before_restart", tracked=True)
        require(len(entries()) == 1, "Didn't observe an active entry before restart")
        stop(process)
        start_service(firewall, "traffic-firewall", "filter-restarted", filter_socket)
        require(cli("state", "config") == settings and entries() == [],
                "Settings must survive restart while the state table starts empty")
        policy = cli("policy", "show")
        require(policy["filter"][0]["stateful"] is True,
                "The policy lost its tracking flag after restart")
        tcp_rule = cli("policy", "add", "--expected-version", str(policy["version"]), "--in-port", "port1",
                       "--proto", "tcp", "--src-ip", SOURCE, "--dst-ip", DESTINATION,
                       "--dst-port", str(TCP_PORT), "--action", "forward", "--out-port", "port2", "--stateful")
        with capture_on_links(temp, fw, dst, "fwin0", "dst0", f"tcp port {TCP_PORT}", "tcp-") as captures:
            try:
                tcp = tcp_exchange(temp, src, dst, entries, tcp_rule["id"])
            except (RuntimeError, TimeoutError):
                for capture in captures:
                    decoded = run("tcpdump", "-Z", "nobody", "-nn", "-vv", "-r", str(capture), check=False)
                    (temp / f"{capture.stem}-decoded.log").write_text(decoded.stdout, encoding="utf-8")
                raise

        audit = []
        for code in (405, 406, 407):
            records = cli("log", "events", "--code", str(code))["records"]
            audit.extend({"record_id": record["record_id"], "code": code, "details": record["details"]}
                         for record in records if record["success"])
        audit.sort(key=lambda record: record["record_id"])
        require([record["details"]["enabled"] for record in audit if record["code"] == 405]
                == [True, False, True], "State enable/disable audit events do not match")
        require(any(record["code"] == 406 and record["details"]["timeouts"]["udp"] == EXPIRY_SECONDS
                    for record in audit), "UDP timeout change is missing from the event journal")
        deletions = [record["details"] for record in audit if record["code"] == 407]
        require(deletions == [{"entry_id": entry["entry_id"], "removed": 1}, {"removed": 1}],
                f"State delete/clear audit events do not match: {deletions}")

    return {
        "forward_route": forward_route,
        "reverse_route": reverse_route,
        "filter_rule_id": rule_id,
        "connection_entry": entry,
        "observations": evidence,
        "udp_expiry_seconds": EXPIRY_SECONDS,
        "settings_persisted_after_restart": True,
        "entries_cleared_on_restart": True,
        "tcp": tcp,
        "state_audit": audit,
    }


if __name__ == "__main__":
    raise SystemExit(main(state_smoke, __doc__))
