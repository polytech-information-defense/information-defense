#!/usr/bin/env python3
"""Verify the firewall, local management CLI, and packet log on isolated veth links."""

import argparse
import contextlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import uuid


ROOT = Path(__file__).resolve().parents[1]
SOURCE = "192.0.2.10"
DESTINATION = "192.0.2.20"
DESTINATION_MAC = "02:00:00:00:00:20"
ALLOW_PORT, DENY_PORT = 9000, 9001


def run(*args, cwd=None, check=True):
    return subprocess.run(
        args, cwd=cwd, check=check, capture_output=True, text=True, timeout=15
    )


def network(namespace, *args):
    return run("ip", "-n", namespace, *args).stdout.strip()


def wait_for(predicate, description, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(0.05)
    raise RuntimeError(f"Timed out: {description}")


def stop(process, sig=signal.SIGTERM):
    if process.poll() is None:
        process.send_signal(sig)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


@contextlib.contextmanager
def background(args, log, cwd=None, output=None):
    with contextlib.ExitStack() as streams:
        errors = streams.enter_context(log.open("wb"))
        stdout = streams.enter_context(output.open("wb")) if output is not None else errors
        process = subprocess.Popen(
            args, cwd=cwd, stdout=stdout, stderr=errors
        )
        try:
            yield process
        finally:
            stop(process)


def wait_for_service(process, path, log):
    def ready():
        if process.poll() is not None:
            raise RuntimeError(f"Service exited ({process.returncode}):\n{log.read_text(errors='replace')}")
        return path.exists() and stat.S_ISSOCK(path.stat().st_mode)

    wait_for(ready, f"listening socket {path.name}")


def configure_network(src, fw, dst):
    network(src, "link", "add", "src0", "type", "veth", "peer", "name", "fwin0", "netns", fw)
    network(dst, "link", "add", "dst0", "type", "veth", "peer", "name", "fwout0", "netns", fw)
    network(dst, "link", "set", "dst0", "address", DESTINATION_MAC)
    for namespace, interface in ((src, "src0"), (dst, "dst0"), (fw, "fwin0"), (fw, "fwout0")):
        network(namespace, "link", "set", interface, "up")
    network(src, "addr", "add", f"{SOURCE}/24", "dev", "src0")
    network(dst, "addr", "add", f"{DESTINATION}/24", "dev", "dst0")
    network(src, "neigh", "replace", DESTINATION, "lladdr", DESTINATION_MAC, "nud", "permanent", "dev", "src0")
    return network(src, "route", "get", DESTINATION)


@contextlib.contextmanager
def network_lab():
    prefix = f"fwlab-{uuid.uuid4().hex[:8]}"
    src, fw, dst = (f"{prefix}-{role}" for role in ("src", "fw", "dst"))
    with contextlib.ExitStack() as cleanup:
        for namespace in (src, fw, dst):
            run("ip", "netns", "add", namespace)
            cleanup.callback(run, "ip", "netns", "del", namespace, check=False)
        yield src, fw, dst, configure_network(src, fw, dst)


def capture_ports(path, destination=DESTINATION):
    if path.stat().st_size <= 24:
        return []
    decoded = run("tcpdump", "-Z", "nobody", "-nn", "-r", str(path)).stdout
    return [int(port) for port in re.findall(rf" > {re.escape(destination)}\.(\d+):", decoded)]


def capture_udp(temp, fw, dst, ports, prefix="", destinations=(DESTINATION,), *,
                ingress_iface="fwin0", receiver_iface="dst0"):
    port_filter = " or ".join(f"dst port {port}" for port in ports)
    host_filter = " or ".join(f"dst host {address}" for address in destinations)
    capture_filter = f"udp and ({host_filter}) and ({port_filter})"
    return capture_on_links(temp, fw, dst, ingress_iface, receiver_iface, capture_filter, prefix)


@contextlib.contextmanager
def capture_on_links(temp, fw, dst, ingress_iface, receiver_iface, capture_filter, prefix):
    with contextlib.ExitStack() as cleanup:
        paths = []
        for namespace, interface, name in ((fw, ingress_iface, "ingress"), (dst, receiver_iface, "destination")):
            path = temp / f"{prefix}{name}.pcap"
            log = temp / f"{prefix}{name}.log"
            process = cleanup.enter_context(background(
                ["ip", "netns", "exec", namespace, "tcpdump", "-Z", "nobody",
                 "--immediate-mode", "-U", "-nn", "-i", interface, "-w", "-", capture_filter],
                log, output=path,
            ))
            cleanup.callback(stop, process, signal.SIGINT)

            def ready():
                if process.poll() is not None:
                    raise RuntimeError(f"Capture exited on {interface} ({process.returncode})")
                return "listening on" in log.read_text(errors="replace").lower()

            wait_for(ready, f"capture on {interface}")
            paths.append(path)
        yield paths


def send_datagrams(src, *ports, destination=DESTINATION, source_port=None):
    send = """import socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
    if sys.argv[2]:
        sender.bind(("", int(sys.argv[2])))
    for port in sys.argv[3:]:
        sender.sendto(b'firewall lab datagram', (sys.argv[1], int(port)))
"""
    run("ip", "netns", "exec", src, sys.executable, "-c", send,
        destination, "" if source_port is None else str(source_port), *map(str, ports))


def require(condition, detail):
    if not condition:
        raise RuntimeError(detail)


def smoke(temp):
    filter_socket = temp / "filter.sock"
    log_socket = temp / "log.sock"
    policy_path = temp / "policy.json"
    shutil.copyfile(ROOT / "traffic-firewall/config/default.json", policy_path)
    python = sys.executable

    logger = [python, "-m", "fw_log", "--socket", str(log_socket), "--database", str(temp / "log.sqlite3")]
    logger_log = temp / "logger.log"
    firewall_log = temp / "filter.log"
    management = [
        python, "-m", "cli.live", "--json",
        "--filter-socket", str(filter_socket), "--log-socket", str(log_socket),
    ]

    def cli(*args):
        return json.loads(run(*management, *args, cwd=ROOT / "fw-management").stdout)

    def add(version, port, action, *options):
        return (
            "policy", "add", "--expected-version", str(version), "--in-port", "port1",
            "--proto", "udp", "--dst-port", str(port), "--action", action, *options,
        )

    def matching_packet(action, rule_id, port, expected_outputs):
        listing = cli("log", "packets", "--action", action, "--rule-id", str(rule_id))
        return next((
            record for record in listing["records"]
            if record["original"]
            and record["original"]["src_ip"] == SOURCE
            and record["original"]["dst_ip"] == DESTINATION
            and record["original"]["dst_port"] == port
            and record["in_port"] == "port1"
            and record["out_ports"] == expected_outputs
        ), None)

    def added_rule_events(expected_ids):
        events = cli("log", "events", "--code", "300", "--limit", "10")["records"]
        rule_ids = {event["details"].get("rule_id") for event in events if event["success"]}
        return events if rule_ids == expected_ids else None

    with network_lab() as (src, fw, dst, route), contextlib.ExitStack() as cleanup:
        firewall = [
            "ip", "netns", "exec", fw, python, "-m", "firewall.main",
            "--port", "port1=fwin0", "--port", "port2=fwout0",
            "--config", str(policy_path), "--api-socket", str(filter_socket),
            "--log-socket", str(log_socket), "--standalone-lab",
        ]
        with background(logger, logger_log, ROOT / "fw-log") as log_process:
            wait_for_service(log_process, log_socket, logger_log)
            filter_process = cleanup.enter_context(background(firewall, firewall_log, ROOT / "traffic-firewall"))
            wait_for_service(filter_process, filter_socket, firewall_log)

            old_policy = cli("policy", "show")
            allow = cli(*add(old_policy["version"], ALLOW_PORT, "forward", "--out-port", "port2"))
            deny = cli(*add(allow["version"], DENY_PORT, "drop"))
            effective = cli("policy", "show")
            require(effective["version"] == deny["version"] and len(effective["filter"]) == 2,
                    f"Unexpected active policy: {effective}")
            stale = run(*management, *add(old_policy["version"], 9002, "drop"),
                        cwd=ROOT / "fw-management", check=False)
            require(stale.returncode != 0 and "version_conflict" in stale.stderr,
                    f"Stale policy write was not rejected: {stale.stdout} {stale.stderr}")
            require(cli("policy", "show") == effective, "Rejected write changed the policy")
            added_ids = {allow["id"], deny["id"]}
            rule_events = wait_for(lambda: added_rule_events(added_ids), "both rule changes in the event journal")

            with capture_udp(temp, fw, dst, (ALLOW_PORT, DENY_PORT)) as (ingress_path, destination_path):
                send_datagrams(src, ALLOW_PORT, DENY_PORT)
                allowed = wait_for(lambda: matching_packet("pass", allow["id"], ALLOW_PORT, ["port2"]),
                                   "logged forwarded datagram")
                denied = wait_for(lambda: matching_packet("drop", deny["id"], DENY_PORT, []),
                                  "logged dropped datagram")
                wait_for(lambda: {ALLOW_PORT, DENY_PORT} <= set(capture_ports(ingress_path)),
                         "both datagrams in the ingress capture")
                wait_for(lambda: ALLOW_PORT in capture_ports(destination_path),
                         "allowed datagram in the destination capture")

            ingress = capture_ports(ingress_path)
            destination = capture_ports(destination_path)
            require(sorted(ingress) == [ALLOW_PORT, DENY_PORT], f"Unexpected ingress capture: {ingress}")
            require(destination == [ALLOW_PORT], f"Unexpected destination capture: {destination}")

        reopened_log = temp / "logger-restarted.log"
        with background(logger, reopened_log, ROOT / "fw-log") as log_process:
            wait_for_service(log_process, log_socket, reopened_log)
            require(
                matching_packet("pass", allow["id"], ALLOW_PORT, ["port2"]) == allowed
                and matching_packet("drop", deny["id"], DENY_PORT, []) == denied,
                "Packet journal changed after logger restart",
            )
            require(added_rule_events(added_ids) == rule_events, "Event journal changed after logger restart")

    return {
        "source_route": route,
        "active_policy_version": effective["version"],
        "stale_write": "version_conflict",
        "ingress_udp_ports": ingress,
        "destination_udp_ports": destination,
        "packet_log": [
            {"rule_id": allow["id"], "action": "pass", "dst_port": ALLOW_PORT, "out_ports": ["port2"],
             "record_id": allowed["record_id"]},
            {"rule_id": deny["id"], "action": "drop", "dst_port": DENY_PORT, "out_ports": [],
             "record_id": denied["record_id"]},
        ],
        "packet_log_persisted_after_restart": True,
        "rule_events": [
            {"code": event["code"], "rule_id": event["details"]["rule_id"], "record_id": event["record_id"]}
            for event in reversed(rule_events)
        ],
        "event_log_persisted_after_restart": True,
    }


def main(scenario=smoke, description=__doc__):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--evidence", type=Path, help="optionally save the JSON results")
    args = parser.parse_args()
    if sys.platform != "linux" or sys.version_info < (3, 13):
        parser.error("Use Linux with Python 3.13 or newer")
    if os.geteuid() != 0:
        parser.error("Root privileges are needed to create and remove lab network namespaces")
    if not all(shutil.which(tool) for tool in ("ip", "tcpdump")):
        parser.error("iproute2 and tcpdump are required")

    with tempfile.TemporaryDirectory(prefix="fw-smoke-") as directory:
        temp = Path(directory)
        try:
            result = scenario(temp)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            print(f"Smoke test failed: {error}", file=sys.stderr)
            if isinstance(error, subprocess.CalledProcessError) and error.stderr:
                print(error.stderr.rstrip(), file=sys.stderr)
            for path in sorted(temp.glob("*.log")):
                print(f"{path.name}:\n{path.read_text(errors='replace')[-3500:]}", file=sys.stderr)
            return 1

    output = json.dumps(result, indent=2)
    if args.evidence:
        args.evidence.write_text(output + "\n", encoding="utf-8")
    print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
