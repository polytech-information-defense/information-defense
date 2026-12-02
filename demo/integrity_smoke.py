#!/usr/bin/env python3
"""Verify integrity-driven blocking and recovery on the isolated Linux lab."""

import contextlib
from hashlib import sha256
import json
import shutil
import sys
import time

from smoke import (
    ALLOW_PORT,
    ROOT,
    background,
    capture_ports,
    capture_udp,
    main,
    network_lab,
    require,
    run,
    send_datagrams,
    stop,
    wait_for,
    wait_for_service,
)


def observe_datagram(temp, src, fw, dst, phase, passed):
    with capture_udp(temp, fw, dst, (ALLOW_PORT,), prefix=f"{phase}-") as (ingress, destination):
        send_datagrams(src, ALLOW_PORT)
        wait_for(lambda: ALLOW_PORT in capture_ports(ingress), f"ingress datagram in {phase}")
        if passed:
            wait_for(lambda: ALLOW_PORT in capture_ports(destination), f"forwarded datagram in {phase}")
        else:
            # Keep the destination capture open briefly after ingress is observed.
            time.sleep(0.4)

    incoming = capture_ports(ingress)
    outgoing = capture_ports(destination)
    expected = [ALLOW_PORT] if passed else []
    require(incoming == [ALLOW_PORT] and outgoing == expected,
            f"{phase}: ingress {incoming}, destination {outgoing}, expected destination {expected}")
    return {"ingress_udp_ports": incoming, "destination_udp_ports": outgoing}


def prepare_integrity(temp, filter_socket, log_socket, integrity_socket):
    controlled_file = temp / "fixture.conf"
    controlled_file.write_text("mode=training\n", encoding="utf-8")
    manifest = temp / "manifest.json"
    manifest.write_text(json.dumps({
        "static": [str(controlled_file)], "config": [], "exclude": [],
    }), encoding="utf-8")
    config = temp / "integrity.json"
    config.write_text(json.dumps({
        "manifest_path": str(manifest),
        "state_dir": str(temp / "integrity-state"),
        "socket_path": str(integrity_socket),
        "socket_group": None,
        "filter_socket": str(filter_socket),
        "log_socket": str(log_socket),
        "emergency_stop_units": [],
        "os_check": {"enabled": False},
        "request_timeout_s": 1,
    }), encoding="utf-8")
    return controlled_file, config


def integrity_smoke(temp):
    python = sys.executable
    filter_socket = temp / "filter.sock"
    log_socket = temp / "log.sock"
    integrity_socket = temp / "integrity.sock"
    policy_path = temp / "policy.json"
    shutil.copyfile(ROOT / "traffic-firewall/config/default.json", policy_path)
    fixture, config = prepare_integrity(temp, filter_socket, log_socket, integrity_socket)
    original_digest = sha256(fixture.read_bytes()).hexdigest()

    management = [
        python, "-m", "cli.live", "--json", "--filter-socket", str(filter_socket),
        "--log-socket", str(log_socket), "--integrity-socket", str(integrity_socket),
    ]

    def cli(*args):
        return json.loads(run(*management, *args, cwd=ROOT / "fw-management").stdout)

    def require_gate(emergency):
        status = cli("policy", "status")
        require(status["emergency"] is emergency, f"Unexpected filter gate state: {status}")
        return status

    phases = {}
    with network_lab() as (src, fw, dst, route), contextlib.ExitStack() as cleanup:
        def start_service(args, component, name, path):
            service_log = temp / f"{name}.log"
            process = cleanup.enter_context(background(args, service_log, ROOT / component))
            wait_for_service(process, path, service_log)
            return process

        logger = [python, "-m", "fw_log", "--socket", str(log_socket),
                  "--database", str(temp / "log.sqlite3"), "--socket-mode", "0600"]
        firewall = [
            "ip", "netns", "exec", fw, python, "-m", "firewall.main",
            "--port", "port1=fwin0", "--port", "port2=fwout0", "--config", str(policy_path),
            "--api-socket", str(filter_socket), "--log-socket", str(log_socket),
            "--standalone-lab", "--integrity-controlled",
        ]
        integrity = ["ip", "netns", "exec", fw, python, "-m", "fw_integrity",
                     "--config", str(config), "--lab"]
        start_service(logger, "fw-log", "logger", log_socket)
        run(*integrity, "init", cwd=ROOT / "fw-integrity")
        filtering_process = start_service(firewall, "traffic-firewall", "filter", filter_socket)

        policy = cli("policy", "show")
        rule = cli("policy", "add", "--expected-version", str(policy["version"]),
                   "--in-port", "port1", "--proto", "udp", "--dst-port", str(ALLOW_PORT),
                   "--action", "forward", "--out-port", "port2")
        require_gate(True)
        phases["before_first_check"] = observe_datagram(temp, src, fw, dst, "before-first-check", False)

        integrity_process = start_service([*integrity, "run"], "fw-integrity", "integrity", integrity_socket)

        def startup_check(mode, ok):
            status = cli("integrity", "status")
            check = status.get("last_check") or {}
            return status["mode"] == mode and check.get("trigger") == "startup" and check.get("ok") is ok

        wait_for(lambda: startup_check("normal", True)
                 and cli("policy", "status")["emergency"] is False, "clean startup and filter release")
        phases["after_clean_startup"] = observe_datagram(temp, src, fw, dst, "clean-startup", True)

        fixture.write_text("mode=modified\n", encoding="utf-8")
        altered_digest = sha256(fixture.read_bytes()).hexdigest()
        require(altered_digest != original_digest, "The fixture did not change")
        check = cli("integrity", "check")
        require(check["ok"] is False and check["mode"] == "emergency", f"Violation was not handled: {check}")
        violations = cli("integrity", "violations")["violations"]
        require(any(item["path"] == str(fixture) and item["reason"] == "modified" for item in violations),
                f"The modified fixture is missing from the violations: {violations}")
        require_gate(True)
        phases["after_violation"] = observe_datagram(temp, src, fw, dst, "violation", False)

        stop(integrity_process)
        stop(filtering_process)
        start_service(firewall, "traffic-firewall", "filter-restarted", filter_socket)
        require(require_gate(True)["version"] == rule["version"], "Restart changed the active policy")
        start_service([*integrity, "run"], "fw-integrity", "integrity-restarted", integrity_socket)
        wait_for(lambda: startup_check("emergency", False), "startup with the changed file")
        require_gate(True)
        phases["after_corrupt_restart"] = observe_datagram(temp, src, fw, dst, "corrupt-restart", False)

        restored = cli("integrity", "restore", "--path", str(fixture))
        require(restored["restored"] == [str(fixture)] and not restored["failed"],
                f"Recovery did not restore the fixture: {restored}")
        restored_digest = sha256(fixture.read_bytes()).hexdigest()
        require(restored_digest == original_digest, "Restored SHA-256 differs from the original")
        require_gate(True)
        phases["after_restore_before_check"] = observe_datagram(temp, src, fw, dst, "before-recheck", False)

        check = cli("integrity", "check")
        require(check["ok"] is True and check["mode"] == "normal", f"Recovery check failed: {check}")
        require_gate(False)
        phases["after_successful_recheck"] = observe_datagram(temp, src, fw, dst, "successful-recheck", True)

        def transition_events():
            records = cli("log", "events", "--limit", "30")["records"]
            return [event for event in reversed(records) if event["subsystem"] == "integrity"]

        events = transition_events()
        required_events = [(500, True), (501, False), (502, True), (503, True), (504, True)]
        observed_events = [(event["code"], event["success"]) for event in events]
        remaining = iter(observed_events)
        require(all(item in remaining for item in required_events),
                f"Missing or out-of-order integrity events: {observed_events}")

    return {
        "source_route": route,
        "rule_id": rule["id"],
        "policy_version": rule["version"],
        "controlled_file": fixture.name,
        "file_sha256": {"original": original_digest, "changed": altered_digest, "restored": restored_digest},
        "packet_captures": phases,
        "integrity_events": [
            {"record_id": event["record_id"], "code": event["code"], "success": event["success"]}
            for event in events
        ],
    }


if __name__ == "__main__":
    raise SystemExit(main(integrity_smoke, __doc__))
