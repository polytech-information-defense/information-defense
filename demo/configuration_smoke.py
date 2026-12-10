#!/usr/bin/env python3
"""Verify saved and default configuration through authenticated CLI and HTTPS."""

import contextlib
from hashlib import sha256
import json
import sqlite3
import stat

from management_smoke import management_smoke, terminal
from integrity_smoke import observe_datagram
from smoke import main, require


@contextlib.contextmanager
def fail_logging_write(database):
    with contextlib.closing(sqlite3.connect(database)) as connection, connection:
        connection.execute("""
            CREATE TRIGGER lab_reject_limits BEFORE UPDATE ON limits
            BEGIN SELECT RAISE(ABORT, 'lab failure'); END
        """)
    try:
        yield
    finally:
        with contextlib.closing(sqlite3.connect(database)) as connection, connection:
            connection.execute("DROP TRIGGER lab_reject_limits")


def verify_configuration(temp, browser, cli_socket, cli_user, admin_password, operator_password, controls):
    saved_file = controls["config_file"]

    def current():
        return browser.api("GET", "/api/config/current")

    def apply(source, version, **options):
        return browser.api("POST", "/api/config/apply",
                           {"source": source, "expected_version": version, "confirm": True}, **options)

    browser.api("GET", "/api/config/saved", status=404, error="not_found")
    require("Конфигурация" in browser.request("GET", "/config")["body"], "Missing configuration page")
    require(browser.api("POST", "/api/state-config", {"enabled": True, "timeouts": {"udp": 39}})
            ["timeouts"]["udp"] == 39, "Failed to set the initial state timeout")
    browser.api("POST", "/api/journal-limits", {"packet_limit": 76})
    require(controls["set_period"](17)["period_min"] == 17, "Failed to set the initial integrity period")

    for kind, address in (("dnat", "192.0.2.40"), ("snat", "192.0.2.41")):
        version = current()["policy_version"]
        browser.api("POST", "/api/policy/add", {
            "expected_version": version,
            "rule": {"type": kind, "action": "translate", "to_ip": address,
                     "criteria": {"proto": "udp", "dst_port": 9007}},
        })

    with terminal(cli_socket, cli_user, temp / "cli-config-reader.log") as reader:
        require(reader.send(admin_password)["role"] == "ro", "The configuration viewer must be read-only")
        previous = current()
        require(reader.send("config show") == previous, "Active snapshot differs between clients")
        reader.send("config save", error="forbidden")
        reader.send("config apply", error="forbidden")
        reader.send("config default", error="forbidden")
        reader.send(f"config apply default --expected-version {previous['policy_version']} --confirm",
                    error="forbidden")
        save_form = browser.request("POST", "/config/save", {}, form=True)
        require(save_form["status"] == 303, "The configuration save form did not accept the snapshot")
        saved = browser.api("GET", "/api/config/saved")
        require(reader.send("config show --saved") == reader.send("config show saved") == saved
                and saved["config"] == previous["config"],
                "The saved snapshot differs from the active snapshot")
        accounts = reader.send("account list")["users"]
        reader.send("logout")
    require(stat.S_IMODE(saved_file.stat().st_mode) == 0o600, "The snapshot file is not private")
    saved_bytes = saved_file.read_bytes()
    require(json.loads(saved_bytes)["config"] == saved["config"], "Missing persistent snapshot")
    require(b'password' not in saved_bytes and b'digest' not in saved_bytes, "The snapshot includes account secrets")

    browser.api("POST", "/api/config/apply", {"source": "default", "expected_version": previous["policy_version"]},
                status=400, error="confirmation_required")
    apply("default", previous["policy_version"] - 1, status=409, error="version_conflict")
    require(current() == previous, "A rejected request changed the active configuration")
    invalid = json.loads(saved_bytes)
    invalid["config"]["conntrack"]["enabled"] = "true"
    saved_file.write_text(json.dumps(invalid), encoding="utf-8")
    try:
        apply("saved", previous["policy_version"], status=409, error="invalid_config")
        require(current() == previous, "An invalid saved snapshot changed active settings")
    finally:
        saved_file.write_bytes(saved_bytes)

    with fail_logging_write(controls["log_database"]):
        response = browser.request("POST", "/api/config/apply",
                                   {"source": "default", "expected_version": previous["policy_version"], "confirm": True})
        require(json.loads(response["body"])["error"]["code"] == "storage_error", "Expected a synchronous logger failure")
        rolled_back = current()
        require(rolled_back["config"] == previous["config"]
                and rolled_back["policy_version"] > previous["policy_version"], "Prior settings were not restored")
        require(saved_file.read_bytes() == saved_bytes, "Rollback modified the saved file")

    reset = apply("default", rolled_back["policy_version"])
    default_config = reset["config"]
    require(all(default_config[kind] == [] for kind in ("filter", "dnat", "snat"))
            and default_config["conntrack"]["enabled"]
            and default_config["logging"]["packet_limit"] == 100000
            and default_config["integrity"] == {"period_min": 10}
            and default_config["sessions"] == {"idle_seconds": 900}, "Unexpected factory settings")
    require(current()["config"] == default_config, "Default snapshot was not applied")
    default_packet = observe_datagram(temp, *controls["test_network"], "default-policy", False)

    restored = apply("saved", reset["policy_version"])
    require(restored["config"] == saved["config"] and current()["config"] == saved["config"],
            "Applying the saved snapshot did not restore all sections")
    require(restored["config"]["integrity"] == {"period_min": 17}
            and restored["config"]["sessions"] == {"idle_seconds": 240},
            "Integrity and session parameters were not restored")
    require(browser.api("GET", "/api/accounts")["users"] == accounts, "Applying configuration changed accounts")
    restored_packet = observe_datagram(temp, *controls["test_network"], "restored-policy", True)

    browser.api("POST", "/api/logout", {})
    with terminal(cli_socket, cli_user, temp / "cli-config-default.log") as writer:
        require(writer.send(admin_password)["role"] == "rw", "CLI could not acquire the writer role")
        writer.send("config default", error="confirmation_required")
        require(writer.send("config show")["config"] == restored["config"], "Unconfirmed reset was applied")
        require(writer.send("config default --confirm")["config"] == default_config,
                "CLI did not apply the default configuration")
        writer.send("logout")
    controls["restart_broker"]()

    with terminal(cli_socket, cli_user, temp / "cli-config-after-restart.log") as writer:
        require(writer.send(admin_password)["role"] == "rw", "Existing account failed after management restart")
        startup = writer.send("config show current")
        require(startup["config"] == saved["config"], "Management startup did not restore the saved snapshot")
        require(writer.send("account list")["users"] == accounts, "Restart changed accounts")
        writer.send("logout")
    require(browser.api("POST", "/api/login", {"login": "operator", "password": operator_password})["role"] == "rw",
            "Existing Web account failed after applying defaults")
    save_events = browser.api("GET", "/api/events?code=408")["records"]
    restore_events = browser.api("GET", "/api/events?code=409")["records"]
    default_events = browser.api("GET", "/api/events?code=410")["records"]
    require(any(row["success"] for row in save_events)
            and any(row["success"] and row["details"].get("startup") for row in restore_events)
            and {row["success"] for row in default_events} == {True, False}, "Incomplete snapshot audit")
    browser.api("POST", "/api/logout", {})
    require(saved_file.read_bytes() == saved_bytes, "Apply or startup overwrote the saved snapshot")

    return {
        "snapshot_sha256": sha256(saved_bytes).hexdigest(),
        "saved_policy_version": saved["policy_version"],
        "active_policy_version_after_rollback": rolled_back["policy_version"],
        "active_policy_version_after_startup": startup["policy_version"],
        "role_and_confirmation_verified": True,
        "stale_version_rejected": True,
        "invalid_snapshot_rejected": True,
        "logging_error_and_rollback_verified": True,
        "default_and_saved_applied": True,
        "saved_applied_on_management_restart": True,
        "accounts_preserved": True,
        "snapshot_sections": sorted(saved["config"]),
        "snapshot_audit_codes": [408, 409, 410],
        "traffic_after_default": default_packet,
        "traffic_after_restore": restored_packet,
    }


def smoke(temp):
    return management_smoke(temp, verify_configuration, with_integrity=True, idle_seconds=240)


if __name__ == "__main__":
    raise SystemExit(main(smoke, __doc__))
