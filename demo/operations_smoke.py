#!/usr/bin/env python3
"""Verify additional management operations through the same CLI and HTTPS service."""

import json
import secrets

from management_smoke import Browser, management_smoke, rule_payload, terminal
from smoke import ALLOW_PORT, DENY_PORT, main, require, wait_for


def verify_operations(temp, browser, cli_socket, cli_user, admin_password, operator_password, _controls):
    with terminal(cli_socket, cli_user, temp / "cli-reviewer.log") as reviewer:
        require(reviewer.send(admin_password)["role"] == "ro", "The reviewer must be read-only")
        version = reviewer.send("policy show")["version"]
        rule = reviewer.send("policy get 1")["rule"]
        require(rule["criteria"]["dst_port"] == ALLOW_PORT, "Failed to fetch an individual rule")
        reviewer.send("journal clear-packets --confirm", error="forbidden")
        reviewer.send(f"policy disable 1 --expected-version {version}", error="forbidden")

        updated = {**rule, "comment": "Обновление на стенде"}
        change = browser.api("POST", "/api/policy/update",
                             {"type": "filter", "id": 1, "expected_version": version, "rule": updated})
        require(reviewer.send("policy get 1")["rule"]["comment"] == updated["comment"],
                "CLI did not observe the HTTPS update")
        browser.api("POST", "/api/policy/enabled",
                    {"type": "filter", "id": 1, "enabled": False, "expected_version": version},
                    status=409, error="version_conflict")
        disabled = browser.request("POST", "/policy/enabled",
                                   {"type": "filter", "id": 1, "enabled": "false",
                                    "expected_version": change["version"]}, form=True)
        require(disabled["status"] == 303 and reviewer.send("policy get 1")["rule"]["active"] is False,
                "The web form did not disable the rule")
        moved = browser.api("POST", "/api/policy/move",
                            {"type": "filter", "id": 2, "position": 1, "expected_version": change["version"] + 1})
        require(moved["id"] == 1 and reviewer.send("policy get 1")["rule"]["criteria"]["dst_port"] == DENY_PORT,
                "Rule was not reassigned to the requested position")
        require(reviewer.send("policy get 2")["rule"]["criteria"]["dst_port"] == ALLOW_PORT,
                "Rule reordering did not preserve the other rule")

        browser.api("POST", "/api/packets/clear", {"confirm": False}, status=400, error="confirmation_required")
        prior_packets = browser.api("GET", "/api/packets")["records"]
        prior_events = browser.api("GET", "/api/events?code=300")["records"]
        require(len(prior_packets) == 2 and len(prior_events) == 2, "Missing baseline records")
        require(browser.api("GET", f"/api/packets?dst_port={DENY_PORT}&action=drop")["records"]
                == [row for row in prior_packets if row["action"] == "drop"], "Combined web filters differ from journal")
        cleared = browser.request("POST", "/packets/clear", {"confirm": "yes"}, form=True)
        require(cleared["status"] == 303, "The web form did not clear the packet journal")
        require(reviewer.send("log packets")["records"] == [] and
                browser.api("GET", "/api/events?code=300")["records"] == prior_events,
                "Clearing packets changed the wrong journal")
        clear_audit = browser.api("GET", "/api/events?code=411")["records"]
        require(len(clear_audit) == 1 and clear_audit[0]["user"] == "operator"
                and clear_audit[0]["details"]["deleted_count"] == len(prior_packets), "Missing clear audit")
        previous_limits = reviewer.send("journal limits")
        set_limits = browser.api("POST", "/api/journal-limits", {"packet_limit": 17})
        require(set_limits == {**previous_limits, "packet_limit": 17}
                and reviewer.send("journal limits") == set_limits, "Journal limits differ between interfaces")
        settings = browser.api("POST", "/api/state-config", {"enabled": True, "timeouts": {"udp": 15}})
        require(settings["enabled"] and settings["timeouts"]["udp"] == 15
                and reviewer.send("state config") == settings, "State settings differ between interfaces")
        reviewer.send("logout")

    password = secrets.token_urlsafe(24)
    new_password = secrets.token_urlsafe(24)
    created = browser.api("POST", "/api/accounts/add", {"login": "observer", "role": "ro", "password": password})
    require(created["role"] == "ro" and not created["protected"], "Failed to create a viewer")
    observer = Browser(browser.namespace, browser.port, browser.cert)
    require(observer.api("POST", "/api/login", {"login": "observer", "password": password})["role"] == "ro",
            "Viewer login did not receive read-only permissions")
    require(observer.api("POST", "/api/accounts/password",
                         {"current_password": password, "new_password": new_password}) == {"changed": True},
            "The viewer could not change their own password")
    observer.api("GET", "/api/session", status=401, error="unauthenticated")
    observer.api("POST", "/api/login", {"login": "observer", "password": password}, status=401, error="unauthenticated")
    observer.api("POST", "/api/login", {"login": "observer", "password": new_password})
    observer_session = next(session for session in browser.api("GET", "/api/sessions")["sessions"]
                            if session["login"] == "observer")
    browser.api("POST", "/api/sessions/revoke", {"session_id": observer_session["session_id"], "confirm": True})
    observer.api("GET", "/api/session", status=401, error="unauthenticated")

    browser.api("POST", "/api/accounts/delete", {"login": "admin", "confirm": True},
                status=403, error="forbidden")
    browser.api("POST", "/api/accounts/edit", {"login": "admin", "role": "ro"}, status=403, error="forbidden")
    require(len(browser.api("GET", "/api/events?code=415")["records"]) == 2, "Protected account attempts were not audited")
    browser.api("POST", "/api/accounts/edit", {"login": "observer", "role": "rw"})
    require(browser.api("POST", "/api/accounts/delete", {"login": "observer", "confirm": True}) == {"removed": 1},
            "The confirmed account deletion was not applied")
    accounts = browser.api("GET", "/api/accounts")["users"]
    require([account["login"] for account in accounts] == ["admin", "operator"], "Unexpected final account list")
    require(browser.request("GET", "/accounts")["status"] == 200 and
            browser.request("GET", "/packets")["status"] == 200 and
            browser.request("GET", "/states")["status"] == 200, "One of the management pages did not load")
    browser.api("POST", "/api/logout", {})

    with terminal(cli_socket, cli_user, temp / "cli-editor.log") as cli:
        require(cli.send(admin_password)["role"] == "rw", "CLI could not acquire the writer role")
        policy = cli.send("policy show")
        replacement = rule_payload(policy["version"], ALLOW_PORT, "forward")["rule"]
        replacement["comment"] = "Настроено в CLI"
        rule_file = temp / "replacement.json"
        rule_file.write_text(json.dumps(replacement), encoding="utf-8")
        rule_file.chmod(0o644)
        edited = cli.send(f"policy edit 2 --expected-version {policy['version']} --rule-file {rule_file}")
        require(cli.send("policy get 2")["rule"]["comment"] == replacement["comment"], "CLI edit was not applied")
        deleted = cli.send(f"policy delete 2 --expected-version {edited['version']}")
        require(len(cli.send("policy show")["filter"]) == 1, "The CLI did not delete the rule")
        require(cli.send("journal clear-packets --confirm")["deleted_count"] == 0, "Empty packet journal reported a deletion")
        expected = {301, 302, 303, 304, 411, 412, 413, 414, 415, 416}

        def observed_events():
            return {code for code in expected if cli.send(f"log events --code {code}")["records"]}

        seen = wait_for(lambda: expected if observed_events() == expected else None, "management audit events")
        cli.send("logout")

    browser.api("POST", "/api/login", {"login": "operator", "password": operator_password})
    require(browser.api("GET", "/api/policy")["version"] == deleted["version"],
            "The browser did not observe the final CLI policy revision")
    browser.api("POST", "/api/logout", {})
    return {
        "final_policy_version": deleted["version"],
        "verified_operations_audit": sorted(seen),
        "packets_cleared": len(prior_packets), "events_preserved": True,
        "cli_web_version_conflict_verified": True,
        "protected_admin_verified": True,
        "viewer_password_and_session_revocation_verified": True,
        "state_settings_shared": True,
    }


def smoke(temp):
    return management_smoke(temp, verify_operations)


if __name__ == "__main__":
    raise SystemExit(main(smoke, __doc__))
