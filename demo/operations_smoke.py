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
        reviewer.send("log packets clear", error="forbidden")
        require(reviewer.send("state table") == reviewer.send("state list"), "CLI state views differ")
        reviewer.send("state set --enable=no", error="forbidden")
        reviewer.send("state delete --all", error="forbidden")
        require(reviewer.send("user list") == reviewer.send("account list"), "CLI account views differ")
        require(reviewer.send("session list") == reviewer.send("account sessions"), "CLI session views differ")
        reviewer.send("user delete --login admin", error="forbidden")
        reviewer.send("session kill --id unknown", error="forbidden")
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
        test_packets = [row for row in prior_packets if row["original"]
                        and row["original"]["dst_port"] in (ALLOW_PORT, DENY_PORT)]
        prior_events = browser.api("GET", "/api/events?code=300")["records"]
        require(len(test_packets) == 2 and len(prior_events) == 2, "Missing baseline records")
        interval = "--start 2000-01-01T00:00:00Z --end 2100-01-01T00:00:00Z"
        require(reviewer.send(f"log events --code 300 {interval}")["records"] == prior_events,
                "CLI event time filters differ from the journal")
        require(reviewer.send(f"log packets --in port1 --rule 1 --out port2 {interval}")["records"]
                == [row for row in test_packets if row["action"] == "pass"],
                "CLI packet filters differ from the journal")
        require(browser.api("GET", f"/api/packets?dst_port={DENY_PORT}&action=drop")["records"]
                == [row for row in test_packets if row["action"] == "drop"], "Combined web filters differ from journal")
        cleared = browser.request("POST", "/packets/clear", {"confirm": "yes"}, form=True)
        require(cleared["status"] == 303, "The web form did not clear the packet journal")
        require(all(not reviewer.send(f"log packets --dst-port {port}")["records"] for port in (ALLOW_PORT, DENY_PORT))
                and browser.api("GET", "/api/events?code=300")["records"] == prior_events,
                "Clearing packets changed the wrong journal")
        clear_audit = browser.api("GET", "/api/events?code=411")["records"]
        require(len(clear_audit) == 1 and clear_audit[0]["user"] == "operator"
                and clear_audit[0]["details"]["deleted_count"] >= len(test_packets), "Missing clear audit")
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
        audits = cli.send("log events --code 411")["records"]
        cli.send("log packets clear", error="confirmation_required")
        require(cli.send("log events --code 411")["records"] == audits, "Unconfirmed clear was applied")
        cli.send("log packets clear --confirm")
        require(len(cli.send("log events --code 411")["records"]) == len(audits) + 1,
                "Confirmed clear was not audited")
        require(cli.send("state set --enable=yes --udp=31")["timeouts"]["udp"] == 31,
                "CLI state settings were not updated")
        final_version = cli.send("policy show")["version"]
        require(final_version == deleted["version"] + 1, "The state settings did not advance policy version")
        require(cli.send("state delete --id missing")["removed"] == 0
                and cli.send("state delete --all")["removed"] == 0, "Empty state table reported a deletion")
        created = cli.send("user add --login cli-observer --role ro", secrets.token_urlsafe(24))
        require(created["role"] == "ro", "CLI did not create an observer")
        require(cli.send("user edit --login cli-observer --role rw")["role"] == "rw", "CLI did not edit the role")
        cli.send("user delete --login cli-observer", error="confirmation_required")
        require(cli.send("user delete --login cli-observer --confirm") == {"removed": 1},
                "CLI did not delete the account after confirmation")
        expected = {301, 302, 303, 304, 411, 412, 413, 414, 415, 416}

        def observed_events():
            return {code for code in expected if cli.send(f"log events --code {code}")["records"]}

        seen = wait_for(lambda: expected if observed_events() == expected else None, "management audit events")
        cli.send("logout")

    browser.api("POST", "/api/login", {"login": "operator", "password": operator_password})
    require(browser.api("GET", "/api/policy")["version"] == final_version,
            "The browser did not observe the final CLI policy revision")
    require(browser.api("GET", "/api/state-config")["timeouts"]["udp"] == 31,
            "The browser did not observe the CLI state settings")
    browser.api("POST", "/api/logout", {})
    return {
        "final_policy_version": final_version,
        "verified_operations_audit": sorted(seen),
        "packets_cleared": clear_audit[0]["details"]["deleted_count"], "events_preserved": True,
        "cli_web_version_conflict_verified": True,
        "protected_admin_verified": True,
        "viewer_password_and_session_revocation_verified": True,
        "state_settings_shared": True,
    }


def smoke(temp):
    return management_smoke(temp, verify_operations)


if __name__ == "__main__":
    raise SystemExit(main(smoke, __doc__))
