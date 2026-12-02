#!/usr/bin/env python3
"""Verify Linux interface and route management in disposable network namespaces."""

import ipaddress
import json

from integrity_smoke import observe_datagram
from management_smoke import management_smoke, terminal
from smoke import main, network, require


ADDRESSES = {"port1": "198.51.100.10/24", "port2": "203.0.113.10/24"}
ROUTE_A = {"destination": "198.51.100.200/32", "gateway": "203.0.113.1", "port": "port2"}
ROUTE_B = {"destination": "203.0.113.200/32", "gateway": "198.51.100.1", "port": "port1"}
FOREIGN_ADDRESS = "192.0.2.210/32"
FOREIGN_ROUTE = "192.0.2.240/32"


def addresses_in_kernel(namespace, ifname):
    interface, = json.loads(network(namespace, "-j", "address", "show", "dev", ifname))
    return {f"{address['local']}/{address['prefixlen']}" for address in interface.get("addr_info", [])
            if address["family"] == "inet"}


def link_is_up(namespace, ifname):
    interface, = json.loads(network(namespace, "-j", "link", "show", "dev", ifname))
    return "UP" in interface["flags"]


def routes_in_kernel(namespace, *, managed_only=False):
    args = ("proto", "200") if managed_only else ()
    routes = json.loads(network(namespace, "-j", "-4", "route", "show", "table", "main", *args))
    result = set()
    for route in routes:
        destination = route.get("dst", "default")
        cidr = "0.0.0.0/0" if destination == "default" else str(ipaddress.IPv4Network(destination))
        result.add((cidr, route.get("gateway"), route.get("dev")))
    return result


def route_keys(routes):
    return {(route["destination"], route.get("gateway"), route["port"]) for route in routes}


def verify_network(temp, browser, cli_socket, cli_user, admin_password, operator_password, controls):
    _, namespace, _ = controls["test_network"]
    devices = controls["network_ports"]
    snapshot_file = controls["config_file"]
    require(set(devices) == set(ADDRESSES), "The network smoke needs two managed ports")
    first = devices["port1"]
    second = devices["port2"]
    network(namespace, "-4", "address", "add", FOREIGN_ADDRESS, "dev", first)
    network(namespace, "-4", "route", "add", FOREIGN_ROUTE, "dev", first, "proto", "static")

    def check_foreign():
        require(FOREIGN_ADDRESS in addresses_in_kernel(namespace, first), "The unrelated IPv4 address was removed")
        require((FOREIGN_ROUTE, None, first) in routes_in_kernel(namespace), "The unrelated static route was removed")
        require((FOREIGN_ROUTE, None, first) not in routes_in_kernel(namespace, managed_only=True),
                "The foreign route was taken into management scope")

    def check_managed(expected):
        actual = routes_in_kernel(namespace, managed_only=True)
        wanted = {(destination, gateway, devices[port]) for destination, gateway, port in route_keys(expected)}
        require(actual == wanted, f"Unexpected managed kernel routes: {actual}")
        check_foreign()

    def show_current():
        return browser.api("GET", "/api/config/current")

    def apply(source):
        return browser.api("POST", "/api/config/apply", {
            "source": source, "expected_version": show_current()["policy_version"], "confirm": True,
        })

    def live_interface(port):
        row, = browser.api("GET", f"/api/network/interfaces?port={port}")["interfaces"]
        require(row["port"] == port and row["ifname"] == devices[port], "Incorrect port-to-interface mapping")
        return row

    require(browser.request("GET", "/network")["status"] == 200, "Missing web network page")
    check_managed([])
    with terminal(cli_socket, cli_user, temp / "network-cli-viewer.log") as cli:
        require(cli.send(admin_password)["role"] == "ro", "A concurrent CLI session must be read-only")
        require({row["port"] for row in cli.send("interface list")["interfaces"]} == set(devices),
                "CLI enumerated an interface outside the configured port list")
        require(cli.send("interface show --name port1") == cli.send("interface list port1"),
                "CLI interface views differ")
        require({row["port"] for row in browser.api("GET", "/api/network/interfaces")["interfaces"]} == set(devices),
                "HTTPS enumerated an interface outside the configured port list")
        require(FOREIGN_ADDRESS in live_interface("port1")["ipv4"], "The live view omitted the foreign address")
        cli.send("interface set --name port1 --state down", error="forbidden")
        cli.send(f"interface ip --name port1 --set {ADDRESSES['port1']}", error="forbidden")
        cli.send(f"system route --del {FOREIGN_ROUTE} --port port1", error="forbidden")
        require(link_is_up(namespace, first), "The rejected write changed the link")
        browser.api("POST", "/api/network/interfaces/state", {"port": "port1", "state": "down"},
                    status=409, error="conflict")
        require(link_is_up(namespace, first), "A writer disabled a link with an unmanaged static route")
        check_foreign()
        request = browser.request("POST", "/network/interfaces/state", {"port": "port2", "state": "down"}, form=True)
        require(request["status"] == 303 and not link_is_up(namespace, second), "The form did not disable the link")
        require(not cli.send("interface list port2")["interfaces"][0]["admin_up"], "CLI did not see the disabled link")
        traffic_with_port_down = observe_datagram(temp, *controls["test_network"], "port-down", False)
        browser.api("POST", "/api/network/interfaces/state", {"port": "port2", "state": "up"})
        require(link_is_up(namespace, second), "The web API did not re-enable the link")
        traffic_after_port_up = observe_datagram(temp, *controls["test_network"], "port-up", True)
        for port, cidr in ADDRESSES.items():
            browser.api("POST", "/api/network/interfaces/address", {"port": port, "cidr": cidr})
            require(cidr in live_interface(port)["ipv4"] and cidr in addresses_in_kernel(namespace, devices[port]),
                    f"The web address did not reach Linux on {port}")
        browser.api("POST", "/api/network/routes/add", ROUTE_A)
        check_managed([ROUTE_A])
        rows = cli.send("system route")["routes"]
        require(rows == cli.send("route list")["routes"], "CLI route views differ")
        wanted = route_keys([ROUTE_A, {"destination": FOREIGN_ROUTE, "port": "port1"}])
        require(wanted <= route_keys(rows) and rows == browser.api("GET", "/api/network/routes")["routes"],
                "CLI and HTTPS did not read the same route entries")
        require(route_keys([row for row in rows if row["managed"]]) == route_keys([ROUTE_A]),
                "The live view does not identify managed routes correctly")
        refusal = browser.request("POST", "/api/network/routes/delete", {"destination": FOREIGN_ROUTE, "port": "port1"})
        require(refusal["status"] >= 400, "A writer was able to delete a foreign route")
        browser.api("POST", "/api/network/routes/delete", ROUTE_A)
        check_managed([])
        cli.send("logout")

    browser.api("POST", "/api/logout", {})
    with terminal(cli_socket, cli_user, temp / "network-cli-writer.log") as cli:
        require(cli.send(admin_password)["role"] == "rw", "CLI could not obtain the writer session")
        visitor = browser.api("POST", "/api/login", {"login": "operator", "password": operator_password})
        require(visitor["role"] == "ro", "The web session has write access alongside the CLI writer")
        browser.api("POST", "/api/network/interfaces/address", {"port": "port2", "cidr": None},
                    status=403, error="forbidden")
        require('/network/interfaces/address' not in browser.request("GET", "/network")["body"],
                "The read-only network page exposed the address form")
        cli.send("interface ip --name port1 --del")
        require(ADDRESSES["port1"] not in live_interface("port1")["ipv4"], "CLI failed to remove the managed address")
        check_foreign()
        cli.send(f"interface ip --name port1 --set {ADDRESSES['port1']}")
        for route in (ROUTE_A, ROUTE_B):
            cli.send(f"system route --add {route['destination']} --port {route['port']} --gw {route['gateway']}")
        check_managed([ROUTE_A, ROUTE_B])
        cli.send("config save")
        cli.send("logout")
    browser.api("POST", "/api/logout", {})
    require(browser.api("POST", "/api/login", {"login": "operator", "password": operator_password})["role"] == "rw",
            "The browser could not regain the writer session")

    raw_snapshot = snapshot_file.read_bytes()
    saved = browser.api("GET", "/api/config/saved")["config"]
    require(saved["schema_version"] == 2, "A fresh network snapshot did not use schema 2")
    target = saved["network"]
    expected_interfaces = {port: ("up", cidr) for port, cidr in ADDRESSES.items()}
    require({row["port"]: (row["state"], row["cidr"]) for row in target["interfaces"]} == expected_interfaces
            and route_keys(target["routes"]) == route_keys([ROUTE_A, ROUTE_B]),
            "The saved snapshot did not isolate the managed addresses and routes")

    default_network = apply("default")["config"]["network"]
    require(not default_network["routes"] and all(row["cidr"] is None for row in default_network["interfaces"]),
            "Default configuration retained managed routes or addresses")
    require(all(cidr not in addresses_in_kernel(namespace, devices[port]) for port, cidr in ADDRESSES.items()),
            "Default configuration left managed addresses in Linux")
    check_managed([])
    require(apply("saved")["config"]["network"] == target, "Saved configuration did not restore the topology")
    require(all(cidr in addresses_in_kernel(namespace, devices[port]) for port, cidr in ADDRESSES.items()),
            "Saved addresses were not restored in Linux")
    check_managed([ROUTE_A, ROUTE_B])

    browser.api("POST", "/api/network/routes/delete", ROUTE_A)
    legacy = json.loads(raw_snapshot)
    legacy["config"]["schema_version"] = 1
    del legacy["config"]["network"]
    live = show_current()["config"]["network"]
    try:
        snapshot_file.write_text(json.dumps(legacy), encoding="utf-8")
        require(browser.api("GET", "/api/config/saved")["config"]["schema_version"] == 1,
                "The old snapshot was rejected")
        restored = apply("saved")["config"]
        require(restored["schema_version"] == 2 and restored["network"] == live,
                "Applying an old snapshot changed current networking")
        check_managed([ROUTE_B])
    finally:
        snapshot_file.write_bytes(raw_snapshot)

    browser.api("POST", "/api/logout", {})
    controls["restart_broker"]()
    require(browser.api("POST", "/api/login", {"login": "operator", "password": operator_password})["role"] == "rw",
            "The existing account did not survive restart")
    require(show_current()["config"]["network"] == target, "Management restart did not apply the saved network snapshot")
    check_managed([ROUTE_A, ROUTE_B])
    require(snapshot_file.read_bytes() == raw_snapshot, "Apply or restart overwrote the saved snapshot")

    codes = (400, 401, 402, 403, 408, 409, 410)
    rows = {code: browser.api("GET", f"/api/events?code={code}")["records"] for code in codes}
    require(all(any(entry["success"] for entry in entries) for entries in rows.values()), "Missing network audit events")
    require({(entry.get("user"), entry.get("iface")) for entry in rows[402] if entry["success"]}
            >= {("admin", "local_cli"), ("operator", "web")}, "Route audit omitted a verified administrator or channel")
    require(any(entry["success"] and entry["details"].get("startup") for entry in rows[409]),
            "The audit did not record startup restoration")
    browser.api("POST", "/api/logout", {})
    return {
        "network_ports": devices,
        "network_ipv4": ADDRESSES,
        "network_routes": target["routes"],
        "network_audit_codes": list(codes),
        "network_read_only_checks": True,
        "network_traffic_with_port_down": traffic_with_port_down,
        "network_traffic_after_port_up": traffic_after_port_up,
        "link_with_unmanaged_route_protected": True,
        "network_default_saved_and_restart_verified": True,
        "legacy_snapshot_preserved_live_network": True,
        "unmanaged_addresses_and_routes_preserved": True,
    }


def smoke(temp):
    return management_smoke(temp, verify_network, with_integrity=True, with_network=True)


if __name__ == "__main__":
    raise SystemExit(main(smoke, __doc__))
