#!/usr/bin/env python3
"""Verify shared CLI and HTTPS roles against a real filter in isolated Linux namespaces."""

import contextlib
from http.cookies import SimpleCookie
import json
import os
import pwd
import re
import secrets
import select
import shutil
import subprocess
import sys
import time
from urllib.parse import urlencode

from smoke import (
    ALLOW_PORT,
    DENY_PORT,
    ROOT,
    background,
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


MANAGEMENT = ROOT / "fw-management"
HTTPS_REQUEST = """import http.client, json, ssl, sys
request = json.load(sys.stdin)
tls = ssl.create_default_context(cafile=request["cert"])
connection = http.client.HTTPSConnection("127.0.0.1", request["port"], timeout=8, context=tls)
try:
    connection.request(request["method"], request["path"], body=request["body"], headers=request["headers"])
    reply = connection.getresponse()
    print(json.dumps({"status": reply.status, "body": reply.read().decode("utf-8"),
                      "cookie": reply.getheader("Set-Cookie")}))
finally:
    connection.close()
"""


def unprivileged(account):
    return ["setpriv", "--reuid", str(account.pw_uid), "--regid", str(account.pw_gid),
            "--clear-groups", "--no-new-privs"]


def tls_material(directory, account):
    certificate = directory / "cert.pem"
    key = directory / "key.pem"
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
        "-keyout", str(key), "-out", str(certificate))
    for path in (directory, key, certificate):
        os.chown(path, account.pw_uid, account.pw_gid)
    key.chmod(0o600)
    return certificate, key


class Browser:
    def __init__(self, namespace, port, cert):
        self.namespace = namespace
        self.port = port
        self.cert = cert
        self.cookie = ""

    def request(self, method, path, body=None, *, valid_origin=True, form=False):
        headers = {}
        if self.cookie:
            headers["Cookie"] = self.cookie
        if method == "POST":
            headers["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
            if valid_origin:
                headers["Origin"] = f"https://127.0.0.1:{self.port}"
        encoded = None
        if body is not None:
            encoded = urlencode(body) if form else json.dumps(body)
        request = {
            "port": self.port, "cert": str(self.cert), "method": method, "path": path,
            "headers": headers, "body": encoded,
        }
        result = subprocess.run(
            ["ip", "netns", "exec", self.namespace, sys.executable, "-c", HTTPS_REQUEST],
            input=json.dumps(request), capture_output=True, text=True, timeout=12, check=True,
        )
        return json.loads(result.stdout)

    def api(self, method, path, body=None, *, status=200, error=None, valid_origin=True):
        reply = self.request(method, path, body, valid_origin=valid_origin)
        require(reply["status"] == status, f"Unexpected HTTP status for {path}: {reply['status']}")
        envelope = json.loads(reply["body"])
        if error is not None:
            require(envelope["status"] == "error" and envelope["error"]["code"] == error,
                    f"Unexpected API error for {path}")
            return envelope["error"]
        require(envelope["status"] == "ok", f"Unsuccessful API response for {path}")
        if path == "/api/login":
            cookie = SimpleCookie()
            cookie.load(reply["cookie"] or "")
            session = cookie["fw_session"]
            require(session["secure"] and session["httponly"] and session["samesite"].lower() == "strict",
                    "Web cookie safety attributes are missing")
            self.cookie = f"fw_session={session.value}"
            require("session" not in envelope["result"], "The login body exposes a session token")
        return envelope["result"]


class Terminal:
    def __init__(self, process):
        self.process = process

    def send(self, *lines, error=None):
        self.process.stdin.write("".join(line + "\n" for line in lines))
        self.process.stdin.flush()
        ready, _, _ = select.select([self.process.stdout], [], [], 10)
        require(ready, "CLI did not reply")
        line = self.process.stdout.readline()
        require(line, "CLI exited without a JSON response")
        envelope = json.loads(line)
        if error is not None:
            require(envelope["status"] == "error" and envelope["error"]["code"] == error,
                    "The CLI returned an unexpected error")
            return envelope["error"]
        require(envelope["status"] == "ok", f"The CLI operation failed: {envelope.get('error')}")
        return envelope["result"]


@contextlib.contextmanager
def terminal(path, account, log):
    with log.open("wb") as stream:
        process = subprocess.Popen(
            [*unprivileged(account), sys.executable, "-B", "-m", "cli.managed",
             "--socket", str(path), "--login", "admin", "--json"],
            cwd=MANAGEMENT, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=stream, text=True,
        )
        try:
            yield Terminal(process)
        finally:
            process.stdin.close()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                stop(process)
            process.stdout.close()


def rule_payload(version, port, action):
    rule = {"type": "filter", "active": True, "action": action, "stateful": False, "log": True,
            "criteria": {"in_ifaces": ["port1"], "proto": "udp", "dst_port": port}}
    if action == "forward":
        rule["out_ifaces"] = ["port2"]
    return {"expected_version": version, "rule": rule}


def management_smoke(temp, extra_checks=None, *, with_integrity=False, with_network=False, idle_seconds=900):
    require(shutil.which("openssl") and shutil.which("setpriv"), "OpenSSL and util-linux setpriv are required")
    cli_user, web_user = (pwd.getpwnam(name) for name in ("nobody", "daemon"))
    require(cli_user.pw_uid != web_user.pw_uid and cli_user.pw_gid != web_user.pw_gid,
            "The lab needs two separate unprivileged Linux accounts")
    temp.chmod(0o711)
    private, console, web, tls = (temp / name for name in ("private", "console", "web", "tls"))
    for directory in (private, console, web, tls):
        directory.mkdir(mode=0o700)
    for directory, account in ((console, cli_user), (web, web_user)):
        os.chown(directory, 0, account.pw_gid)
        directory.chmod(0o750)
    cert, key = tls_material(tls, web_user)
    filter_socket, log_socket = private / "filter.sock", private / "log.sock"
    cli_socket, web_socket = console / "mgmt.sock", web / "mgmt.sock"
    account_db, policy_path = private / "accounts.sqlite3", private / "policy.json"
    shutil.copyfile(ROOT / "traffic-firewall/config/default.json", policy_path)
    admin_password, second_password = (secrets.token_urlsafe(24) for _ in range(2))
    subprocess.run(
        [sys.executable, "-B", "-m", "mgmt", "init", "--database", str(account_db)],
        cwd=MANAGEMENT, input=admin_password + "\n", text=True, check=True,
        capture_output=True, timeout=15,
    )

    with network_lab() as (src, fw, dst, _route), contextlib.ExitStack() as cleanup:
        network(fw, "link", "set", "lo", "up")

        def start(args, cwd, name, socket=None):
            output = temp / f"{name}.log"
            process = cleanup.enter_context(background(args, output, cwd))
            if socket is not None:
                wait_for_service(process, socket, output)
            return process, output

        prefix = ["ip", "netns", "exec", fw]
        start([sys.executable, "-B", "-m", "fw_log", "--socket", str(log_socket), "--socket-mode", "0600",
               "--database", str(private / "log.sqlite3")], ROOT / "fw-log", "logger", log_socket)
        filter_args = [*prefix, sys.executable, "-B", "-m", "firewall.main", "--port", "port1=fwin0",
                       "--port", "port2=fwout0", "--config", str(policy_path), "--api-socket", str(filter_socket),
                       "--log-socket", str(log_socket), "--standalone-lab"]
        if with_integrity:
            filter_args.append("--integrity-controlled")
        start(filter_args, ROOT / "traffic-firewall", "filter", filter_socket)
        config_file = private / "saved-config.json"
        broker_args = [
            sys.executable, "-B", "-m", "mgmt", "--socket", str(cli_socket), "--web-socket", str(web_socket),
            "--client-gid", str(cli_user.pw_gid), "--web-client-gid", str(web_user.pw_gid),
            "--database", str(account_db), "--filter-socket", str(filter_socket), "--log-socket", str(log_socket),
            "--config-file", str(config_file), "--idle-seconds", str(idle_seconds),
        ]
        controls = {"config_file": config_file, "log_database": private / "log.sqlite3",
                    "test_network": (src, fw, dst)}
        if with_network:
            ports = {"port1": "fwin0", "port2": "fwout0"}
            broker_args = [*prefix, *broker_args]
            for name, device in ports.items():
                broker_args.extend(("--network-port", f"{name}={device}"))
            controls["network_ports"] = ports
        if with_integrity:
            from integrity_smoke import prepare_integrity

            socket = private / "integrity.sock"
            _fixture, config = prepare_integrity(private, filter_socket, log_socket, socket)
            integrity = [*prefix, sys.executable, "-B", "-m", "fw_integrity",
                         "--config", str(config), "--lab"]
            root = ROOT / "fw-integrity"
            run(*integrity, "init", cwd=root)
            start([*integrity, "run"], root, "integrity", socket)
            status = json.loads(run(*integrity, "status", cwd=root).stdout)
            require(status["mode"] == "normal", "The integrity check did not release the lab")

            def set_period(minutes):
                return json.loads(run(*integrity, "set-period", str(minutes), cwd=root).stdout)

            controls["set_period"] = set_period
            broker_args.extend(("--integrity-socket", str(socket)))

        def start_broker(name):
            process, log = start(broker_args, MANAGEMENT, name, cli_socket)
            wait_for_service(process, web_socket, log)
            return process

        broker = start_broker("management")

        def restart_broker():
            nonlocal broker
            stop(broker)
            broker = start_broker("management-restarted")

        controls["restart_broker"] = restart_broker
        web_service, web_log = start(
            [*prefix, *unprivileged(web_user), sys.executable, "-B", "-m", "web", "--socket", str(web_socket),
             "--cert", str(cert), "--key", str(key), "--host", "127.0.0.1", "--port", "0"],
            MANAGEMENT, "https",
        )

        def ready_https():
            require(web_service.poll() is None, "HTTPS service exited")
            match = re.search(r"^READY https://127\.0\.0\.1:(\d+)$", web_log.read_text(), re.M)
            if match:
                return int(match.group(1))

        port = wait_for(ready_https, "HTTPS service to bind in the lab namespace")
        browser = Browser(fw, port, cert)
        login_page = browser.request("GET", "/")
        require(login_page["status"] == 200 and '<form' in login_page["body"], "Missing HTML sign-in form")
        browser.api("GET", "/api/policy", status=401, error="unauthenticated")
        browser.api("POST", "/api/login", {"login": "admin", "password": "unmatched test password"},
                    status=401, error="unauthenticated")

        permission_probe = """import socket, sys
for target in sys.argv[1:]:
    with socket.socket(socket.AF_UNIX) as connection:
        try:
            connection.connect(target)
        except PermissionError:
            continue
        raise SystemExit("unexpected permission on backend socket")
"""
        run(*unprivileged(cli_user), sys.executable, "-c", permission_probe,
            str(filter_socket), str(log_socket), str(web_socket))
        run(*unprivileged(web_user), sys.executable, "-c", permission_probe,
            str(filter_socket), str(log_socket), str(cli_socket))

        with terminal(cli_socket, cli_user, temp / "cli-first.log") as cli:
            login = cli.send(admin_password)
            require(login["role"] == "rw" and "session" not in login, "CLI did not obtain a private writer session")
            cli.send("account add --login operator --role rw", second_password)
            accounts = cli.send("account list")["users"]
            require(accounts == [{"login": "admin", "role": "rw", "protected": True},
                                 {"login": "operator", "role": "rw", "protected": False}],
                    "Account listing differs from the two provisioned administrators")
            initial_policy = cli.send("policy show")
            first = cli.send(
                f"policy add --expected-version {initial_policy['version']} --in-port port1 --proto udp "
                f"--dst-port {ALLOW_PORT} --action forward --out-port port2"
            )
            web_login = browser.api("POST", "/api/login", {"login": "operator", "password": second_password})
            require(web_login["login"] == "operator" and web_login["role"] == "ro" and web_login["downgraded"],
                    "The second writer session was not downgraded")
            visible = browser.api("GET", "/api/policy")
            require(visible == cli.send("policy show") and visible["version"] == first["version"],
                    "CLI and HTTPS did not read the same active policy")
            require('action="/policy"' not in browser.request("GET", "/")["body"],
                    "The read-only page shows the policy write form")
            second = rule_payload(visible["version"], DENY_PORT, "drop")
            browser.api("POST", "/api/policy", second, status=403, error="forbidden")
            require(browser.api("GET", "/api/policy") == visible, "The denied write changed the policy")
            cli.send("logout")

        require(browser.api("GET", "/api/session")["role"] == "ro", "An open read-only session silently upgraded")
        browser.api("POST", "/api/logout", {})
        browser.api("GET", "/api/session", status=401, error="unauthenticated")
        login = browser.api("POST", "/api/login", {"login": "operator", "password": second_password})
        require(login["role"] == "rw" and not login["downgraded"], "A new login did not acquire the free writer role")
        cross_origin = browser.request("POST", "/api/policy", second, valid_origin=False)
        require(cross_origin["status"] == 403, "The HTTPS write without a valid origin was allowed")
        require(browser.api("GET", "/api/policy") == visible, "The rejected origin changed policy")
        dashboard = browser.request("GET", "/")
        require(dashboard["status"] == 200 and str(ALLOW_PORT) in dashboard["body"]
                and 'action="/policy"' in dashboard["body"], "The HTML dashboard did not render the rule and form")
        submitted = browser.request("POST", "/policy", {
            "expected_version": visible["version"], "protocol": "udp", "in_port": "port1",
            "destination_port": DENY_PORT, "action": "drop", "out_port": "port2",
        }, form=True)
        require(submitted["status"] == 303, "The HTML form did not apply the rule")
        require(browser.api("GET", "/api/policy")["version"] == first["version"] + 1,
                "The web write did not advance policy")

        with terminal(cli_socket, cli_user, temp / "cli-second.log") as cli:
            login = cli.send(admin_password)
            require(login["role"] == "ro" and login["downgraded"], "The Web writer was not shared with the CLI")
            policy = cli.send("policy show")
            require(policy == browser.api("GET", "/api/policy") and len(policy["filter"]) == 2,
                    "The web policy write is missing from one of the interfaces")
            cli.send(
                f"policy add --expected-version {policy['version']} --in-port port1 --proto udp "
                "--dst-port 9002 --action drop", error="forbidden",
            )
            require(cli.send("policy show") == policy, "The denied CLI command changed policy")
            cli.send("logout")

        ports = (ALLOW_PORT, DENY_PORT)
        with capture_udp(temp, fw, dst, ports) as (ingress, destination):
            send_datagrams(src, *ports)
            wait_for(lambda: len(capture_ports(ingress)) == 2, "two management demo packets at ingress")
            wait_for(lambda: ALLOW_PORT in capture_ports(destination), "permitted packet at destination")
            time.sleep(0.35)
        ingress_ports, destination_ports = capture_ports(ingress), capture_ports(destination)
        require(sorted(ingress_ports) == list(ports) and destination_ports == [ALLOW_PORT],
                "Live filtering does not match the two rules added through separate clients")

        def packet_journal():
            return {(row["original"]["dst_port"], row["action"])
                    for row in browser.api("GET", "/api/packets")["records"] if row["original"]}

        packet_actions = {(ALLOW_PORT, "pass"), (DENY_PORT, "drop")}
        wait_for(lambda: packet_actions <= packet_journal(), "both packet decisions in the HTTPS journal")
        require(browser.api("GET", "/api/states")["entries"] == [], "Unexpected active connections")
        events = browser.api("GET", "/api/events")["records"]
        codes = sorted({row["code"] for row in events} & {100, 101, 102, 105, 106, 300})
        require(codes == [100, 101, 102, 105, 106, 300], f"Missing management audit codes: {codes}")
        rule_actors = sorted((row.get("user"), row.get("iface")) for row in events if row["code"] == 300)
        require(rule_actors == [("admin", "local_cli"), ("operator", "web")],
                "The policy audit did not record the authenticated administrator and channel")
        extra_evidence = {}
        if extra_checks is not None:
            extra_evidence = extra_checks(temp, browser, cli_socket, cli_user,
                                          admin_password, second_password, controls)
        else:
            browser.api("POST", "/api/logout", {})

    return {
        "first_cli_role": "rw", "second_web_role": "ro", "web_write_while_read_only": 403,
        "web_role_after_new_login": "rw", "second_cli_role": "ro", "cli_write_while_read_only": "forbidden",
        "direct_backend_sockets_blocked_for_unprivileged_clients": True,
        "https_verified": True, "html_policy_form_verified": True, "shared_policy_version": policy["version"],
        "ingress_udp_ports": ingress_ports, "destination_udp_ports": destination_ports,
        "packet_log": [{"dst_port": port, "action": action} for port, action in sorted(packet_actions)],
        "verified_audit_codes": codes, "verified_rule_actors": rule_actors, **extra_evidence,
    }


if __name__ == "__main__":
    raise SystemExit(main(management_smoke, __doc__))
