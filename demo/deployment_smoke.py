#!/usr/bin/env python3
"""Verify service startup, remote access and recovery under private systemd."""

import contextlib
from hashlib import sha256
import json
import os
from pathlib import Path
import pwd
import secrets
import shlex
import shutil
import subprocess
import sys

from integrity_smoke import observe_datagram, prepare_integrity
from management_smoke import Browser, HTTPS_REQUEST, MANAGEMENT, Terminal, terminal, unprivileged
from smoke import (
    ALLOW_PORT,
    ROOT,
    main,
    network,
    network_lab,
    require,
    run,
    stop,
    wait_for,
)

sys.path.insert(0, str(ROOT / "deploy"))
from systemd_lab import isolated_systemd, unit_command


MANAGEMENT_IP, OPERATOR_IP = "198.51.100.1", "198.51.100.10"
SSH_PORT, HTTPS_PORT = 2222, 8443
SSH_USER = "fwlab-ssh"
SSH_UID = SSH_GID = 53043
LOGGER, FILTER, INTEGRITY, BROKER = (f"fw-lab-{name}.service" for name in ("log", "filter", "integrity", "management"))
WEB, SSH = REMOTE_UNITS = ("fw-lab-web.service", "fw-lab-ssh.service")
RECHECK = "fw-lab-recheck.service"
STACK = "fw-lab-stack.target"
IP_PREFIX = ["ip", "netns", "exec"]


@contextlib.contextmanager
def operator_network(firewall):
    namespace = firewall + "-ops"
    run("ip", "netns", "add", namespace)
    try:
        network(namespace, "link", "add", "operator0", "type", "veth", "peer", "name", "management0", "netns", firewall)
        for netns, interface, address in ((namespace, "operator0", OPERATOR_IP),
                                          (firewall, "management0", MANAGEMENT_IP)):
            network(netns, "addr", "add", f"{address}/24", "dev", interface)
            network(netns, "link", "set", interface, "up")
        yield namespace
    finally:
        run("ip", "netns", "del", namespace, check=False)


def install_nft_guard(namespace):
    ruleset = """
table netdev fwlab {
    chain port1 {
        type filter hook ingress device "fwin0" priority 0; policy drop;
    }
    chain port2 {
        type filter hook ingress device "fwout0" priority 0; policy drop;
    }
}
"""
    subprocess.run([*IP_PREFIX, namespace, "nft", "-f", "-"], input=ruleset, check=True,
                   capture_output=True, text=True, timeout=10)
    rules = json.loads(run(*IP_PREFIX, namespace, "nft", "-j", "list", "table", "netdev", "fwlab").stdout)
    chains = [row["chain"] for row in rules["nftables"] if "chain" in row]
    require({(row["hook"], row["dev"], row["policy"]) for row in chains} ==
            {("ingress", "fwin0", "drop"), ("ingress", "fwout0", "drop")},
            "The isolated input guard does not protect exactly the data ports")


def remote_tls(temp, account):
    directory = temp / "tls"
    directory.mkdir(mode=0o700)
    cert, key = directory / "cert.pem", directory / "key.pem"
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", f"/CN={MANAGEMENT_IP}", "-addext", f"subjectAltName=IP:{MANAGEMENT_IP}",
        "-keyout", str(key), "-out", str(cert))
    for path in (directory, cert, key):
        os.chown(path, account.pw_uid, account.pw_gid)
    key.chmod(0o600)
    return cert, key


class RemoteBrowser(Browser):
    def request(self, method, path, body=None, *, valid_origin=True, form=False):
        require(not form, "The deployment runner uses the remote JSON interface")
        headers = {}
        if self.cookie:
            headers["Cookie"] = self.cookie
        if method == "POST":
            headers["Content-Type"] = "application/json"
            if valid_origin:
                headers["Origin"] = f"https://{MANAGEMENT_IP}:{self.port}"
        request = {"port": self.port, "cert": str(self.cert), "method": method, "path": path,
                   "body": json.dumps(body) if body is not None else None, "headers": headers}
        command = HTTPS_REQUEST.replace('"127.0.0.1"', repr(MANAGEMENT_IP))
        outcome = subprocess.run([*IP_PREFIX, self.namespace, sys.executable, "-c", command],
                                 input=json.dumps(request), capture_output=True, text=True, timeout=12, check=True)
        return json.loads(outcome.stdout)


def ssh_fixture(temp, operator, ssh_socket):
    config_dir = temp / "ssh-fixture"
    config_dir.mkdir(mode=0o700)
    home = temp / "remote-operator"
    authorized = home / ".ssh" / "authorized_keys"
    authorized.parent.mkdir(mode=0o700, parents=True)
    host_key, client_key = config_dir / "host-key", config_dir / "client-key"
    for key in (host_key, client_key):
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key))
    authorized.write_text(client_key.with_suffix(".pub").read_text(), encoding="utf-8")
    for path in (home, authorized.parent, authorized):
        os.chown(path, SSH_UID, SSH_GID)
        path.chmod(0o700 if path.is_dir() else 0o600)
    known_hosts = config_dir / "known_hosts"
    host_public = host_key.with_suffix(".pub").read_text().split()
    known_hosts.write_text(f"[{MANAGEMENT_IP}]:{SSH_PORT} {host_public[0]} {host_public[1]}\n", encoding="utf-8")

    # Set up the synthetic Unix account only in the sshd mount namespace.
    # Global shadow hashes are never copied. Password login is disabled in sshd.
    require(not any(user.pw_uid == SSH_UID or user.pw_name == SSH_USER for user in pwd.getpwall()),
            "The lab UID is already allocated")
    (config_dir / "passwd").write_text(Path("/etc/passwd").read_text() +
        f"{SSH_USER}:x:{SSH_UID}:{SSH_GID}:Isolated SSH operator:{home}:/bin/sh\n", encoding="utf-8")
    (config_dir / "group").write_text(Path("/etc/group").read_text() + f"{SSH_USER}:x:{SSH_GID}:\n", encoding="utf-8")
    fixture_hash = subprocess.run(["openssl", "passwd", "-6", "-stdin"], input=secrets.token_urlsafe(24) + "\n",
                                  text=True, capture_output=True, check=True, timeout=5).stdout.strip()
    shadow = config_dir / "shadow"
    shadow.write_text(f"{SSH_USER}:{fixture_hash}:20000:0:99999:7:::\n", encoding="utf-8")
    shadow.chmod(0o600)

    sshd = shutil.which("sshd") or "/usr/sbin/sshd"
    require(Path(sshd).is_file(), "The OpenSSH server is required")
    forced = shlex.join([sys.executable, "-I", "-B", str(MANAGEMENT / "cli" / "ssh_entry.py"),
                         "--socket", str(ssh_socket), "--json"])
    config = config_dir / "sshd_config"
    config.write_text(f"""ListenAddress {MANAGEMENT_IP}
Port {SSH_PORT}
HostKey {host_key}
PidFile {config_dir / 'sshd.pid'}
AuthorizedKeysFile .ssh/authorized_keys
ForceCommand {forced}
AllowUsers {SSH_USER}
PermitRootLogin no
PubkeyAuthentication yes
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes yes
DisableForwarding yes
PermitUserEnvironment no
PermitUserRC no
LogLevel ERROR
""", encoding="utf-8")

    private_sshd = """import os, subprocess, sys
from pathlib import Path
fixture, program, config = sys.argv[1:]
subprocess.run(["mount", "-t", "tmpfs", "-o", "mode=0755", "tmpfs", "/run"], check=True)
Path("/run/sshd").mkdir(mode=0o755)
for name in ("passwd", "group", "shadow"):
    subprocess.run(["mount", "--bind", f"{fixture}/{name}", f"/etc/{name}"], check=True)
os.execv(program, [program, "-D", "-e", "-f", config])
"""
    server = ["/usr/bin/unshare", "--mount", "--propagation", "private", sys.executable, "-c", private_sshd,
              str(config_dir), sshd, str(config)]
    client = [*IP_PREFIX, operator, "ssh", "-F", "/dev/null", "-T", "-p", str(SSH_PORT),
              "-o", "BatchMode=yes", "-o", "ConnectTimeout=3", "-o", "IdentitiesOnly=yes",
              "-o", "StrictHostKeyChecking=yes", "-o", "GlobalKnownHostsFile=/dev/null",
              "-o", f"UserKnownHostsFile={known_hosts}", "-i", str(client_key), f"{SSH_USER}@{MANAGEMENT_IP}"]
    return server, client


@contextlib.contextmanager
def ssh_terminal(command, log):
    with log.open("wb") as stream:
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=stream, text=True)
        try:
            yield Terminal(process)
        finally:
            process.stdin.close()
            stop(process)
            process.stdout.close()


def tcp_available(operator, port):
    code = ('import socket, sys\n'
            'with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=1): pass')
    return run(*IP_PREFIX, operator, sys.executable, "-c", code, MANAGEMENT_IP, str(port), check=False).returncode == 0


def service_graph(temp, commands, sockets):
    hook = [sys.executable, "-B", str(ROOT / "deploy" / "systemd_lab.py")]
    fire_net = temp / "firewall.netns"

    def service(name, argv, directory, *, after=(), with_network=True, unit_type="exec", ready=(), pre=(), post=(),
                stop_post=(), binds=(), restart=True):
        unit = ["[Unit]", "DefaultDependencies=no", f"PartOf={STACK}"]
        if after:
            unit.append("After=" + " ".join(after))
        if binds:
            unit.append("BindsTo=" + " ".join(binds))
        unit += ["[Service]", f"Type={unit_type}", f"WorkingDirectory={str(directory).replace('%', '%%')}",
                 "TimeoutStartSec=20", "TimeoutStopSec=15", "UMask=0077"]
        if with_network:
            unit.append(f"NetworkNamespacePath={fire_net}")
        if restart:
            unit += ["Restart=on-failure", "RestartSec=2"]
        for command in pre:
            unit.append(f"ExecStartPre={unit_command(command)}")
        if ready:
            unit.append(f"ExecStartPre={unit_command([*hook, 'prepare', *ready])}")
        unit.append(f"ExecStart={unit_command(argv)}")
        if ready:
            unit.append(f"ExecStartPost={unit_command([*hook, 'ready', *ready])}")
        for command in post:
            unit.append(f"ExecStartPost={unit_command(command)}")
        for command in stop_post:
            unit.append(f"ExecStopPost={unit_command(command)}")
        if restart:
            audit = unit_command([*hook, "exit", sockets["log"], name])
            unit.append(f"ExecStopPost={audit} ${{SERVICE_RESULT}}")
        output = temp / (name.removesuffix(".service") + ".log")
        unit += [f"StandardOutput=append:{output}", "StandardError=inherit"]
        return "\n".join(unit) + "\n"

    integrity = commands[INTEGRITY][:-1]
    remote_gate = ("/usr/bin/env", "-C", ROOT / "fw-integrity", *integrity, "gate")
    units = {
        LOGGER: service(LOGGER, commands[LOGGER], ROOT / "fw-log", with_network=False, ready=(sockets["log"],)),
        FILTER: service(FILTER, commands[FILTER], ROOT / "traffic-firewall", after=(LOGGER,),
                        ready=(sockets["filter"],), post=(("/usr/bin/systemctl", "--no-block", "start", RECHECK),)),
        INTEGRITY: service(INTEGRITY, commands[INTEGRITY], ROOT / "fw-integrity", after=(LOGGER, FILTER),
                           unit_type="notify", ready=(sockets["integrity"],), stop_post=((*integrity, "close"),)),
        BROKER: service(BROKER, commands[BROKER], MANAGEMENT, after=(LOGGER, FILTER, INTEGRITY),
                        ready=(sockets["cli"], sockets["web"], sockets["ssh"])),
        WEB: service(WEB, commands[WEB], MANAGEMENT, after=(BROKER, INTEGRITY), binds=(BROKER, INTEGRITY),
                     pre=(remote_gate,)),
        SSH: service(SSH, commands[SSH], MANAGEMENT, after=(BROKER, INTEGRITY), binds=(BROKER, INTEGRITY),
                     pre=(remote_gate,)),
        RECHECK: service(RECHECK, [*integrity, "check"], ROOT / "fw-integrity", after=(FILTER, INTEGRITY),
                         unit_type="oneshot", restart=False),
    }
    core = " ".join((LOGGER, FILTER, INTEGRITY, BROKER))
    units[STACK] = f"[Unit]\nDefaultDependencies=no\nWants={core}\nAfter={core}\n"
    return units


def prepare_services(temp, operator, cli_user, web_user, password):
    temp.chmod(0o711)
    private = temp / "private"
    private.mkdir(mode=0o700)
    sockets = {name: private / f"{name}.sock" for name in ("filter", "log", "integrity")}
    for name in ("cli", "web", "ssh"):
        sockets[name] = temp / name / "mgmt.sock"
    policy_path, database, saved = (private / name for name in ("policy.json", "accounts.sqlite3", "saved.json"))
    shutil.copyfile(ROOT / "traffic-firewall/config/default.json", policy_path)
    cert, key = remote_tls(temp, web_user)
    ssh_server, ssh_client = ssh_fixture(temp, operator, sockets["ssh"])
    fixture, config = prepare_integrity(private, sockets["filter"], sockets["log"], sockets["integrity"])
    settings = json.loads(config.read_text(encoding="utf-8"))
    settings["emergency_stop_units"] = list(REMOTE_UNITS)
    config.write_text(json.dumps(settings), encoding="utf-8")
    integrity = [sys.executable, "-B", "-m", "fw_integrity", "--config", config]
    run(*integrity, "init", cwd=ROOT / "fw-integrity")
    mgmt = [sys.executable, "-B", "-m", "mgmt"]
    subprocess.run([*mgmt, "init", "--database", database], cwd=MANAGEMENT, input=password + "\n", text=True,
                   capture_output=True, check=True, timeout=15)
    commands = {
        LOGGER: [sys.executable, "-B", "-m", "fw_log", "--socket", sockets["log"], "--socket-mode", "0600",
                 "--database", private / "journal.sqlite3"],
        FILTER: [sys.executable, "-B", "-m", "firewall.main", "--port", "port1=fwin0", "--port", "port2=fwout0",
                 "--config", policy_path, "--api-socket", sockets["filter"], "--log-socket", sockets["log"],
                 "--standalone-lab", "--integrity-controlled", "--hold-for-management"],
        INTEGRITY: [*integrity, "run"],
        BROKER: [*mgmt, "--socket", sockets["cli"], "--client-gid", str(cli_user.pw_gid), "--database", database,
                 "--web-socket", sockets["web"], "--web-client-gid", str(web_user.pw_gid),
                 "--web-client-uid", str(web_user.pw_uid), "--ssh-socket", sockets["ssh"],
                 "--ssh-client-gid", str(SSH_GID), "--ssh-client-uid", str(SSH_UID),
                 "--filter-socket", sockets["filter"], "--log-socket", sockets["log"],
                 "--integrity-socket", sockets["integrity"], "--config-file", saved, "--finish-filter-startup",
                 "--network-port", "port1=fwin0", "--network-port", "port2=fwout0"],
        WEB: [*unprivileged(web_user), sys.executable, "-B", "-m", "web", "--socket", sockets["web"],
              "--cert", cert, "--key", key, "--host", MANAGEMENT_IP, "--port", str(HTTPS_PORT),
              "--lab-remote", "--audit-peer", "--lab-netns", temp / "firewall.netns"],
        SSH: ssh_server,
    }
    commands[WEB][0] = "/usr/bin/setpriv"
    return service_graph(temp, commands, sockets), sockets["cli"], fixture, saved, cert, ssh_client


def deployment_smoke(temp):
    cli_user, web_user = (pwd.getpwnam(name) for name in ("nobody", "daemon"))
    password = secrets.token_urlsafe(24)
    with network_lab() as (src, fw, dst, _route), operator_network(fw) as operator:
        network(fw, "link", "set", "lo", "up")
        install_nft_guard(fw)
        units, cli_socket, fixture, saved, cert, ssh_client = prepare_services(temp, operator, cli_user, web_user, password)
        actual = (src, fw, dst)
        original = sha256(fixture.read_bytes()).hexdigest()
        browser = RemoteBrowser(operator, HTTPS_PORT, cert)

        def all_remote(up):
            return all(tcp_available(operator, port) == up for port in (SSH_PORT, HTTPS_PORT))

        def filter_ready():
            state = run(sys.executable, "-B", "-m", "cli.live", "--json", "--filter-socket",
                        str(temp / "private" / "filter.sock"), "policy", "status", cwd=MANAGEMENT, check=False)
            if state.returncode:
                return False
            data = json.loads(state.stdout)
            return data.get("emergency") is False and data.get("startup_held") is False

        def login_local(cli):
            require(cli.send(password)["role"] == "rw", "Local console has no write access")

        def recovery(cli):
            violations = cli.send("integrity list")["violations"]
            require(any(row["path"] == str(fixture) for row in violations), "The controlled file was not listed")
            report = cli.send(f"integrity restore --file {shlex.quote(str(fixture))}")
            require(str(fixture) in report["restored"] and not report["failed"], "Local repair did not restore the test file")
            check = cli.send("system integrity --check")
            require(check["ok"] and check["mode"] == "normal", "A verified restart did not open the gate")
            cli.send("logout")
            require(sha256(fixture.read_bytes()).hexdigest() == original, "The restored file differs from its reference")
            wait_for(lambda: all_remote(True), "both remote listeners to return")

        observations = {}
        with isolated_systemd(temp, fw, units) as manager:
            def stop_stack():
                names = (STACK, *REMOTE_UNITS, RECHECK, BROKER, INTEGRITY, FILTER, LOGGER)
                manager.run("stop", *names)
                require(all(manager.get(unit, "ActiveState") in ("inactive", "failed") for unit in names),
                        "Private systemd has not completed the stack shutdown")

            manager.run("start", STACK)
            require(all(manager.active(unit) for unit in (LOGGER, FILTER, INTEGRITY, BROKER)),
                    "A core service failed to activate in private systemd")
            wait_for(lambda: all_remote(True), "SSH and HTTPS to listen on the operator link")
            refused = subprocess.run([*ssh_client, "true"], input="", capture_output=True, text=True, timeout=8)
            require(refused.returncode and '"forbidden"' in refused.stdout, "OpenSSH accepted a supplied remote command")
            with ssh_terminal(ssh_client, temp / "ssh-client.log") as cli:
                require(cli.send("admin", password)["role"] == "rw", "The real SSH connection did not reach the application")
                version = cli.send("policy show")["version"]
                cli.send(f"policy add --expected-version {version} --in-port port1 --proto udp "
                         f"--dst-port {ALLOW_PORT} --action forward --out-port port2")
                cli.send("config save")
                reader = browser.api("POST", "/api/login", {"login": "admin", "password": password})
                require(reader["role"] == "ro", "A second remote writer was not downgraded")
                require(browser.api("GET", "/api/policy") == cli.send("policy show"), "SSH and HTTPS saw different policies")
                require(browser.api("GET", "/api/integrity")["mode"] == "normal", "HTTPS omitted integrity status")
                require(browser.api("POST", "/api/integrity/check", {})["ok"], "HTTPS integrity check failed")
                browser.api("POST", "/api/integrity/period", {"period_min": 3}, status=403, error="forbidden")
                cli.send("logout")
            audit = browser.api("GET", "/api/events?code=100")["records"]
            require({(record.get("iface"), record.get("ip")) for record in audit} >=
                    {("ssh", OPERATOR_IP), ("web", OPERATOR_IP)}, "Remote audit did not record both real peer channels")
            browser.api("POST", "/api/logout", {})
            observations["normal"] = observe_datagram(temp, *actual, "deployed-normal", True)

            fixture.write_text("mode=changed\n", encoding="utf-8")
            with terminal(cli_socket, cli_user, temp / "local-recover.log") as cli:
                login_local(cli)
                check = cli.send("integrity check")
                require(not check["ok"] and check["mode"] == "emergency", "The change did not enter emergency mode")
                wait_for(lambda: all_remote(False), "both remote listeners to stop")
                observations["emergency"] = observe_datagram(temp, *actual, "deployed-emergency", False)
                recovery(cli)
            observations["restored"] = observe_datagram(temp, *actual, "deployed-restored", True)

            manager.run("stop", FILTER)
            observations["filter_stopped"] = observe_datagram(temp, *actual, "deployed-filter-stopped", False)
            manager.run("start", FILTER)
            wait_for(lambda: filter_ready() and all_remote(True), "the integrity recheck")
            observations["filter_started"] = observe_datagram(temp, *actual, "deployed-filter-started", True)
            old_pid = manager.get(FILTER, "MainPID")
            old_restarts = int(manager.get(FILTER, "NRestarts"))
            manager.run("kill", "--kill-whom=main", "--signal=SIGKILL", FILTER)
            wait_for(lambda: manager.active(FILTER) and manager.get(FILTER, "MainPID") not in ("0", old_pid)
                     and int(manager.get(FILTER, "NRestarts")) > old_restarts, "systemd to restart the crashed filter")
            wait_for(lambda: filter_ready() and all_remote(True), "the restarted filter to recheck")
            observations["filter_auto_restarted"] = observe_datagram(temp, *actual, "deployed-filter-restarted", True)

            manager.run("restart", LOGGER)
            with terminal(cli_socket, cli_user, temp / "configuration-local.log") as cli:
                login_local(cli)
                events = cli.send("log events --limit 80")["records"]
                seen = {record["code"] for record in events}
                require({213, 501, 502, 503, 504} <= seen, "Crash and recovery events did not survive logger restart")
                require(any(row["code"] == 213 and row["details"].get("unit") == FILTER for row in events),
                        "The filter crash was not attributed to the systemd unit")
                raw_saved = saved.read_bytes()
                current = cli.send("policy show")
                rule = current["filter"][0]
                cli.send(f"policy disable {rule['id']} --expected-version {current['version']}")
                cli.send("logout")
            observations["unsaved_change"] = observe_datagram(temp, *actual, "deployed-unsaved", False)
            stop_stack()
            manager.run("start", STACK)
            wait_for(lambda: all_remote(True), "remote access after service stack restart")
            require(saved.read_bytes() == raw_saved, "Starting the stack overwrote the stored snapshot")
            observations["saved_after_restart"] = observe_datagram(temp, *actual, "deployed-saved", True)

            stop_stack()
            fixture.write_text("mode=changed-before-start\n", encoding="utf-8")
            manager.run("start", STACK)
            wait_for(lambda: all_remote(False), "cold start with both remote listeners closed")
            require(not filter_ready(), "A corrupted startup released forwarding")
            observations["corrupt_startup"] = observe_datagram(temp, *actual, "deployed-corrupt-startup", False)
            with terminal(cli_socket, cli_user, temp / "corrupt-startup-local.log") as cli:
                login_local(cli)
                recovery(cli)
            observations["corrupt_startup_recovered"] = observe_datagram(temp, *actual, "deployed-boot-restored", True)
            stop_stack()
            require(all_remote(False), "Stopping the stack left an active remote listener")

    return {"real_systemd": True, "remote_ssh_and_https_verified": True, "ssh_arbitrary_command_refused": True,
            "remote_audit_peer": OPERATOR_IP, "nft_ingress_guard": True, "filter_restarted_on_failure": True,
            "recovery_events_persisted": sorted({213, 501, 502, 503, 504} & seen),
            "saved_snapshot_reapplied_on_stack_start": True, "traffic": observations}


if __name__ == "__main__":
    raise SystemExit(main(deployment_smoke, __doc__))
