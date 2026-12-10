import shlex
import unittest
from unittest.mock import Mock

from cli import live, managed


class ManagedNetworkIntegrityTest(unittest.TestCase):
    def setUp(self):
        self.parser = managed.command_parser()

    def command(self, line, send):
        args = self.parser.parse_args(shlex.split(line))
        return managed.execute_command(args, send)

    def test_interface_forms_send_expected_requests(self):
        for line, command, params in (
            ("interface show", "list_interfaces", {}),
            ("interface show --name port1", "list_interfaces", {"port": "port1"}),
            ("interface list port1", "list_interfaces", {"port": "port1"}),
            ("interface set --name port2 --state down", "set_interface", {"port": "port2", "state": "down"}),
            ("interface set port2 down", "set_interface", {"port": "port2", "state": "down"}),
            ("interface ip --name port2 --set 192.0.2.1/24", "set_interface_ip",
             {"port": "port2", "cidr": "192.0.2.1/24"}),
            ("interface ip --name port2 --del", "set_interface_ip", {"port": "port2", "cidr": None}),
            ("interface address port2 none", "set_interface_ip", {"port": "port2", "cidr": None}),
        ):
            with self.subTest(line=line):
                send = Mock(return_value={})
                self.command(line, send)
                send.assert_called_once_with(command, params)

    def test_route_forms_send_expected_requests(self):
        for line, command, params in (
            ("system route", "list_routes", {}),
            ("route list", "list_routes", {}),
            ("system route --add default --port port1 --gw 192.0.2.1", "add_route",
             {"destination": "0.0.0.0/0", "port": "port1", "gateway": "192.0.2.1"}),
            ("system route --del 198.51.100.0/24 --port port2", "delete_route",
             {"destination": "198.51.100.0/24", "port": "port2"}),
            ("system route --del 198.51.100.0/24 --port port2 --gw 192.0.2.1", "delete_route",
             {"destination": "198.51.100.0/24", "port": "port2", "gateway": "192.0.2.1"}),
            ("route delete 198.51.100.0/24 --port port2 --gateway 192.0.2.1", "delete_route",
             {"destination": "198.51.100.0/24", "port": "port2", "gateway": "192.0.2.1"}),
        ):
            with self.subTest(line=line):
                send = Mock(return_value={})
                self.command(line, send)
                send.assert_called_once_with(command, params)

    def test_integrity_forms_use_existing_handlers(self):
        status = {"mode": "normal", "violations": 0}
        check = {"mode": "normal", "ok": True, "violations": []}
        violations = {"mode": "emergency", "violations": []}
        restored = {"restored": [], "quarantined": [], "failed": []}
        path = "/tmp/sample file.conf"
        for line, command, params, reply in (
            ("system integrity", "get_integrity_status", {}, status),
            ("system integrity --check", "integrity_check", {}, check),
            ("integrity list", "list_violations", {}, violations),
            ("integrity violations", "list_violations", {}, violations),
            (f"integrity restore --file '{path}'", "restore", {"path": path}, restored),
            (f"integrity restore --path '{path}'", "restore", {"path": path}, restored),
            ("integrity restore --all", "restore", {"all": True}, restored),
        ):
            with self.subTest(line=line):
                send = Mock(return_value=reply)
                self.assertEqual(self.command(line, send), reply)
                send.assert_called_once_with(command, params)

    def test_invalid_args_do_not_send_requests(self):
        send = Mock()
        for line in (
            "interface set --name port1", "interface set port1 --state up",
            "interface set --name port1 --state up port2",
            "interface ip --name port1 --set none", "interface ip --name port1 --set 192.0.2.1",
            "interface ip --name port1 --set 192.0.2.1/24 --del",
            "system route --port port2", "system route --gw 192.0.2.1",
            "system route --add default", "system route --add default --del default --port port1",
            "system route --add 192.0.2.1/24 --port port1",
            "integrity restore --all --file /tmp/known", "integrity restore --file /tmp/one --path /tmp/two",
            "integrity restore --file relative.conf",
        ):
            with self.subTest(line=line), self.assertRaises(live.ClientError) as caught:
                self.command(line, send)
            self.assertEqual(caught.exception.code, "invalid_arguments")
        send.assert_not_called()
