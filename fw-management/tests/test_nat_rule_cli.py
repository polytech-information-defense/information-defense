import shlex
import unittest
from unittest.mock import Mock

from cli import managed


class NatRuleCliTest(unittest.TestCase):
    def test_named_nat_rules_send_range_interface_and_port_only_forms(self):
        parser = managed.command_parser()
        send = Mock(side_effect=[
            {"id": 1, "type": "snat", "version": 2},
            {"id": 1, "type": "dnat", "version": 3},
        ])
        for command in (
            "rule add --type snat --expected-version 1 --action translate --out local "
            "--to-ip iface --proto udp --to-port 4000-4003",
            "rule add --type dnat --expected-version 2 --action translate --in local --proto tcp --to-port 5000",
        ):
            managed.execute_command(parser.parse_args(shlex.split(command)), send)

        self.assertEqual(send.call_args_list[0].args, ("add_rule", {"expected_version": 1, "rule": {
            "type": "snat", "action": "translate", "to_ip": "iface", "to_port": [4000, 4003],
            "criteria": {"out_ifaces": ["local"], "proto": "udp"},
        }}))
        self.assertEqual(send.call_args_list[1].args, ("add_rule", {"expected_version": 2, "rule": {
            "type": "dnat", "action": "translate", "to_port": 5000, "criteria": {"in_ifaces": ["local"], "proto": "tcp"},
        }}))


if __name__ == '__main__':
    unittest.main()
