import shlex
import unittest
from unittest.mock import Mock, call

from cli import live, managed


class ManagedRuleTest(unittest.TestCase):
    def setUp(self):
        self.parser = managed.command_parser()

    def command(self, line, send):
        return managed.execute_command(self.parser.parse_args(shlex.split(line)), send)

    def test_typed_show_and_add(self):
        send = Mock(side_effect=[
            {"version": 1, "rules": []},
            {"version": 2, "type": "filter", "id": 1},
            {"version": 3, "type": "snat", "id": 1},
        ])
        self.command("rule show --type=dnat", send)
        self.command("rule add --expected-version 1 --action pass --in port1 --proto 17 "
                     "--dst-port 9000-9010 --out port2 --log no", send)
        self.command("rule add --type snat --expected-version 2 --action translate --out port2 "
                     "--proto udp --src-port 5000-5005 --to-ip 192.0.2.50 --to-port 6000", send)
        self.assertEqual(send.call_args_list, [
            call("list_rules", {"type": "dnat"}),
            call("add_rule", {"expected_version": 1, "rule": {
                "type": "filter", "log": False, "action": "forward", "out_ifaces": ["port2"],
                "criteria": {"proto": 17, "dst_port": [9000, 9010], "in_ifaces": ["port1"]},
            }}),
            call("add_rule", {"expected_version": 2, "rule": {
                "type": "snat", "action": "translate", "to_ip": "192.0.2.50", "to_port": 6000,
                "criteria": {"proto": "udp", "src_port": [5000, 5005], "out_ifaces": ["port2"]},
            }}),
        ])

    def test_partial_edit_preserves_other_criteria_and_resets_forward_fields_for_jump(self):
        previous = {
            "type": "filter", "id": 1, "active": True, "action": "forward", "out_ifaces": ["port2"],
            "log": False, "stateful": True, "criteria": {"proto": "udp", "dst_port": 9000, "src_port": 7000},
        }
        send = Mock(side_effect=[
            {"version": 3, "rule": previous},
            {"version": 4, "type": "filter", "id": 1},
        ])
        self.command("rule edit --num 1 --expected-version 3 --action jump --jump 3 --src-port any", send)
        self.assertEqual(send.call_args_list, [
            call("get_rule", {"type": "filter", "id": 1}),
            call("update_rule", {"type": "filter", "id": 1, "expected_version": 3, "rule": {
                **previous, "action": "jump", "jump_to": 3, "out_ifaces": [], "stateful": False,
                "criteria": {"proto": "udp", "dst_port": 9000, "src_port": None},
            }}),
        ])
        self.assertEqual(previous["criteria"]["src_port"], 7000)

    def test_toggle_refuses_to_write_against_a_stale_snapshot(self):
        previous = {"type": "dnat", "id": 1, "active": True, "criteria": {}}
        send = Mock(return_value={"version": 4, "rule": previous})
        with self.assertRaises(live.ClientError) as caught:
            self.command("rule toggle --type dnat --num 1 --expected-version 3", send)
        self.assertEqual(caught.exception.code, "version_conflict")
        send.assert_called_once_with("get_rule", {"type": "dnat", "id": 1})

        send.side_effect = [{"version": 4, "rule": previous}, {"version": 5, "type": "dnat", "id": 1}]
        self.command("rule toggle --type dnat --num 1 --expected-version 4", send)
        send.assert_called_with("set_enabled", {"type": "dnat", "id": 1, "expected_version": 4, "enabled": False})

    def test_renumber_and_delete_use_the_selected_table(self):
        send = Mock(side_effect=[{"type": "dnat", "id": 2, "version": 5}, {"type": "dnat", "id": 2, "version": 6}])
        self.command("rule renumber --old 1 --position 2 --expected-version 4 --type dnat", send)
        self.command("rule delete --num 2 --expected-version 5 --type dnat", send)
        self.assertEqual(send.call_args_list, [
            call("move_rule", {"type": "dnat", "id": 1, "position": 2, "expected_version": 4}),
            call("delete_rule", {"type": "dnat", "id": 2, "expected_version": 5}),
        ])

    def test_invalid_args_send_no_requests(self):
        send = Mock()
        for line in (
            "rule show --num 0",
            "rule edit --num 1 --expected-version 2",
            "rule add --action drop --num 2 --expected-version 1",
            "rule add --action drop --expected-version 1 --dst-port 9010-9000",
            "rule add --action drop --expected-version 1 --in any --in port1",
        ):
            with self.subTest(line=line), self.assertRaises(live.ClientError):
                self.command(line, send)
        send.assert_not_called()
