import shlex
import unittest
from unittest.mock import Mock

from cli import live, managed


class ManagedStateTest(unittest.TestCase):
    def setUp(self):
        self.parser = managed.command_parser()

    def command(self, line, send):
        return managed.execute_command(self.parser.parse_args(shlex.split(line)), send)

    def test_list_and_delete_forms(self):
        for line, command, params, reply in (
            ("state table", "get_conntrack", {}, {"entries": []}),
            ("state list", "get_conntrack", {}, {"entries": []}),
            ("state delete --id=entry-1", "delete_conntrack", {"entry_id": "entry-1"}, {"removed": 1}),
            ("state delete entry-1", "delete_conntrack", {"entry_id": "entry-1"}, {"removed": 1}),
            ("state delete --all", "clear_conntrack", {}, {"removed": 2}),
            ("state clear", "clear_conntrack", {}, {"removed": 2}),
        ):
            with self.subTest(line=line):
                send = Mock(return_value=reply)
                self.assertEqual(self.command(line, send), reply)
                send.assert_called_once_with(command, params)

    def test_short_and_long_settings_form_equivalent_requests(self):
        timeouts = {"tcp_established": 50, "tcp_other": 40, "tcp_syn": 5, "udp": 30, "icmp": 20}
        reply = {"enabled": False, "timeouts": timeouts, "max_entries": 100}
        send = Mock(return_value=reply)
        self.command("state set --enable=no --tcp-est 50 --tcp-other 40 --tcp-syn 5 "
                     "--udp 30 --icmp 20 --max-entries 100", send)
        send.assert_called_once_with("set_conntrack_config", reply)
        self.command("state set --disabled --tcp-established-timeout 50 --tcp-other-timeout 40 "
                     "--tcp-syn-timeout 5 --udp-timeout 30 --icmp-timeout 20 --max-entries 100", send)
        self.assertEqual(send.call_args_list[0], send.call_args_list[1])
        self.command("state set --udp=40", send)
        send.assert_called_with("set_conntrack_config", {"timeouts": {"udp": 40}})

    def test_ambiguous_or_empty_input_sends_no_request(self):
        send = Mock()
        for line in (
            "state delete", "state delete --id one --all", "state delete one --id two",
            "state delete one --all", 'state delete --id ""',
            "state set", "state set --enable maybe", "state set --enable yes --disabled", "state set --udp 0",
        ):
            with self.subTest(line=line), self.assertRaises(live.ClientError) as caught:
                self.command(line, send)
            self.assertEqual(caught.exception.code, "invalid_arguments")
        send.assert_not_called()
