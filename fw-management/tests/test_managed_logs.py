import io
import json
import shlex
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import Mock, call, patch

from cli import live, managed


class ManagedLogTest(unittest.TestCase):
    def parse(self, line):
        return managed.command_parser().parse_args(shlex.split(line))

    def test_filter_aliases_use_the_same_requests(self):
        start = "2026-12-03T10:00:00+03:00"
        end = "2026-12-03T11:00:00+03:00"
        commands = (
            ("log events --code 300", "log events --code 300"),
            ("log packets --in port1 --out port2 --rule 1",
             "log packets --in-port port1 --out-port port2 --rule-id 1"),
        )
        for requested, existing in commands:
            with self.subTest(command=requested):
                send = Mock(return_value={"records": [], "next_before_id": None})
                options = "--limit 5 --before-id 9"
                managed.execute_command(self.parse(f"{requested} --start {start} --end {end} {options}"), send)
                managed.execute_command(self.parse(f"{existing} --from {start} --to {end} {options}"), send)
                self.assertEqual(send.call_args_list[0], send.call_args_list[1])
                self.assertEqual(send.call_args.args[1]["filters"]["from"], start)
                self.assertEqual(send.call_args.args[1]["filters"]["to"], end)

    def test_clear_rejects_query_options_and_direct_cli(self):
        send = Mock()
        for line in ("log packets --limit 5 clear", "log packets clear --in port1",
                     "log events clear", "log packets --confirm"):
            with self.subTest(command=line):
                with self.assertRaises(live.ClientError) as caught:
                    managed.execute_command(self.parse(line), send)
                self.assertEqual(caught.exception.code, "invalid_arguments")
        with self.assertRaises(live.ClientError):
            live.make_parser().parse_args(["log", "packets", "clear", "--confirm"])
        send.assert_not_called()

    def test_interactive_confirmation_resubmits_once(self):
        send = Mock(side_effect=[
            live.ClientError("confirmation_required", "Confirm"),
            {"deleted_count": 2},
        ])
        stderr = io.StringIO()
        with patch("sys.stdin", io.StringIO("y\n")), redirect_stderr(stderr):
            result = managed.execute_command(self.parse("log packets clear"), send, interactive=True)
        self.assertIn("(y/n)", stderr.getvalue())
        self.assertEqual(result, {"deleted_count": 2})
        self.assertEqual(send.call_args_list, [
            call("clear_packets", {"confirm": False}),
            call("clear_packets", {"confirm": True}),
        ])

    def test_cancel_or_eof_leaves_the_request_unconfirmed(self):
        for answer in ("n\n", ""):
            with self.subTest(answer=answer):
                send = Mock(side_effect=live.ClientError("confirmation_required", "Confirm"))
                with patch("sys.stdin", io.StringIO(answer)), redirect_stderr(io.StringIO()):
                    with self.assertRaises(live.ClientError) as caught:
                        managed.execute_command(self.parse("log packets clear"), send, interactive=True)
                self.assertEqual(caught.exception.code, "cancelled")
                send.assert_called_once_with("clear_packets", {"confirm": False})

    def test_access_denial_does_not_consume_a_confirmation_answer(self):
        for code in ("forbidden", "emergency_mode", "unauthenticated"):
            with self.subTest(code=code):
                send = Mock(side_effect=live.ClientError(code, "Denied"))
                terminal_input = io.StringIO("log events\n")
                stderr = io.StringIO()
                with patch("sys.stdin", terminal_input), redirect_stderr(stderr):
                    with self.assertRaises(live.ClientError) as caught:
                        managed.execute_command(self.parse("log packets clear"), send, interactive=True)
                self.assertEqual(caught.exception.code, code)
                self.assertEqual(terminal_input.tell(), 0)
                self.assertEqual(stderr.getvalue(), "")
                send.assert_called_once_with("clear_packets", {"confirm": False})

    def test_json_shell_does_not_consume_the_next_command(self):
        responses = [
            {"session": "token", "login": "admin", "role": "rw", "downgraded": False},
            live.ClientError("confirmation_required", "Confirm"),
            {"records": [], "next_before_id": None},
            {"deleted_count": 2},
            {},
        ]
        commands = io.StringIO("password\nlog packets clear\nlog packets\nlog packets clear --confirm\nlogout\n")
        with (
            patch("sys.stdin", commands),
            patch("cli.managed.live.exchange", side_effect=responses) as exchange,
            redirect_stdout(io.StringIO()) as stdout,
            redirect_stderr(io.StringIO()) as stderr,
        ):
            self.assertEqual(managed.run_shell("unused", "admin", compact=True), 0)
        self.assertEqual(stderr.getvalue(), "")
        replies = [json.loads(line) for line in stdout.getvalue().splitlines()]
        self.assertEqual(replies[1]["error"]["code"], "confirmation_required")
        self.assertEqual(replies[2]["result"]["records"], [])
        self.assertEqual(replies[3]["result"]["deleted_count"], 2)
        self.assertEqual(exchange.call_args_list[1:4], [
            call("unused", "clear_packets", {"session": "token", "confirm": False}),
            call("unused", "list_packets", {"session": "token", "filters": {}}),
            call("unused", "clear_packets", {"session": "token", "confirm": True}),
        ])
