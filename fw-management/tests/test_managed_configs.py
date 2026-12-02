import io
import shlex
import unittest
from contextlib import redirect_stderr
from unittest.mock import Mock, call, patch

from cli import live, managed


class ManagedConfigTest(unittest.TestCase):
    def setUp(self):
        self.parser = managed.command_parser()

    def run_command(self, command, send, *, interactive=False):
        args = self.parser.parse_args(shlex.split(command))
        return managed.execute_command(args, send, interactive=interactive)

    def test_show_default_and_saved_sources(self):
        for line, source in (
            ("config show", "current"),
            ("config show current", "current"),
            ("config show saved", "saved"),
            ("config show --saved", "saved"),
        ):
            with self.subTest(line=line):
                reply = {"source": source, "config": {"schema_version": 1}, "policy_version": 2}
                send = Mock(return_value=reply)
                self.assertEqual(self.run_command(line, send), reply)
                send.assert_called_once_with("show_config", {"source": source})
        with self.assertRaises(live.ClientError):
            self.parser.parse_args(["config", "show", "current", "--saved"])

    def test_explicit_confirmation_keeps_legacy_request(self):
        reply = {"source": "default", "config": {"schema_version": 1}, "policy_version": 7}
        send = Mock(return_value=reply)
        line = "config apply default --expected-version 6 --confirm"
        self.assertEqual(self.run_command(line, send, interactive=True), reply)
        send.assert_called_once_with("apply_config", {"source": "default", "expected_version": 6, "confirm": True})

    def test_interactive_apply_keeps_version_read_before_prompt(self):
        send = Mock(side_effect=[
            live.ClientError("confirmation_required", "Confirm"),
            {"source": "current", "config": {}, "policy_version": 6},
            live.ClientError("version_conflict", "Version changed"),
        ])
        stderr = io.StringIO()
        with (
            patch("sys.stdin", io.StringIO("y\n")),
            redirect_stderr(stderr),
            self.assertRaises(live.ClientError) as caught,
        ):
            self.run_command("config apply", send, interactive=True)
        self.assertEqual(caught.exception.code, "version_conflict")
        self.assertIn("6? (y/n)", stderr.getvalue())
        self.assertEqual(send.call_args_list, [
            call("apply_config", {"source": "saved", "expected_version": None, "confirm": False}),
            call("show_config", {"source": "current"}),
            call("apply_config", {"source": "saved", "expected_version": 6, "confirm": True}),
        ])

    def test_cancelled_and_unconfirmed_defaults_do_not_apply(self):
        for interactive, first_error, expected_error in (
            (True, "confirmation_required", "cancelled"),
            (True, "forbidden", "forbidden"),
            (False, "confirmation_required", "confirmation_required"),
        ):
            with self.subTest(interactive=interactive, first_error=first_error):
                send = Mock(side_effect=[
                    live.ClientError(first_error, "Rejected"),
                    {"source": "current", "config": {}, "policy_version": 6},
                ])
                stdin, stderr = io.StringIO("n\n"), io.StringIO()
                with patch("sys.stdin", stdin), redirect_stderr(stderr), self.assertRaises(live.ClientError) as caught:
                    self.run_command("config default", send, interactive=interactive)
                self.assertEqual(caught.exception.code, expected_error)
                self.assertEqual(send.call_args_list[0],
                                 call("apply_config", {"source": "default", "expected_version": None, "confirm": False}))
                if expected_error == "cancelled":
                    self.assertEqual(send.call_args_list[1:], [call("show_config", {"source": "current"})])
                else:
                    self.assertEqual(send.call_count, 1)
                    self.assertEqual(stdin.tell(), 0)
                    self.assertEqual(stderr.getvalue(), "")

    def test_missing_or_invalid_active_version_prevents_apply(self):
        for reply in (
            {"source": "current", "config": {}},
            {"source": "current", "config": {}, "policy_version": True},
            {"source": "current", "config": {}, "policy_version": 0},
        ):
            with self.subTest(reply=reply):
                send = Mock(return_value=reply)
                with self.assertRaises(live.ClientError) as caught:
                    self.run_command("config default --confirm", send)
                self.assertEqual(caught.exception.code, "invalid_response")
                send.assert_called_once_with("show_config", {"source": "current"})
