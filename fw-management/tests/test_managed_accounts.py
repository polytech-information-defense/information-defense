import io
import shlex
import unittest
from contextlib import redirect_stderr
from unittest.mock import Mock, call, patch

from cli import live, managed


class ManagedAccountTest(unittest.TestCase):
    def setUp(self):
        self.parser = managed.command_parser()

    def command(self, line, send, *, interactive=False):
        args = self.parser.parse_args(shlex.split(line))
        return managed.execute_command(args, send, interactive=interactive)

    def test_account_and_session_views_match_legacy_forms(self):
        account = {"login": "observer", "role": "ro", "protected": False}
        send = Mock(return_value={"users": [{**account, "digest": "private"}]})
        for line in ("user list", "account list"):
            self.assertEqual(self.command(line, send), {"users": [account]})
        send.reset_mock(return_value=True)
        send.return_value = {"sessions": [{"session_id": "public-id", "login": "observer"}]}
        for line in ("session list", "account sessions"):
            self.assertEqual(self.command(line, send), send.return_value)
        self.assertEqual(send.call_args_list, [call("list_sessions", {}), call("list_sessions", {})])

    def test_password_never_appears_in_rejected_inline_argument(self):
        for line in ("user add --login observer --role ro --password=secret-example",
                     "user passwd --new-pass secret-example"):
            with self.subTest(line=line), self.assertRaises(live.ClientError) as caught:
                self.parser.parse_args(shlex.split(line))
            self.assertEqual(caught.exception.code, "invalid_arguments")
            self.assertNotIn("secret-example", str(caught.exception))

    def test_role_edit_needs_no_password_and_add_reads_separate_line(self):
        reply = {"login": "observer", "role": "rw", "protected": False}
        send = Mock(return_value=reply)
        with patch("sys.stdin", io.StringIO("secret-example\n")) as stdin:
            self.assertEqual(self.command("user edit --login observer --role rw", send), reply)
            self.assertEqual(stdin.tell(), 0)
            self.assertEqual(self.command("user add --login observer --role rw", send), reply)
        self.assertEqual(send.call_args_list, [
            call("edit_user", {"login": "observer", "role": "rw"}),
            call("add_user", {"login": "observer", "role": "rw", "password": "secret-example"}),
        ])

    def test_terminal_authorization_precedes_password_prompt(self):
        for line, command, error in (
            ("user add --login observer --role ro", "add_user", "forbidden"),
            ("user edit --login observer --reset-password", "edit_user", "forbidden"),
            ("user passwd", "change_password", "emergency_mode"),
        ):
            with self.subTest(line=line):
                send = Mock(side_effect=live.ClientError(error, "Denied"))
                with (
                    patch("sys.stdin.isatty", return_value=True),
                    patch("cli.managed.read_password") as read_password,
                    self.assertRaises(live.ClientError) as caught,
                ):
                    self.command(line, send, interactive=True)
                self.assertEqual(caught.exception.code, error)
                send.assert_called_once_with(command, {"preflight": True})
                read_password.assert_not_called()

    def test_new_delete_and_kill_support_confirmation(self):
        for line, command, params in (
            ("user delete --login observer", "delete_user", {"login": "observer"}),
            ("session kill --id public-id", "kill_session", {"session_id": "public-id"}),
        ):
            with self.subTest(line=line):
                send = Mock(side_effect=[live.ClientError("confirmation_required", "Confirm"), {"removed": 1}])
                with patch("sys.stdin", io.StringIO("y\n")), redirect_stderr(io.StringIO()):
                    self.assertEqual(self.command(line, send, interactive=True), {"removed": 1})
                self.assertEqual(send.call_args_list, [
                    call(command, {**params, "confirm": False}),
                    call(command, {**params, "confirm": True}),
                ])
                send.reset_mock(side_effect=True)
                send.side_effect = live.ClientError("confirmation_required", "Confirm")
                with (
                    patch("sys.stdin", io.StringIO("n\n")),
                    redirect_stderr(io.StringIO()),
                    self.assertRaises(live.ClientError) as caught,
                ):
                    self.command(line, send, interactive=True)
                self.assertEqual(caught.exception.code, "cancelled")
                send.assert_called_once_with(command, {**params, "confirm": False})
