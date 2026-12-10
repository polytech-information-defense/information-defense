import io
import shlex
import unittest
from contextlib import redirect_stderr
from time import monotonic
from unittest.mock import AsyncMock, Mock, call, patch

from cli import live, managed
from mgmt.broker import Broker, Session
from mgmt.errors import Rejected


class ManagedSystemTest(unittest.TestCase):
    def command(self, line, send, *, interactive=False):
        args = managed.command_parser().parse_args(shlex.split(line))
        return managed.execute_command(args, send, interactive=interactive)

    def test_system_command_payloads(self):
        send = Mock()
        for line in (
            "system info", "system time", 'system time --set "2026-12-03 15:06:07"', "system params",
            "system params --session-timeout 6 --log-size 2 --integrity-period 11", "system subsys --reboot log",
        ):
            self.command(line, send)
        self.assertEqual(send.call_args_list, [
            call("get_system_info", {}), call("get_system_time", {}),
            call("set_system_time", {"time": "2026-12-03 15:06:07"}), call("get_system_params", {}),
            call("set_system_params", {"session_timeout_min": 6, "log_size_mb": 2, "integrity_period_min": 11}),
            call("restart_subsystem", {"subsystem": "log"}),
        ])

    def test_power_confirmation_does_not_consume_a_piped_command(self):
        send = Mock(side_effect=live.ClientError("confirmation_required", "Confirm"))
        with patch("sys.stdin", io.StringIO("system info\n")) as stdin, self.assertRaises(live.ClientError) as caught:
            self.command("system reboot", send)
        self.assertEqual(caught.exception.code, "confirmation_required")
        self.assertEqual(stdin.tell(), 0)
        send.assert_called_once_with("reboot_system", {"confirm": False})

        send = Mock(side_effect=[live.ClientError("confirmation_required", "Confirm"), {"accepted": True}])
        with patch("sys.stdin", io.StringIO("y\n")), redirect_stderr(io.StringIO()):
            self.assertEqual(self.command("system shutdown", send, interactive=True), {"accepted": True})
        self.assertEqual(send.call_args_list, [
            call("shutdown_system", {"confirm": False}), call("shutdown_system", {"confirm": True}),
        ])


class SystemBrokerTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.adapter = Mock(enabled=True)
        self.adapter.power = AsyncMock(return_value={"action": "reboot", "accepted": True})
        self.adapter.restart = AsyncMock(return_value={"subsystem": "log", "accepted": True})
        self.broker = Broker(None, "filter", "log", "integrity", 900, system=self.adapter)
        self.broker.audit = AsyncMock()
        self.broker.mode = AsyncMock(return_value="normal")
        for token, role, iface in (("reader", "ro", "web"), ("writer", "rw", "local_cli")):
            self.broker.sessions[token] = Session(token, token, role, iface, 5, "start", monotonic() + 900)

    async def execute(self, command, token="writer", **params):
        iface = "web" if token == "reader" else "local_cli"
        return await self.broker.execute(command, {"session": token, **params}, 5, iface)

    async def test_power_requires_confirmation_and_allows_local_emergency_writer(self):
        with self.assertRaises(Rejected) as denied:
            await self.execute("reboot_system", "reader", confirm=True)
        self.assertEqual(denied.exception.code, "forbidden")
        self.broker.mode.return_value = "emergency"
        with self.assertRaises(Rejected) as unconfirmed:
            await self.execute("reboot_system", confirm=False)
        self.assertEqual(unconfirmed.exception.code, "confirmation_required")
        self.adapter.power.assert_not_awaited()
        self.assertTrue((await self.execute("reboot_system", confirm=True))["accepted"])
        self.adapter.power.assert_awaited_once_with("reboot")
        self.assertEqual(self.broker.audit.await_args.args[0], 202)

    async def test_restart_passes_only_a_known_subsystem(self):
        self.assertTrue((await self.execute("restart_subsystem", subsystem="log"))["accepted"])
        with self.assertRaises(Rejected) as invalid:
            await self.execute("restart_subsystem", subsystem="other")
        self.assertEqual(invalid.exception.code, "invalid_params")
        self.adapter.restart.assert_awaited_once_with("log")

    async def test_confirmed_logging_failure_rolls_back_period_and_timeout(self):
        journal_params = {"event_limit": 10000, "packet_limit": 100000}
        period = {"period_min": 10}
        writes = []

        async def service(socket, command, params, ctx):
            nonlocal period
            if command == "get_params":
                return journal_params if socket == "log" else period
            writes.append((socket, params))
            if socket == "log":
                raise Rejected("storage_error", "Test failure")
            period = params
            return period

        with patch("mgmt.broker.backend", service), self.assertRaises(Rejected) as rejected:
            await self.execute("set_system_params", log_size_mb=3, integrity_period_min=11, session_timeout_min=6)
        self.assertEqual(rejected.exception.code, "storage_error")
        self.assertEqual(writes, [
            ("integrity", {"period_min": 11}),
            ("log", {**journal_params, "max_bytes": 3_000_000}),
            ("integrity", {"period_min": 10}),
        ])
        self.assertEqual(self.broker.idle_seconds, 900)
