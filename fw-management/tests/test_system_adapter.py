import asyncio
import json
import tempfile
import unittest
from datetime import timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, Mock, call, patch
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from mgmt.errors import Rejected
from mgmt.system import IP, SUBSYSTEMS, SYSTEMCTL, TIMEDATECTL, System, cpu_ticks


class SystemAdapterTest(unittest.IsolatedAsyncioTestCase):
    async def test_writes_are_disabled_and_invalid_values_never_reach_a_tool(self):
        run = AsyncMock()
        with patch.object(System, '_run', run):
            disabled = System()
            commands = (
                (disabled.power, 'shutdown', 'subsystem_unavailable'),
                (disabled.restart, 'filter', 'subsystem_unavailable'),
                (disabled.set_time, '2026-12-03 10:11:12', 'subsystem_unavailable'),
                (disabled.power, '--force', 'invalid_params'),
                (disabled.restart, 'network.service', 'invalid_params'),
                (disabled.set_time, '2026-12-03T10:11:12', 'invalid_params'),
                (disabled.set_time, '2026-02-29 10:11:12', 'invalid_params'),
            )
            for operation, argument, code in commands:
                with self.subTest(operation=operation.__name__, argument=argument):
                    with self.assertRaises(Rejected) as caught:
                        await operation(argument)
                    self.assertEqual(caught.exception.code, code)
        run.assert_not_called()

    def test_only_concrete_unique_service_units_can_be_configured(self):
        for units in (
            {'filter': '--help.service'}, {'filter': 'fw-*.service'}, {'filter': 'fw-filter@.service'},
            {'filter': '/tmp/fw-filter.service'}, {'filter': 'fw-filter.timer'},
            {'filter': 'fw-log.service'}, {'web': 'fw-web.service'}, {'filter': []},
        ):
            with self.subTest(units=units):
                with self.assertRaises(ValueError):
                    System(units=units)
        adapter = System(units={'filter': 'fw-filter@lab.service'})
        self.assertEqual(tuple(adapter.units), SUBSYSTEMS)
        self.assertEqual(adapter.units['filter'], 'fw-filter@lab.service')
        self.assertEqual(adapter.units['log'], 'fw-log.service')

    async def test_lifecycle_submits_only_configured_systemd_jobs(self):
        adapter = System(enabled=True, units={'filter': 'fw-filter@lab.service'})
        with patch.object(adapter, 'require_linux'), patch.object(adapter, '_run', new_callable=AsyncMock) as run:
            self.assertEqual(await adapter.power('shutdown'), {'action': 'shutdown', 'accepted': True})
            self.assertEqual(await adapter.power('reboot'), {'action': 'reboot', 'accepted': True})
            self.assertEqual(await adapter.restart('filter'), {'subsystem': 'filter', 'accepted': True})
            self.assertEqual(await adapter.restart('management'), {'subsystem': 'management', 'accepted': True})
        self.assertEqual(run.await_args_list, [
            call(SYSTEMCTL, '--no-ask-password', '--no-block', 'poweroff'),
            call(SYSTEMCTL, '--no-ask-password', '--no-block', 'reboot'),
            call(SYSTEMCTL, '--no-ask-password', '--no-block', 'restart', '--', 'fw-filter@lab.service'),
            call(SYSTEMCTL, '--no-ask-password', '--no-block', 'restart', '--', 'fw-management.service'),
        ])

    async def test_timezone_conversion_uses_appliance_wall_time(self):
        adapter = System(enabled=True)
        zone = timezone(timedelta(hours=3), 'UTC+03')
        with (patch.object(adapter, 'require_linux'),
              patch('mgmt.system.local_zone', return_value=zone),
              patch.object(adapter, '_run', new_callable=AsyncMock) as run):
            result = await adapter.set_time('2026-12-03 01:11:12')
        run.assert_awaited_once_with(TIMEDATECTL, '--no-ask-password', 'set-time', '2026-12-02 22:11:12 UTC')
        self.assertEqual(result['timezone'], 'UTC+03')
        self.assertTrue(result['time'].endswith('+03:00'))

    async def test_clock_rejects_nonexistent_and_ambiguous_wall_time(self):
        try:
            zone = ZoneInfo('America/New_York')
        except ZoneInfoNotFoundError:
            self.skipTest('timezone database unavailable')
        adapter = System(enabled=True)
        with (patch.object(adapter, 'require_linux'),
              patch('mgmt.system.local_zone', return_value=zone),
              patch.object(adapter, '_run', new_callable=AsyncMock) as run):
            for wall_time in ('2026-03-08 02:30:00', '2026-11-01 01:30:00'):
                with self.subTest(wall_time=wall_time):
                    with self.assertRaises(Rejected) as caught:
                        await adapter.set_time(wall_time)
                    self.assertEqual(caught.exception.code, 'invalid_params')
        run.assert_not_called()

    async def test_cpu_and_memory_are_calculated_from_linux_counters(self):
        adapter = System()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'stat').write_text('cpu  10 2 3 40 5 1 4 5 100 200\n', encoding='ascii')
            (root / 'cpuinfo').write_text('processor : 0\nmodel name : Bench CPU\n', encoding='ascii')
            (root / 'meminfo').write_text('MemTotal: 1048576 kB\nMemAvailable: 524288 kB\n', encoding='ascii')
            with patch('mgmt.system.PROC', root), patch.object(adapter, 'require_linux'):
                self.assertEqual(cpu_ticks(), (70, 45))
                with patch('mgmt.system.cpu_ticks', side_effect=[(70, 45), (170, 120)]):
                    info = await adapter.info()
        self.assertEqual(info, {'cpu': {'model': 'Bench CPU', 'usage_percent': 25.0},
                                'memory': {'total_bytes': 2**30, 'used_bytes': 2**29}})

    async def test_connectivity_listing_uses_read_only_current_namespace_query(self):
        adapter = System()
        data = json.dumps([
            {'ifname': 'eth0', 'flags': ['UP', 'LOWER_UP'], 'addr_info': [
                {'family': 'inet6', 'local': '2001:db8::1', 'prefixlen': 64},
                {'family': 'inet', 'local': '192.0.2.10', 'prefixlen': 24},
            ]},
            {'ifname': 'eth1', 'flags': []},
        ]).encode()
        run = AsyncMock(return_value=data)
        with patch.object(adapter, 'require_linux'), patch.object(adapter, '_run', run):
            result = await adapter.interfaces()
        run.assert_awaited_once_with(IP, '-j', 'address', 'show', capture_output=True)
        self.assertEqual(result, [
            {'ifname': 'eth0', 'admin_up': True, 'link_up': True, 'ipv4': ['192.0.2.10/24']},
            {'ifname': 'eth1', 'admin_up': False, 'link_up': False, 'ipv4': []},
        ])

    async def test_actuator_rejections_are_normalized(self):
        process = Mock(returncode=1)
        process.communicate = AsyncMock(return_value=(None, b'Automatic time synchronization is enabled'))
        with patch('mgmt.system.asyncio.create_subprocess_exec', new=AsyncMock(return_value=process)):
            with self.assertRaises(Rejected) as caught:
                await System._run(TIMEDATECTL, '--no-ask-password', 'set-time', '2026-12-03 00:00:00 UTC')
            self.assertEqual(caught.exception.code, 'conflict')
            with self.assertRaises(Rejected) as caught:
                await System._run(SYSTEMCTL, '--no-ask-password', '--no-block', 'reboot')
            self.assertEqual(caught.exception.code, 'storage_error')
        with patch('mgmt.system.asyncio.create_subprocess_exec', new=AsyncMock(side_effect=FileNotFoundError)):
            with self.assertRaises(Rejected) as caught:
                await System._run(SYSTEMCTL, '--no-ask-password', '--no-block', 'reboot')
            self.assertEqual(caught.exception.code, 'subsystem_unavailable')

    async def test_timed_out_actuator_process_is_reaped_without_retry(self):
        killed = asyncio.Event()
        process = Mock(returncode=None)
        process.kill.side_effect = killed.set

        async def communicate():
            await killed.wait()
            return None, b''

        process.communicate = AsyncMock(side_effect=communicate)
        spawn = AsyncMock(return_value=process)
        with (patch('mgmt.system.COMMAND_TIMEOUT', 0.01),
              patch('mgmt.system.asyncio.create_subprocess_exec', new=spawn)):
            with self.assertRaises(Rejected) as caught:
                await System._run(SYSTEMCTL, '--no-ask-password', '--no-block', 'reboot')
        self.assertEqual(caught.exception.code, 'subsystem_unavailable')
        spawn.assert_awaited_once()
        process.kill.assert_called_once()
        process.communicate.assert_awaited()


if __name__ == '__main__':
    unittest.main()
