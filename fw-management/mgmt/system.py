"""Системные показатели и разрешённые операции Linux-устройства."""

import asyncio
import ipaddress
import json
import platform
import re
import sys
from collections.abc import Mapping
from contextlib import suppress
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from zoneinfo import ZoneInfo

from .errors import Rejected


SUBSYSTEMS = ('filter', 'log', 'management', 'integrity')
DEFAULT_UNITS = MappingProxyType({name: f'fw-{name}.service' for name in SUBSYSTEMS})
UNIT_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]*(?:@[A-Za-z0-9][A-Za-z0-9_.:-]*)?\.service')
WALL_TIME = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}')
LOCALTIME = Path('/etc/localtime')
ZONEINFO = Path('/usr/share/zoneinfo')
PROC = Path('/proc')
SYSTEMCTL = '/usr/bin/systemctl'
TIMEDATECTL = '/usr/bin/timedatectl'
IP = '/usr/sbin/ip'
COMMAND_TIMEOUT = 5.0
CPU_SAMPLE_INTERVAL = 0.1


def local_zone():
    try:
        with LOCALTIME.open('rb') as zone_file:
            path = LOCALTIME.resolve(strict=True)
            key = path.relative_to(ZONEINFO).as_posix() if path.is_relative_to(ZONEINFO) else None
            return ZoneInfo.from_file(zone_file, key=key)
    except FileNotFoundError:
        if not LOCALTIME.is_symlink():
            return timezone.utc
        raise Rejected('subsystem_unavailable', 'Часовой пояс устройства недоступен') from None
    except (OSError, RuntimeError, ValueError):
        raise Rejected('subsystem_unavailable', 'Часовой пояс устройства недоступен') from None


def utc_instant(local_time, zone):
    results = set()
    try:
        for fold in (0, 1):
            candidate = local_time.replace(tzinfo=zone, fold=fold).astimezone(timezone.utc)
            if candidate.astimezone(zone).replace(tzinfo=None) == local_time:
                results.add(candidate)
    except (OverflowError, ValueError):
        raise Rejected('invalid_params', 'Время вне допустимого диапазона') from None
    if len(results) != 1:
        raise Rejected('invalid_params', 'Указанное время не существует или неоднозначно в часовом поясе устройства')
    return results.pop()


def cpu_ticks():
    with (PROC / 'stat').open(encoding='ascii') as stream:
        label, *fields = stream.readline().split()
    if label != 'cpu' or len(fields) < 8:
        raise ValueError('Не найдены суммарные счётчики CPU')
    ticks = [int(value) for value in fields[:8]]
    if any(value < 0 for value in ticks):
        raise ValueError('Некорректные счётчики CPU')
    # guest и guest_nice уже входят в user и nice.
    return sum(ticks), ticks[3] + ticks[4]


def cpu_model():
    descriptions = {}
    with (PROC / 'cpuinfo').open(encoding='utf-8', errors='replace') as stream:
        for line in stream:
            name, _, value = line.partition(':')
            name, value = name.strip(), value.strip()
            if name == 'model name' and value:
                return value
            if name in ('Hardware', 'Processor') and value:
                descriptions.setdefault(name, value)
    return descriptions.get('Hardware') or descriptions.get('Processor') or platform.machine() or 'unknown'


def memory_usage():
    counters = {}
    with (PROC / 'meminfo').open(encoding='ascii') as stream:
        for line in stream:
            name, _, value = line.partition(':')
            if name in ('MemTotal', 'MemAvailable'):
                amount, unit = value.split()
                if unit != 'kB':
                    raise ValueError('Неизвестная единица измерения памяти')
                counters[name] = int(amount) * 1024
            if len(counters) == 2:
                break
    total, available = counters['MemTotal'], counters['MemAvailable']
    if total <= 0 or not 0 <= available <= total:
        raise ValueError('Некорректные показатели памяти')
    return {'total_bytes': total, 'used_bytes': total - available}


async def reap(process):
    with suppress(ProcessLookupError):
        if process.returncode is None:
            process.kill()
    await process.communicate()


class System:
    def __init__(self, enabled=False, units=None):
        if type(enabled) is not bool:
            raise ValueError('Для включения системных операций требуется логическое значение')
        if units is not None and (not isinstance(units, Mapping) or units.keys() - DEFAULT_UNITS.keys()):
            raise ValueError('Неизвестная подсистема для перезапуска')
        services = dict(DEFAULT_UNITS)
        if units is not None:
            services.update(units)
        if any(not isinstance(unit, str) or len(unit) > 255 or not UNIT_NAME.fullmatch(unit)
               for unit in services.values()) or len(set(services.values())) != len(services):
            raise ValueError('Нужны разные имена конкретных служб systemd')
        self.enabled = enabled
        self.units = MappingProxyType(services)

    @staticmethod
    def require_linux():
        if sys.platform != 'linux':
            raise Rejected('subsystem_unavailable', 'Системные операции доступны на Linux')

    def require_write(self):
        if not self.enabled:
            raise Rejected('subsystem_unavailable', 'Изменение системных параметров отключено на этом устройстве')
        self.require_linux()

    async def get_time(self):
        self.require_linux()
        zone = local_zone()
        now = datetime.now(zone)
        return {'time': now.isoformat(timespec='seconds'), 'timezone': getattr(zone, 'key', None) or now.tzname()}

    async def set_time(self, value):
        if not isinstance(value, str) or not WALL_TIME.fullmatch(value):
            raise Rejected('invalid_params', 'Ожидается дата и время в формате YYYY-MM-DD HH:MM:SS')
        try:
            local_time = datetime.strptime(value, '%Y-%m-%d %H:%M:%S')
        except ValueError:
            raise Rejected('invalid_params', 'Некорректная дата или время') from None
        self.require_write()
        instant = utc_instant(local_time, local_zone())
        timestamp = instant.isoformat(sep=' ', timespec='seconds').removesuffix('+00:00') + ' UTC'
        await self._run(TIMEDATECTL, '--no-ask-password', 'set-time', timestamp)
        return await self.get_time()

    async def info(self):
        self.require_linux()
        try:
            total_before, idle_before = cpu_ticks()
            await asyncio.sleep(CPU_SAMPLE_INTERVAL)
            total_after, idle_after = cpu_ticks()
            total_delta = total_after - total_before
            idle_delta = idle_after - idle_before
            usage = 100.0 * (total_delta - idle_delta) / total_delta if total_delta > 0 else 0.0
            return {'cpu': {'model': cpu_model(), 'usage_percent': round(min(100.0, max(0.0, usage)), 1)},
                    'memory': memory_usage()}
        except (OSError, ValueError, KeyError):
            raise Rejected('subsystem_unavailable', 'Не удалось прочитать показатели CPU или памяти') from None

    async def interfaces(self):
        self.require_linux()
        try:
            data = await self._run(IP, '-j', 'address', 'show', capture_output=True)
            rows = json.loads(data)
            if not isinstance(rows, list):
                raise ValueError('Ожидается список интерфейсов')
            interfaces = []
            for row in rows:
                name, flags = row['ifname'], row.get('flags', [])
                if not isinstance(name, str) or not name or not isinstance(flags, list):
                    raise ValueError('Некорректное имя или состояние интерфейса')
                ipv4 = [str(ipaddress.IPv4Interface(f"{addr['local']}/{addr['prefixlen']}"))
                        for addr in row.get('addr_info', []) if addr['family'] == 'inet']
                interfaces.append({'ifname': name, 'admin_up': 'UP' in flags,
                                   'link_up': 'LOWER_UP' in flags, 'ipv4': ipv4})
            return interfaces
        except (KeyError, TypeError, ValueError, RecursionError):
            raise Rejected('subsystem_unavailable', 'Система вернула неверный список интерфейсов') from None

    async def power(self, action):
        if action not in ('shutdown', 'reboot'):
            raise Rejected('invalid_params', 'Ожидается shutdown или reboot')
        self.require_write()
        verb = 'poweroff' if action == 'shutdown' else 'reboot'
        await self._run(SYSTEMCTL, '--no-ask-password', '--no-block', verb)
        return {'action': action, 'accepted': True}

    async def restart(self, subsystem):
        if subsystem not in SUBSYSTEMS:
            raise Rejected('invalid_params', 'Неизвестная подсистема для перезапуска')
        self.require_write()
        await self._run(SYSTEMCTL, '--no-ask-password', '--no-block', 'restart', '--', self.units[subsystem])
        return {'subsystem': subsystem, 'accepted': True}

    @staticmethod
    async def _run(*argv, capture_output=False):
        try:
            async with asyncio.timeout(COMMAND_TIMEOUT):
                spawn = asyncio.create_task(asyncio.create_subprocess_exec(
                    *argv, stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.PIPE if capture_output else asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.PIPE,
                    env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C',
                         'SYSTEMCTL_SKIP_AUTO_KEXEC': '1', 'SYSTEMCTL_SKIP_AUTO_SOFT_REBOOT': '1'},
                ))
                try:
                    process = await asyncio.shield(spawn)
                except asyncio.CancelledError:
                    with suppress(OSError):
                        await reap(await spawn)
                    raise
                try:
                    stdout, stderr = await process.communicate()
                except asyncio.CancelledError:
                    await reap(process)
                    raise
        except TimeoutError:
            raise Rejected('subsystem_unavailable', 'Система не подтвердила приём команды вовремя') from None
        except OSError:
            raise Rejected('subsystem_unavailable', 'Системный инструмент недоступен') from None

        if process.returncode:
            if argv[0] == TIMEDATECTL:
                if b'Automatic time synchronization is enabled' in stderr:
                    raise Rejected('conflict', 'На устройстве включена автоматическая синхронизация времени')
                if b'Invalid absolute time' in stderr or b'before build time' in stderr:
                    raise Rejected('invalid_params', 'Указанное время не поддерживается устройством')
            raise Rejected('storage_error', 'Система отклонила команду')
        return stdout
