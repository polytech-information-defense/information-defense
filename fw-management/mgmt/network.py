"""Управление IPv4 и интерфейсами в выделенном сетевом пространстве Linux."""

import asyncio
import ipaddress
import json
import os
import re
import shutil
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

from .errors import Rejected

MANAGED_PROTOCOL = 200
COMMAND_TIMEOUT = 3.0
PORT_NAME = re.compile(r'port[1-6]')
DEVICE_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}')
LINK_SPEED = re.compile(rb'^[ \t]*Speed:[ \t]+([1-9][0-9]*)Mb/s[ \t]*$', re.MULTILINE)


def fields(data, required, optional=()):
    required = set(required)
    if not isinstance(data, dict) or not required <= data.keys() or data.keys() - required - set(optional):
        raise Rejected('invalid_params', 'Неверный состав параметров сети')


def normalize_cidr(value):
    if value is None:
        return None
    if not isinstance(value, str) or '/' not in value:
        raise Rejected('invalid_params', 'Нужен IPv4-адрес с префиксом или null')
    try:
        return str(ipaddress.IPv4Interface(value))
    except ValueError:
        raise Rejected('invalid_params', 'Некорректный IPv4-адрес с префиксом') from None


def number(value):
    if isinstance(value, str):
        with suppress(ValueError):
            return int(value, 16 if value.startswith('0x') else 10)
    return value


@dataclass(frozen=True, order=True)
class Route:
    destination: str
    port: str
    gateway: str = ''

    def public(self):
        return {'destination': self.destination, 'gateway': self.gateway or None, 'port': self.port}


@dataclass(frozen=True)
class Address:
    cidr: str
    managed: bool
    secondary: bool


class Network:
    def __init__(self, ports: dict[str, str], ip_command='ip'):
        if not isinstance(ports, dict) or not 1 <= len(ports) <= 6 or any(
            not isinstance(port, str) or not PORT_NAME.fullmatch(port)
            or not isinstance(device, str) or not DEVICE_NAME.fullmatch(device) or device == 'lo'
            for port, device in ports.items()
        ) or len(set(ports.values())) != len(ports):
            raise ValueError('Нужны уникальные пары port1–port6 и имён интерфейсов, кроме lo')
        self.ports = dict(sorted(ports.items()))
        self.devices = {device: port for port, device in self.ports.items()}
        self.ip_command = ip_command
        self.ethtool = shutil.which('ethtool')
        self.lock = asyncio.Lock()

    def port(self, value):
        if not isinstance(value, str) or value not in self.ports:
            raise Rejected('invalid_params', 'Требуется настроенный логический порт')
        return value

    @staticmethod
    def state(value):
        if value not in ('up', 'down'):
            raise Rejected('invalid_params', 'Состояние порта должно быть up или down')
        return value

    def route(self, data):
        fields(data, {'destination', 'port'}, {'gateway'})
        port = self.port(data['port'])
        destination = data['destination']
        gateway = data.get('gateway')
        if not isinstance(destination, str) or (gateway is not None and not isinstance(gateway, str)):
            raise Rejected('invalid_params', 'Требуется IPv4-префикс и, при необходимости, адрес шлюза')
        try:
            destination = str(ipaddress.IPv4Network('0.0.0.0/0' if destination == 'default' else destination, strict=False))
            gateway = str(ipaddress.IPv4Address(gateway)) if gateway is not None else ''
        except ValueError:
            raise Rejected('invalid_params', 'Некорректный IPv4-префикс или адрес шлюза') from None
        return Route(destination, port, gateway)

    def defaults(self):
        return {'interfaces': [{'port': port, 'state': 'up', 'cidr': None} for port in self.ports], 'routes': []}

    def validate(self, config):
        fields(config, {'interfaces', 'routes'})
        if not isinstance(config['interfaces'], list) or not isinstance(config['routes'], list):
            raise Rejected('invalid_params', 'Интерфейсы и маршруты должны задаваться списками')
        interfaces = {}
        for data in config['interfaces']:
            fields(data, {'port', 'state', 'cidr'})
            port = self.port(data['port'])
            if port in interfaces:
                raise Rejected('invalid_params', 'Порт повторяется в снимке сети')
            interfaces[port] = {'port': port, 'state': self.state(data['state']), 'cidr': normalize_cidr(data['cidr'])}
        if interfaces.keys() != self.ports.keys():
            raise Rejected('invalid_params', 'Снимок сети должен содержать все настроенные порты')
        routes = [self.route(data) for data in config['routes']]
        if len({route.destination for route in routes}) != len(routes):
            raise Rejected('invalid_params', 'Для каждой сети назначения допускается один маршрут')
        if any(interfaces[route.port]['state'] == 'down' for route in routes):
            raise Rejected('invalid_params', 'У управляемого маршрута должен быть включённый выходной порт')
        return {'interfaces': [interfaces[port] for port in self.ports],
                'routes': [route.public() for route in sorted(routes)]}

    @staticmethod
    def check_namespace():
        try:
            isolated = not os.path.samestat(os.stat('/proc/self/ns/net'), os.stat('/proc/1/ns/net'))
        except OSError:
            isolated = False
        if not isolated:
            raise Rejected('subsystem_unavailable', 'Требуется выделенное сетевое пространство имён Linux')

    def check_forwarding(self):
        self.check_namespace()
        files = [Path('/proc/sys/net/ipv4/ip_forward')]
        for family in ('ipv4', 'ipv6'):
            parent = Path('/proc/sys/net') / family / 'conf'
            if family == 'ipv4' or parent.is_dir():
                files.extend(parent / device / 'forwarding' for device in ('all', *self.devices))
        try:
            if any(path.read_text().strip() != '0' for path in files):
                raise Rejected('conflict', 'На стенде требуется отключить маршрутизацию ядром')
        except OSError:
            raise Rejected('subsystem_unavailable', 'Не удалось проверить маршрутизацию ядром') from None

    async def execute(self, command, *args, timeout=COMMAND_TIMEOUT):
        self.check_namespace()
        try:
            async with asyncio.timeout(timeout):
                spawn = asyncio.create_task(asyncio.create_subprocess_exec(
                    command, *args, stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE, env=dict(os.environ, LC_ALL='C'),
                ))
                try:
                    process = await asyncio.shield(spawn)
                except asyncio.CancelledError:
                    # Отмена может прийти до возврата объекта уже запущенного процесса.
                    with suppress(OSError):
                        await self.reap(await spawn)
                    raise
                try:
                    stdout, stderr = await process.communicate()
                except asyncio.CancelledError:
                    await self.reap(process)
                    raise
        except TimeoutError:
            raise Rejected('subsystem_unavailable', 'Истёк срок выполнения сетевой команды') from None
        except OSError:
            raise Rejected('subsystem_unavailable', 'Не удалось запустить сетевую команду') from None
        return process.returncode, stdout, stderr

    async def run(self, *args, read=False):
        prefix = ('-j', '-N') if read else ()
        returncode, stdout, stderr = await self.execute(self.ip_command, *prefix, *args)
        if returncode:
            message = stderr.decode('utf-8', errors='replace').strip()
            if 'File exists' in message:
                code = 'conflict'
            elif any(pattern in message for pattern in ('No such process', 'does not exist', 'Cannot find device')):
                code = 'not_found'
            else:
                code = 'storage_error'
            raise Rejected(code, f'Команда ip не выполнена. {message[:300]}'.rstrip())
        if read:
            try:
                rows = json.loads(stdout)
                if isinstance(rows, list) and all(isinstance(row, dict) for row in rows):
                    return rows
            except (ValueError, RecursionError):
                pass
            raise Rejected('storage_error', 'Команда ip вернула неверный формат данных')

    @staticmethod
    async def reap(process):
        with suppress(ProcessLookupError):
            if process.returncode is None:
                process.kill()
        await process.communicate()

    @staticmethod
    def device_row(rows, device):
        if len(rows) != 1 or rows[0].get('ifname') != device:
            raise Rejected('not_found', f'Интерфейс {device} отсутствует в выделенной сети')
        if 'LOOPBACK' in rows[0].get('flags', []):
            raise Rejected('invalid_params', 'Интерфейс loopback нельзя назначить управляемому порту')
        return rows[0]

    async def link(self, port):
        device = self.ports[port]
        return self.device_row(await self.run('-s', 'link', 'show', 'dev', device, read=True), device)

    async def addresses(self, port):
        device = self.ports[port]
        row = self.device_row(await self.run('address', 'show', 'dev', device, read=True), device)
        return [Address(f"{data['local']}/{data['prefixlen']}", number(data.get('protocol')) == MANAGED_PROTOCOL,
                        data.get('secondary') is True or 'secondary' in data.get('flags', []))
                for data in row.get('addr_info', []) if data.get('family') == 'inet']

    async def speed(self, port):
        if self.ethtool is None:
            return None
        try:
            status, stdout, _ = await self.execute(self.ethtool, self.ports[port], timeout=0.5)
        except Rejected:
            return None
        match = LINK_SPEED.search(stdout) if status == 0 else None
        return int(match.group(1)) if match else None

    async def interface(self, port):
        link = await self.link(port)
        addresses = await self.addresses(port)
        flags = link.get('flags', [])
        stats = link.get('stats64', link.get('stats', {}))
        return {'port': port, 'ifname': link['ifname'], 'mac': link.get('address'),
                'link_up': 'LOWER_UP' in flags, 'admin_up': 'UP' in flags, 'speed_mbps': await self.speed(port),
                'ipv4': [address.cidr for address in addresses],
                'rx_packets': stats.get('rx', {}).get('packets', 0), 'tx_packets': stats.get('tx', {}).get('packets', 0)}

    @staticmethod
    def managed_route(row):
        return number(row.get('protocol')) == MANAGED_PROTOCOL and number(row.get('table', 254)) == 254

    async def routes(self):
        rows = await self.run('-4', 'route', 'show', 'table', 'main', read=True)
        result = []
        for row in rows:
            if row.get('dev') in self.devices:
                route = self.route({'destination': row.get('dst', 'default'), 'gateway': row.get('gateway'),
                                    'port': self.devices[row['dev']]})
                result.append((route, self.managed_route(row)))
        return sorted(result)

    async def _current(self):
        interfaces = []
        for port in self.ports:
            link = await self.link(port)
            managed = [address.cidr for address in await self.addresses(port) if address.managed]
            if len(managed) > 1:
                raise Rejected('storage_error', f'У {port} несколько управляемых IPv4-адресов')
            interfaces.append({'port': port, 'state': 'up' if 'UP' in link.get('flags', []) else 'down',
                               'cidr': managed[0] if managed else None})
        return {'interfaces': interfaces, 'routes': [route.public() for route, managed in await self.routes() if managed]}

    async def current(self):
        async with self.lock:
            return await self._current()

    async def protect_routes(self, port, *, last_ipv4=False, source=None, link_down=False):
        device = self.ports[port]
        for family in ('-4', '-6') if link_down else ('-4',):
            rows = await self.run(family, 'route', 'show', 'table', 'all', read=True)
            for row in rows:
                touches = row.get('dev') == device or any(hop.get('dev') == device for hop in row.get('nexthops', []))
                managed = family == '-4' and self.managed_route(row) and row.get('dev') == device
                if not touches or managed or number(row.get('protocol')) == 2:
                    continue
                if link_down or last_ipv4 or row.get('prefsrc') == source:
                    raise Rejected('conflict', f'Изменение {port} затронуло бы посторонний маршрут')

    async def set_address(self, port, desired):
        device = self.ports[port]
        addresses = await self.addresses(port)
        if any(address.cidr == desired and not address.managed for address in addresses):
            raise Rejected('conflict', f'Адрес уже назначен {port} вне управления')
        if desired is not None and not any(address.cidr == desired for address in addresses):
            await self.run('-4', 'address', 'add', desired, 'dev', device, 'proto', str(MANAGED_PROTOCOL))
            addresses = await self.addresses(port)
        for address in addresses:
            if not address.managed or address.cidr == desired:
                continue
            now = await self.addresses(port)
            if address not in now:
                continue
            old = ipaddress.IPv4Interface(address.cidr)
            network = old.network
            secondary = [other for other in now if other != address and other.secondary
                         and ipaddress.IPv4Interface(other.cidr).network == network and not address.secondary]
            if any(not other.managed for other in secondary):
                raise Rejected('conflict', f'Изменение {port} затронуло бы посторонний IPv4-адрес')
            last = all(other == address or other in secondary for other in now)
            await self.protect_routes(port, last_ipv4=last, source=str(old.ip))
            await self.run('-4', 'address', 'del', address.cidr, 'dev', device, 'proto', str(MANAGED_PROTOCOL))
        if desired is not None and not any(address.cidr == desired and address.managed
                                           for address in await self.addresses(port)):
            await self.run('-4', 'address', 'add', desired, 'dev', device, 'proto', str(MANAGED_PROTOCOL))

    async def change_route(self, operation, route):
        # Отдельная проверка не допускает управление переименованным loopback.
        await self.link(route.port)
        gateway = ('via', route.gateway) if route.gateway else ()
        await self.run('-4', 'route', operation, route.destination, *gateway, 'dev', self.ports[route.port],
                       'proto', str(MANAGED_PROTOCOL), 'table', 'main')

    async def converge(self, target):
        desired = {self.route(route) for route in target['routes']}
        for route, managed in await self.routes():
            if managed and route not in desired:
                await self.change_route('del', route)
        for item in target['interfaces']:
            port, state = item['port'], item['state']
            link = await self.link(port)
            if ('UP' in link.get('flags', [])) != (state == 'up'):
                if state == 'down':
                    await self.protect_routes(port, link_down=True)
                await self.run('link', 'set', 'dev', self.ports[port], state)
            await self.set_address(port, item['cidr'])
        current = {route for route, managed in await self.routes() if managed}
        for route in sorted(desired - current):
            await self.change_route('add', route)
        result = await self._current()
        if result != target:
            raise Rejected('storage_error', 'Не удалось подтвердить применение снимка сети')
        return result

    async def transition(self, target, previous):
        if target == previous:
            return previous
        self.check_forwarding()
        try:
            return await self.converge(target)
        except (Rejected, asyncio.CancelledError) as error:
            try:
                await self.converge(previous)
            except (Rejected, asyncio.CancelledError) as restore_error:
                raise Rejected('apply_incomplete', f'Не удалось подтвердить восстановление сети. {restore_error}') from error
            raise

    async def apply(self, config):
        target = self.validate(config)
        async with self.lock:
            return await self.transition(target, await self._current())

    async def dispatch(self, command, params):
        async with self.lock:
            if command == 'list_interfaces':
                fields(params, set(), {'port'})
                ports = [self.port(params['port'])] if 'port' in params else self.ports
                return {'interfaces': [await self.interface(port) for port in ports]}
            if command == 'list_routes':
                fields(params, set())
                return {'routes': [dict(route.public(), managed=managed) for route, managed in await self.routes()]}
            if command in ('set_interface', 'set_interface_ip'):
                key = 'state' if command == 'set_interface' else 'cidr'
                fields(params, {'port', key})
                port = self.port(params['port'])
                state = self.state(params[key]) if key == 'state' else normalize_cidr(params[key])
                previous = await self._current()
                target = dict(previous, interfaces=[dict(item, **{key: state}) if item['port'] == port else item
                                                    for item in previous['interfaces']])
                if key == 'state' and state == 'down':
                    target['routes'] = [route for route in previous['routes'] if route['port'] != port]
                await self.transition(self.validate(target), previous)
                return await self.interface(port)
            if command in ('add_route', 'delete_route'):
                route = self.route(params)
                previous = await self._current()
                managed = {self.route(data) for data in previous['routes']}
                if command == 'delete_route':
                    if route not in managed:
                        raise Rejected('not_found', 'Управляемый маршрут отсутствует')
                    managed.remove(route)
                else:
                    if any(item.destination == route.destination for item in managed):
                        raise Rejected('conflict', 'Управляемый маршрут для этой сети уже существует')
                    managed.add(route)
                target = dict(previous, routes=[item.public() for item in sorted(managed)])
                await self.transition(self.validate(target), previous)
                return dict(route.public(), managed=True)
            raise Rejected('unknown_command', 'Команда сети не поддерживается')
