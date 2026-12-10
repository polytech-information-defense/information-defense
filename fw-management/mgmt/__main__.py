"""Запуск службы управления и первичная настройка администратора."""

import argparse
import asyncio
import contextlib
import getpass
import json
import logging
import os
import signal
import socket
import sqlite3
import stat
import sys
from pathlib import Path

from .accounts import Accounts, MAX_PASSWORD_BYTES
from .broker import Broker, LOG, MAX_REPLY, Rejected, error_response, peer_uid
from .network import Network
from .system import System

MAX_REQUEST = 64 * 1024
MAX_CLIENTS = 32


def reject_constant(_value):
    raise ValueError('Константа не входит в JSON')


class Clients:
    def __init__(self, broker):
        self.broker = broker
        self.tasks = set()
        self.closing = False

    async def accept(self, reader, writer, iface, expected_uid=None, excluded_uids=()):
        task = asyncio.current_task()
        if self.closing or len(self.tasks) >= MAX_CLIENTS:
            writer.close()
            return
        self.tasks.add(task)
        try:
            uid = peer_uid(writer.get_extra_info('socket'))
            if uid in excluded_uids or (expected_uid is not None and uid != expected_uid):
                return
            try:
                line = await asyncio.wait_for(reader.readline(), timeout=3.0)
                if not line:
                    return
                if len(line) > MAX_REQUEST or not line.endswith(b'\n'):
                    raise ValueError('Строка не завершена или слишком длинная')
                request = json.loads(line.decode('utf-8'), parse_constant=reject_constant)
            except (ValueError, RecursionError):
                reply = error_response(None, 'bad_request', 'Требуется строка JSON UTF-8 длиной не более 64 КиБ')
            else:
                try:
                    command = request.get('command') if isinstance(request, dict) else None
                    timeout = 28.0 if command in ('integrity_check', 'restore', 'set_system_params') else 12.0
                    reply = await asyncio.wait_for(
                        self.broker.respond(request, uid, iface, trusted_adapter=expected_uid is not None),
                        timeout=timeout,
                    )
                except TimeoutError:
                    request_id = request.get('id') if isinstance(request, dict) else None
                    if type(request_id) not in (int, str):
                        request_id = None
                    reply = error_response(request_id, 'subsystem_unavailable', 'Истекло время выполнения команды')
            encoded = (json.dumps(reply, ensure_ascii=True) + '\n').encode('utf-8')
            if len(encoded) > MAX_REPLY:
                encoded = (json.dumps(error_response(reply['id'], 'response_too_large',
                                                    'Запросите меньшую выборку')) + '\n').encode('utf-8')
            writer.write(encoded)
            await asyncio.wait_for(writer.drain(), timeout=3.0)
        except (OSError, TimeoutError):
            return
        finally:
            self.tasks.discard(task)
            writer.close()
            with contextlib.suppress(OSError, TimeoutError):
                await asyncio.wait_for(writer.wait_closed(), timeout=0.2)

    async def close(self):
        self.closing = True
        tasks = tuple(self.tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


@contextlib.asynccontextmanager
async def listener(clients, path, group, iface, *, expected_uid=None, excluded_uids=()):
    directory = path.parent
    if not directory.exists():
        directory.mkdir(mode=0o750)
        os.chown(directory, -1, group)
        directory.chmod(0o750)
    metadata = directory.stat()
    if metadata.st_uid != os.geteuid() or metadata.st_mode & 0o022:
        raise ValueError('Каталог UNIX-сокета должен принадлежать службе и быть закрыт для чужой записи')

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    inode = None
    server = None
    try:
        previous = os.umask(0o177)
        try:
            sock.bind(str(path))
        finally:
            os.umask(previous)
        inode = path.lstat()
        os.chown(path, -1, group)
        path.chmod(0o660)
        server = await asyncio.start_unix_server(
            lambda reader, writer: clients.accept(reader, writer, iface, expected_uid, excluded_uids),
            sock=sock, limit=MAX_REQUEST, backlog=MAX_CLIENTS,
        )
        LOG.info('Вход %s открыт на %s', iface, path)
        yield
    finally:
        if server is not None:
            server.close()
            await server.wait_closed()
        else:
            sock.close()
        if inode is not None:
            with contextlib.suppress(FileNotFoundError):
                if os.path.samestat(inode, path.lstat()):
                    path.unlink()


async def serve(args):
    os.umask(0o077)
    accounts = Accounts(args.database)
    network = Network(args.network_ports) if args.network_ports else None
    if network is not None:
        await network.current()
    broker = Broker(accounts, args.filter_socket, args.log_socket, args.integrity_socket,
                    args.idle_seconds, args.config_file, network, finish_filter_startup=args.finish_filter_startup,
                    system=System(enabled=args.system_control, units=args.system_units))
    await broker.restore_saved_at_startup()
    if args.finish_filter_startup:
        await broker.complete_filter_startup()
    clients = Clients(broker)
    stopped = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stopped.set)
    async with contextlib.AsyncExitStack() as stack:
        adapter_uids = tuple(uid for uid in (args.web_client_uid, args.ssh_client_uid) if uid is not None)
        await stack.enter_async_context(
            listener(clients, args.socket, args.client_gid, 'local_cli', excluded_uids=adapter_uids)
        )
        if args.web_socket is not None:
            group = args.client_gid if args.web_client_gid is None else args.web_client_gid
            await stack.enter_async_context(
                listener(clients, args.web_socket, group, 'web', expected_uid=args.web_client_uid,
                         excluded_uids=(args.ssh_client_uid,))
            )
        if args.ssh_socket is not None:
            await stack.enter_async_context(
                listener(clients, args.ssh_socket, args.ssh_client_gid, 'ssh', expected_uid=args.ssh_client_uid)
            )
        sweeper = asyncio.create_task(broker.sweep())
        try:
            await stopped.wait()
        finally:
            sweeper.cancel()
            await asyncio.gather(sweeper, return_exceptions=True)
            await clients.close()


def initial_password():
    if sys.stdin.isatty():
        password = getpass.getpass('Пароль нового администратора: ')
        if password != getpass.getpass('Повторите пароль: '):
            raise ValueError('Пароли не совпадают')
        return password
    raw = sys.stdin.buffer.readline(MAX_PASSWORD_BYTES + 3)
    return raw.removesuffix(b'\n').removesuffix(b'\r').decode('utf-8')


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    if sys.platform != 'linux' or not hasattr(socket, 'SO_PEERCRED'):
        print('Для службы управления нужен Linux с поддержкой UNIX-сокетов', file=sys.stderr)
        return 2
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    if argv[:1] == ['init']:
        parser = argparse.ArgumentParser(description='Создание защищённой учётной записи admin')
        parser.add_argument('--database', required=True, type=Path)
        args = parser.parse_args(argv[1:])
        try:
            os.umask(0o077)
            Accounts.initialize(args.database, initial_password())
        except FileExistsError:
            parser.exit(1, 'Файл базы уже существует. Учётные записи сохранены.\n')
        except (ValueError, sqlite3.Error, OSError, EOFError) as error:
            parser.exit(1, f'Не удалось создать учётную запись admin: {error}\n')
        print('Защищённая учётная запись admin создана')
        return 0

    parser = argparse.ArgumentParser(description='Управление учебным межсетевым экраном на Linux')
    for name in ('socket', 'database', 'filter-socket', 'log-socket'):
        parser.add_argument(f'--{name}', required=True, type=Path)
    parser.add_argument('--web-socket', type=Path)
    parser.add_argument('--ssh-socket', type=Path)
    parser.add_argument('--integrity-socket', type=Path)
    parser.add_argument('--finish-filter-startup', action='store_true',
                        help='Разрешить передачу после проверки целостности и применения снимка')
    parser.add_argument('--config-file', type=Path, help='Файл сохранённой конфигурации (по умолчанию рядом с базой)')
    parser.add_argument('--network-port', action='append', metavar='PORT=IFNAME', default=[],
                        help='Управляемый интерфейс в сетевом пространстве имён экрана, можно повторять')
    parser.add_argument('--system-control', action='store_true',
                        help='Включить изменение времени и управление systemd на устройстве')
    parser.add_argument('--system-unit', action='append', metavar='SUBSYSTEM=UNIT', default=[],
                        help='Сопоставить подсистему со службой systemd')
    parser.add_argument('--client-gid', required=True, type=int)
    parser.add_argument('--web-client-gid', type=int)
    parser.add_argument('--web-client-uid', type=int, help='UID доверенного адаптера HTTPS с фиксацией IP')
    parser.add_argument('--ssh-client-gid', type=int, help='Отдельная группа сокета SSH')
    parser.add_argument('--ssh-client-uid', type=int, help='UID отдельной учётной записи OpenSSH')
    parser.add_argument('--idle-seconds', default=900, type=int)
    args = parser.parse_args(argv)
    if args.finish_filter_startup and args.integrity_socket is None:
        parser.error('--finish-filter-startup требует --integrity-socket')
    args.network_ports = {}
    for item in args.network_port:
        port, delimiter, device = item.partition('=')
        if not delimiter or not port or not device or port in args.network_ports:
            parser.error('--network-port требует уникальное соответствие PORT=IFNAME')
        args.network_ports[port] = device
    args.system_units = {}
    for item in args.system_unit:
        subsystem, delimiter, unit = item.partition('=')
        if not delimiter or not subsystem or not unit or subsystem in args.system_units:
            parser.error('--system-unit требует уникальное соответствие SUBSYSTEM=UNIT')
        args.system_units[subsystem] = unit
    if args.config_file is None:
        args.config_file = args.database.with_suffix('.config.json')
    if not 1 <= args.idle_seconds <= 86400:
        parser.error('--idle-seconds задаётся в диапазоне от 1 до 86400')
    gids = (args.client_gid, args.web_client_gid, args.ssh_client_gid)
    if any(not 0 <= gid < 2**32 - 1 for gid in gids if gid is not None):
        parser.error('GID должен быть неотрицательным числом')
    adapters = (args.ssh_client_uid, args.web_client_uid)
    if any(not 1 <= uid < 2**32 - 1 or uid == os.geteuid() for uid in adapters if uid is not None):
        parser.error('Для удалённого адаптера требуется отдельный непривилегированный UID')
    ssh = (args.ssh_socket, args.ssh_client_gid, args.ssh_client_uid)
    if any(item is not None for item in ssh) and not all(item is not None for item in ssh):
        parser.error('--ssh-socket, --ssh-client-gid и --ssh-client-uid задаются вместе')
    if args.web_client_uid is not None and args.web_socket is None:
        parser.error('--web-client-uid требует --web-socket')
    if args.ssh_client_uid is not None and (
        args.ssh_client_uid == args.web_client_uid or args.ssh_client_gid in (args.client_gid, args.web_client_gid)
    ):
        parser.error('Для SSH требуются отдельные UID и GID')
    paths = [path for path in (args.socket, args.web_socket, args.ssh_socket, args.database, args.config_file,
                               args.filter_socket, args.log_socket, args.integrity_socket) if path is not None]
    if len({path.resolve() for path in paths}) != len(paths):
        parser.error('Сокеты и база данных должны иметь разные пути')
    try:
        asyncio.run(serve(args))
    except (OSError, sqlite3.Error, ValueError, Rejected) as error:
        parser.exit(1, f'Не удалось запустить управление: {error}\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
