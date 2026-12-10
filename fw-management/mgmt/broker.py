"""Проверка сеансов и прав в общей точке входа CLI и веб-интерфейса."""

import asyncio
import ipaddress
import json
import logging
import os
import socket
import sqlite3
import stat
import struct
from contextlib import suppress
from dataclasses import dataclass
from datetime import datetime, timezone
from secrets import token_urlsafe
from time import monotonic
from uuid import uuid4

from .accounts import ProtectedAccount, password_bytes, valid_login
from .configuration import Configuration, complete_transaction, defaults, integer, set_parameters
from .errors import Rejected
from .system import SUBSYSTEMS, System

LOG = logging.getLogger('fw-mgmt')
MAX_REPLY = 4 * 1024 * 1024
MAX_SESSIONS = 256
BYTES_PER_MB = 1_000_000
POLICY_READ = {'get_policy', 'get_status', 'list_rules', 'get_conntrack', 'get_conntrack_config'}
POLICY_WRITE = {
    'add_rule', 'update_rule', 'set_enabled', 'move_rule', 'delete_rule',
    'set_conntrack_config', 'delete_conntrack', 'clear_conntrack',
}
LOG_COMMANDS = {
    'list_packets': 'list_packets', 'list_events': 'list_events', 'clear_packets': 'clear_packets',
    'get_log_params': 'get_params', 'set_log_params': 'set_params',
}
INTEGRITY = {'get_integrity_status': 'get_status', 'integrity_check': 'integrity_check',
             'list_violations': 'list_violations', 'restore': 'restore',
             'get_integrity_params': 'get_params', 'set_integrity_params': 'set_params'}
NETWORK_READ = {'list_interfaces', 'list_routes'}
NETWORK_EVENTS = {
    'set_interface': (400, 'Изменено состояние интерфейса', ('port', 'admin_up')),
    'set_interface_ip': (401, 'Изменён IPv4-адрес интерфейса', ('port', 'ipv4')),
    'add_route': (402, 'Добавлен системный маршрут', ('port', 'destination', 'gateway')),
    'delete_route': (403, 'Удалён системный маршрут', ('port', 'destination', 'gateway')),
}
SYSTEM_READ = {'get_system_time', 'get_system_info', 'get_system_params'}
SYSTEM_POWER = {'shutdown_system': ('shutdown', 201), 'reboot_system': ('reboot', 202)}
SYSTEM_WRITE = SYSTEM_POWER.keys() | {'set_system_time', 'restart_subsystem', 'set_system_params'}
EMERGENCY = {'get_integrity_status', 'integrity_check', 'list_violations', 'restore', 'list_events', 'whoami'} | SYSTEM_POWER.keys()
WRITE = POLICY_WRITE | NETWORK_EVENTS.keys() | SYSTEM_WRITE | {
    'add_user', 'edit_user', 'delete_user', 'kill_session', 'clear_packets', 'set_log_params', 'restore',
    'save_config', 'apply_config', 'set_integrity_params',
}
COMMANDS = WRITE | POLICY_READ | LOG_COMMANDS.keys() | INTEGRITY.keys() | NETWORK_READ | SYSTEM_READ | {
    'get_rule', 'whoami', 'list_users', 'change_password', 'list_sessions', 'logout', 'show_config',
}


def peer_uid(sock):
    credentials = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('=iII'))
    _, uid, _ = struct.unpack('=iII', credentials)
    return uid


def timestamp():
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Session:
    session_id: str
    login: str
    role: str
    iface: str
    uid: int
    started: str
    expires: float
    ip: str | None = None

    def context(self):
        context = {'user': self.login, 'role': self.role, 'iface': self.iface}
        if self.ip is not None:
            context['ip'] = self.ip
        return context


async def backend(path, command, params, ctx, timeout=5.0):
    if path is None:
        raise Rejected('subsystem_unavailable', 'Для операции требуется настроенная подсистема')
    writer = None
    request_id = uuid4().hex
    try:
        async with asyncio.timeout(timeout):
            mode = path.lstat()
            if not stat.S_ISSOCK(mode.st_mode) or mode.st_uid != os.geteuid() or mode.st_mode & 0o077:
                raise OSError('Сокет службы должен быть закрыт для остальных UID')
            reader, writer = await asyncio.open_unix_connection(str(path), limit=MAX_REPLY)
            if peer_uid(writer.get_extra_info('socket')) != os.geteuid():
                raise OSError('Внутренняя служба имеет другой UID')
            request = {'id': request_id, 'command': command, 'params': params, 'ctx': ctx}
            writer.write((json.dumps(request, ensure_ascii=False) + '\n').encode('utf-8'))
            await writer.drain()
            line = await reader.readline()
            if len(line) > MAX_REPLY or not line.endswith(b'\n'):
                raise ValueError('Неполный ответ')
            response = json.loads(line.decode('utf-8'))
    except (OSError, ValueError, RecursionError, TimeoutError):
        raise Rejected('subsystem_unavailable', 'Внутренняя служба не ответила или недоступна') from None
    finally:
        if writer is not None:
            writer.close()
            with suppress(OSError, TimeoutError):
                await asyncio.wait_for(writer.wait_closed(), 0.2)

    if isinstance(response, dict) and response.get('id') == request_id:
        if response.get('status') == 'ok' and isinstance(response.get('result'), dict):
            return response['result']
        if response.get('status') == 'error' and isinstance(response.get('error'), dict):
            code, message = response['error'].get('code'), response['error'].get('message')
            if isinstance(code, str) and isinstance(message, str):
                raise Rejected(code, message)
    raise Rejected('subsystem_unavailable', 'Неверный ответ внутренней службы')


class Broker:
    def __init__(self, accounts, filter_socket, log_socket, integrity_socket, idle_seconds, config_file=None,
                 network=None, *, finish_filter_startup=False, system=None):
        self.accounts = accounts
        self.filter_socket = filter_socket
        self.log_socket = log_socket
        self.integrity_socket = integrity_socket
        self.network = network
        self.system = System() if system is None else system
        self.idle_seconds = idle_seconds
        self.finish_filter_startup = finish_filter_startup
        self.startup_snapshot_pending = False
        self.startup_error = None
        self.sessions: dict[str, Session] = {}
        self.lock = asyncio.Lock()
        self.configuration = None if config_file is None else Configuration(
            config_file, filter_socket, log_socket, integrity_socket, backend, network,
        )

    async def audit(self, code, description, success, *, session=None, iface=None, ip=None, details=None):
        event = {'time': timestamp(), 'code': code, 'description': description, 'success': success,
                 'subsystem': 'management', 'details': details or {}}
        if session is not None:
            event['user'] = session.login
            iface = session.iface
            ip = session.ip
        if iface is not None:
            event['iface'] = iface
        if ip is not None:
            event['ip'] = ip
        try:
            await backend(self.log_socket, 'log_event', event, {'subsystem': 'management'}, timeout=0.5)
        except Rejected:
            LOG.warning('Регистрация не подтвердила событие управления %d', code)

    async def expire(self):
        expired = []
        now = monotonic()
        for token, session in tuple(self.sessions.items()):
            if now >= session.expires:
                del self.sessions[token]
                expired.append(session)
        for session in expired:
            await self.audit(103, 'Сеанс завершён по тайм-ауту', True, session=session)

    async def sweep(self):
        while True:
            await asyncio.sleep(min(1.0, self.idle_seconds))
            async with self.lock:
                await self.expire()
                if self.finish_filter_startup:
                    try:
                        await self.complete_filter_startup()
                        self.startup_error = None
                    except Rejected as error:
                        if self.startup_error != error.code:
                            LOG.warning('Запуск передачи отложен: %s', error)
                            self.startup_error = error.code

    def revoke(self, login):
        tokens = [token for token, session in self.sessions.items() if session.login == login]
        for token in tokens:
            del self.sessions[token]
        return len(tokens)

    async def mode(self):
        if self.integrity_socket is None:
            return 'normal'
        result = await backend(self.integrity_socket, 'get_status', {}, {'subsystem': 'management'})
        mode = result.get('mode')
        if mode not in ('normal', 'emergency'):
            raise Rejected('subsystem_unavailable', 'Не подтверждён режим контроля целостности')
        if mode == 'normal':
            gate = await backend(self.filter_socket, 'get_status', {}, {'subsystem': 'management'})
            if gate.get('emergency') is not False:
                mode = 'emergency'
        if mode == 'emergency':
            retired = [(token, user) for token, user in self.sessions.items() if user.iface in ('ssh', 'web')]
            for token, _ in retired:
                del self.sessions[token]
            for _, user in retired:
                await self.audit(104, 'Удалённый сеанс закрыт при переходе в аварийный режим', True, session=user)
        return mode

    async def login(self, params, uid, iface, *, ip=None):
        if params.keys() != {'login', 'password'} or not valid_login(params['login']):
            await self.audit(101, 'Неуспешная попытка входа', False, iface=iface, ip=ip)
            raise Rejected('unauthenticated', 'Неверный логин или пароль')
        try:
            account = self.accounts.verify(params['login'], params['password'])
        except (ValueError, UnicodeError):
            account = None
        if account is None:
            await self.audit(101, 'Неуспешная попытка входа', False, iface=iface, ip=ip)
            raise Rejected('unauthenticated', 'Неверный логин или пароль')
        mode = await self.mode()
        if mode == 'emergency' and (iface != 'local_cli' or account.role != 'rw'):
            await self.audit(106, 'Вход отклонён в аварийном режиме', False, iface=iface, ip=ip,
                             details={'command': 'login'})
            raise Rejected('emergency_mode', 'В аварийном режиме доступен локальный CLI с правом записи')
        if len(self.sessions) >= MAX_SESSIONS:
            raise Rejected('invalid_state', 'Достигнут предел числа сеансов')
        occupied = any(session.role == 'rw' for session in self.sessions.values())
        downgraded = account.role == 'rw' and occupied
        if mode == 'emergency' and downgraded:
            raise Rejected('emergency_mode', 'Локальный сеанс с правом записи уже занят')
        role = 'ro' if downgraded else account.role
        token = token_urlsafe(32)
        session = Session(uuid4().hex, account.login, role, iface, uid, timestamp(),
                          monotonic() + self.idle_seconds, ip)
        self.sessions[token] = session
        await self.audit(100, 'Администратор вошёл', True, session=session, details={'role': role})
        if downgraded:
            await self.audit(105, 'Сеанс получил право только чтения', True, session=session)
        return {'session': token, 'role': role, 'downgraded': downgraded, 'login': account.login}

    async def execute(self, command, params, uid, iface, *, ip=None):
        async with self.lock:
            await self.expire()
            if command == 'login':
                return await self.login(params, uid, iface, ip=ip)
            token = params.pop('session', None)
            session = self.sessions.get(token) if isinstance(token, str) else None
            if session is None or session.uid != uid or session.iface != iface:
                raise Rejected('unauthenticated', 'Сеанс недействителен для этого подключения')
            if command not in COMMANDS:
                raise Rejected('unknown_command', 'Команда не входит в текущий API управления')
            if command == 'logout':
                require_fields(params, set())
                del self.sessions[token]
                await self.audit(102, 'Администратор вышел', True, session=session)
                return {}
            mode = await self.mode()
            if mode == 'emergency' and (
                iface != 'local_cli' or session.role != 'rw' or command not in EMERGENCY
            ):
                await self.audit(106, 'Команда запрещена в аварийном режиме', False, session=session,
                                 details={'command': command})
                raise Rejected('emergency_mode', 'Операция недоступна в аварийном режиме')
            if command == 'restore' and mode != 'emergency':
                raise Rejected('invalid_state', 'Восстановление доступно в аварийном режиме')
            if command in WRITE and session.role != 'rw':
                await self.audit(106, 'Недостаточно прав для команды', False, session=session,
                                 details={'command': command})
                raise Rejected('forbidden', 'Для операции требуется право чтения и записи')
            session.expires = monotonic() + self.idle_seconds
            return await self.dispatch(command, params, session)

    async def dispatch(self, command, params, session):
        ctx = session.context()
        if command in ('add_user', 'edit_user', 'change_password') and (
            params.keys() == {'preflight'} and params['preflight'] is True
        ):
            # The session and role have been checked. The password has not been read yet.
            return {'allowed': True}
        if {'ctx', 'user', 'iface', 'ip'} & params.keys() or (
            'subsystem' in params and command != 'restart_subsystem'
        ) or (
            'role' in params and command not in ('add_user', 'edit_user')
        ):
            raise Rejected('invalid_params', 'Контекст запроса определяет служба управления')
        if command in POLICY_READ or command in POLICY_WRITE:
            return await backend(self.filter_socket, command, params, ctx)
        if command in LOG_COMMANDS:
            if command == 'clear_packets':
                require_confirmation(params, set())
            elif command == 'get_log_params':
                require_fields(params, set())
            elif command == 'set_log_params' and (not params or params.keys() - {'event_limit', 'packet_limit'}):
                raise Rejected('invalid_params', 'Укажите event_limit или packet_limit')
            return await backend(self.log_socket, LOG_COMMANDS[command], params, ctx)
        if command in INTEGRITY:
            timeout = 25.0 if command in ('integrity_check', 'restore') else 5.0
            return await backend(self.integrity_socket, INTEGRITY[command], params, ctx, timeout=timeout)
        if command in NETWORK_READ or command in NETWORK_EVENTS:
            return await self.network_command(command, params, session)
        if command in SYSTEM_READ or command in SYSTEM_WRITE:
            return await self.system_command(command, params, session)
        if command in ('show_config', 'save_config', 'apply_config'):
            return await self.config_command(command, params, session)
        if command == 'get_rule':
            require_fields(params, {'type', 'id'})
            rule_type, rule_id = params['type'], params['id']
            if rule_type not in ('filter', 'dnat', 'snat') or type(rule_id) is not int or rule_id < 1:
                raise Rejected('invalid_params', 'Нужны тип и положительный номер правила')
            policy = await backend(self.filter_socket, 'get_policy', {}, ctx)
            for rule in policy[rule_type]:
                if rule.get('id') == rule_id:
                    return {'version': policy['version'], 'rule': dict(rule, type=rule_type)}
            raise Rejected('not_found', 'Правило отсутствует')
        if command == 'whoami':
            require_fields(params, set())
            return {'login': session.login, 'role': session.role}
        if command == 'list_users':
            require_fields(params, set())
            return {'users': self.accounts.list()}
        if command == 'add_user':
            require_fields(params, {'login', 'password', 'role'})
            if not valid_login(params['login']) or params['role'] not in ('ro', 'rw'):
                raise Rejected('invalid_params', 'Нужны допустимый логин и роль ro или rw')
            validate_password(params['password'])
            account = self.accounts.create(params['login'], params['password'], params['role'])
            if account is None:
                raise Rejected('invalid_state', 'Учётная запись уже существует')
            await self.audit(412, 'Добавлена учётная запись', True, session=session,
                             details={'login': account.login, 'role': account.role})
            return account.public()
        if command == 'edit_user':
            return await self.edit_user(params, session)
        if command == 'delete_user':
            return await self.delete_user(params, session)
        if command == 'change_password':
            return await self.change_password(params, session)
        if command == 'list_sessions':
            require_fields(params, set())
            return {'sessions': [{'session_id': active.session_id, 'login': active.login, 'role': active.role,
                                  'iface': active.iface, 'started': active.started,
                                  **({'ip': active.ip} if active.ip is not None else {})}
                                 for active in self.sessions.values()]}
        if command == 'kill_session':
            require_confirmation(params, {'session_id'})
            if not isinstance(params['session_id'], str) or not params['session_id']:
                raise Rejected('invalid_params', 'Укажите идентификатор сеанса')
            for token, active in self.sessions.items():
                if active.session_id == params['session_id']:
                    del self.sessions[token]
                    await self.audit(104, 'Администратор завершил сеанс', True, session=session,
                                     details={'login': active.login, 'iface': active.iface})
                    return {'removed': 1}
            raise Rejected('not_found', 'Сеанс отсутствует')
        raise Rejected('unknown_command', 'Команда не входит в текущий API управления')

    async def network_command(self, command, params, session):
        if self.network is None:
            raise Rejected('subsystem_unavailable', 'Управляемые интерфейсы не заданы при запуске службы')
        if command in NETWORK_READ:
            result = await self.network.dispatch(command, params)
            if command == 'list_interfaces':
                status = await optional_result(backend(self.filter_socket, 'get_status', {}, session.context()))
                errors = status.get('parse_errors', {}) if status is not None else {}
                if isinstance(errors, dict):
                    for row in result['interfaces']:
                        count = errors.get(row['port'])
                        if integer(count, low=0):
                            row['parse_errors'] = count
            return result
        code, description, fields = NETWORK_EVENTS[command]
        try:
            result = await self.network.dispatch(command, params)
        except Rejected as error:
            await self.audit(code, 'Изменение сети не подтверждено', False, session=session,
                             details={'error': error.code})
            raise
        await self.audit(code, description, True, session=session,
                         details={name: result[name] for name in fields})
        return result

    async def system_command(self, command, params, session):
        if command in SYSTEM_READ:
            require_fields(params, set())
        if command == 'get_system_time':
            return await self.system.get_time()
        if command == 'get_system_info':
            return await self.system_info(session.context())
        if command == 'get_system_params':
            logging, integrity = await self.system_parameters(session.context())
            return self.system_parameter_view(logging, integrity)
        if command == 'set_system_params':
            return await complete_transaction(self.change_system_parameters(params, session))
        if command == 'set_system_time':
            require_fields(params, {'time'})
            try:
                result = await self.system.set_time(params['time'])
            except Rejected as error:
                await self.audit(404, 'Изменение даты и времени отклонено', False, session=session,
                                 details={'error': error.code})
                raise
            await self.audit(404, 'Изменены дата и время', True, session=session, details=result)
            return result
        if command in SYSTEM_POWER:
            require_confirmation(params, set())
            action, code = SYSTEM_POWER[command]
            operation, target = self.system.power, action
            details = {'action': action}
            description = 'Запрошено выключение изделия' if action == 'shutdown' else 'Запрошена перезагрузка изделия'
        else:
            require_fields(params, {'subsystem'})
            target = params['subsystem']
            if target not in SUBSYSTEMS:
                raise Rejected('invalid_params', 'Укажите подсистему filter, log, management или integrity')
            operation, code = self.system.restart, 212
            details = {'subsystem': target}
            description = 'Запрошен перезапуск подсистемы'
        if not self.system.enabled:
            raise Rejected('subsystem_unavailable', 'Управление питанием и службами устройства не настроено')
        # A lifecycle request can stop the broker or the journal as soon as it is queued.
        await self.audit(code, description, True, session=session, details=details)
        try:
            return await operation(target)
        except Rejected as error:
            await self.audit(code, 'Системная операция отклонена', False, session=session,
                             details={**details, 'error': error.code})
            raise

    async def system_info(self, ctx):
        resources, filter_status, logging, integrity, interfaces = await asyncio.gather(
            self.system.info(),
            optional_result(backend(self.filter_socket, 'get_status', {}, ctx)),
            optional_result(backend(self.log_socket, 'get_params', {}, ctx)),
            optional_result(backend(self.integrity_socket, 'get_status', {}, ctx)),
            optional_result(self.network.dispatch('list_interfaces', {})) if self.network is not None
            else optional_result(self.system.interfaces()),
        )
        lost = filter_status.get('lost_packet_records') if filter_status is not None else None
        if not integer(lost, low=0):
            lost = None
        if interfaces is not None and self.network is not None:
            interfaces = interfaces['interfaces']
        return {
            **resources, 'interfaces': [] if interfaces is None else interfaces,
            'subsystems': {'management': 'active', **{
                name: 'active' if result is not None else 'unavailable'
                for name, result in (('filter', filter_status), ('log', logging), ('integrity', integrity))
            }},
            'lost_packet_records': lost,
        }

    async def system_parameters(self, ctx):
        return await asyncio.gather(
            optional_result(backend(self.log_socket, 'get_params', {}, ctx)),
            optional_result(backend(self.integrity_socket, 'get_params', {}, ctx)),
        )

    def system_parameter_view(self, logging, integrity):
        byte_limit = logging.get('max_bytes') if logging is not None else None
        period = integrity.get('period_min') if integrity is not None else None
        return {'session_timeout_s': self.idle_seconds,
                'log_size_mb': byte_limit // BYTES_PER_MB if integer(byte_limit) else None,
                'integrity_period_min': period if integer(period, high=1440) else None}

    async def change_system_parameters(self, params, session):
        limits = {'log_size_mb': (2**63 - 1) // BYTES_PER_MB, 'integrity_period_min': 1440, 'session_timeout_min': 1440}
        if not params or any(name not in limits or not integer(value, high=limits[name]) for name, value in params.items()):
            raise Rejected('invalid_params', 'Укажите допустимый целочисленный лимит журнала, период или тайм-аут')
        ctx = session.context()
        old_logging, old_integrity = await self.system_parameters(ctx)
        logging, integrity = old_logging, old_integrity
        if 'log_size_mb' in params:
            if old_logging is None:
                raise Rejected('subsystem_unavailable', 'Подсистема регистрации недоступна')
            logging = {**old_logging, 'max_bytes': params['log_size_mb'] * BYTES_PER_MB}
        if 'integrity_period_min' in params:
            if old_integrity is None:
                raise Rejected('subsystem_unavailable', 'Контроль целостности недоступен')
            integrity = {'period_min': params['integrity_period_min']}
        if integrity != old_integrity:
            await set_parameters(backend, self.integrity_socket, old_integrity, integrity, ctx)
        try:
            if logging != old_logging:
                # Apply the limit that can delete records after the reversible update.
                await set_parameters(backend, self.log_socket, old_logging, logging, ctx)
        except Rejected as error:
            if integrity != old_integrity and error.code != 'apply_incomplete':
                try:
                    await set_parameters(backend, self.integrity_socket, integrity, old_integrity, ctx)
                except Rejected:
                    raise Rejected('apply_incomplete', 'Не удалось восстановить прежние параметры целостности') from None
            raise
        if 'session_timeout_min' in params:
            self.set_idle_seconds(params['session_timeout_min'] * 60)
        await self.audit(416, 'Изменены системные параметры', True, session=session, details=params)
        return self.system_parameter_view(logging, integrity)

    def set_idle_seconds(self, timeout):
        for session in self.sessions.values():
            session.expires += timeout - self.idle_seconds
        self.idle_seconds = timeout

    async def restore_saved_at_startup(self):
        try:
            desired = self.configuration.saved()['config']
            code, description = 409, 'Сохранённая конфигурация применена при запуске'
        except Rejected as error:
            if error.code != 'not_found':
                raise
            if not self.finish_filter_startup:
                return
            desired = defaults(self.integrity_socket is not None, self.network)
            code, description = 410, 'Конфигурация по умолчанию применена при запуске'
        if await self.mode() != 'normal':
            self.startup_snapshot_pending = True
            LOG.warning('Конфигурация при запуске отложена до восстановления целостности')
            return
        ctx = {'subsystem': 'management', 'role': 'rw', 'user': 'system', 'iface': 'local_cli'}
        current = await self.configuration.current(self.idle_seconds, ctx)
        result = await self.configuration.apply(current, desired, ctx)
        self.set_idle_seconds(result['config']['sessions']['idle_seconds'])
        self.startup_snapshot_pending = False
        await self.audit(code, description, True,
                         details={'policy_version': result['policy_version'], 'startup': True})

    async def complete_filter_startup(self):
        context = {'subsystem': 'management'}
        status = await backend(self.filter_socket, 'get_status', {}, context)
        if status.get('startup_held') is not True or await self.mode() != 'normal':
            return
        if self.startup_snapshot_pending:
            await self.restore_saved_at_startup()
            if self.startup_snapshot_pending:
                return
        result = await backend(self.filter_socket, 'complete_startup', {}, context)
        if result.get('startup_held') is not False:
            raise Rejected('subsystem_unavailable', 'Фильтрация не подтвердила завершение запуска')

    async def config_command(self, command, params, session):
        configuration = self.configuration
        if configuration is None:
            raise Rejected('subsystem_unavailable', 'Хранилище конфигурации не настроено')
        ctx = session.context()
        if command == 'show_config':
            require_fields(params, {'source'})
            source = params['source']
            if source == 'current':
                snapshot = await configuration.current(self.idle_seconds, ctx)
            elif source == 'saved':
                snapshot = configuration.saved()
            else:
                raise Rejected('invalid_params', 'Источник должен быть current или saved')
            return {'source': source, **snapshot}
        if command == 'save_config':
            require_fields(params, set())
            snapshot = await configuration.current(self.idle_seconds, ctx)
            configuration.file.save(snapshot)
            await self.audit(408, 'Сохранена текущая конфигурация', True, session=session,
                             details={'policy_version': snapshot['policy_version']})
            return {'source': 'saved', **snapshot}

        require_confirmation(params, {'source', 'expected_version'})
        source = params['source']
        if source not in ('saved', 'default') or not integer(params['expected_version']):
            raise Rejected('invalid_params', 'Требуется источник saved или default и текущая версия политики')
        snapshot = await configuration.current(self.idle_seconds, ctx)
        if snapshot['policy_version'] != params['expected_version']:
            raise Rejected('version_conflict', 'Политика изменилась. Перечитайте текущую конфигурацию')
        desired = (configuration.saved()['config'] if source == 'saved' else
                   defaults(self.integrity_socket is not None, self.network))
        code = 409 if source == 'saved' else 410
        try:
            result = await configuration.apply(snapshot, desired, ctx)
        except Rejected as error:
            await self.audit(code, 'Конфигурация не подтверждена', False, session=session,
                             details={'error': error.code})
            raise
        self.set_idle_seconds(result['config']['sessions']['idle_seconds'])
        description = 'Применена сохранённая конфигурация' if source == 'saved' else 'Применена конфигурация по умолчанию'
        await self.audit(code, description, True, session=session, details={'policy_version': result['policy_version']})
        return {'source': source, **result}

    async def account_protected(self, login, session):
        await self.audit(415, 'Отклонено изменение защищённой учётной записи', False,
                         session=session, details={'login': login})
        raise Rejected('forbidden', 'Предустановленную учётную запись нельзя удалить или понизить её роль')

    async def edit_user(self, params, session):
        if (
            not valid_login(params.get('login'))
            or params.keys() - {'login', 'role', 'password'}
            or not params.keys() & {'role', 'password'}
        ):
            raise Rejected('invalid_params', 'Укажите логин и хотя бы одно изменение: роль или пароль')
        login = params['login']
        role = params.get('role')
        password = params.get('password')
        if 'role' in params and role not in ('ro', 'rw'):
            raise Rejected('invalid_params', 'Роль должна быть ro или rw')
        if 'password' in params:
            validate_password(password)
        try:
            account, changed = self.accounts.edit(login, role=role, password=password)
        except ProtectedAccount:
            await self.account_protected(login, session)
        if account is None:
            raise Rejected('not_found', 'Учётная запись отсутствует')
        if changed:
            revoked = self.revoke(login)
            await self.audit(413, 'Изменена учётная запись', True, session=session,
                             details={'login': login, 'role': account.role, 'revoked_sessions': revoked})
        return account.public()

    async def delete_user(self, params, session):
        require_confirmation(params, {'login'})
        login = params['login']
        if not valid_login(login):
            raise Rejected('invalid_params', 'Укажите допустимый логин')
        try:
            removed = self.accounts.delete(login)
        except ProtectedAccount:
            await self.account_protected(login, session)
        if not removed:
            raise Rejected('not_found', 'Учётная запись отсутствует')
        revoked = self.revoke(login)
        await self.audit(414, 'Удалена учётная запись', True, session=session,
                         details={'login': login, 'revoked_sessions': revoked})
        return {'removed': 1}

    async def change_password(self, params, session):
        """Меняет собственный пароль и закрывает все сеансы этой записи, включая текущий."""
        require_fields(params, {'current_password', 'new_password'})
        validate_password(params['new_password'])
        try:
            account = self.accounts.verify(session.login, params['current_password'])
        except ValueError:
            account = None
        if account is None:
            await self.audit(106, 'Смена пароля отклонена', False, session=session,
                             details={'command': 'change_password'})
            raise Rejected('forbidden', 'Текущий пароль неверен')
        account, _ = self.accounts.edit(session.login, password=params['new_password'])
        if account is None:
            raise Rejected('not_found', 'Учётная запись отсутствует')
        revoked = self.revoke(session.login)
        await self.audit(413, 'Изменён собственный пароль', True, session=session,
                         details={'login': session.login, 'revoked_sessions': revoked})
        return {'changed': True}

    async def respond(self, request, uid, iface, *, trusted_adapter=False):
        request_id = request.get('id') if isinstance(request, dict) else None
        if type(request_id) not in (str, int):
            return error_response(None, 'bad_request', 'Нужен строковый или целочисленный id')
        command = request.get('command')
        params = request.get('params')
        expect_ip = trusted_adapter and iface in ('ssh', 'web') and command == 'login'
        fields = {'id', 'command', 'params', 'peer_ip'} if expect_ip else {'id', 'command', 'params'}
        if request.keys() != fields or not isinstance(command, str) or not isinstance(params, dict):
            return error_response(request_id, 'bad_request', 'Нужны id, command и params. Служебный ctx задаёт управление')
        ip = None
        if expect_ip:
            value = request['peer_ip']
            if not isinstance(value, str) or not 1 <= len(value) <= 64:
                return error_response(request_id, 'bad_request', 'Адаптер должен передать адрес подключения')
            try:
                ip = str(ipaddress.ip_address(value))
            except ValueError:
                return error_response(request_id, 'bad_request', 'Адаптер передал неверный адрес подключения')
        try:
            result = await self.execute(command, params.copy(), uid, iface, ip=ip)
        except Rejected as error:
            return error_response(request_id, error.code, str(error))
        except (sqlite3.Error, OSError, ValueError):
            LOG.error('Внутренняя ошибка управления при обработке команды')
            return error_response(request_id, 'internal', 'Внутренняя ошибка управления')
        return {'id': request_id, 'status': 'ok', 'result': result}


async def optional_result(operation):
    try:
        return await operation
    except Rejected:
        return None


def require_fields(params, expected):
    if params.keys() != expected:
        raise Rejected('invalid_params', 'Состав параметров не соответствует команде')


def require_confirmation(params, expected):
    if params.keys() - {'confirm'} != expected:
        raise Rejected('invalid_params', 'Состав параметров не соответствует команде')
    if params.pop('confirm', None) is not True:
        raise Rejected('confirmation_required', 'Для операции требуется явное подтверждение')


def validate_password(value):
    try:
        password_bytes(value)
    except ValueError as error:
        raise Rejected('invalid_params', str(error)) from None


def error_response(request_id, code, message):
    return {'id': request_id, 'status': 'error', 'error': {'code': code, 'message': message}}
