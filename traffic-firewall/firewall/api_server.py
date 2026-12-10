"""Локальный API политики для изолированного лабораторного стенда."""

import ipaddress
import json
import logging
import os
import re
import socket
import socketserver
import struct
import threading
from dataclasses import fields, replace
from datetime import datetime, timezone
from pathlib import Path

from .conntrack import DEFAULT_TIMEOUTS, ConnectionTable, configuration
from .policy_engine import Action, DnatRule, FilterRule, MatchCriteria, NatAction, SnatRule

logger = logging.getLogger(__name__)
MAX_REQUEST = 65536
FILTER_FIELDS = {field.name for field in fields(FilterRule)} | {'type'}
NAT_FIELDS = {field.name for field in fields(DnatRule)} | {'type'}
CRITERIA_FIELDS = {field.name for field in fields(MatchCriteria)}
NAT_CRITERIA = {'in_ifaces', 'src_ip', 'dst_ip', 'proto', 'src_port', 'dst_port'}
RULE_TABLES = {'filter': 'filter_rules', 'dnat': 'dnat_rules', 'snat': 'snat_rules'}
RULE_MUTATIONS = {
    'add_rule': (300, 'Добавлено правило'),
    'update_rule': (301, 'Изменено правило'),
    'delete_rule': (302, 'Удалено правило'),
    'move_rule': (303, 'Перенумеровано правило'),
    'set_enabled': (304, 'Изменена активность правила'),
}
PROTOCOLS = {1: 'icmp', 6: 'tcp', 17: 'udp'}


class RequestError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def valid_port(value):
    if isinstance(value, list):
        return (len(value) == 2 and all(type(port) is int for port in value)
                and 1 <= value[0] <= value[1] <= 65535)
    return type(value) is int and 1 <= value <= 65535


def match_criteria(criteria, ports: set[str], valid_fields: set[str]) -> MatchCriteria:
    if not isinstance(criteria, dict) or criteria.keys() - valid_fields:
        raise ValueError('Неизвестные критерии правила')
    criteria = {key: value for key, value in criteria.items() if value is not None}
    in_ifaces = criteria.get('in_ifaces', ['any'])
    if in_ifaces != ['any']:
        check_ports(in_ifaces, ports, 'in_ifaces')
    for field in ('src_ip', 'dst_ip'):
        if field in criteria:
            value = criteria[field]
            if not isinstance(value, str):
                raise ValueError(f'{field} должен быть адресом или подсетью IPv4')
            ipaddress.IPv4Network(value, strict=False)
    for field in ('src_mac', 'dst_mac'):
        if field in criteria:
            value = criteria[field]
            if not isinstance(value, str) or not re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}', value):
                raise ValueError(f'{field} должен быть MAC-адресом')
            criteria[field] = value.lower()
    proto = criteria.get('proto')
    if type(proto) is int and 0 <= proto <= 255:
        proto = PROTOCOLS.get(proto, str(proto))
        criteria['proto'] = proto
    elif proto is not None and not (
        proto in PROTOCOLS.values() or isinstance(proto, str) and proto in map(str, range(256))
    ):
        raise ValueError('Неизвестный протокол IPv4')
    if proto in ('1', '6', '17'):
        proto = PROTOCOLS[int(proto)]
        criteria['proto'] = proto
    for field in ('src_port', 'dst_port', 'icmp_type', 'icmp_code'):
        if field not in criteria:
            continue
        value = criteria[field]
        if field.endswith('_port'):
            valid = proto in ('tcp', 'udp') and valid_port(value)
            if valid and isinstance(value, list):
                criteria[field] = value.copy()
        else:
            valid = proto == 'icmp' and type(value) is int and 0 <= value <= 255
        if not valid:
            raise ValueError(f'Некорректное значение {field} для выбранного протокола')
    return MatchCriteria(**criteria)


def parse_rule(kind: str, data: dict, rule_id: int, ports: set[str]) -> FilterRule | DnatRule | SnatRule:
    """Проверяет правило в пределах поддерживаемых возможностей стенда."""
    valid_fields = FILTER_FIELDS if kind == 'filter' else NAT_FIELDS
    if not isinstance(data, dict) or data.keys() - valid_fields or data.get('type', kind) != kind:
        raise ValueError('Некорректные поля или тип правила')
    active = data.get('active', True)
    if type(active) is not bool:
        raise ValueError('active должен быть логическим значением')
    comment = data.get('comment', '')
    if not isinstance(comment, str) or len(comment) > 255:
        raise ValueError('comment должен быть строкой не длиннее 255 символов')

    criteria = data.get('criteria', {})
    if kind != 'filter':
        if not isinstance(criteria, dict):
            raise ValueError('criteria должен быть объектом')
        out_ifaces = None
        if kind == 'snat':
            criteria = criteria.copy()
            out_ifaces = criteria.pop('out_ifaces', None)
            if out_ifaces is not None and out_ifaces != ['any']:
                check_ports(out_ifaces, ports, 'out_ifaces')
        match = match_criteria(criteria, ports, NAT_CRITERIA)
        action = NatAction(data.get('action', 'translate'))
        to_ip, to_port = data.get('to_ip'), data.get('to_port')
        if action == NatAction.SKIP:
            if to_ip is not None or to_port is not None:
                raise ValueError('Правило skip не принимает to_ip или to_port')
        else:
            if to_ip is None and to_port is None:
                raise ValueError('Для translate требуется to_ip или to_port')
            if to_ip is not None:
                if not isinstance(to_ip, str) or (to_ip == 'iface' and kind != 'snat'):
                    raise ValueError('to_ip должен быть IPv4-адресом; iface допустим только для SNAT')
                if to_ip != 'iface':
                    to_ip = str(ipaddress.IPv4Address(to_ip))
            if match.proto is not None and match.proto not in PROTOCOLS.values():
                raise ValueError('Трансляция доступна для TCP, UDP и ICMP Echo')
            if to_port is not None:
                if match.proto not in ('tcp', 'udp') or not valid_port(to_port):
                    raise ValueError('to_port должен быть портом или диапазоном TCP/UDP от 1 до 65535')
                if isinstance(to_port, list):
                    to_port = to_port.copy()
        if kind == 'dnat':
            return DnatRule(rule_id, active, match, action, to_ip, to_port, comment)
        outputs = [] if out_ifaces is None or out_ifaces == ['any'] else out_ifaces
        return SnatRule(rule_id, active, match, action, to_ip, to_port, comment, out_ifaces=outputs)

    action = Action(data.get('action', 'drop'))
    journal = data.get('log', False)
    if type(journal) is not bool:
        raise ValueError('log должен быть логическим значением')
    out_ifaces = data.get('out_ifaces', [])
    if action == Action.FORWARD:
        check_ports(out_ifaces, ports, 'out_ifaces')
    elif out_ifaces != []:
        raise ValueError('out_ifaces допустим только для действия forward')
    match = match_criteria(criteria, ports, CRITERIA_FIELDS)
    stateful = data.get('stateful', False)
    if type(stateful) is not bool:
        raise ValueError('stateful должен быть логическим значением')
    if stateful and (action != Action.FORWARD or len(out_ifaces) != 1 or match.proto not in ('tcp', 'udp', 'icmp')):
        raise ValueError('Для контроля состояний нужен TCP, UDP или ICMP и правило forward с одним выходом')
    rule = FilterRule(rule_id, active, match, action, out_ifaces=out_ifaces,
                      jump_to=data.get('jump_to'), stateful=stateful, log=journal, comment=comment)
    rule.validate_jump()
    return rule


def check_ports(values, known: set[str], field: str):
    if not isinstance(values, list) or not values or any(
        not isinstance(value, str) or value not in known for value in values
    ) or len(values) != len(set(values)):
        raise ValueError(f'{field} должен содержать известные порты без повторений')


def parse_tables(config: dict, ports: set[str]):
    tables = {}
    for kind in RULE_TABLES:
        data = config.get(kind, [])
        if not isinstance(data, list):
            raise ValueError(f'Таблица {kind} должна быть массивом')
        rules = {}
        for item in data:
            rule_id = item.get('id') if isinstance(item, dict) else None
            if type(rule_id) is not int or rule_id <= 0 or rule_id in rules:
                raise ValueError(f'Номера правил {kind} должны быть положительными и уникальными')
            rules[rule_id] = parse_rule(kind, item, rule_id, ports)
        tables[kind] = [rules[number] for number in sorted(rules)]
    return tables


class UnixRequestHandler(socketserver.StreamRequestHandler):
    timeout = 2.0

    def handle(self):
        # В автономном прогоне сервер и доверенные вызовы управления имеют один UID.
        _, uid, _ = struct.unpack('=iII', self.connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != os.geteuid():
            self.write_response(self.server.api.error(None, 'forbidden', 'Чужой UID'))
            return
        try:
            line = self.rfile.readline(MAX_REQUEST + 1)
            if not line:
                return
            if len(line) > MAX_REQUEST or not line.endswith(b'\n'):
                raise ValueError('Запрос превысил лимит или не завершён переводом строки')
            reply = self.server.api.request(json.loads(line.decode('utf-8')))
        except ValueError:
            reply = self.server.api.error(None, 'bad_request', 'Требуется строка JSON в UTF-8')
        except TimeoutError:
            return
        self.write_response(reply)

    def write_response(self, reply):
        try:
            self.wfile.write((json.dumps(reply, ensure_ascii=False) + '\n').encode('utf-8'))
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            logger.debug('Подключение управления закрыто до получения ответа')


class ApiServer:
    def __init__(self, policy_engine, socket_path, config_manager, config, ports, policy_lock, journal,
                 *, integrity_controlled=False, hold_for_management=False, discard_fragments=None):
        self.policy_engine = policy_engine
        self.socket_path = Path(socket_path)
        self.config_manager = config_manager
        self.config = config
        self.ports = ports
        self.policy_lock = policy_lock
        self.journal = journal
        self.connections = ConnectionTable(config.get('conntrack', {}))
        self.parse_errors = dict.fromkeys(ports, 0)
        self.discard_fragments = discard_fragments
        self.integrity_controlled = integrity_controlled
        self.emergency = integrity_controlled
        self.startup_held = True if hold_for_management else None
        self.server = None
        self.thread = None

    def start(self):
        server = socketserver.UnixStreamServer(str(self.socket_path), UnixRequestHandler)
        try:
            self.socket_path.chmod(0o600)
            server.api = self
            self.thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.1}, daemon=True)
            self.thread.start()
        except (OSError, RuntimeError):
            server.server_close()
            self.socket_path.unlink(missing_ok=True)
            raise
        self.server = server
        logger.info('API фильтрации слушает %s', self.socket_path)

    def stop(self):
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.socket_path.unlink(missing_ok=True)
            self.thread.join()
            self.server = None

    @staticmethod
    def error(request_id, code, message):
        return {'id': request_id, 'status': 'error', 'error': {'code': code, 'message': message}}

    def request(self, data):
        if not isinstance(data, dict) or type(data.get('id')) not in (int, str):
            return self.error(None, 'bad_request', 'Не задан идентификатор запроса')
        request_id = data['id']
        command = data.get('command')
        params = data.get('params')
        ctx = data.get('ctx', {})
        if not isinstance(command, str) or not isinstance(params, dict) or not isinstance(ctx, dict):
            return self.error(request_id, 'bad_request', 'Нужны строка command и объекты params и ctx')
        try:
            with self.policy_lock:
                result = self.dispatch(command, params, ctx)
            return {'id': request_id, 'status': 'ok', 'result': result}
        except RequestError as error:
            return self.error(request_id, error.code, str(error))
        except (TypeError, ValueError) as error:
            return self.error(request_id, 'invalid_params', str(error))

    def dispatch(self, command, params, ctx):
        engine = self.policy_engine
        if command == 'get_status':
            if params:
                raise ValueError('Команда get_status не принимает параметры')
            state = {'emergency': self.emergency, 'version': engine.policy_version,
                     'lost_packet_records': self.journal.lost_packet_records, 'parse_errors': self.parse_errors.copy()}
            if self.startup_held is not None:
                state['startup_held'] = self.startup_held
            return state
        if command == 'complete_startup':
            if ctx != {'subsystem': 'management'}:
                raise RequestError('forbidden', 'Завершение запуска подтверждает служба управления')
            if params:
                raise ValueError('Команда complete_startup не принимает параметры')
            if self.emergency or self.startup_held is None:
                raise RequestError('invalid_state', 'Проверка целостности ещё не разрешила передачу')
            self.startup_held = False
            return {'startup_held': False}
        if command == 'set_emergency':
            if not self.integrity_controlled:
                raise RequestError('invalid_state', 'Управление блокировкой доступно в режиме контроля целостности')
            # Маркер маршрутизации внутри лаборатории. UID проверен при чтении сокета.
            if ctx != {'subsystem': 'integrity'}:
                raise RequestError('forbidden', 'Команда предназначена для службы контроля целостности')
            if params.keys() != {'enabled'} or type(params['enabled']) is not bool:
                raise ValueError('Требуется логическое значение enabled')
            self.emergency = params['enabled']
            if self.emergency:
                self.connections.clear()
                if self.discard_fragments is not None:
                    self.discard_fragments()
            return {'enabled': self.emergency}
        if command == 'get_policy':
            policy = engine.get_policy()
            return {key: policy[key] for key in ('version', 'filter', 'dnat', 'snat')}
        if command == 'get_config':
            if params:
                raise ValueError('Команда get_config не принимает параметры')
            policy = engine.get_policy()
            return {key: policy[key] for key in ('version', *RULE_TABLES)} | {
                'conntrack': self.connections.get_settings(),
            }
        if command == 'apply_config':
            self.require_write(ctx)
            return self.apply_config(params)
        if command == 'validate_config':
            self.require_write(ctx)
            if params.keys() != {'config'}:
                raise ValueError('Требуется config')
            self.parse_config(params['config'])
            return {'valid': True}
        if command == 'list_rules':
            rule_type = params.get('type')
            if rule_type is not None and rule_type not in RULE_TABLES:
                raise ValueError('Неизвестный тип правила')
            policy = engine.get_policy()
            return {'version': engine.policy_version, 'rules': [
                dict(rule, type=kind) for kind in (RULE_TABLES if rule_type is None else (rule_type,))
                for rule in policy[kind]
            ]}
        if command == 'get_rule':
            kind = params.get('type')
            if not isinstance(kind, str) or kind not in RULE_TABLES:
                raise ValueError('Тип правила должен быть filter, dnat или snat')
            rules = getattr(engine, RULE_TABLES[kind])
            rule = rules[self.find_rule(rules, params.get('id'))]
            return {'version': engine.policy_version, 'rule': dict(self.serialize_rule(kind, rule), type=kind)}
        if command in ('get_conntrack', 'get_conntrack_config', 'set_conntrack_config', 'delete_conntrack', 'clear_conntrack'):
            return self.conntrack_command(command, params, ctx)
        if command in RULE_MUTATIONS:
            self.require_write(ctx)
            return self.mutate(command, params, ctx)
        raise RequestError('unknown_command', f'Команда {command} недоступна на автономном стенде')

    @staticmethod
    def require_write(ctx):
        if ctx and ctx.get('role') != 'rw':
            raise RequestError('forbidden', 'Для изменения требуется право чтения и записи')

    def parse_config(self, config):
        if not isinstance(config, dict) or config.keys() != {*RULE_TABLES, 'conntrack'}:
            raise ValueError('Снимок должен содержать filter, dnat, snat и conntrack')
        conntrack = config['conntrack']
        if not isinstance(conntrack, dict) or conntrack.keys() != {'enabled', 'timeouts', 'max_entries'}:
            raise ValueError('Снимок conntrack должен содержать enabled, timeouts и max_entries')
        if not isinstance(conntrack['timeouts'], dict) or conntrack['timeouts'].keys() != DEFAULT_TIMEOUTS.keys():
            raise ValueError('Снимок conntrack должен содержать все тайм-ауты')
        return configuration({}, conntrack), parse_tables(config, self.ports)

    def apply_config(self, params):
        if params.keys() != {'expected_version', 'config'}:
            raise ValueError('Требуются expected_version и config')
        version = self.next_version(params['expected_version'])
        settings, tables = self.parse_config(params['config'])
        snapshot = {'version': version, 'conntrack': settings}
        for kind, rules in tables.items():
            snapshot[kind] = [self.serialize_rule(kind, rule) for rule in rules]
        persisted = self.config | snapshot
        if not self.config_manager.save_config(persisted):
            raise RequestError('internal', 'Не удалось сохранить конфигурацию')

        for kind, rules in tables.items():
            setattr(self.policy_engine, RULE_TABLES[kind], rules)
        self.policy_engine.policy_version = version
        if self.connections.get_settings() == settings:
            self.connections.clear()
        else:
            self.connections.configure(settings)
        self.config = persisted
        return snapshot

    def conntrack_command(self, command, params, ctx):
        connections = self.connections
        if command in ('get_conntrack', 'get_conntrack_config', 'clear_conntrack') and params:
            raise ValueError(f'Команда {command} не принимает параметры')
        if command == 'get_conntrack':
            return {'entries': connections.snapshot()}
        if command == 'get_conntrack_config':
            return connections.get_settings()
        self.require_write(ctx)
        if command == 'set_conntrack_config':
            old = connections.get_settings()
            new = configuration(old, params)
            if new == old:
                return old
            version = self.policy_engine.policy_version + 1
            config = dict(self.config, version=version, conntrack=new)
            if not self.config_manager.save_config(config):
                raise RequestError('internal', 'Не удалось сохранить настройки контроля состояний')
            cleared = connections.configure(new)
            self.policy_engine.policy_version = version
            self.config = config
            if new['enabled'] != old['enabled']:
                self.audit(405, 'Изменён режим контроля состояний', ctx,
                           {'enabled': new['enabled'], 'removed': cleared, 'version': version})
            if new['timeouts'] != old['timeouts'] or new['max_entries'] != old['max_entries']:
                self.audit(406, 'Изменены параметры контроля состояний', ctx,
                           {'timeouts': new['timeouts'], 'max_entries': new['max_entries'],
                            'removed': cleared, 'version': version})
            return connections.get_settings()

        connections.expire()
        details = {}
        if command == 'delete_conntrack':
            entry_id = params.get('entry_id')
            if params.keys() != {'entry_id'} or not isinstance(entry_id, str) or not entry_id:
                raise ValueError('Требуется строковый entry_id из get_conntrack')
            details['entry_id'] = entry_id
            removed = connections.delete(entry_id)
        else:
            removed = connections.clear()
        if removed:
            self.audit(407, 'Удалены записи контроля состояний', ctx, dict(details, removed=removed))
        return {'removed': removed}

    def next_version(self, expected):
        if type(expected) is not int:
            raise ValueError('expected_version должен быть целым числом')
        if expected != self.policy_engine.policy_version:
            raise RequestError('version_conflict', 'Версия политики изменилась. Прочитайте текущую версию.')
        return expected + 1

    def mutate(self, command, params, ctx):
        engine = self.policy_engine
        version = self.next_version(params.get('expected_version'))
        adding = command == 'add_rule'
        data = params.get('rule') if adding else params
        if not isinstance(data, dict):
            raise ValueError('Требуется объект rule')
        kind = data.get('type') if adding else params.get('type', 'filter')
        if not isinstance(kind, str) or kind not in RULE_TABLES:
            raise ValueError('Тип правила должен быть filter, dnat или snat')
        table_name = RULE_TABLES[kind]
        rules = getattr(engine, table_name).copy()
        details = {'rule_type': kind}
        if adding:
            if 'id' in data:
                raise ValueError('Номер нового правила назначает подсистема фильтрации')
            rule_id = max((rule.id for rule in rules), default=0) + 1
            rules.append(parse_rule(kind, data, rule_id, self.ports))
        else:
            rule_id = params.get('id')
            index = self.find_rule(rules, rule_id)
            current = rules[index]
            if command == 'update_rule':
                data = params.get('rule')
                if not isinstance(data, dict):
                    raise ValueError('Для изменения требуется объект rule')
                if 'id' in data and (type(data['id']) is not int or data['id'] != rule_id):
                    raise ValueError('Номер в объекте rule должен совпадать с параметром id')
                rules[index] = parse_rule(kind, data, rule_id, self.ports)
            elif command == 'delete_rule':
                rules.pop(index)
            elif command == 'set_enabled':
                enabled = params.get('enabled')
                if type(enabled) is not bool:
                    raise ValueError('enabled должен быть логическим значением')
                rules[index] = replace(current, active=enabled)
                details['enabled'] = enabled
            elif command == 'move_rule':
                position = params.get('position')
                if type(position) is not int or not 1 <= position <= len(rules):
                    raise ValueError(f'position должен быть целым числом от 1 до {len(rules)}')
                numbers = [rule.id for rule in rules]
                rules.insert(position - 1, rules.pop(index))
                rules = [replace(rule, id=number) for rule, number in zip(rules, numbers)]
                if kind == 'filter':
                    # jump_to задаёт числовую границу просмотра, даже если такого номера нет.
                    for rule in rules:
                        rule.validate_jump()
                details['previous_rule_id'] = rule_id
                details['position'] = position
                rule_id = rules[position - 1].id

        config = dict(self.config, version=version)
        config[kind] = [self.serialize_rule(kind, rule) for rule in rules]
        if not self.config_manager.save_config(config):
            raise RequestError('internal', 'Не удалось сохранить политику')
        setattr(engine, table_name, rules)
        engine.policy_version = version
        self.connections.clear()
        self.config = config
        code, description = RULE_MUTATIONS[command]
        if kind != 'filter':
            code += 5
        self.audit(code, f'{description} {kind}', ctx, dict(details, rule_id=rule_id, version=version))
        return {'type': kind, 'id': rule_id, 'version': version}

    def serialize_rule(self, kind, rule):
        engine = self.policy_engine
        serialize = {
            'filter': engine._rule_to_dict,
            'dnat': engine._dnat_rule_to_dict,
            'snat': engine._snat_rule_to_dict,
        }[kind]
        return serialize(rule)

    @staticmethod
    def find_rule(rules, rule_id):
        if type(rule_id) is not int or rule_id <= 0:
            raise ValueError('Требуется положительный id правила')
        for index, rule in enumerate(rules):
            if rule.id == rule_id:
                return index
        raise RequestError('not_found', 'Правило отсутствует')

    def audit(self, code, description, ctx, details):
        event = {
            'time': datetime.now(timezone.utc).isoformat(), 'code': code,
            'description': description, 'success': True, 'subsystem': 'filter', 'details': details,
        }
        event.update({field: ctx[field] for field in ('user', 'ip', 'iface') if isinstance(ctx.get(field), str)})
        self.journal.enqueue('log_event', event)
