"""Saved configuration and coordinated application on the Linux lab."""

import asyncio
import json
import os
import stat
from pathlib import Path
from tempfile import NamedTemporaryFile

from .errors import Rejected


TABLES = ('filter', 'dnat', 'snat')
TIMEOUTS = {'tcp_established': 3600, 'tcp_other': 120, 'tcp_syn': 5, 'udp': 60, 'icmp': 30}
FILTER_FIELDS = {*TABLES, 'conntrack'}
CONFIG_FIELDS = FILTER_FIELDS | {'schema_version', 'logging', 'integrity', 'sessions'}
MAX_SAVED_BYTES = 64 * 1024
MANAGEMENT = {'subsystem': 'management'}


def integer(value, low=1, high=2**63 - 1):
    return type(value) is int and low <= value <= high


def members(value, keys):
    return isinstance(value, dict) and value.keys() == keys


def filter_config(config):
    return {name: config[name] for name in (*TABLES, 'conntrack')}


def defaults(integrity, network=None):
    config = {
        'schema_version': 1, **{name: [] for name in TABLES},
        'conntrack': {'enabled': True, 'timeouts': TIMEOUTS.copy(), 'max_entries': 65536},
        'logging': {'event_limit': 10000, 'packet_limit': 100000},
        'integrity': {'period_min': 10} if integrity else None,
        'sessions': {'idle_seconds': 900},
    }
    if network is not None:
        config.update(schema_version=2, network=network.defaults())
    return config


def validate(config, integrity, network=None):
    version = config.get('schema_version') if isinstance(config, dict) else None
    fields = CONFIG_FIELDS | {'network'} if version == 2 else CONFIG_FIELDS
    if (type(version) is not int or version not in (1, 2) or not members(config, fields)
            or version == 2 and network is None):
        raise Rejected('invalid_config', 'Неизвестный состав или версия формата конфигурации')
    states = config['conntrack']
    if not members(states, {'enabled', 'timeouts', 'max_entries'}) or type(states['enabled']) is not bool \
            or not members(states['timeouts'], TIMEOUTS.keys()) or not integer(states['max_entries'], high=65536) \
            or not all(integer(number, high=86400) for number in states['timeouts'].values()):
        raise Rejected('invalid_config', 'Недопустимые параметры контроля состояний')
    logging = config['logging']
    log_limits = {'event_limit', 'packet_limit'}
    if (not isinstance(logging, dict) or not log_limits <= logging.keys() <= log_limits | {'max_bytes'}
            or not integer(logging['event_limit'], 2, 1_000_000)
            or not integer(logging['packet_limit'], 1, 1_000_000)
            or 'max_bytes' in logging and not integer(logging['max_bytes'])):
        raise Rejected('invalid_config', 'Недопустимые лимиты журналов')
    period = config['integrity']
    if integrity and (not members(period, {'period_min'}) or not integer(period['period_min'], high=1440)) \
            or not integrity and period is not None:
        raise Rejected('invalid_config', 'Состав конфигурации контроля целостности не соответствует стенду')
    sessions = config['sessions']
    if not members(sessions, {'idle_seconds'}) or not integer(sessions['idle_seconds'], high=86400):
        raise Rejected('invalid_config', 'Недопустимый тайм-аут сеанса')
    if any(not isinstance(config[table], list) for table in TABLES):
        raise Rejected('invalid_config', 'Таблицы правил должны быть массивами')
    if version == 2:
        try:
            return dict(config, network=network.validate(config['network']))
        except Rejected as error:
            raise Rejected('invalid_config', str(error)) from None
    return config


async def set_parameters(exchange, socket, before, after, ctx):
    params = after if 'max_bytes' not in before or 'max_bytes' in after else {**after, 'max_bytes': None}
    try:
        result = await exchange(socket, 'set_params', params, ctx)
    except Rejected as error:
        if error.code not in ('subsystem_unavailable', 'internal', 'storage_error'):
            raise
        try:
            result = await exchange(socket, 'get_params', {}, ctx)
        except Rejected:
            raise Rejected('apply_incomplete', 'Результат применения неизвестен. Перечитайте конфигурацию перед повтором') from None
        if result == before:
            raise error
    if result != after:
        raise Rejected('apply_incomplete', 'Служба не подтвердила новые параметры. Перечитайте конфигурацию')


async def complete_transaction(operation):
    transaction = asyncio.create_task(operation)
    try:
        return await asyncio.shield(transaction)
    except asyncio.CancelledError:
        # A request deadline must not leave mutations in different services halfway through.
        return await transaction


class SnapshotFile:
    def __init__(self, path):
        self.path = Path(path)

    def read(self):
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            raise Rejected('not_found', 'Сохранённая конфигурация отсутствует') from None
        except OSError:
            raise Rejected('invalid_config', 'Файл конфигурации недоступен') from None
        try:
            with os.fdopen(fd, 'rb') as stream:
                details = os.fstat(stream.fileno())
                if not stat.S_ISREG(details.st_mode) or details.st_uid != os.geteuid() \
                        or details.st_mode & 0o077 or details.st_nlink != 1:
                    raise ValueError
                data = stream.read(MAX_SAVED_BYTES + 1)
            if len(data) > MAX_SAVED_BYTES:
                raise ValueError
            value = json.loads(data)
            if not members(value, {'policy_version', 'config'}) or not integer(value['policy_version']):
                raise ValueError
            return value
        except (OSError, ValueError, RecursionError):
            raise Rejected('invalid_config', 'Некорректный файл сохранённой конфигурации') from None

    def save(self, data):
        content = (json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + '\n').encode('utf-8')
        if len(content) > MAX_SAVED_BYTES:
            raise Rejected('invalid_config', 'Снимок слишком большой для сохранения')
        scratch = None
        try:
            parent = self.path.parent.stat()
            if parent.st_uid != os.geteuid() or parent.st_mode & 0o022:
                raise OSError
            with NamedTemporaryFile(dir=self.path.parent, prefix='.fw-config-', delete=False) as stream:
                scratch = Path(stream.name)
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(scratch, self.path)
            directory = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        except OSError:
            raise Rejected('storage_error', 'Не удалось сохранить конфигурацию') from None
        finally:
            if scratch is not None:
                scratch.unlink(missing_ok=True)


class Configuration:
    def __init__(self, file, filter_socket, log_socket, integrity_socket, exchange, network=None):
        self.file = SnapshotFile(file)
        self.filter_socket = filter_socket
        self.log_socket = log_socket
        self.integrity_socket = integrity_socket
        self.exchange = exchange
        self.network = network

    async def current(self, idle_seconds, ctx):
        snapshot = await self.exchange(self.filter_socket, 'get_config', {}, ctx)
        logs = await self.exchange(self.log_socket, 'get_params', {}, ctx)
        integrity = None
        if self.integrity_socket is not None:
            integrity = await self.exchange(self.integrity_socket, 'get_params', {}, ctx)
        if not members(snapshot, FILTER_FIELDS | {'version'}) or not integer(snapshot['version']):
            raise Rejected('subsystem_unavailable', 'Фильтрация вернула некорректную конфигурацию')
        config = {'schema_version': 1, **filter_config(snapshot), 'logging': logs, 'integrity': integrity,
                  'sessions': {'idle_seconds': idle_seconds}}
        if self.network is not None:
            config.update(schema_version=2, network=await self.network.current())
        return {'policy_version': snapshot['version'], 'config': self.validate(config)}

    def validate(self, config):
        return validate(config, self.integrity_socket is not None, self.network)

    def saved(self):
        snapshot = self.file.read()
        return dict(snapshot, config=self.validate(snapshot['config']))

    async def apply(self, previous, desired, ctx):
        desired = self.validate(desired)
        return await complete_transaction(self.apply_changes(previous, desired, ctx))

    async def apply_changes(self, previous, desired, ctx):
        original = previous['config']
        if self.network is not None and desired['schema_version'] == 1:
            # A snapshot written before network management carries no intent to change networking.
            desired = dict(desired, schema_version=2, network=original['network'])
        version = previous['policy_version']
        filter_before, filter_after = filter_config(original), filter_config(desired)
        validated = await self.exchange(self.filter_socket, 'validate_config', {'config': filter_after}, ctx)
        if validated.get('valid') is not True:
            raise Rejected('invalid_config', 'Фильтрация не подтвердила конфигурацию')
        changed_filter = filter_before != filter_after
        changed_integrity = original['integrity'] != desired['integrity']
        changed_network = original.get('network') != desired.get('network')
        applied_filter = None
        applied_integrity = False
        applied_network = False
        try:
            if changed_filter:
                applied = await self.set_filter(version, filter_before, filter_after, ctx)
                version = applied['version']
                applied_filter = applied
            if changed_integrity:
                await set_parameters(self.exchange, self.integrity_socket, original['integrity'], desired['integrity'], ctx)
                applied_integrity = True
            if changed_network:
                await self.network.apply(desired['network'])
                applied_network = True
            if original['logging'] != desired['logging']:
                # Lowering retention can delete history. Make it the last remote write.
                await set_parameters(self.exchange, self.log_socket, original['logging'], desired['logging'], ctx)
        except Rejected as error:
            if error.code == 'apply_incomplete':
                raise
            await self.rollback(original, applied_filter, applied_integrity, applied_network, ctx)
            raise
        return {'policy_version': version, 'config': desired}

    async def set_filter(self, version, before, after, ctx):
        try:
            snapshot = await self.exchange(self.filter_socket, 'apply_config',
                                           {'expected_version': version, 'config': after}, ctx)
        except Rejected as error:
            if error.code not in ('subsystem_unavailable', 'internal'):
                raise
            snapshot = await self.reconcile(self.filter_socket, 'get_config', ctx)
            if members(snapshot, FILTER_FIELDS | {'version'}) and snapshot['version'] == version \
                    and filter_config(snapshot) == before:
                raise error
        if not members(snapshot, FILTER_FIELDS | {'version'}) or snapshot['version'] != version + 1 \
                or filter_config(snapshot) != after:
            raise Rejected('apply_incomplete', 'Состояние политики изменилось. Перечитайте текущую конфигурацию')
        return snapshot

    async def reconcile(self, socket, command, ctx):
        try:
            return await self.exchange(socket, command, {}, ctx)
        except Rejected:
            raise Rejected('apply_incomplete', 'Результат применения неизвестен. Перечитайте конфигурацию перед повтором') from None

    async def rollback(self, original, applied_filter, applied_integrity, applied_network, ctx):
        failed = False
        if applied_network:
            try:
                await self.network.apply(original['network'])
            except Rejected:
                failed = True
        if applied_integrity:
            try:
                await self.exchange(self.integrity_socket, 'set_params', original['integrity'], ctx)
            except Rejected:
                failed = True
        if applied_filter is not None:
            try:
                await self.set_filter(applied_filter['version'], filter_config(applied_filter),
                                      filter_config(original), ctx)
            except Rejected:
                failed = True
        if failed:
            raise Rejected('apply_incomplete', 'Не удалось подтвердить восстановление параметров. Перечитайте конфигурацию')
