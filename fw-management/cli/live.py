"""Local client for the integration lab's service sockets."""

import argparse
import ipaddress
import json
import os
import posixpath
from pathlib import Path
import socket
import sys
from uuid import uuid4


PORTS = tuple(f"port{number}" for number in range(1, 7))
POLICY_PORTS = (*PORTS, "local")
RULE_TYPES = ("filter", "dnat", "snat")
ENDPOINT_FIELDS = ("src_ip", "dst_ip", "src_port", "dst_port")
TIMEOUT_FIELDS = ("tcp_established", "tcp_other", "tcp_syn", "udp", "icmp")
SOCKET_TIMEOUT_SECONDS = 5
INTEGRITY_TIMEOUT_SECONDS = 60
MAX_REPLY_BYTES = 4 * 1024 * 1024


class ClientError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise ClientError("invalid_arguments", message)


def request(socket_path: str, command: str, params: dict, *, local_integrity: bool = False) -> dict:
    context = None
    timeout = SOCKET_TIMEOUT_SECONDS
    if local_integrity:
        if sys.platform != "linux":
            raise ClientError("unsupported_platform", "Для контроля целостности требуется Linux")
        if os.geteuid() != 0:
            raise ClientError("forbidden", "Команда целостности доступна оператору root стенда")
        context = {"user": "root", "role": "rw", "iface": "console"}
        if command in ("integrity_check", "restore"):
            timeout = INTEGRITY_TIMEOUT_SECONDS
    result = exchange(socket_path, command, params, context=context, timeout=timeout)
    if not valid_result(command, params, result, local_integrity=local_integrity):
        raise ClientError("invalid_response", "Ответ службы содержит неверный результат")
    return result


def exchange(
    socket_path: str,
    command: str,
    params: dict,
    *,
    context: dict | None = None,
    timeout: int = SOCKET_TIMEOUT_SECONDS,
    peer_ip: str | None = None,
) -> dict:
    if not hasattr(socket, "AF_UNIX"):
        raise ClientError("unsupported_platform", "Для клиента требуется поддержка UNIX-сокетов")
    request_id = uuid4().hex
    outgoing = {"id": request_id, "command": command, "params": params}
    if context is not None:
        outgoing["ctx"] = context
    if peer_ip is not None:
        outgoing["peer_ip"] = peer_ip
    encoded = (json.dumps(outgoing, ensure_ascii=False) + "\n").encode("utf-8")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(timeout)
            connection.connect(socket_path)
            connection.sendall(encoded)
            with connection.makefile("rb") as stream:
                reply = stream.readline(MAX_REPLY_BYTES + 1)
    except TimeoutError as error:
        raise ClientError("timeout", f"Истекло ожидание ответа от {socket_path}") from error
    except OSError as error:
        raise ClientError("subsystem_unavailable", f"{socket_path}: {error}") from error

    if len(reply) > MAX_REPLY_BYTES or not reply.endswith(b"\n"):
        raise ClientError("invalid_response", "Ответ службы обрезан или превышает допустимый размер")
    try:
        response = json.loads(reply.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise ClientError("invalid_response", "Ответ службы не является объектом JSON UTF-8") from error
    if not isinstance(response, dict) or response.get("id") != request_id:
        raise ClientError("invalid_response", "Ответ службы не соответствует запросу")

    if response.get("status") == "error" and "result" not in response:
        detail = response.get("error")
        if isinstance(detail, dict) and all(
            isinstance(detail.get(key), str) and detail[key] for key in ("code", "message")
        ):
            raise ClientError(detail["code"], detail["message"])
    if response.get("status") == "ok" and "error" not in response:
        result = response.get("result")
        if isinstance(result, dict):
            return result
    raise ClientError("invalid_response", "Ответ службы содержит неверный статус или результат")


def valid_result(command: str, params: dict, result: dict, *, local_integrity: bool = False) -> bool:
    if local_integrity:
        if command == "restore":
            return all(isinstance(result.get(key), list) for key in ("restored", "quarantined", "failed"))
        if command in ("get_params", "set_params"):
            return type(result.get("period_min")) is int and result["period_min"] > 0
        if result.get("mode") not in ("normal", "emergency"):
            return False
        violations = result.get("violations")
        if command == "get_status":
            return type(violations) is int and violations >= 0
        if command == "integrity_check" and not isinstance(result.get("ok"), bool):
            return False
        return isinstance(violations, list)

    if command in ("list_events", "list_packets"):
        records = result.get("records")
        cursor = result.get("next_before_id")
        return (
            isinstance(records, list)
            and all(isinstance(record, dict) for record in records)
            and "next_before_id" in result
            and (cursor is None or (type(cursor) is int and cursor > 0))
        )

    if command in ("get_conntrack_config", "set_conntrack_config"):
        timeouts = result.get("timeouts")
        max_entries = result.get("max_entries")
        return (
            isinstance(result.get("enabled"), bool)
            and isinstance(timeouts, dict)
            and all(type(timeouts.get(field)) is int and timeouts[field] > 0 for field in TIMEOUT_FIELDS)
            and type(max_entries) is int
            and max_entries > 0
        )
    if command == "get_conntrack":
        entries = result.get("entries")
        return isinstance(entries, list) and all(
            isinstance(entry, dict)
            and isinstance(entry.get("entry_id"), str)
            and bool(entry["entry_id"])
            for entry in entries
        )
    if command in ("delete_conntrack", "clear_conntrack"):
        removed = result.get("removed")
        return type(removed) is int and removed >= 0

    version = result.get("version")
    if type(version) is not int or version < 0:
        return False
    if command == "get_status":
        return isinstance(result.get("emergency"), bool)
    if command == "get_rule":
        rule = result.get("rule")
        return (isinstance(rule, dict) and type(rule.get("id")) is int and rule["id"] == params["id"]
                and rule.get("type") == params["type"] and isinstance(rule.get("criteria"), dict)
                and isinstance(rule.get("active"), bool))
    if command == "list_rules":
        rules = result.get("rules")
        kind = params.get("type")
        return isinstance(rules, list) and all(
            isinstance(rule, dict) and type(rule.get("id")) is int and rule["id"] > 0
            and rule.get("type") in RULE_TYPES and (kind is None or rule["type"] == kind) for rule in rules
        )
    if command in ("add_rule", "update_rule", "delete_rule", "set_enabled", "move_rule"):
        rule_id = result.get("id")
        kind = params["rule"]["type"] if command == "add_rule" else params["type"]
        return (
            result.get("type") == kind and type(rule_id) is int and rule_id > 0
            and version == params["expected_version"] + 1
            and (command in ("add_rule", "move_rule") or rule_id == params["id"])
        )
    return all(isinstance(result.get(key), list) for key in ("filter", "dnat", "snat"))


def ipv4_address(value: str) -> str:
    return str(ipaddress.IPv4Address(value))


def ipv4_criterion(value: str) -> str:
    if "/" in value:
        return str(ipaddress.IPv4Network(value, strict=False))
    return ipv4_address(value)


def make_parser():
    parser = ArgumentParser(description="Локальный клиент для стенда межсетевого экрана")
    parser.add_argument("--filter-socket", default="/run/fw/filter.sock", metavar="PATH")
    parser.add_argument("--log-socket", default="/run/fw/log.sock", metavar="PATH")
    parser.add_argument("--integrity-socket", default="/run/fw/integrity.sock", metavar="PATH")
    parser.add_argument("--json", action="store_true", help="Вывести компактный JSON")
    groups = parser.add_subparsers(dest="group", required=True)
    add_shared_commands(groups)
    add_integrity_commands(groups)
    return parser


def add_integrity_commands(groups):
    integrity = groups.add_parser("integrity", help="Контроль целостности")
    integrity_commands = integrity.add_subparsers(dest="operation", required=True)
    integrity_commands.add_parser("status", help="Показать состояние контроля целостности")
    integrity_commands.add_parser("check", help="Выполнить проверку")
    integrity_commands.add_parser("violations", aliases=["list"], help="Показать нарушения")
    restore = integrity_commands.add_parser("restore", help="Восстановить контролируемые файлы")
    targets = restore.add_mutually_exclusive_group(required=True)
    targets.add_argument("--all", action="store_true", help="Восстановить файлы из перечня нарушений")
    targets.add_argument("--path", metavar="PATH", help="Абсолютный путь контролируемого файла")
    targets.add_argument("--file", dest="path", metavar="PATH", help="То же, что --path")
    integrity_commands.add_parser("params", help="Показать период проверки")
    interval = integrity_commands.add_parser("set-period", help="Установить период проверки в минутах")
    interval.add_argument("minutes", type=int)


def add_shared_commands(groups, *, allow_packet_clear=False):
    policy = groups.add_parser("policy", help="Политика фильтрации")
    policy_commands = policy.add_subparsers(dest="operation", required=True)
    policy_commands.add_parser("show", help="Показать текущую политику")
    policy_commands.add_parser("status", help="Показать состояние фильтрации")
    add = policy_commands.add_parser("add", help="Добавить правило фильтрации, DNAT или SNAT")
    add.add_argument("--type", choices=RULE_TYPES, default="filter")
    add.add_argument("--expected-version", required=True, type=int)
    add.add_argument("--in-port", choices=POLICY_PORTS)
    add.add_argument("--proto", choices=("udp", "tcp"))
    add.add_argument("--src-ip", type=ipv4_criterion)
    add.add_argument("--dst-ip", type=ipv4_criterion)
    add.add_argument("--src-port", type=int)
    add.add_argument("--dst-port", type=int)
    add.add_argument("--action", required=True, choices=("forward", "drop", "translate"))
    add.add_argument("--out-port", choices=POLICY_PORTS)
    add.add_argument("--to-ip", type=ipv4_address)
    add.add_argument("--to-port", type=int)
    add.add_argument("--stateful", action="store_true", help="Учитывать состояние соединения при forward")

    for operation, description in (
        ("get", "Показать одно правило"), ("edit", "Заменить правило из файла JSON"),
        ("delete", "Удалить правило"), ("move", "Переместить правило"),
        ("enable", "Включить правило"), ("disable", "Отключить правило"),
    ):
        command = policy_commands.add_parser(operation, help=description)
        command.add_argument("id", type=int, metavar="RULE_ID")
        command.add_argument("--type", choices=RULE_TYPES, default="filter")
        if operation != "get":
            command.add_argument("--expected-version", required=True, type=int)
        if operation == "edit":
            command.add_argument("--rule-file", required=True, type=Path)
        if operation == "move":
            command.add_argument("--position", required=True, type=int)

    state = groups.add_parser("state", help="Контроль состояний соединений")
    state_commands = state.add_subparsers(dest="operation", required=True)
    state_commands.add_parser("config", help="Показать настройки контроля состояний")
    configure = state_commands.add_parser("set", help="Изменить настройки контроля состояний")
    toggle = configure.add_mutually_exclusive_group()
    toggle.add_argument("--enabled", dest="enabled", action="store_true")
    toggle.add_argument("--disabled", dest="enabled", action="store_false")
    toggle.add_argument("--enable", choices=("yes", "no"))
    configure.set_defaults(enabled=None)
    for field in TIMEOUT_FIELDS:
        short_option = "--tcp-est" if field == "tcp_established" else f"--{field.replace('_', '-')}"
        configure.add_argument(
            f"--{field.replace('_', '-')}-timeout", short_option, dest=field, type=int, metavar="SECONDS"
        )
    configure.add_argument("--max-entries", type=int, metavar="N")
    state_commands.add_parser("list", aliases=["table"], help="Показать записи таблицы состояний")
    delete = state_commands.add_parser("delete", help="Удалить одну запись или очистить таблицу")
    target = delete.add_mutually_exclusive_group(required=True)
    target.add_argument("entry_id", metavar="ENTRY_ID", nargs="?")
    target.add_argument("--id", dest="selected_id", metavar="ENTRY_ID")
    target.add_argument("--all", action="store_true", help="Очистить таблицу состояний")
    state_commands.add_parser("clear", help="Очистить таблицу состояний")

    log = groups.add_parser("log", help="Журналы")
    log_commands = log.add_subparsers(dest="operation", required=True)
    events = log_commands.add_parser("events", help="Показать события")
    events.add_argument("--code", type=int)
    packets = log_commands.add_parser("packets", help="Показать обработанные пакеты")
    packets.add_argument("--action", choices=("pass", "drop"))
    packets.add_argument("--rule-id", "--rule", type=int)
    packets.add_argument("--in-port", "--in", choices=POLICY_PORTS)
    packets.add_argument("--out-port", "--out", choices=POLICY_PORTS)
    packets.add_argument("--src-ip", type=ipv4_address)
    packets.add_argument("--dst-ip", type=ipv4_address)
    packets.add_argument("--src-port", type=int)
    packets.add_argument("--dst-port", type=int)
    packets.add_argument("--address-view", choices=("original", "translated"))
    for subparser in (events, packets):
        subparser.add_argument("--limit", type=int)
        subparser.add_argument("--before-id", type=int)
        subparser.add_argument("--from", "--start", dest="from_time", metavar="ISO8601")
        subparser.add_argument("--to", "--end", dest="to_time", metavar="ISO8601")
    packets.add_argument("--src-mac")
    packets.add_argument("--dst-mac")
    if allow_packet_clear:
        packet_commands = packets.add_subparsers(dest="packet_operation")
        clear = packet_commands.add_parser("clear", help="Очистить журнал пакетов", allow_abbrev=False)
        clear.add_argument("--confirm", action="store_true", help="Явно подтвердить очистку")

def rule_payload(args):
    criteria = {
        field: getattr(args, field)
        for field in ("proto", *ENDPOINT_FIELDS)
        if getattr(args, field) is not None
    }
    if args.in_port is not None:
        criteria["in_ifaces"] = [args.in_port]
    for field in ("src_port", "dst_port", "to_port"):
        port = getattr(args, field)
        if port is not None and (args.proto is None or not 1 <= port <= 65535):
            flag = field.replace("_", "-")
            raise ClientError("invalid_arguments", f"--{flag} требует --proto и номер от 1 до 65535")

    if args.stateful and (args.type != "filter" or args.action != "forward"):
        raise ClientError("invalid_arguments", "--stateful доступен для правил filter с действием forward")
    rule = {"type": args.type, "active": True, "criteria": criteria, "action": args.action}
    if args.type == "filter":
        if args.in_port is None or args.proto is None or args.dst_port is None:
            raise ClientError("invalid_arguments", "Для filter нужны --in-port, --proto и --dst-port")
        if args.action == "translate" or args.to_ip is not None or args.to_port is not None:
            raise ClientError("invalid_arguments", "Трансляция доступна для dnat и snat")
        if (args.action == "forward") != (args.out_port is not None):
            raise ClientError("invalid_arguments", "--out-port требуется только для действия forward")
        if args.out_port is not None:
            rule["out_ifaces"] = [args.out_port]
        rule.update(stateful=args.stateful, log=True)
        return rule

    if args.action != "translate" or args.to_ip is None:
        raise ClientError("invalid_arguments", "Для dnat и snat нужны --action translate и --to-ip")
    if args.out_port is not None:
        if args.type == "dnat":
            raise ClientError("invalid_arguments", "DNAT выполняется до выбора выходного порта")
        criteria["out_ifaces"] = [args.out_port]
    rule["to_ip"] = args.to_ip
    if args.to_port is not None:
        rule["to_port"] = args.to_port
    return rule


def policy_call(args, send):
    if args.operation == "show":
        return send("get_policy", {})
    if args.operation == "status":
        return send("get_status", {})
    if args.operation == "get":
        return send("get_rule", {"type": args.type, "id": args.id})
    if args.expected_version < 0:
        raise ClientError("invalid_arguments", "Версия политики должна быть неотрицательной")
    params = {"expected_version": args.expected_version}
    if args.operation == "add":
        return send("add_rule", {**params, "rule": rule_payload(args)})
    params.update(type=args.type, id=args.id)
    if args.operation == "edit":
        try:
            with args.rule_file.open(encoding="utf-8") as source:
                rule = json.loads(source.read(32769))
        except (OSError, ValueError, RecursionError):
            raise ClientError("invalid_arguments", "Не удалось прочитать правило JSON") from None
        if not isinstance(rule, dict):
            raise ClientError("invalid_arguments", "Правило должно быть объектом JSON")
        return send("update_rule", {**params, "rule": rule})
    if args.operation == "move":
        return send("move_rule", {**params, "position": args.position})
    if args.operation == "delete":
        return send("delete_rule", params)
    return send("set_enabled", {**params, "enabled": args.operation == "enable"})


def state_call(args, send):
    command = {
        "config": "get_conntrack_config",
        "set": "set_conntrack_config",
        "list": "get_conntrack",
        "table": "get_conntrack",
        "delete": "delete_conntrack",
        "clear": "clear_conntrack",
    }[args.operation]
    params = {}
    if args.operation == "set":
        timeouts = {
            field: getattr(args, field) for field in TIMEOUT_FIELDS if getattr(args, field) is not None
        }
        if any(value < 1 for value in timeouts.values()):
            raise ClientError("invalid_arguments", "Тайм-ауты должны быть положительными")
        if args.max_entries is not None:
            if args.max_entries < 1:
                raise ClientError("invalid_arguments", "--max-entries должен быть положительным")
            params["max_entries"] = args.max_entries
        if args.enable is not None:
            params["enabled"] = args.enable == "yes"
        elif args.enabled is not None:
            params["enabled"] = args.enabled
        if timeouts:
            params["timeouts"] = timeouts
        if not params:
            raise ClientError("invalid_arguments", "Укажите хотя бы один изменяемый параметр")
    elif args.operation == "delete":
        if args.all:
            return send("clear_conntrack", {})
        entry_id = args.entry_id if args.selected_id is None else args.selected_id
        if not entry_id.strip():
            raise ClientError("invalid_arguments", "Укажите идентификатор записи из state table")
        params["entry_id"] = entry_id
    return send(command, params)


def log_parameters(args):
    filter_fields = ("code",) if args.operation == "events" else (
        "action", "in_port", "out_port", "rule_id", "address_view", "src_mac", "dst_mac", *ENDPOINT_FIELDS
    )
    filters = {name: getattr(args, name) for name in filter_fields if getattr(args, name) is not None}
    for key, value in (("from", args.from_time), ("to", args.to_time)):
        if value is not None:
            filters[key] = value
    if any(filters.get(name, 0) < 0 for name in ("code", "rule_id")):
        raise ClientError("invalid_arguments", "Код события и номер правила должны быть неотрицательными")
    if any(not 0 <= filters.get(name, 0) <= 65535 for name in ("src_port", "dst_port")):
        raise ClientError("invalid_arguments", "Номер порта в журнале должен быть от 0 до 65535")
    params = {"filters": filters}
    for name in ("limit", "before_id"):
        value = getattr(args, name)
        if value is not None:
            if value < 1:
                raise ClientError("invalid_arguments", f"--{name.replace('_', '-')} должен быть положительным")
            params[name] = value
    return params


def log_call(args, send):
    return send(f"list_{args.operation}", log_parameters(args))


def integrity_arguments(args):
    command = {
        "status": "get_status",
        "check": "integrity_check",
        "violations": "list_violations",
        "list": "list_violations",
        "restore": "restore",
        "params": "get_params",
        "set-period": "set_params",
    }[args.operation]
    params = {}
    if command == "restore":
        if args.all:
            params = {"all": True}
        elif posixpath.isabs(args.path):
            params = {"path": args.path}
        else:
            raise ClientError("invalid_arguments", "--path или --file должен быть абсолютным путём Linux")
    elif command == "set_params":
        if not 1 <= args.minutes <= 1440:
            raise ClientError("invalid_arguments", "Период проверки должен быть от 1 до 1440 минут")
        params = {"period_min": args.minutes}
    return command, params


def main(argv=None):
    arguments = list(sys.argv[1:] if argv is None else argv)
    json_output = "--json" in arguments
    try:
        args = make_parser().parse_args(arguments)
        if args.group == "integrity":
            command, params = integrity_arguments(args)
            result = request(args.integrity_socket, command, params, local_integrity=True)
        else:
            socket_path = args.log_socket if args.group == "log" else args.filter_socket
            result = SHARED_OPERATIONS[args.group](
                args, lambda command, params: request(socket_path, command, params)
            )
    except ClientError as error:
        if json_output:
            failure = {"error": {"code": error.code, "message": str(error)}}
            print(json.dumps(failure, ensure_ascii=False), file=sys.stderr)
        else:
            print(f"[{error.code}] {error}", file=sys.stderr)
        return 2 if error.code == "invalid_arguments" else 1
    if json_output:
        print(json.dumps(result, ensure_ascii=False, sort_keys=True, separators=(",", ":")))
    else:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


SHARED_OPERATIONS = {"policy": policy_call, "state": state_call, "log": log_call}


if __name__ == "__main__":
    raise SystemExit(main())
