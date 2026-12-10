"""Versioned rule operations for the authenticated shell."""

import argparse

from . import live


CRITERIA = ("src_ip", "dst_ip", "src_mac", "dst_mac", "proto", "src_port", "dst_port", "icmp_type", "icmp_code")


def positive_int(value):
    number = int(value)
    if number < 1:
        raise ValueError("Требуется положительное число")
    return number


def port_number(value):
    number = positive_int(value)
    if number > 65535:
        raise ValueError("Порт должен быть от 1 до 65535")
    return number


def port_criterion(value):
    low, separator, high = value.partition("-")
    first = port_number(low)
    if not separator:
        return first
    last = port_number(high)
    if first > last:
        raise ValueError("Границы диапазона портов указаны в обратном порядке")
    return [first, last]


def nat_address(value):
    return value if value == "iface" else live.ipv4_address(value)


def protocol(value):
    if value in ("tcp", "udp", "icmp"):
        return value
    number = int(value)
    if not 0 <= number <= 255:
        raise ValueError("Номер протокола должен быть от 0 до 255")
    return number


def criterion(convert):
    def convert_or_clear(value):
        return None if value == "any" else convert(value)

    return convert_or_clear


def add_commands(groups):
    rules = groups.add_parser("rule", help="Правила фильтрации, DNAT и SNAT")
    operations = rules.add_subparsers(dest="operation", required=True)
    show = operations.add_parser("show", help="Показать таблицу или отдельное правило")
    show.add_argument("--type", choices=live.RULE_TYPES, default="filter")
    show.add_argument("--num", type=positive_int, metavar="ID")
    for operation, description in (
        ("add", "Добавить правило"), ("edit", "Изменить указанные поля правила"),
        ("delete", "Удалить правило"), ("renumber", "Переместить правило"),
        ("toggle", "Изменить активность правила"),
    ):
        command = operations.add_parser(operation, help=description, argument_default=argparse.SUPPRESS)
        command.add_argument("--type", choices=live.RULE_TYPES, default="filter")
        command.add_argument("--expected-version", type=positive_int, required=True, metavar="VERSION")
        if operation == "renumber":
            command.add_argument("--old", dest="num", type=positive_int, required=True, metavar="ID")
            command.add_argument("--position", type=positive_int, required=True, metavar="POSITION")
        elif operation != "add":
            command.add_argument("--num", type=positive_int, required=True, metavar="ID")
        if operation in ("add", "edit"):
            add_rule_options(command, require_action=operation == "add")


def add_rule_options(command, *, require_action):
    command.add_argument("--action", choices=("pass", "forward", "drop", "jump", "translate", "skip"),
                         required=require_action)
    command.add_argument("--in", dest="inputs", choices=(*live.PORTS, "local", "any"), action="append")
    command.add_argument("--out", dest="outputs", choices=(*live.PORTS, "local", "any"), action="append")
    for name in ("src", "dst"):
        command.add_argument(f"--{name}-ip", type=criterion(live.ipv4_criterion))
        command.add_argument(f"--{name}-mac", type=criterion(str))
        command.add_argument(f"--{name}-port", type=criterion(port_criterion))
    command.add_argument("--proto", type=criterion(protocol))
    command.add_argument("--icmp-type", type=criterion(int))
    command.add_argument("--icmp-code", type=criterion(int))
    command.add_argument("--jump", dest="jump_to", type=positive_int, metavar="ID")
    for name in ("stateful", "active", "log"):
        command.add_argument(f"--{name}", choices=("yes", "no"))
    command.add_argument("--comment")
    command.add_argument("--to-ip", type=criterion(nat_address), metavar="IPV4|iface|any")
    command.add_argument("--to-port", type=criterion(port_criterion), metavar="PORT|LOW-HIGH|any")


def named_ports(values):
    if "any" not in values:
        return values
    if values == ["any"]:
        return None
    raise live.ClientError("invalid_arguments", "Значение any указывается без других портов")


def rule_changes(args):
    options = vars(args)
    changes = {name: options[name] for name in ("jump_to", "comment", "to_ip", "to_port") if name in options}
    for name in ("stateful", "active", "log"):
        if name in options:
            changes[name] = options[name] == "yes"
    if "action" in options:
        changes["action"] = "forward" if args.action == "pass" else args.action
    filters = {name: options[name] for name in CRITERIA if name in options}
    if "inputs" in options:
        filters["in_ifaces"] = named_ports(args.inputs)
    if "outputs" in options:
        outputs = named_ports(args.outputs)
        if args.type == "snat":
            filters["out_ifaces"] = outputs
        else:
            changes["out_ifaces"] = outputs or []
    if filters:
        changes["criteria"] = filters
    return changes


def patch_rule(current, changes):
    updated = {**current, **changes}
    if "criteria" in changes:
        updated["criteria"] = {**current["criteria"], **changes["criteria"]}
    if "action" in changes:
        action = changes["action"]
        if current["type"] == "filter":
            if action != "forward":
                if "out_ifaces" not in changes:
                    updated["out_ifaces"] = []
                if "stateful" not in changes:
                    updated["stateful"] = False
            if action != "jump" and "jump_to" not in changes:
                updated["jump_to"] = None
        elif action == "skip":
            for name in ("to_ip", "to_port"):
                if name not in changes:
                    updated[name] = None
    return updated


def rule_call(args, send):
    kind = {"type": args.type}
    if args.operation == "show":
        if args.num is None:
            return send("list_rules", kind)
        return send("get_rule", {**kind, "id": args.num})

    version = {"expected_version": args.expected_version}
    if args.operation == "add":
        rule = {**kind, **rule_changes(args)}
        if args.type == "filter":
            rule.setdefault("log", True)
        return send("add_rule", {**version, "rule": rule})
    key = {**kind, "id": args.num}
    params = {**key, **version}
    if args.operation == "delete":
        return send("delete_rule", params)
    if args.operation == "renumber":
        return send("move_rule", {**params, "position": args.position})

    changes = rule_changes(args) if args.operation == "edit" else None
    if changes == {}:
        raise live.ClientError("invalid_arguments", "Укажите хотя бы одно изменение правила")
    snapshot = send("get_rule", key)
    if snapshot["version"] != args.expected_version:
        raise live.ClientError("version_conflict", "Правило изменилось. Перечитайте текущую версию политики")
    current = snapshot["rule"]
    if args.operation == "toggle":
        return send("set_enabled", {**params, "enabled": not current["active"]})
    return send("update_rule", {**params, "rule": patch_rule(current, changes)})
