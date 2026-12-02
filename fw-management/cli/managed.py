"""Authenticated local command shell for the management service."""

import getpass
import ipaddress
import json
import shlex
import sys
import warnings

from . import live, rules


CONFIG_SECTIONS = {"schema_version", "filter", "dnat", "snat", "conntrack", "logging", "integrity", "sessions", "network"}
LONG_COMMAND_TIMEOUT_SECONDS = 30
SYSTEM_PARAMETERS = ("session_timeout_min", "log_size_mb", "integrity_period_min")


class HelpRequested(Exception):
    pass


class ShellParser(live.ArgumentParser):
    def print_help(self, file=None):
        raise HelpRequested(self.format_help())

    def parse_args(self, args=None, namespace=None):
        if args and args[0] in ("account", "user") and any(
            word.partition("=")[0] in ("--password", "--new-pass") for word in args[1:]
        ):
            raise live.ClientError("invalid_arguments", "Пароли вводятся отдельными строками по запросу команды")
        return super().parse_args(args, namespace)


def add_account_commands(groups):
    for group in ("account", "user"):
        account = groups.add_parser(group, help="Учётные записи")
        accounts = account.add_subparsers(dest="operation", required=True)
        accounts.add_parser("list", help="Показать учётные записи")
        add = accounts.add_parser("add", help="Создать учётную запись")
        add.add_argument("--login", required=True, metavar="NAME")
        add.add_argument("--role", required=True, choices=("rw", "ro"))
        edit = accounts.add_parser("edit", help="Сменить роль или пароль учётной записи")
        delete = accounts.add_parser("delete", help="Удалить учётную запись")
        for action in (edit, delete):
            if group == "user":
                action.add_argument("--login", required=True, metavar="NAME")
            else:
                action.add_argument("login")
        edit.add_argument("--role", choices=("rw", "ro"))
        edit.add_argument("--reset-password", action="store_true")
        delete.add_argument("--confirm", action="store_true")
        password_name = "passwd" if group == "user" else "password"
        password = accounts.add_parser(password_name, help="Сменить свой пароль")
        password.set_defaults(operation="password")
        if group == "account":
            accounts.add_parser("sessions", help="Показать активные сеансы")
            revoke = accounts.add_parser("revoke", help="Завершить сеанс")
            revoke.add_argument("session_id")
            revoke.add_argument("--confirm", action="store_true")

    session = groups.add_parser("session", help="Сеансы администраторов")
    sessions = session.add_subparsers(dest="operation", required=True)
    sessions.add_parser("list", help="Показать активные сеансы").set_defaults(operation="sessions")
    kill = sessions.add_parser("kill", help="Завершить сеанс")
    kill.set_defaults(operation="revoke")
    kill.add_argument("--id", dest="session_id", required=True, metavar="SESSION_ID")
    kill.add_argument("--confirm", action="store_true")


def command_parser():
    parser = ShellParser(prog="Команда", description="Команды управления межсетевым экраном")
    groups = parser.add_subparsers(dest="group", required=True)
    live.add_shared_commands(groups, allow_packet_clear=True)
    rules.add_commands(groups)
    live.add_integrity_commands(groups)
    groups.add_parser("whoami", help="Показать текущий логин и роль")
    groups.add_parser("logout", aliases=["quit"], help="Завершить сеанс")
    add_account_commands(groups)
    journal = groups.add_parser("journal", help="Настройки и очистка журнала")
    journals = journal.add_subparsers(dest="operation", required=True)
    journals.add_parser("limits")
    limits = journals.add_parser("set-limits")
    limits.add_argument("--event-limit", type=int)
    limits.add_argument("--packet-limit", type=int)
    clear = journals.add_parser("clear-packets")
    clear.add_argument("--confirm", action="store_true")
    config = groups.add_parser("config", help="Текущая и сохранённая конфигурации")
    configurations = config.add_subparsers(dest="operation", required=True)
    show = configurations.add_parser("show", help="Показать конфигурацию")
    sources = show.add_mutually_exclusive_group()
    sources.add_argument("source", nargs="?", choices=("current", "saved"))
    sources.add_argument("--saved", action="store_true", help="Показать сохранённую конфигурацию")
    configurations.add_parser("save", help="Сохранить текущую конфигурацию")
    apply = configurations.add_parser("apply", help="Применить сохранённую или начальную конфигурацию")
    apply.add_argument("source", nargs="?", choices=("saved", "default"), default="saved")
    default = configurations.add_parser("default", help="Применить конфигурацию по умолчанию")
    default.set_defaults(operation="apply", source="default")
    for action in (apply, default):
        action.add_argument("--expected-version", type=int)
        action.add_argument("--confirm", action="store_true")
    add_network_commands(groups)
    add_system_commands(groups)
    return parser


def add_network_commands(groups):
    interfaces = groups.add_parser("interface", help="Порты и IPv4-адреса")
    interface_commands = interfaces.add_subparsers(dest="operation", required=True)
    interface_list = interface_commands.add_parser("list", help="Показать интерфейсы")
    interface_list.add_argument("port", nargs="?", choices=live.PORTS)
    interface_show = interface_commands.add_parser("show", help="Показать интерфейсы")
    interface_show.set_defaults(operation="list")
    interface_show.add_argument("--name", dest="port", choices=live.PORTS)
    interface_set = interface_commands.add_parser("set", help="Включить или выключить интерфейс")
    ports = interface_set.add_mutually_exclusive_group(required=True)
    ports.add_argument("port", nargs="?", choices=live.PORTS)
    ports.add_argument("--name", dest="named_port", choices=live.PORTS)
    states = interface_set.add_mutually_exclusive_group(required=True)
    states.add_argument("state", nargs="?", choices=("up", "down"))
    states.add_argument("--state", dest="named_state", choices=("up", "down"))
    interface_addr = interface_commands.add_parser("address", help="Назначить или удалить адрес IPv4")
    interface_addr.add_argument("port", choices=live.PORTS)
    interface_addr.add_argument("cidr", type=interface_address, metavar="CIDR|none")
    interface_ip = interface_commands.add_parser("ip", help="Назначить или удалить адрес IPv4")
    interface_ip.add_argument("--name", dest="port", choices=live.PORTS, required=True)
    addresses = interface_ip.add_mutually_exclusive_group(required=True)
    addresses.add_argument("--set", dest="cidr", type=interface_cidr, metavar="IPv4/PREFIX")
    addresses.add_argument("--del", dest="cidr", action="store_const", const=None)
    route = groups.add_parser("route", help="Маршруты IPv4")
    routes = route.add_subparsers(dest="operation", required=True)
    routes.add_parser("list", help="Показать маршруты")
    for operation, description in (("add", "Добавить маршрут"), ("delete", "Удалить заданный маршрут")):
        command = routes.add_parser(operation, help=description)
        command.add_argument("destination", type=route_destination, metavar="CIDR")
        command.add_argument("--port", choices=live.PORTS, required=True)
        command.add_argument("--gateway", type=live.ipv4_address, metavar="IPv4")


def add_system_commands(groups):
    system = groups.add_parser("system", help="Системные операции")
    operations = system.add_subparsers(dest="operation", required=True)
    system_route = operations.add_parser("route", help="Просмотреть, добавить или удалить маршрут IPv4")
    changes = system_route.add_mutually_exclusive_group()
    changes.add_argument("--add", type=route_destination, metavar="CIDR")
    changes.add_argument("--del", dest="delete", type=route_destination, metavar="CIDR")
    system_route.add_argument("--port", choices=live.PORTS)
    system_route.add_argument("--gw", dest="gateway", type=live.ipv4_address, metavar="IPv4")
    system_integrity = operations.add_parser("integrity", help="Показать состояние или проверить целостность")
    system_integrity.add_argument("--check", action="store_true", help="Запустить проверку")
    clock = operations.add_parser("time", help="Показать или настроить время устройства")
    clock.add_argument("--set", dest="time", metavar="YYYY-MM-DD HH:MM:SS")
    operations.add_parser("info", help="Показать сведения об устройстве")
    parameters = operations.add_parser("params", help="Показать или изменить системные параметры")
    parameters.add_argument("--session-timeout", dest="session_timeout_min", type=int, metavar="MIN")
    parameters.add_argument("--log-size", dest="log_size_mb", type=int, metavar="MB")
    parameters.add_argument("--integrity-period", dest="integrity_period_min", type=int, metavar="MIN")
    restart = operations.add_parser("subsys", help="Перезапустить подсистему")
    restart.add_argument("--reboot", dest="subsystem", required=True,
                         choices=("filter", "log", "management", "integrity"))
    for action, description in (("shutdown", "Выключить устройство"), ("reboot", "Перезагрузить устройство")):
        command = operations.add_parser(action, help=description)
        command.add_argument("--confirm", action="store_true")


def interface_address(value):
    return None if value == "none" else interface_cidr(value)


def interface_cidr(value):
    if "/" not in value:
        raise ValueError("Требуется префикс IPv4")
    return str(ipaddress.IPv4Interface(value))


def route_destination(value):
    if value == "default":
        return "0.0.0.0/0"
    if "/" not in value:
        raise ValueError("Требуется префикс IPv4")
    return str(ipaddress.IPv4Network(value, strict=True))


def read_password(prompt: str) -> str:
    if sys.stdin.isatty():
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                return getpass.getpass(prompt)
        except getpass.GetPassWarning:
            raise live.ClientError("terminal_unavailable", "Скрытый ввод пароля недоступен") from None
        except EOFError:
            raise live.ClientError("input_closed", "Ввод пароля завершён") from None
    line = sys.stdin.readline()
    if line == "":
        raise live.ClientError("input_closed", "Ввод пароля завершён")
    return line.rstrip("\r\n")


def print_reply(payload: dict, compact: bool):
    if compact:
        line = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    else:
        line = json.dumps(payload, ensure_ascii=False, indent=2)
    print(line, flush=True)


def print_error(error: live.ClientError, compact: bool):
    print_reply({"status": "error", "error": {"code": error.code, "message": str(error)}}, compact)


def public_identity(result: dict) -> dict:
    login, role = result.get("login"), result.get("role")
    if not isinstance(login, str) or not login or role not in ("rw", "ro"):
        raise live.ClientError("invalid_response", "Ответ службы содержит неверные данные учётной записи")
    return {"login": login, "role": role}


def public_account(result: dict) -> dict:
    item = public_identity(result)
    protected = result.get("protected")
    if not isinstance(protected, bool):
        raise live.ClientError("invalid_response", "Ответ службы содержит неверные данные учётной записи")
    item["protected"] = protected
    return item


def execute_command(args, send, *, interactive=False):
    if args.group == "integrity":
        command, params = live.integrity_arguments(args)
        return integrity_call(command, params, send)
    if args.group == "system":
        return system_call(args, send, interactive=interactive)
    if args.group == "whoami":
        return public_identity(send("whoami", {}))
    if args.group in ("account", "user", "session"):
        return account_call(args, send, interactive=interactive and args.group != "account")
    if args.group == "config":
        return config_call(args, send, interactive=interactive)
    if args.group in ("interface", "route"):
        return network_call(args, send)
    if args.group == "log" and getattr(args, "packet_operation", None) == "clear":
        if live.log_parameters(args) != {"filters": {}}:
            raise live.ClientError("invalid_arguments", "Очистка журнала пакетов не принимает параметры выборки")
        return confirmed_call(
            "clear_packets", {"confirm": args.confirm}, send, interactive=interactive,
            question="Очистить журнал пакетов?", cancellation="Очистка журнала пакетов отменена",
        )
    if args.group == "journal":
        if args.operation == "limits":
            return send("get_log_params", {})
        if args.operation == "clear-packets":
            return send("clear_packets", {"confirm": args.confirm})
        params = {name: getattr(args, name) for name in ("event_limit", "packet_limit")
                  if getattr(args, name) is not None}
        return send("set_log_params", params)

    def validated_send(command, params):
        result = send(command, params)
        if not live.valid_result(command, params, result):
            raise live.ClientError("invalid_response", "Ответ службы содержит неверный результат")
        return result

    if args.group == "rule":
        return rules.rule_call(args, validated_send)
    return live.SHARED_OPERATIONS[args.group](args, validated_send)


def confirmed_call(command, params, send, *, interactive, question, cancellation="Операция отменена"):
    try:
        return send(command, params)
    except live.ClientError as error:
        if params["confirm"] or not interactive or error.code != "confirmation_required":
            raise

    confirm_in_terminal(question, cancellation)
    return send(command, {**params, "confirm": True})


def confirm_in_terminal(question, cancellation):
    print(f"{question} (y/n): ", end="", file=sys.stderr, flush=True)
    if sys.stdin.readline().strip().casefold() != "y":
        raise live.ClientError("cancelled", cancellation)


def integrity_call(command, params, send):
    management_name = {"get_status": "get_integrity_status", "get_params": "get_integrity_params",
                       "set_params": "set_integrity_params"}.get(command, command)
    result = send(management_name, params)
    if not live.valid_result(command, params, result, local_integrity=True):
        raise live.ClientError("invalid_response", "Ответ службы содержит неверный результат проверки")
    return result


def system_call(args, send, *, interactive):
    if args.operation == "integrity":
        return integrity_call("integrity_check" if args.check else "get_status", {}, send)
    if args.operation == "route":
        return network_call(args, send)
    if args.operation == "time":
        if args.time is None:
            return send("get_system_time", {})
        return send("set_system_time", {"time": args.time})
    if args.operation == "info":
        return send("get_system_info", {})
    if args.operation == "params":
        params = {name: getattr(args, name) for name in SYSTEM_PARAMETERS if getattr(args, name) is not None}
        return send("set_system_params" if params else "get_system_params", params)
    if args.operation == "subsys":
        return send("restart_subsystem", {"subsystem": args.subsystem})
    question = "Выключить устройство?" if args.operation == "shutdown" else "Перезагрузить устройство?"
    return confirmed_call(f"{args.operation}_system", {"confirm": args.confirm}, send,
                          interactive=interactive, question=question)


def network_call(args, send):
    if args.group == "interface":
        if args.operation == "list":
            params = {"port": args.port} if args.port is not None else {}
            return send("list_interfaces", params)
        if args.operation == "set":
            if (args.port is None) != (args.state is None):
                raise live.ClientError("invalid_arguments", "Укажите PORT STATE или --name PORT --state STATE")
            return send("set_interface", {"port": args.port or args.named_port, "state": args.state or args.named_state})
        return send("set_interface_ip", {"port": args.port, "cidr": args.cidr})
    if args.group == "system":
        destination = args.add or args.delete
        if destination is None:
            if args.port is not None or args.gateway is not None:
                raise live.ClientError("invalid_arguments", "--port и --gw требуют --add или --del")
            return send("list_routes", {})
        if args.port is None:
            raise live.ClientError("invalid_arguments", "Для изменения маршрута укажите --port")
        operation = "add" if args.add is not None else "delete"
        return route_change(operation, destination, args.port, args.gateway, send)
    if args.operation == "list":
        return send("list_routes", {})
    return route_change(args.operation, args.destination, args.port, args.gateway, send)


def route_change(operation, destination, port, gateway, send):
    params = {"destination": destination, "port": port}
    if gateway is not None:
        params["gateway"] = gateway
    return send(f"{operation}_route", params)


def config_call(args, send, *, interactive):
    if args.operation == "save":
        return public_config(send("save_config", {}), "saved")
    if args.operation == "show":
        source = "saved" if args.saved else args.source or "current"
        return public_config(send("show_config", {"source": source}), source)

    version = args.expected_version
    if version is not None and version < 0:
        raise live.ClientError("invalid_arguments", "Версия политики должна быть неотрицательной")
    params = {"source": args.source, "expected_version": version}
    if not args.confirm:
        # The broker checks permissions and confirmation before validating the version.
        try:
            send("apply_config", {**params, "confirm": False})
        except live.ClientError as error:
            if not interactive or error.code != "confirmation_required":
                raise
        else:
            raise live.ClientError("invalid_response", "Служба приняла запрос без подтверждения")

    if version is None:
        current = public_config(send("show_config", {"source": "current"}), "current", require_version=True)
        version = current["policy_version"]
    if not args.confirm:
        target = "сохранённую конфигурацию" if args.source == "saved" else "конфигурацию по умолчанию"
        confirm_in_terminal(f"Применить {target} при версии политики {version}?", "Применение конфигурации отменено")
    result = send("apply_config", {**params, "expected_version": version, "confirm": True})
    return public_config(result, args.source, require_version=True)


def public_config(result, source, *, require_version=False):
    snapshot, version = result.get("config"), result.get("policy_version")
    if (
        result.get("source") != source
        or not isinstance(snapshot, dict)
        or (version is not None and (type(version) is not int or version < 0))
        or (require_version and (version is None or version < 1))
    ):
        raise live.ClientError("invalid_response", "Ответ службы содержит неверную конфигурацию")
    public = {"source": source, "config": {key: value for key, value in snapshot.items() if key in CONFIG_SECTIONS}}
    if version is not None:
        public["policy_version"] = version
    return public


def check_password_prompt(command, send):
    if sys.stdin.isatty() and send(command, {"preflight": True}).get("allowed") is not True:
        raise live.ClientError("invalid_response", "Служба не подтвердила доступ к операции с паролем")


def account_call(args, send, *, interactive):
    if args.operation == "list":
        users = send("list_users", {}).get("users")
        if not isinstance(users, list) or not all(isinstance(item, dict) for item in users):
            raise live.ClientError("invalid_response", "Ответ службы содержит неверный список учётных записей")
        return {"users": [public_account(item) for item in users]}
    if args.operation == "sessions":
        return send("list_sessions", {})
    if args.operation == "revoke":
        return confirmed_call(
            "kill_session", {"session_id": args.session_id, "confirm": args.confirm}, send,
            interactive=interactive, question=f"Завершить сеанс {args.session_id!r}?",
        )
    if args.operation == "delete":
        return confirmed_call(
            "delete_user", {"login": args.login, "confirm": args.confirm}, send,
            interactive=interactive, question=f"Удалить учётную запись {args.login!r}?",
        )
    if args.operation == "password":
        check_password_prompt("change_password", send)
        return send("change_password", {
            "current_password": read_password("Текущий пароль: "),
            "new_password": read_password("Новый пароль: "),
        })
    params = {"login": args.login}
    if args.role is not None:
        params["role"] = args.role
    command = "add_user" if args.operation == "add" else "edit_user"
    if args.operation == "add" or args.reset_password:
        check_password_prompt(command, send)
        params["password"] = read_password("Пароль учётной записи: ")
    return public_account(send(command, params))


def run_shell(socket_path: str, login: str, compact: bool, *, peer_ip: str | None = None) -> int:
    credentials = {
        "login": login,
        "password": read_password("Пароль: "),
    }
    if peer_ip is None:
        authenticated = live.exchange(socket_path, "login", credentials)
    else:
        authenticated = live.exchange(socket_path, "login", credentials, peer_ip=peer_ip)
    del credentials
    session = authenticated.get("session")
    if not isinstance(session, str) or not session:
        raise live.ClientError("invalid_response", "Ответ службы не содержит действительного сеанса")

    def send(command, params):
        params = {**params, "session": session}
        if command in ("apply_config", "integrity_check", "restore", "get_system_info", "get_system_params",
                       "set_system_params", "set_system_time", "restart_subsystem", "shutdown_system", "reboot_system"):
            return live.exchange(socket_path, command, params, timeout=LONG_COMMAND_TIMEOUT_SECONDS)
        return live.exchange(socket_path, command, params)

    try:
        identity = public_identity(authenticated)
        downgraded = authenticated.get("downgraded")
        if not isinstance(downgraded, bool):
            raise live.ClientError("invalid_response", "Ответ службы содержит неверное состояние сеанса")
        print_reply({"status": "ok", "result": {**identity, "downgraded": downgraded}}, compact)
        parser = command_parser()
        terminal = sys.stdin.isatty()
        while True:
            if terminal:
                print("fw> ", end="", file=sys.stderr, flush=True)
            line = sys.stdin.readline()
            if line == "":
                return 0
            if not line.strip():
                continue
            try:
                try:
                    words = shlex.split(line)
                except ValueError as error:
                    raise live.ClientError("invalid_arguments", str(error)) from error
                args = parser.parse_args(["--help"] if words == ["help"] else words)
                if args.group in ("logout", "quit"):
                    try:
                        send("logout", {})
                    except live.ClientError as error:
                        print_error(error, compact)
                        return 1
                    finally:
                        session = None
                    print_reply({"status": "ok", "result": {}}, compact)
                    return 0
                result = execute_command(args, send, interactive=terminal and not compact)
            except HelpRequested as help_text:
                result = {"help": str(help_text)}
            except live.ClientError as error:
                print_error(error, compact)
                continue
            print_reply({"status": "ok", "result": result}, compact)
    finally:
        if session is not None:
            try:
                send("logout", {})
            except live.ClientError:
                pass


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    compact = "--json" in argv
    parser = live.ArgumentParser(description="Локальный CLI с прикладной аутентификацией")
    parser.add_argument("--socket", default="/run/fw/mgmt.sock", metavar="PATH")
    parser.add_argument("--login", required=True, metavar="NAME")
    parser.add_argument("--json", action="store_true", help="По одному ответу JSON на строку")
    try:
        args = parser.parse_args(argv)
        return run_shell(args.socket, args.login, args.json)
    except live.ClientError as error:
        print_error(error, compact)
        return 2 if error.code == "invalid_arguments" else 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
