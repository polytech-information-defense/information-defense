"""Authenticated local command shell for the management service."""

import getpass
import ipaddress
import json
import shlex
import sys
import warnings

from . import live


CONFIG_SECTIONS = {"schema_version", "filter", "dnat", "snat", "conntrack", "logging", "integrity", "sessions", "network"}
CONFIG_APPLY_TIMEOUT_SECONDS = 30


class HelpRequested(Exception):
    pass


class ShellParser(live.ArgumentParser):
    def print_help(self, file=None):
        raise HelpRequested(self.format_help())


def command_parser():
    parser = ShellParser(prog="Команда", description="Команды управления межсетевым экраном")
    groups = parser.add_subparsers(dest="group", required=True)
    live.add_shared_commands(groups)
    live.add_integrity_commands(groups)
    groups.add_parser("whoami", help="Показать текущий логин и роль")
    groups.add_parser("logout", aliases=["quit"], help="Завершить сеанс")
    account = groups.add_parser("account", help="Учётные записи")
    accounts = account.add_subparsers(dest="operation", required=True)
    accounts.add_parser("list", help="Показать учётные записи")
    add = accounts.add_parser("add", help="Создать учётную запись")
    add.add_argument("--login", required=True, metavar="NAME")
    add.add_argument("--role", required=True, choices=("rw", "ro"))
    edit = accounts.add_parser("edit", help="Сменить роль или пароль учётной записи")
    edit.add_argument("login")
    edit.add_argument("--role", choices=("rw", "ro"))
    edit.add_argument("--reset-password", action="store_true")
    delete = accounts.add_parser("delete", help="Удалить учётную запись")
    delete.add_argument("login")
    delete.add_argument("--confirm", action="store_true")
    accounts.add_parser("password", help="Сменить свой пароль")
    accounts.add_parser("sessions", help="Показать активные сеансы")
    revoke = accounts.add_parser("revoke", help="Завершить сеанс")
    revoke.add_argument("session_id")
    revoke.add_argument("--confirm", action="store_true")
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
    show.add_argument("source", nargs="?", choices=("current", "saved"), default="current")
    configurations.add_parser("save", help="Сохранить текущую конфигурацию")
    apply = configurations.add_parser("apply", help="Применить сохранённую или начальную конфигурацию")
    apply.add_argument("source", choices=("saved", "default"))
    apply.add_argument("--expected-version", required=True, type=int)
    apply.add_argument("--confirm", action="store_true")
    interfaces = groups.add_parser("interface", help="Порты и IPv4-адреса")
    interface_commands = interfaces.add_subparsers(dest="operation", required=True)
    interface_list = interface_commands.add_parser("list", help="Показать интерфейсы")
    interface_list.add_argument("port", nargs="?", choices=live.PORTS)
    interface_set = interface_commands.add_parser("set", help="Включить или выключить интерфейс")
    interface_set.add_argument("port", choices=live.PORTS)
    interface_set.add_argument("state", choices=("up", "down"))
    interface_addr = interface_commands.add_parser("address", help="Назначить или удалить адрес IPv4")
    interface_addr.add_argument("port", choices=live.PORTS)
    interface_addr.add_argument("cidr", type=interface_address, metavar="CIDR|none")
    route = groups.add_parser("route", help="Маршруты IPv4")
    routes = route.add_subparsers(dest="operation", required=True)
    routes.add_parser("list", help="Показать маршруты")
    for operation, description in (("add", "Добавить маршрут"), ("delete", "Удалить заданный маршрут")):
        command = routes.add_parser(operation, help=description)
        command.add_argument("destination", type=route_destination, metavar="CIDR")
        command.add_argument("--port", choices=live.PORTS, required=True)
        command.add_argument("--gateway", type=live.ipv4_address, metavar="IPv4")
    return parser


def interface_address(value):
    if value == "none":
        return None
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


def execute_command(args, send):
    if args.group == "integrity":
        command, params = live.integrity_arguments(args)
        management_name = {"get_status": "get_integrity_status", "get_params": "get_integrity_params",
                           "set_params": "set_integrity_params"}.get(command, command)
        result = send(management_name, params)
        if not live.valid_result(command, params, result, local_integrity=True):
            raise live.ClientError("invalid_response", "Ответ службы содержит неверный результат проверки")
        return result
    if args.group == "whoami":
        return public_identity(send("whoami", {}))
    if args.group == "account":
        return account_call(args, send)
    if args.group == "config":
        return config_call(args, send)
    if args.group in ("interface", "route"):
        return network_call(args, send)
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

    return live.SHARED_OPERATIONS[args.group](args, validated_send)


def network_call(args, send):
    if args.group == "interface":
        if args.operation == "list":
            params = {"port": args.port} if args.port is not None else {}
            return send("list_interfaces", params)
        if args.operation == "set":
            return send("set_interface", {"port": args.port, "state": args.state})
        return send("set_interface_ip", {"port": args.port, "cidr": args.cidr})
    if args.operation == "list":
        return send("list_routes", {})
    params = {"destination": args.destination, "port": args.port}
    if args.gateway is not None:
        params["gateway"] = args.gateway
    return send(f"{args.operation}_route", params)


def config_call(args, send):
    source = "saved" if args.operation == "save" else args.source
    params = {} if args.operation == "save" else {"source": source}
    if args.operation == "apply":
        if args.expected_version < 0:
            raise live.ClientError("invalid_arguments", "Версия политики должна быть неотрицательной")
        params.update(expected_version=args.expected_version, confirm=args.confirm)

    result = send(f"{args.operation}_config", params)
    snapshot, version = result.get("config"), result.get("policy_version")
    if (
        result.get("source") != source
        or not isinstance(snapshot, dict)
        or (version is not None and (type(version) is not int or version < 0))
        or (args.operation == "apply" and version is None)
    ):
        raise live.ClientError("invalid_response", "Ответ службы содержит неверную конфигурацию")
    public = {"source": source, "config": {key: value for key, value in snapshot.items() if key in CONFIG_SECTIONS}}
    if version is not None:
        public["policy_version"] = version
    return public


def account_call(args, send):
    if args.operation == "list":
        users = send("list_users", {}).get("users")
        if not isinstance(users, list) or not all(isinstance(item, dict) for item in users):
            raise live.ClientError("invalid_response", "Ответ службы содержит неверный список учётных записей")
        return {"users": [public_account(item) for item in users]}
    if args.operation == "sessions":
        return send("list_sessions", {})
    if args.operation == "revoke":
        return send("kill_session", {"session_id": args.session_id, "confirm": args.confirm})
    if args.operation == "delete":
        return send("delete_user", {"login": args.login, "confirm": args.confirm})
    if args.operation == "password":
        return send("change_password", {
            "current_password": read_password("Текущий пароль: "),
            "new_password": read_password("Новый пароль: "),
        })
    params = {"login": args.login}
    if args.role is not None:
        params["role"] = args.role
    if args.operation == "add" or args.reset_password:
        params["password"] = read_password("Пароль учётной записи: ")
    command = "add_user" if args.operation == "add" else "edit_user"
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
        if command in ("apply_config", "integrity_check", "restore"):
            return live.exchange(socket_path, command, params, timeout=CONFIG_APPLY_TIMEOUT_SECONDS)
        return live.exchange(socket_path, command, params)

    try:
        identity = public_identity(authenticated)
        downgraded = authenticated.get("downgraded")
        if not isinstance(downgraded, bool):
            raise live.ClientError("invalid_response", "Ответ службы содержит неверное состояние сеанса")
        print_reply({"status": "ok", "result": {**identity, "downgraded": downgraded}}, compact)
        parser = command_parser()
        while True:
            if sys.stdin.isatty():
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
                result = execute_command(args, send)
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
