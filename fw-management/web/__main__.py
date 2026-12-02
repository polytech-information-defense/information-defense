"""Локальный HTTPS-сервер с формами и JSON API управления."""

import argparse
import ipaddress
import json
import os
import re
import ssl
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import pages
from .broker import Broker, BrowserSessions, WebError, failed_response


HOST = "127.0.0.1"
COOKIE = "fw_session"
COOKIE_VALUE = re.compile(r"[a-zA-Z0-9_-]{43}")
COOKIE_ATTRIBUTES = "Path=/; Secure; HttpOnly; SameSite=Strict"
EXPIRED_COOKIE = f"{COOKIE}=; Max-Age=0; {COOKIE_ATTRIBUTES}"
MAX_BODY = 16384
CONFIG_SECTIONS = {"schema_version", "filter", "dnat", "snat", "conntrack", "logging", "integrity", "sessions", "network"}
CONFIG_VIEWS = {"/config/current": "current", "/config/saved": "saved"}
NETWORK_OPERATIONS = {
    "/network/interfaces/state": "set_interface",
    "/network/interfaces/address": "set_interface_ip",
    "/network/routes/add": "add_route",
    "/network/routes/delete": "delete_route",
}
SYSTEM_OPERATIONS = {
    "/system/time": "set_system_time",
    "/system/params": "set_system_params",
    "/system/shutdown": "shutdown_system",
    "/system/reboot": "reboot_system",
    "/system/restart": "restart_subsystem",
}
SYSTEM_PARAMS = {"session_timeout_min", "log_size_mb", "integrity_period_min"}
READ_COMMANDS = {
    "/policy": ("get_policy", {}),
    "/events": ("list_events", {"filters": {}, "limit": 20}),
    "/packets": ("list_packets", {"filters": {}, "limit": 20}),
    "/states": ("get_conntrack", {}),
    "/accounts": ("list_users", {}),
    "/sessions": ("list_sessions", {}),
    "/journal-limits": ("get_log_params", {}),
    "/state-config": ("get_conntrack_config", {}),
    "/network/interfaces": ("list_interfaces", {}),
    "/network/routes": ("list_routes", {}),
    "/integrity": ("get_integrity_status", {}),
    "/integrity/violations": ("list_violations", {}),
    "/system/time": ("get_system_time", {}),
    "/system/info": ("get_system_info", {}),
    "/system/params": ("get_system_params", {}),
    **{path: ("show_config", {"source": source}) for path, source in CONFIG_VIEWS.items()},
}
OPERATIONS = {
    "/policy/add": "add_rule", "/policy/update": "update_rule", "/policy/delete": "delete_rule",
    "/policy/move": "move_rule", "/policy/enabled": "set_enabled",
    "/packets/clear": "clear_packets", "/journal-limits": "set_log_params",
    "/accounts/add": "add_user", "/accounts/edit": "edit_user", "/accounts/delete": "delete_user",
    "/accounts/password": "change_password", "/sessions/revoke": "kill_session",
    "/state-config": "set_conntrack_config", "/states/delete": "delete_conntrack",
    "/states/clear": "clear_conntrack",
    "/config/save": "save_config", "/config/apply": "apply_config",
    "/integrity/check": "integrity_check", "/integrity/period": "set_integrity_params",
    **NETWORK_OPERATIONS,
    **SYSTEM_OPERATIONS,
}
EVENT_FILTERS = {"code", "from", "to"}
PACKET_FILTERS = {"action", "in_port", "out_port", "rule_id", "src_mac", "dst_mac", "src_ip",
                  "dst_ip", "src_port", "dst_port", "from", "to", "address_view"}
INTEGER_FIELDS = {"code", "rule_id", "src_port", "dst_port", "limit", "before_id"}


def bad_request(message):
    return WebError(400, "bad_request", message)


def missing_session():
    return WebError(401, "unauthenticated", "Войдите для управления экраном")


def public_identity(result):
    login, role = result.get("login"), result.get("role")
    if not isinstance(login, str) or not login or not isinstance(role, str) or role not in pages.ROLE:
        raise failed_response()
    return {"login": login, "role": role}


def public_config(result, source, *, version_required=False):
    snapshot, version = result.get("config"), result.get("policy_version")
    if (
        result.get("source") != source
        or not isinstance(snapshot, dict)
        or (version is not None and (type(version) is not int or version < 0))
        or (version_required and version is None)
    ):
        raise failed_response()
    public = {"source": source, "config": {key: value for key, value in snapshot.items() if key in CONFIG_SECTIONS}}
    if version is not None:
        public["policy_version"] = version
    return public


def public_system(path, result):
    """Return only system information exposed by the UI and its JSON API."""
    try:
        if path == "/system/time":
            data = {key: result[key] for key in ("time", "timezone")}
            if not all(isinstance(value, str) for value in data.values()):
                raise TypeError
            return data
        if path == "/system/params":
            timeout = result["session_timeout_s"]
            optional = {key: result.get(key) for key in ("log_size_mb", "integrity_period_min")}
            if type(timeout) is not int or any(value is not None and type(value) is not int for value in optional.values()):
                raise TypeError
            return {"session_timeout_s": timeout, **optional}
        ports = ("port", "ifname", "mac", "admin_up", "link_up", "speed_mbps", "ipv4", "rx_packets", "tx_packets")
        return {"cpu": {key: result["cpu"][key] for key in ("model", "usage_percent")},
                "memory": {key: result["memory"][key] for key in ("total_bytes", "used_bytes")},
                "interfaces": [{key: row[key] for key in ports if key in row} for row in result["interfaces"]],
                "subsystems": {key: result["subsystems"][key] for key in pages.SYSTEM_UNITS},
                "lost_packet_records": result.get("lost_packet_records")}
    except (KeyError, TypeError):
        raise failed_response() from None


def public_system_change(path, params, result):
    if path in ("/system/time", "/system/params"):
        return public_system(path, result)
    key = "subsystem" if path == "/system/restart" else "action"
    expected = params["subsystem"] if key == "subsystem" else path.rsplit("/", 1)[-1]
    if result.get("accepted") is not True or result.get(key) != expected:
        raise failed_response()
    return {"accepted": True, key: expected}


class WebServer(ThreadingHTTPServer):
    def __init__(self, address, tls, socket_path, *, audit_peer=False):
        super().__init__(address, RequestHandler)
        self.broker = Broker(socket_path)
        self.sessions = BrowserSessions()
        self.tls = tls
        self.audit_peer = audit_peer
        self.authority = f"{self.server_address[0]}:{self.server_port}"
        self.origin = f"https://{self.authority}"

    def process_request_thread(self, request, client_address):
        request.settimeout(8)
        try:
            connection = self.tls.wrap_socket(request, server_side=True)
        except OSError:
            self.shutdown_request(request)
            return
        super().process_request_thread(connection, client_address)

    def handle_error(self, request, client_address):
        # По такому пути нельзя печатать запрос или значение сеанса.
        pass


class RequestHandler(BaseHTTPRequestHandler):
    server_version = "fw-web"
    sys_version = ""

    def log_message(self, _pattern, *_values):
        pass

    def do_GET(self):
        self.dispatch(self.get)

    def do_POST(self):
        self.dispatch(self.post)

    def dispatch(self, route):
        self.cookie_header = None
        self.is_api = self.path.startswith("/api/")
        try:
            if self.headers.get_all("Host") != [self.server.authority]:
                raise WebError(403, "forbidden", "Недопустимый адрес стенда")
            if self.command == "POST" and self.headers.get_all("Origin") != [self.server.origin]:
                raise WebError(403, "forbidden", "Запрос должен исходить со страницы этого стенда")
            route(self.path.removeprefix("/api") if self.is_api else self.path)
        except WebError as exc:
            if self.is_api:
                self.reply_json(exc.status, {"status": "error", "error": {"code": exc.code, "message": str(exc)}})
            else:
                self.reply_html(exc.status, pages.error(str(exc)))
        except (ConnectionError, TimeoutError):
            self.close_connection = True

    def reply(self, status, content=b"", content_type="text/plain; charset=utf-8", location=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; "
                         "base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        if self.cookie_header is not None:
            self.send_header("Set-Cookie", self.cookie_header)
        if location is not None:
            self.send_header("Location", location)
        self.end_headers()
        if content:
            self.wfile.write(content)

    def reply_html(self, status, content):
        self.reply(status, content.encode("utf-8"), "text/html; charset=utf-8")

    def reply_json(self, status, content):
        self.reply(status, json.dumps(content, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def success(self, result, *, redirect="/"):
        if self.is_api:
            self.reply_json(200, {"status": "ok", "result": result})
        else:
            self.reply(303, location=redirect)

    def browser_key(self):
        values = self.headers.get_all("Cookie", [])
        if len(values) != 1:
            return None
        try:
            item = SimpleCookie(values[0]).get(COOKIE)
        except CookieError:
            return None
        if item is not None and COOKIE_VALUE.fullmatch(item.value):
            return item.value
        return None

    def clear_session(self, key):
        self.server.sessions.remove(key)
        self.cookie_header = EXPIRED_COOKIE

    def authenticated_call(self, command, params):
        key = self.browser_key()
        session = self.server.sessions.get(key)
        if session is None:
            if key is not None:
                self.clear_session(key)
            raise missing_session()
        try:
            return self.server.broker.call(command, {**params, "session": session})
        except WebError as exc:
            if exc.status == 401 or exc.code == "emergency_mode":
                self.clear_session(key)
            raise

    def get(self, path):
        target = urlsplit(path)
        path = target.path
        if target.query and path not in ("/events", "/packets", "/network/interfaces"):
            raise bad_request("Эта страница не принимает параметры")
        if self.is_api:
            if path == "/session":
                result = public_identity(self.authenticated_call("whoami", {}))
            elif path in READ_COMMANDS:
                result = self.read_data(path, target.query)
            else:
                raise WebError(404, "not_found", "Маршрут не найден")
            self.success(result)
            return
        if path not in pages.NAV and path not in CONFIG_VIEWS:
            raise WebError(404, "not_found", "Страница не найдена")
        try:
            identity = public_identity(self.authenticated_call("whoami", {}))
        except WebError as exc:
            if exc.status != 401:
                raise
            self.reply_html(200, pages.login())
            return
        try:
            if path == "/":
                page = pages.policy(identity, self.read_data("/policy"))
            elif path == "/accounts":
                page = pages.accounts(identity, self.read_data(path), self.read_data("/sessions"))
            elif path == "/states":
                page = pages.states(identity, self.read_data(path), self.read_data("/state-config"))
            elif path == "/config" or path in CONFIG_VIEWS:
                page = self.config_page(path, identity)
            elif path == "/network":
                page = self.network_page(identity)
            elif path == "/integrity":
                page = pages.integrity(identity, self.read_data(path))
            elif path == "/system":
                page = pages.system(identity, self.read_data("/system/info"), self.read_data("/system/time"),
                                    self.read_data("/system/params"))
            else:
                limits = self.read_data("/journal-limits") if path == "/packets" else None
                page = pages.journal(path, identity, self.read_data(path, target.query), limits)
        except (KeyError, TypeError, ValueError):
            raise failed_response() from None
        self.reply_html(200, page)

    def read_data(self, path, query=""):
        command, params = READ_COMMANDS[path]
        if path in ("/events", "/packets") and query:
            filters = EVENT_FILTERS if path == "/events" else PACKET_FILTERS
            params = log_query(query, filters)
        elif path == "/network/interfaces" and query:
            params = interface_query(query)
        result = self.authenticated_call(command, params)
        if command == "show_config":
            return public_config(result, params["source"])
        if path.startswith("/system/"):
            return public_system(path, result)
        return result

    def config_page(self, path, identity):
        if path == "/config":
            path = "/config/current"
        source = CONFIG_VIEWS[path]
        try:
            result = self.read_data(path)
        except WebError as exc:
            if source != "saved" or exc.code != "not_found":
                raise
            result = None
        return pages.configuration(identity, source, result)

    def network_page(self, identity):
        try:
            interfaces = self.read_data("/network/interfaces")
            routes = self.read_data("/network/routes")
        except WebError as exc:
            if exc.code != "subsystem_unavailable":
                raise
            return pages.network(identity)
        return pages.network(identity, interfaces, routes)

    def body(self, *, allow_empty=False):
        lengths = self.headers.get_all("Content-Length", [])
        if self.headers.get("Transfer-Encoding") or len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,6}", lengths[0]):
            if not lengths and not self.headers.get("Transfer-Encoding") and allow_empty:
                return {}
            raise bad_request("Требуется корректная длина запроса")
        length = int(lengths[0])
        if length == 0 and allow_empty:
            return {}
        if length > MAX_BODY:
            raise WebError(413, "bad_request", "Запрос слишком длинный")
        expected = "application/json" if self.is_api else "application/x-www-form-urlencoded"
        if self.headers.get_content_type() != expected:
            raise WebError(415, "bad_request", f"Ожидается Content-Type {expected}")
        raw = self.rfile.read(length)
        try:
            if len(raw) != length:
                raise ValueError
            value = raw.decode("utf-8")
            if self.is_api:
                params = json.loads(value)
                if isinstance(params, dict):
                    return params
            else:
                fields = parse_qs(value, strict_parsing=True, keep_blank_values=True, max_num_fields=12,
                                  encoding="utf-8", errors="strict")
                if all(len(values) == 1 for values in fields.values()):
                    return {name: values[0] for name, values in fields.items()}
        except (ValueError, RecursionError):
            pass
        raise bad_request("Не удалось прочитать поля запроса")

    def post(self, path):
        if path == "/login":
            self.login(self.body())
        elif path == "/policy":
            params = self.body()
            self.success(self.authenticated_call("add_rule", rule_params(params, is_api=self.is_api)))
        elif path in OPERATIONS:
            params = self.body(allow_empty=path in ("/config/save", "/integrity/check"))
            redirect = "/"
            command = OPERATIONS[path]
            if not self.is_api:
                params, redirect = form_operation(path, params)
            if path in ("/config/save", "/config/apply"):
                check_config_params(path, params)
            if path in SYSTEM_OPERATIONS:
                check_system_params(path, params)
            result = self.authenticated_call(command, params)
            if command == "change_password":
                self.clear_session(self.browser_key())
            elif command == "save_config":
                result = public_config(result, "saved")
            elif command == "apply_config":
                result = public_config(result, params["source"], version_required=True)
            elif path in SYSTEM_OPERATIONS:
                result = public_system_change(path, params, result)
            self.success(result, redirect=redirect)
        elif path == "/logout":
            if self.body(allow_empty=True):
                raise bad_request("Выход не принимает параметры")
            result = self.authenticated_call("logout", {})
            self.clear_session(self.browser_key())
            self.success(result)
        else:
            raise WebError(404, "not_found", "Маршрут не найден")

    def login(self, params):
        if params.keys() != {"login", "password"} or not all(isinstance(value, str) and value for value in params.values()):
            raise bad_request("Требуются логин и пароль")
        try:
            self.authenticated_call("whoami", {})
        except WebError as exc:
            if exc.status != 401:
                raise
        else:
            raise WebError(409, "invalid_state", "Перед новым входом завершите текущий сеанс")
        if self.server.audit_peer:
            result = self.server.broker.call("login", params, peer_ip=self.client_address[0])
        else:
            result = self.server.broker.call("login", params)
        identity = public_identity(result)
        session, downgraded = result.get("session"), result.get("downgraded")
        if not isinstance(session, str) or not session or type(downgraded) is not bool:
            raise failed_response()
        key = self.server.sessions.add(session)
        self.cookie_header = f"{COOKIE}={key}; {COOKIE_ATTRIBUTES}"
        self.success({**identity, "downgraded": downgraded})


def rule_params(params, *, is_api):
    if is_api:
        if params.keys() != {"expected_version", "rule"} or not isinstance(params["rule"], dict):
            raise bad_request("Требуются версия политики и правило")
        return params
    keys = {"expected_version", "protocol", "in_port", "destination_port", "action", "out_port"}
    if params.keys() != keys:
        raise bad_request("Заполните все поля правила")
    try:
        version = int(params["expected_version"])
        port = int(params["destination_port"])
    except ValueError:
        raise bad_request("Версия политики и порт должны быть целыми числами") from None
    proto, in_port, out_port, action = (params[name] for name in ("protocol", "in_port", "out_port", "action"))
    if not (proto in ("tcp", "udp") and in_port in pages.PORTS and out_port in pages.PORTS
            and action in ("forward", "drop") and 1 <= port <= 65535):
        raise bad_request("Проверьте протокол, интерфейсы, порт и действие правила")
    if action == "forward" and in_port == out_port:
        raise bad_request("Для передачи выберите другой выходной интерфейс")
    return {"expected_version": version, "rule": {
        "type": "filter", "active": True, "criteria": {"proto": proto, "in_ifaces": [in_port], "dst_port": port},
        "action": action, "out_ifaces": [out_port] if action == "forward" else [], "log": True, "stateful": False,
    }}


def form_number(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        raise bad_request("Ожидается целое число") from None


def check_config_params(path, params):
    if path == "/config/save":
        if params:
            raise bad_request("Сохранение конфигурации не принимает параметры")
        return
    if (
        params.keys() - {"source", "expected_version", "confirm"}
        or params.get("source") not in ("saved", "default")
        or type(params.get("expected_version")) is not int
        or params["expected_version"] < 0
    ):
        raise bad_request("Выберите снимок и укажите неотрицательную версию политики")


def check_system_params(path, params):
    if path == "/system/time":
        if params.keys() != {"time"} or not isinstance(params["time"], str):
            raise bad_request("Укажите дату и время устройства")
    elif path == "/system/params":
        if not params or params.keys() - SYSTEM_PARAMS or any(type(value) is not int for value in params.values()):
            raise bad_request("Укажите хотя бы один системный параметр целым числом")
    elif path == "/system/restart":
        if (params.keys() != {"subsystem"} or not isinstance(params["subsystem"], str)
                or params["subsystem"] not in pages.SYSTEM_UNITS):
            raise bad_request("Выберите одну из подсистем")
    elif params.keys() - {"confirm"} or ("confirm" in params and type(params["confirm"]) is not bool):
        raise bad_request("Подтверждение должно быть логическим значением")


def interface_query(query):
    try:
        params = parse_qs(query, keep_blank_values=True, strict_parsing=True, max_num_fields=1,
                          encoding="utf-8", errors="strict")
    except ValueError:
        raise bad_request("Допустим один параметр port") from None
    if params.keys() != {"port"} or len(params["port"]) != 1 or params["port"][0] not in pages.PORTS:
        raise bad_request("Укажите логическое имя порта от port1 до port6")
    return {"port": params["port"][0]}


def rule_object(value):
    try:
        rule = json.loads(value)
    except (ValueError, RecursionError):
        raise bad_request("Правило должно быть объектом JSON") from None
    if not isinstance(rule, dict):
        raise bad_request("Правило должно быть объектом JSON")
    return rule


def log_query(query, allowed):
    try:
        parsed = parse_qs(query, keep_blank_values=True, max_num_fields=20,
                          encoding="utf-8", errors="strict")
    except ValueError:
        raise bad_request("Недопустимая строка фильтра") from None
    if parsed.keys() - (allowed | {"limit", "before_id"}) or any(len(values) != 1 for values in parsed.values()):
        raise bad_request("Некорректные поля фильтра")
    values = {key: items[0] for key, items in parsed.items() if items[0]}
    for key in values.keys() & INTEGER_FIELDS:
        values[key] = form_number(values[key])
    params = {"limit": values.pop("limit", 20)}
    if "before_id" in values:
        params["before_id"] = values.pop("before_id")
    return {**params, "filters": values}


def form_operation(path, fields):
    if path in SYSTEM_OPERATIONS:
        if path == "/system/params":
            fields = {key: form_number(value) for key, value in fields.items() if value.strip()}
        elif path in ("/system/shutdown", "/system/reboot"):
            if fields.keys() - {"confirm"}:
                raise bad_request("Ожидается только подтверждение операции")
            fields = {"confirm": fields.get("confirm") == "yes"}
        return fields, "/system"
    if path == "/integrity/check":
        return fields, "/integrity"
    if path == "/integrity/period":
        if fields.keys() != {"period_min"}:
            raise bad_request("Укажите период проверки")
        return {"period_min": form_number(fields["period_min"])}, "/integrity"
    if path == "/config/save":
        return fields, "/config/saved"
    if path == "/config/apply":
        if fields.keys() - {"source", "expected_version", "confirm"}:
            raise bad_request("Неизвестные параметры применения конфигурации")
        return {"source": fields.get("source"), "expected_version": form_number(fields.get("expected_version")),
                "confirm": fields.get("confirm") == "yes"}, "/config"
    if path in NETWORK_OPERATIONS:
        if path == "/network/interfaces/address" and fields.get("cidr") == "":
            fields = {**fields, "cidr": None}
        if path.startswith("/network/routes/") and fields.get("gateway") == "":
            fields = {**fields, "gateway": None}
        return fields, "/network"
    if path.startswith("/policy/"):
        if path == "/policy/add":
            return {"expected_version": form_number(fields.get("expected_version")),
                    "rule": rule_object(fields.get("rule"))}, "/"
        params = {"type": fields.get("type"), "id": form_number(fields.get("id")),
                  "expected_version": form_number(fields.get("expected_version"))}
        if path == "/policy/update":
            params["rule"] = rule_object(fields.get("rule"))
        elif path == "/policy/move":
            params["position"] = form_number(fields.get("position"))
        elif path == "/policy/enabled":
            enabled = fields.get("enabled")
            if enabled not in ("true", "false"):
                raise bad_request("Выберите состояние правила")
            params["enabled"] = enabled == "true"
        return params, "/"
    if path == "/packets/clear":
        return {"confirm": fields.get("confirm") == "yes"}, "/packets"
    if path == "/journal-limits":
        return {key: form_number(fields[key]) for key in ("event_limit", "packet_limit") if fields.get(key)}, "/packets"
    if path in ("/states/delete", "/states/clear"):
        return ({"entry_id": fields.get("entry_id")} if path.endswith("delete") else {}), "/states"
    if path == "/state-config":
        params = {}
        if fields.get("enabled"):
            if fields["enabled"] not in ("true", "false"):
                raise bad_request("Выберите режим контроля состояний")
            params["enabled"] = fields["enabled"] == "true"
        if fields.get("max_entries"):
            params["max_entries"] = form_number(fields["max_entries"])
        timeouts = {key: form_number(fields[key]) for key in ("tcp_syn", "tcp_other", "tcp_established", "udp", "icmp")
                    if fields.get(key)}
        if timeouts:
            params["timeouts"] = timeouts
        return params, "/states"
    if path == "/sessions/revoke":
        return {"session_id": fields.get("session_id"), "confirm": fields.get("confirm") == "yes"}, "/accounts"
    if path == "/accounts/delete":
        return {"login": fields.get("login"), "confirm": fields.get("confirm") == "yes"}, "/accounts"
    if path == "/accounts/password":
        return {key: fields.get(key) for key in ("current_password", "new_password")}, "/"
    return {key: fields[key] for key in ("login", "role", "password") if fields.get(key)}, "/accounts"


def main(argv=None):
    parser = argparse.ArgumentParser(description="HTTPS-управление локальным стендом")
    parser.add_argument("--socket", required=True, type=Path, help="путь к веб-сокету службы управления")
    parser.add_argument("--cert", required=True, type=Path, help="сертификат HTTPS")
    parser.add_argument("--key", required=True, type=Path, help="закрытый ключ HTTPS")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--audit-peer", action="store_true", help="Передавать адрес HTTPS-клиента в журнал")
    parser.add_argument("--lab-remote", action="store_true", help="Разрешить приём на выделенном IPv4 стенда")
    parser.add_argument("--lab-netns", type=Path, help="Смонтированный дескриптор сетевого пространства стенда")
    args = parser.parse_args(argv)
    if not 0 <= args.port <= 65535:
        parser.error("номер порта должен быть между 0 и 65535")
    try:
        address = ipaddress.IPv4Address(args.host)
    except ValueError:
        parser.error("укажите конкретный адрес IPv4")
    if str(address) != HOST:
        if not args.lab_remote or not args.audit_peer or address.is_unspecified or address.is_multicast:
            parser.error("для удалённого стенда укажите адрес IPv4 и флаги --lab-remote --audit-peer")
        try:
            own = os.stat("/proc/self/ns/net")
            if args.lab_netns is None:
                isolated = not os.path.samestat(own, os.stat("/proc/1/ns/net"))
            else:
                namespace = args.lab_netns.lstat()
                directory = args.lab_netns.parent.stat()
                isolated = (namespace.st_uid == directory.st_uid == 0 and not directory.st_mode & 0o022
                            and os.path.samestat(own, namespace))
        except OSError:
            isolated = False
        if not isolated:
            parser.error("удалённый HTTPS доступен в отдельном сетевом пространстве имён Linux")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        tls.load_cert_chain(args.cert, args.key)
        with WebServer((str(address), args.port), tls, args.socket, audit_peer=args.audit_peer) as server:
            print(f"READY {server.origin}", flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        return 0
    except OSError as exc:
        parser.exit(1, f"Ошибка запуска HTTPS: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
