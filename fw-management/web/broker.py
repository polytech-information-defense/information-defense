"""Вызовы локальной службы управления и соответствие браузерных сеансов."""

import json
import secrets
import socket
import time
from threading import Lock
from uuid import uuid4


MAX_REPLY = 4 * 1024 * 1024
IDLE_LIMIT = 86400  # Верхняя граница настройки срока сеанса в службе управления.
LONG_COMMAND_TIMEOUT_SECONDS = 30


class WebError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status = status
        self.code = code


def failed_response():
    return WebError(502, "invalid_response", "Служба управления вернула некорректный ответ")


def remote_error(detail):
    if not isinstance(detail, dict):
        return failed_response()
    code = detail.get("code")
    message = detail.get("message")
    if not isinstance(code, str) or not code or not isinstance(message, str) or not message:
        return failed_response()
    if code in {"auth_failed", "authentication_failed", "invalid_credentials", "unauthenticated",
                "unauthorized", "invalid_session", "session_expired", "no_session"}:
        return WebError(401, code, "Проверьте логин и пароль или войдите заново")
    if code == "emergency_mode":
        return WebError(403, code, "В аварийном режиме доступен локальный CLI с правом записи")
    if code in {"forbidden", "read_only"}:
        return WebError(403, code, "Недостаточно прав для этой операции")
    if code in {"version_conflict", "invalid_state"}:
        return WebError(409, code, "Операция недоступна в текущем состоянии. Обновите страницу")
    if code == "conflict":
        return WebError(409, code, message)
    if code == "apply_incomplete":
        return WebError(409, code, "Применение не завершилось. Перед повтором проверьте текущую конфигурацию")
    if code == "invalid_config":
        return WebError(409, code, "Конфигурация повреждена или не соответствует настройкам стенда")
    if code == "confirmation_required":
        return WebError(400, code, "Сначала подтвердите операцию")
    if code in {"bad_request", "invalid_params"}:
        return WebError(400, code, "Проверьте поля запроса")
    if code == "not_found":
        return WebError(404, code, "Запрошенная запись не найдена")
    if code in {"timeout", "subsystem_unavailable", "upstream_unavailable", "unavailable"}:
        return WebError(503, code, "Подсистема временно недоступна")
    return WebError(502, code, "Служба управления отклонила запрос")


class Broker:
    def __init__(self, path):
        self.path = str(path)

    def call(self, command, params, *, peer_ip=None):
        request_id = uuid4().hex
        request = {"id": request_id, "command": command, "params": params}
        if peer_ip is not None:
            request["peer_ip"] = peer_ip
        encoded = (json.dumps(request) + "\n").encode("utf-8")
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                timeout = LONG_COMMAND_TIMEOUT_SECONDS if command in (
                    "apply_config", "integrity_check", "set_system_params",
                ) else 8
                connection.settimeout(timeout)
                connection.connect(self.path)
                connection.sendall(encoded)
                with connection.makefile("rb") as stream:
                    line = stream.readline(MAX_REPLY + 1)
        except OSError:
            raise WebError(503, "subsystem_unavailable", "Служба управления временно недоступна") from None
        if len(line) > MAX_REPLY or not line.endswith(b"\n"):
            raise failed_response()
        try:
            response = json.loads(line.decode("utf-8"))
        except (ValueError, RecursionError):
            raise failed_response() from None
        if not isinstance(response, dict) or response.get("id") != request_id:
            raise failed_response()
        if response.get("status") == "error":
            raise remote_error(response.get("error"))
        if response.get("status") != "ok" or not isinstance(response.get("result"), dict):
            raise failed_response()
        return response["result"]


class BrowserSessions:
    """Токен управления хранится в процессе, браузер получает отдельный ключ."""

    def __init__(self):
        self.lock = Lock()
        self.entries = {}

    def add(self, session):
        key = secrets.token_urlsafe(32)
        now = time.monotonic()
        with self.lock:
            self.entries = {key: entry for key, entry in self.entries.items() if entry[1] > now}
            self.entries[key] = (session, now + IDLE_LIMIT)
        return key

    def get(self, key):
        now = time.monotonic()
        with self.lock:
            entry = self.entries.get(key)
            if entry is None:
                return None
            session, expires = entry
            if expires <= now:
                self.entries.pop(key, None)
                return None
            self.entries[key] = (session, now + IDLE_LIMIT)
            return session

    def remove(self, key):
        with self.lock:
            self.entries.pop(key, None)
