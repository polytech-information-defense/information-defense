"""Локальная служба записи и чтения журналов стенда."""

import argparse
import ipaddress
import json
import logging
import os
import re
import signal
import socket
import socketserver
import sqlite3
import struct
from pathlib import Path

from .journal import Journal
from .records import InvalidParams


LOG = logging.getLogger("fw-log")
MAX_LINE = 64 * 1024
IDLE_TIMEOUT = 10
PEER_CREDENTIALS = struct.Struct("=iII")
LOGIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
ADMIN_COMMANDS = {"clear_packets", "set_params"}


def error(request_id, code, message):
    return {"id": request_id, "status": "error", "error": {"code": code, "message": message}}


def invalid_constant(constant):
    raise ValueError(f"Недопустимое значение JSON {constant}")


def same_uid(connection):
    if not hasattr(socket, "SO_PEERCRED"):
        return False
    try:
        credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, PEER_CREDENTIALS.size)
    except OSError:
        return False
    _, uid, _ = PEER_CREDENTIALS.unpack(credentials)
    return uid == os.geteuid()


def admin_actor(ctx):
    user, iface = ctx.get("user"), ctx.get("iface")
    if (ctx.get("role") != "rw" or not isinstance(user, str) or LOGIN.fullmatch(user) is None
            or iface not in ("local_cli", "web", "ssh", "console")):
        return None
    actor = {"user": user, "iface": iface}
    if "ip" in ctx:
        source = ctx["ip"]
        if not isinstance(source, str):
            return None
        try:
            actor["ip"] = str(ipaddress.ip_address(source))
        except ValueError:
            return None
    return actor


def dispatch(journal, line, *, trusted_peer=False):
    if len(line) > MAX_LINE or not line.endswith(b"\n"):
        return error(None, "bad_request", "Ожидается строка JSON с переводом строки, не более 64 КиБ")
    try:
        request = json.loads(line.decode("utf-8"), parse_constant=invalid_constant)
    except (ValueError, RecursionError):
        return error(None, "bad_request", "Ожидается корректный JSON в UTF-8")
    if not isinstance(request, dict) or type(request.get("id")) not in (int, str):
        return error(None, "bad_request", "В объекте запроса требуется строковый или целочисленный id")
    request_id = request["id"]
    command = request.get("command")
    params = request.get("params")
    if not isinstance(command, str) or not command or not isinstance(params, dict):
        return error(request_id, "bad_request", "Требуются непустая строка command и объект params")
    ctx = request.get("ctx", {})
    if not isinstance(ctx, dict):
        return error(request_id, "bad_request", "Поле ctx должно быть объектом JSON")

    commands = {
        "log_event": journal.log_event,
        "log_packet": journal.log_packet,
        "list_events": journal.list_events,
        "list_packets": journal.list_packets,
        "clear_packets": journal.clear_packets,
        "get_params": journal.get_params,
        "set_params": journal.set_params,
    }
    handler = commands.get(command)
    if handler is None:
        return error(request_id, "unknown_command", "Команда не поддерживается службой регистрации стенда")
    args = (params,)
    if command in ADMIN_COMMANDS:
        actor = admin_actor(ctx) if trusted_peer else None
        if actor is None:
            return error(request_id, "forbidden", "Требуются доверенный локальный процесс и права ЧЗ")
        args += (actor,)
    try:
        result = handler(*args)
    except InvalidParams as exc:
        return error(request_id, "invalid_params", str(exc))
    except sqlite3.Error:
        LOG.exception("Ошибка доступа к SQLite")
        return error(request_id, "storage_error", "Не удалось выполнить операцию с журналом")
    except Exception:
        LOG.exception("Непредвиденная ошибка обработки запроса")
        return error(request_id, "internal", "Внутренняя ошибка службы регистрации")
    return {"id": request_id, "status": "ok", "result": result}


class RequestHandler(socketserver.StreamRequestHandler):
    timeout = IDLE_TIMEOUT

    def handle(self):
        trusted_peer = same_uid(self.connection)
        try:
            while line := self.rfile.readline(MAX_LINE + 1):
                reply = dispatch(self.server.journal, line, trusted_peer=trusted_peer)
                encoded = json.dumps(reply, separators=(",", ":")).encode("utf-8")
                self.wfile.write(encoded + b"\n")
                if len(line) > MAX_LINE:
                    return
        except (ConnectionError, TimeoutError):
            return


def serve(socket_path, journal, socket_mode, group_id):
    socket_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with socketserver.ThreadingUnixStreamServer(str(socket_path), RequestHandler, bind_and_activate=False) as server:
        server.journal = journal
        server.server_bind()
        inode = socket_path.stat()
        try:
            if group_id is not None:
                os.chown(socket_path, -1, group_id)
            socket_path.chmod(socket_mode)
            server.server_activate()
            LOG.info("Сокет регистрации %s", socket_path)
            server.serve_forever()
        finally:
            try:
                if os.path.samestat(inode, socket_path.lstat()):
                    socket_path.unlink()
            except FileNotFoundError:
                pass


def stop(signum, frame):
    raise KeyboardInterrupt


def mode_flag(value):
    try:
        mode = int(value, 8)
    except ValueError:
        raise argparse.ArgumentTypeError("режим сокета задаётся восьмеричным числом") from None
    if mode not in (0o600, 0o660):
        raise argparse.ArgumentTypeError("для сокета допустим режим 0600 или 0660")
    return mode


def main(argv=None):
    parser = argparse.ArgumentParser(description="Локальные журналы учебного межсетевого экрана")
    parser.add_argument("--socket", required=True, type=Path, help="путь к UNIX-сокету")
    parser.add_argument("--database", required=True, type=Path, help="путь к файлу SQLite")
    parser.add_argument("--socket-mode", default=0o660, type=mode_flag, help="режим 0600 или 0660 (по умолчанию)")
    parser.add_argument("--socket-group", help="группа UNIX-сокета")
    args = parser.parse_args(argv)
    if not hasattr(socketserver, "ThreadingUnixStreamServer"):
        parser.error("для запуска службы нужен Linux с поддержкой UNIX-сокетов")

    group_id = None
    if args.socket_group is not None:
        import grp

        try:
            group_id = grp.getgrnam(args.socket_group).gr_gid
        except KeyError:
            parser.error(f"неизвестная группа {args.socket_group}")

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    signal.signal(signal.SIGTERM, stop)
    os.umask(0o077)
    try:
        args.database.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        serve(args.socket, Journal(args.database), args.socket_mode, group_id)
    except KeyboardInterrupt:
        return 0
    except (OSError, sqlite3.Error) as exc:
        LOG.error("Не удалось запустить регистрацию: %s", exc)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
