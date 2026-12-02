"""Командная строка fw-integrity.

    fw-integrity run                 запустить процесс подсистемы (для systemd)
    fw-integrity init [--force]      сформировать эталоны (при установке ПО МЭ)
    fw-integrity gate                разрешён ли запуск удалённого управления
    fw-integrity close               закрыть фильтрацию после остановки демона

Служебные команды для отладки (через сокет процесса, нужен доступ к нему).
Администратор пользуется этими функциями через fw-cli и web-интерфейс:
    fw-integrity status | check | violations
    fw-integrity restore PATH | --all
    fw-integrity set-period MINUTES
"""

import argparse
import asyncio
import json
import logging
import os
import sys
from pathlib import Path

from . import __version__
from .config import DEFAULT_CONFIG_PATH, ConfigError, load_settings
from .lab import LabScope
from .manifest import ManifestError
from .protocol import ApiError, call_sync
from .store import StoreError

DEBUG_CTX = {"user": "root", "role": "rw", "iface": "console"}


def _print(obj) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="fw-integrity", description="Подсистема контроля целостности ПО МЭ")
    p.add_argument("--config", type=Path, help="файл настроек")
    p.add_argument("--lab", action="store_true", help="одноразовый стенд без systemd")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("run", help="запустить процесс подсистемы")
    init = sub.add_parser("init", help="сформировать эталоны")
    init.add_argument("--force", action="store_true", help="пересоздать существующие эталоны")
    sub.add_parser("gate", help="проверить, можно ли запускать удалённое управление")
    sub.add_parser("close", help="закрыть фильтрацию и удалённое управление после остановки демона")
    sub.add_parser("status")
    sub.add_parser("check")
    sub.add_parser("violations")
    r = sub.add_parser("restore")
    g = r.add_mutually_exclusive_group(required=True)
    g.add_argument("path", nargs="?")
    g.add_argument("--all", action="store_true")
    sp = sub.add_parser("set-period")
    sp.add_argument("minutes", type=int)
    args = p.parse_args(argv)

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(levelname)s %(name)s: %(message)s")
    try:
        if args.lab and (args.config is None or not args.config.is_file()):
            raise ConfigError("для --lab укажите существующий файл через --config")
        settings = load_settings(args.config or DEFAULT_CONFIG_PATH)
        lab = LabScope.from_settings(settings) if args.lab else None
    except (ConfigError, OSError) as exc:
        print(f"ошибка настроек: {exc}", file=sys.stderr)
        return 2

    if args.cmd == "run":
        from .daemon import run
        try:
            return asyncio.run(run(settings, lab=lab))
        except (ConfigError, OSError) as exc:
            if lab is None:
                raise
            print(f"ошибка запуска стенда: {exc}", file=sys.stderr)
            return 1

    if args.cmd == "init":
        from .service import initialize_reference
        try:
            stats = initialize_reference(settings, force=args.force, lab=lab)
        except (ConfigError, StoreError, ManifestError, OSError) as exc:
            print(f"ошибка: {exc}", file=sys.stderr)
            return 1
        print(f"эталоны сформированы: {stats['files']} файлов "
              f"(неизменяемых {stats['static']}, конфигурационных {stats['config']})")
        return 0

    if args.cmd == "gate":
        from .actions import SystemTrafficControl
        from .service import gate
        allowed, reason = gate(settings)
        if allowed and not asyncio.run(SystemTrafficControl(
            settings.filter_socket, (), timeout=settings.request_timeout_s,
        ).is_open(require_startup=True)):
            allowed, reason = False, "фильтрация не подтвердила открытие затвора"
        print(reason, file=sys.stdout if allowed else sys.stderr)
        return 0 if allowed else 1

    if args.cmd == "close":
        from .actions import SystemTrafficControl
        from .events import LogClient
        from .service import IntegrityService

        if os.geteuid() != 0:
            p.error("закрытие затвора требует полномочий службы")
        events = LogClient(settings.log_socket, timeout=settings.request_timeout_s)
        traffic = SystemTrafficControl(settings.filter_socket, () if lab else settings.emergency_stop_units,
                                       timeout=settings.request_timeout_s)
        try:
            warnings = asyncio.run(IntegrityService(settings, events, traffic, lab=lab).close_gate())
        except (StoreError, OSError) as exc:
            print(f"не удалось сохранить закрытое состояние: {exc}", file=sys.stderr)
            return 1
        return int(bool(warnings))

    command, params = {
        "status": ("get_status", {}),
        "check": ("integrity_check", {}),
        "violations": ("list_violations", {}),
        "restore": ("restore", {"all": True} if getattr(args, "all", False) else {"path": getattr(args, "path", None)}),
        "set-period": ("set_params", {"period_min": getattr(args, "minutes", None)}),
    }[args.cmd]
    try:
        _print(call_sync(settings.socket_path, command, params, DEBUG_CTX, timeout=600))
    except ApiError as exc:
        print(f"ошибка {exc.code}: {exc.message}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"процесс fw-integrity недоступен: {exc}", file=sys.stderr)
        return 1
    return 0
