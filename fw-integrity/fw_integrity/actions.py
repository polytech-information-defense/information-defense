"""Глобальная блокировка трафика (ЦЛС-04) и её снятие (ЦЛС-06).

Блокировка в два эшелона:
1. команда ``set_emergency`` подсистеме фильтрации: она сразу начинает
   удалять все кадры (стрелка «глобальная блокировка» на схеме);
2. остановка явно заданных служб удалённого управления из
   ``emergency_stop_units``. Фильтрация продолжает работать в закрытом
   режиме и доступна для проверки применения блокировки.
   В аварийном режиме остаётся только локальный CLI (ЦЛС-05).
"""

import asyncio
import logging
from collections.abc import Awaitable, Callable, Sequence
from contextlib import suppress
from pathlib import Path
from typing import Protocol

from .constants import SUBSYSTEM
from .protocol import ApiError, call

log = logging.getLogger(__name__)

CommandRunner = Callable[[Sequence[str]], Awaitable[tuple[int, str]]]


class TrafficControl(Protocol):
    async def block(self) -> list[str]: ...
    async def unblock(self) -> list[str]: ...
    async def is_open(self) -> bool: ...
    async def start_remote(self) -> list[str]: ...


async def run_command(cmd: Sequence[str], timeout: float = 10.0) -> tuple[int, str]:
    spawn = asyncio.create_task(asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT))
    try:
        proc = await asyncio.shield(spawn)
    except FileNotFoundError:
        return 127, f"{cmd[0]}: команда не найдена"
    except asyncio.CancelledError:
        with suppress(OSError):
            await reap(await spawn)
        raise
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout)
    except TimeoutError:
        await reap(proc)
        return 124, "превышено время выполнения"
    except asyncio.CancelledError:
        await reap(proc)
        raise
    return proc.returncode or 0, out.decode(errors="replace").strip()


async def reap(proc: asyncio.subprocess.Process) -> None:
    with suppress(ProcessLookupError):
        if proc.returncode is None:
            proc.kill()
    await proc.communicate()


class SystemTrafficControl:
    def __init__(self, filter_socket: Path, units: Sequence[str], *,
                 timeout: float = 3.0, runner: CommandRunner = run_command,
                 retries: int = 3, retry_delay: float = 0.2, require_ack: bool = True):
        self.filter_socket = Path(filter_socket)
        self.units = tuple(units)
        self.timeout = timeout
        self.runner = runner
        self.retries = retries
        self.retry_delay = retry_delay
        self.require_ack = require_ack

    async def _set_filter(self, enabled: bool) -> str | None:
        try:
            result = await call(self.filter_socket, "set_emergency", {"enabled": enabled},
                                ctx={"subsystem": SUBSYSTEM}, timeout=self.timeout)
            if self.require_ack and (not isinstance(result, dict) or result.get("enabled") is not enabled):
                return "ответ не подтверждает запрошенное значение enabled"
            return None
        except (ApiError, OSError, TimeoutError, ValueError) as exc:
            return str(exc) or type(exc).__name__

    async def block(self) -> list[str]:
        warnings: list[str] = []
        if (err := await self._set_filter(True)) is not None:
            warnings.append(f"подсистема фильтрации не подтвердила блокировку: {err}")
        if self.units:
            rc, out = await self.runner(["systemctl", "stop", "--", *self.units])
            if rc != 0:
                warnings.append(f"systemctl stop завершился с кодом {rc}: {out}")
        for w in warnings:
            log.warning(w)
        return warnings

    async def unblock(self) -> list[str]:
        # Фильтрация может перезапуститься и открыть сокет чуть позже.
        for attempt in range(self.retries):
            if (err := await self._set_filter(False)) is None:
                return []
            if attempt + 1 < self.retries:
                await asyncio.sleep(self.retry_delay)
        message = f"подсистема фильтрации не подтвердила снятие блокировки: {err}"
        log.warning(message)
        return [message]

    async def is_open(self, *, require_startup: bool = False) -> bool:
        try:
            result = await call(self.filter_socket, "get_status", {},
                                ctx={"subsystem": SUBSYSTEM}, timeout=self.timeout)
        except (ApiError, OSError, TimeoutError, ValueError):
            return False
        return (isinstance(result, dict) and result.get("emergency") is False
                and (not require_startup or result.get("startup_held") is not True))

    async def start_remote(self) -> list[str]:
        if not self.units:
            return []
        # Юниты могут ждать готовности fw-integrity. Ставим задачу в очередь.
        rc, out = await self.runner(["systemctl", "--no-block", "start", "--", *self.units])
        if rc == 0:
            return []
        message = f"systemctl start завершился с кодом {rc}: {out}"
        log.warning(message)
        return [message]
