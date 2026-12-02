"""Границы файловых операций в одноразовом каталоге стенда."""

import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from .config import ConfigError, Settings
from .manifest import Manifest, ManifestError
from .store import ReferenceStore, StoreError


@dataclass(frozen=True, slots=True)
class LabScope:
    root: Path
    state_dir: Path
    sockets: tuple[Path, ...]

    @classmethod
    def from_settings(cls, settings: Settings) -> "LabScope":
        root = settings.config_path.parent
        directory = root.stat()
        if root.resolve() != root or directory.st_uid != os.geteuid() or directory.st_mode & 0o077:
            raise ConfigError("каталог конфигурации --lab должен принадлежать текущему UID и быть закрыт для остальных")
        if settings.emergency_stop_units or settings.os_check.enabled:
            raise ConfigError("для --lab задайте emergency_stop_units=[] и отключите os_check")

        sockets = (settings.socket_path, settings.filter_socket, settings.log_socket)
        scope = cls(root, settings.state_dir, sockets)
        paths = (settings.config_path, settings.manifest_path, settings.state_dir, *sockets)
        if len(set(paths)) != len(paths):
            raise ConfigError("конфигурация, манифест, хранилище и сокеты --lab должны иметь разные пути")
        for path in paths:
            scope.check_path(path)
            if path != settings.state_dir and path.is_relative_to(settings.state_dir):
                raise ConfigError(f"путь {path} не должен находиться в хранилище состояния")
        scope.check_state()
        return scope

    def check_path(self, path: Path) -> None:
        if path == self.root or not path.is_relative_to(self.root) or path.resolve() != path:
            raise ConfigError(f"путь --lab должен находиться внутри {self.root} без символических ссылок: {path}")
        try:
            info = path.lstat()
        except FileNotFoundError:
            return
        if stat.S_ISREG(info.st_mode) and info.st_nlink != 1:
            raise ConfigError(f"файл --lab должен иметь единственную жёсткую ссылку: {path}")

    def check_state(self) -> None:
        self.check_path(self.state_dir)
        if self.state_dir.exists() and not self.state_dir.is_dir():
            raise ConfigError(f"хранилище --lab должно быть каталогом: {self.state_dir}")
        for path in self.state_dir.rglob("*"):
            self.check_path(path)
            if not (path.is_dir() or path.is_file()):
                raise ConfigError(f"в хранилище --lab допустимы только каталоги и обычные файлы: {path}")

    def check_controlled(self, name: str) -> None:
        path = Path(name)
        self.check_path(path)
        if path in self.sockets or path.is_relative_to(self.state_dir):
            raise ConfigError(f"путь --lab нельзя включить в манифест или эталоны: {path}")
        if path.exists() and not path.is_file():
            raise ConfigError(f"контролируемый путь --lab должен указывать на обычный файл: {path}")

    def check_restore(self, name: str) -> None:
        self.check_controlled(name)
        path = Path(name)
        self.check_path(path.with_name(f".{path.name}.fw-restore-{os.getpid()}"))

    def load_manifest(self, settings: Settings) -> Manifest:
        try:
            self.check_controlled(str(settings.config_path))
            self.check_controlled(str(settings.manifest_path))
            manifest = Manifest.load(settings.manifest_path, extra_static=(settings.config_path,))
            for name in (*manifest.static, *manifest.config, *manifest.exclude):
                if any(char in name for char in "*?[]"):
                    raise ConfigError("в манифесте --lab нужны точные пути к файлам")
                self.check_controlled(name)
            return manifest
        except (ConfigError, OSError) as exc:
            raise ManifestError(str(exc)) from exc

    def load_reference(self, store: ReferenceStore) -> None:
        try:
            self.check_state()
            store.load()
            for name, entry in store.entries.items():
                self.check_controlled(name)
                if re.fullmatch(r"[0-9a-f]{64}", entry.sha256) is None:
                    raise ConfigError(f"некорректный эталон SHA-256 для {name}")
        except (ConfigError, OSError) as exc:
            raise StoreError(str(exc)) from exc
