"""Учётные записи управления и проверка пароля."""

import hashlib
import hmac
import os
import re
import sqlite3
import stat
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from secrets import token_bytes

ADMIN = 'admin'
MAX_PASSWORD_BYTES = 1024
LOGIN = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}')


def valid_login(value):
    return isinstance(value, str) and LOGIN.fullmatch(value) is not None


def password_bytes(value):
    if not isinstance(value, str) or not 8 <= len(value) <= MAX_PASSWORD_BYTES:
        raise ValueError('Пароль должен содержать не менее 8 символов')
    encoded = value.encode('utf-8')
    if len(encoded) > MAX_PASSWORD_BYTES or '\x00' in value:
        raise ValueError('Недопустимый формат пароля')
    return encoded


def password_hash(password, salt):
    return hashlib.scrypt(password, salt=salt, n=2**15, r=8, p=1, maxmem=64 * 1024**2, dklen=32)


@dataclass(frozen=True)
class Account:
    login: str
    role: str
    protected: bool

    def public(self):
        return {'login': self.login, 'role': self.role, 'protected': self.protected}


class ProtectedAccount(ValueError):
    pass


class Accounts:
    def __init__(self, path):
        self.path = Path(path).absolute()
        if admin := self.lookup(ADMIN):
            if admin[0].protected and admin[0].role == 'rw':
                return
        raise ValueError('База не содержит защищённую учётную запись admin с правом чтения и записи')

    @classmethod
    def initialize(cls, path, password):
        path = Path(path).absolute()
        encoded = password_bytes(password)
        salt = token_bytes(16)
        digest = password_hash(encoded, salt)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        cls.check_directory(path.parent)
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        try:
            with closing(sqlite3.connect(path)) as db, db:
                db.execute('''CREATE TABLE users (
                    login TEXT PRIMARY KEY NOT NULL,
                    role TEXT NOT NULL CHECK (role IN ('ro', 'rw')),
                    protected INTEGER NOT NULL CHECK (protected IN (0, 1)),
                    salt BLOB NOT NULL, digest BLOB NOT NULL)''')
                db.execute('INSERT INTO users VALUES (?, ?, ?, ?, ?)', (ADMIN, 'rw', 1, salt, digest))
        except (sqlite3.Error, OSError):
            path.unlink(missing_ok=True)
            raise

    def connect(self):
        self.check_directory(self.path.parent)
        meta = self.path.lstat()
        if not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid() or meta.st_mode & 0o077 or meta.st_nlink != 1:
            raise ValueError('Файл учётных записей должен принадлежать службе и быть доступен только владельцу')
        return sqlite3.connect(f'{self.path.as_uri()}?mode=rw', uri=True, timeout=1)

    @staticmethod
    def check_directory(path):
        meta = path.stat()
        if meta.st_uid != os.geteuid() or meta.st_mode & 0o022:
            raise ValueError('Каталог базы учётных записей должен принадлежать службе и быть закрыт для чужой записи')

    def lookup(self, login):
        with closing(self.connect()) as db:
            row = db.execute('SELECT role, protected, salt, digest FROM users WHERE login = ?', (login,)).fetchone()
        if row is None:
            return None
        return Account(login, row[0], bool(row[1])), row[2], row[3]

    def verify(self, login, password):
        encoded = password_bytes(password)
        account, salt, digest = self.lookup(login) or (None, bytes(16), bytes(32))
        if hmac.compare_digest(password_hash(encoded, salt), digest):
            return account
        return None

    def create(self, login, password, role):
        salt = token_bytes(16)
        digest = password_hash(password_bytes(password), salt)
        try:
            with closing(self.connect()) as db, db:
                db.execute('INSERT INTO users VALUES (?, ?, ?, ?, ?)', (login, role, 0, salt, digest))
        except sqlite3.IntegrityError:
            return None
        return Account(login, role, False)

    def edit(self, login, *, role=None, password=None):
        credentials = None
        if password is not None:
            salt = token_bytes(16)
            credentials = salt, password_hash(password_bytes(password), salt)
        with closing(self.connect()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute(
                'SELECT role, protected, salt, digest FROM users WHERE login = ?', (login,)
            ).fetchone()
            if row is None:
                return None, False
            old_role, protected, salt, digest = row
            new_role = old_role if role is None else role
            if protected and new_role != 'rw':
                raise ProtectedAccount
            changed = new_role != old_role or credentials is not None
            if changed:
                if credentials is not None:
                    salt, digest = credentials
                db.execute(
                    'UPDATE users SET role = ?, salt = ?, digest = ? WHERE login = ?',
                    (new_role, salt, digest, login),
                )
            return Account(login, new_role, bool(protected)), changed

    def delete(self, login):
        with closing(self.connect()) as db, db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT protected FROM users WHERE login = ?', (login,)).fetchone()
            if row is None:
                return False
            if row[0]:
                raise ProtectedAccount
            db.execute('DELETE FROM users WHERE login = ?', (login,))
            return True

    def list(self):
        with closing(self.connect()) as db:
            return [Account(login, role, bool(protected)).public()
                    for login, role, protected in db.execute('SELECT login, role, protected FROM users ORDER BY login')]
