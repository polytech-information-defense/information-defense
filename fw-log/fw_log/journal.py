"""Транзакции SQLite для двух журналов."""

import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

from . import records


EVENT_FILTERS = {"code", "from", "to"}
PACKET_FILTERS = {
    "action", "in_port", "out_port", "rule_id", "src_mac", "dst_mac", "from", "to",
    "address_view", *records.ADDRESS_FIELDS,
}
DEFAULT_PAGE = 50
MAX_PAGE = 200
DEFAULT_LIMITS = {"event_limit": 10_000, "packet_limit": 100_000}
MIN_LIMITS = {"event_limit": 2, "packet_limit": 1}
MAX_LIMIT = 1_000_000


def time_conditions(filters):
    start = records.time_utc(filters["from"], "from") if "from" in filters else None
    stop = records.time_utc(filters["to"], "to") if "to" in filters else None
    if start is not None and stop is not None and start > stop:
        raise records.InvalidParams("Начало интервала должно предшествовать концу")
    clauses = []
    if start is not None:
        clauses.append(("time_utc >= ?", start))
    if stop is not None:
        clauses.append(("time_utc < ?", stop))
    return clauses


def event_conditions(filters):
    records.fields(filters, set(), EVENT_FILTERS)
    clauses = time_conditions(filters)
    if "code" in filters:
        clauses.append(("json_extract(payload, '$.code') = ?", records.integer(filters["code"], "code")))
    return clauses


def packet_conditions(filters):
    records.fields(filters, set(), PACKET_FILTERS)
    clauses = time_conditions(filters)
    address_view = records.choice(filters.get("address_view", "original"), "address_view", {"original", "translated"})
    for name in ("in_port", "out_port"):
        if name in filters:
            value = records.string(filters[name], name)
            if name == "out_port":
                clauses.append(("EXISTS (SELECT 1 FROM json_each(payload, '$.out_ports') WHERE value = ?)", value))
            else:
                clauses.append(("json_extract(payload, '$.in_port') = ?", value))
    if "action" in filters:
        action = records.choice(filters["action"], "action", {"pass", "drop"})
        clauses.append(("json_extract(payload, '$.action') = ?", action))
    if "rule_id" in filters:
        rule = records.integer(filters["rule_id"], "rule_id")
        clauses.append(("json_extract(payload, '$.rule_id') = ?", rule))
    for name in ("src_mac", "dst_mac"):
        if name in filters:
            clauses.append((f"json_extract(payload, '$.{name}') = ?", records.mac_address(filters[name], name)))
    for name in ("src_ip", "dst_ip"):
        if name in filters:
            clauses.append((f"json_extract(payload, '$.{address_view}.{name}') = ?", records.ipv4(filters[name], name)))
    for name in ("src_port", "dst_port"):
        if name in filters:
            value = records.integer(filters[name], name, maximum=65535)
            clauses.append((f"json_extract(payload, '$.{address_view}.{name}') = ?", value))
    return clauses


class Journal:
    def __init__(self, path):
        self.path = path
        with closing(self.connect()) as connection:
            connection.execute("PRAGMA journal_mode=WAL").fetchone()
            with connection:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS journal_usage (
                        name TEXT PRIMARY KEY NOT NULL,
                        payload_bytes INTEGER NOT NULL
                    )
                """)
                for table in ("events", "packets"):
                    connection.execute(f"""
                        CREATE TABLE IF NOT EXISTS {table} (
                            record_id INTEGER PRIMARY KEY AUTOINCREMENT,
                            time_utc TEXT NOT NULL,
                            payload TEXT NOT NULL
                        )
                    """)
                    connection.execute(f"CREATE INDEX IF NOT EXISTS {table}_time ON {table}(time_utc)")
                    self._track_usage(connection, table)
                connection.execute("""
                    CREATE TABLE IF NOT EXISTS limits (
                        name TEXT PRIMARY KEY NOT NULL,
                        value INTEGER NOT NULL
                    )
                """)
                connection.executemany("INSERT OR IGNORE INTO limits(name, value) VALUES (?, ?)",
                                       DEFAULT_LIMITS.items())

    def connect(self):
        return sqlite3.connect(self.path, timeout=5.0)

    @staticmethod
    def _track_usage(connection, table):
        # Backfill existing journals once. Updates share the writes' transaction.
        connection.execute(f"""
            INSERT INTO journal_usage(name, payload_bytes)
            SELECT ?, (SELECT COALESCE(SUM(length(CAST(payload AS BLOB))), 0) FROM {table})
            WHERE NOT EXISTS (SELECT 1 FROM journal_usage WHERE name = ?)
        """, (table, table))
        for operation, change in (
            ("INSERT", "length(CAST(NEW.payload AS BLOB))"),
            ("DELETE", "-length(CAST(OLD.payload AS BLOB))"),
            ("UPDATE OF payload", "length(CAST(NEW.payload AS BLOB)) - length(CAST(OLD.payload AS BLOB))"),
        ):
            trigger = operation.split()[0].lower()
            connection.execute(f"""
                CREATE TRIGGER IF NOT EXISTS {table}_usage_{trigger} AFTER {operation} ON {table}
                BEGIN
                    UPDATE journal_usage SET payload_bytes = payload_bytes + ({change}) WHERE name = '{table}';
                END
            """)

    def log_event(self, params):
        at, payload = records.event(params)
        if payload["code"] in (411, 600) or payload["subsystem"] == "logging":
            raise records.InvalidParams("Код или имя подсистемы зарезервированы службой регистрации")
        return self._append("events", at, payload)

    def log_packet(self, params):
        return self._append("packets", *records.packet(params))

    @staticmethod
    def _payload_json(payload):
        return json.dumps(payload, allow_nan=False, separators=(",", ":"))

    @staticmethod
    def _insert(connection, table, time_utc, body):
        cursor = connection.execute(
            f"INSERT INTO {table}(time_utc, payload) VALUES (?, ?)", (time_utc, body)
        )
        return cursor.lastrowid

    def _append(self, table, time_utc, payload):
        with closing(self.connect()) as connection, connection:
            record_id = self._insert(connection, table, time_utc, self._payload_json(payload))
            limits = self._read_limits(connection)
            self._rotate(connection, limits, check_packets=table == "packets", check_events=table == "events")
        return {"record_id": record_id}

    @staticmethod
    def _read_limits(connection):
        return dict(connection.execute("SELECT name, value FROM limits"))

    @staticmethod
    def _trim(connection, table, limit, max_bytes):
        # Удаляем префикс по ID. При нехватке записей подзапрос возвращает null.
        count = connection.execute(f"""
            DELETE FROM {table} WHERE record_id <= (
                SELECT record_id FROM {table} ORDER BY record_id DESC LIMIT 1 OFFSET ?
            )
        """, (limit,)).rowcount
        if max_bytes is None:
            return count
        size, = connection.execute("SELECT payload_bytes FROM journal_usage WHERE name = ?", (table,)).fetchone()
        excess = size - max_bytes
        if excess <= 0:
            return count
        oldest = f"SELECT record_id, length(CAST(payload AS BLOB)) FROM {table} ORDER BY record_id"
        with closing(connection.execute(oldest)) as rows:
            for record_id, payload_bytes in rows:
                excess -= payload_bytes
                if excess <= 0:
                    break
        return count + connection.execute(f"DELETE FROM {table} WHERE record_id <= ?", (record_id,)).rowcount

    @staticmethod
    def _audit_payload(at, code, description, details, actor=None):
        return {
            "time": at, "code": code, "description": description, "success": True,
            "subsystem": "logging", "details": details, **(actor or {}),
        }

    def _audit(self, connection, code, description, details, actor=None):
        at = datetime.now(timezone.utc).isoformat(timespec="microseconds")
        body = self._payload_json(self._audit_payload(at, code, description, details, actor))
        self._insert(connection, "events", at, body)

    def _rotate(self, connection, limits, *, check_packets=False, check_events=True):
        max_bytes = limits.get("max_bytes")
        packet_count = self._trim(connection, "packets", limits["packet_limit"], max_bytes) if check_packets else 0
        event_count = 0
        if check_events or packet_count:
            event_count = self._trim(connection, "events", limits["event_limit"], max_bytes)
        if event_count or packet_count:
            self._audit_rotation(connection, limits["event_limit"], max_bytes, event_count, packet_count)

    def _audit_rotation(self, connection, event_limit, max_bytes, event_count, packet_count):
        at = datetime.now(timezone.utc).isoformat(timespec="microseconds")
        # Reserve space for one notice and include those evictions in its count.
        connection.execute("SAVEPOINT rotation_notice")
        while True:
            body = self._payload_json(self._audit_payload(
                at, 600, "Удалены старые записи по лимиту журнала",
                {"deleted_count": {"events": event_count, "packets": packet_count}},
            ))
            remaining = None if max_bytes is None else max_bytes - len(body.encode("utf-8"))
            if remaining is not None and remaining < 0:
                # The cap cannot hold the notice itself. Keep any ordinary records that still fit.
                connection.execute("ROLLBACK TO rotation_notice")
                break
            removed = self._trim(connection, "events", event_limit - 1, remaining)
            if not removed:
                self._insert(connection, "events", at, body)
                break
            event_count += removed
        connection.execute("RELEASE rotation_notice")

    def clear_packets(self, params, actor):
        records.fields(params, set())
        with closing(self.connect()) as connection, connection:
            deleted = connection.execute("DELETE FROM packets").rowcount
            self._audit(connection, 411, "Очистка журнала пакетов", {"deleted_count": deleted}, actor)
            self._rotate(connection, self._read_limits(connection))
        return {"deleted_count": deleted}

    def get_params(self, params):
        records.fields(params, set())
        with closing(self.connect()) as connection:
            return self._read_limits(connection)

    def set_params(self, params, actor):
        records.fields(params, set(), {*DEFAULT_LIMITS, "max_bytes"})
        if not params:
            raise records.InvalidParams("Укажите хотя бы один лимит")
        for key, value in params.items():
            if key == "max_bytes":
                if value is not None:
                    records.integer(value, key, minimum=1)
            else:
                records.integer(value, key, MIN_LIMITS[key], MAX_LIMIT)
        with closing(self.connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            old = self._read_limits(connection)
            limits = {**old, **params}
            if limits.get("max_bytes") is None:
                limits.pop("max_bytes", None)
            if limits != old:
                connection.executemany("""
                    INSERT INTO limits(name, value) VALUES (?, ?)
                    ON CONFLICT(name) DO UPDATE SET value = excluded.value
                """, ((key, value) for key, value in params.items() if value is not None))
                if "max_bytes" in old and "max_bytes" not in limits:
                    connection.execute("DELETE FROM limits WHERE name = 'max_bytes'")
                self._audit(connection, 416, "Изменение лимитов регистрации", {"old": old, "new": limits}, actor)
                self._rotate(connection, limits, check_packets=True)
        return limits

    def list_events(self, params):
        return self._list("events", params, event_conditions)

    def list_packets(self, params):
        return self._list("packets", params, packet_conditions)

    def _list(self, table, params, filter_conditions):
        records.fields(params, set(), {"limit", "before_id", "filters"})
        limit = records.integer(params.get("limit", DEFAULT_PAGE), "limit", 1, MAX_PAGE)
        clauses = filter_conditions(params.get("filters", {}))
        if "before_id" in params:
            before_id = records.integer(params["before_id"], "before_id", minimum=1)
            clauses.append(("record_id < ?", before_id))

        sql = f"SELECT record_id, payload FROM {table}"
        if clauses:
            sql += " WHERE " + " AND ".join(clause for clause, _ in clauses)
        sql += " ORDER BY record_id DESC LIMIT ?"
        args = [value for _, value in clauses] + [limit + 1]
        with closing(self.connect()) as connection:
            rows = connection.execute(sql, args).fetchall()
        page = [{**json.loads(body), "record_id": identity} for identity, body in rows[:limit]]
        next_before_id = page[-1]["record_id"] if len(rows) > limit else None
        return {"records": page, "next_before_id": next_before_id}
