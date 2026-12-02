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
                for table in ("events", "packets"):
                    connection.execute(f"""
                        CREATE TABLE IF NOT EXISTS {table} (
                            record_id INTEGER PRIMARY KEY AUTOINCREMENT,
                            time_utc TEXT NOT NULL,
                            payload TEXT NOT NULL
                        )
                    """)
                    connection.execute(f"CREATE INDEX IF NOT EXISTS {table}_time ON {table}(time_utc)")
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

    def log_event(self, params):
        at, payload = records.event(params)
        if payload["code"] in (411, 600) or payload["subsystem"] == "logging":
            raise records.InvalidParams("Код или имя подсистемы зарезервированы службой регистрации")
        return self._append("events", at, payload)

    def log_packet(self, params):
        return self._append("packets", *records.packet(params))

    @staticmethod
    def _insert(connection, table, time_utc, payload):
        body = json.dumps(payload, allow_nan=False, separators=(",", ":"))
        cursor = connection.execute(
            f"INSERT INTO {table}(time_utc, payload) VALUES (?, ?)", (time_utc, body)
        )
        return cursor.lastrowid

    def _append(self, table, time_utc, payload):
        with closing(self.connect()) as connection, connection:
            record_id = self._insert(connection, table, time_utc, payload)
            limits = self._read_limits(connection)
            self._rotate(connection, limits, check_packets=table == "packets", check_events=table == "events")
        return {"record_id": record_id}

    @staticmethod
    def _read_limits(connection):
        return dict(connection.execute("SELECT name, value FROM limits"))

    @staticmethod
    def _trim(connection, table, limit):
        # Удаляем префикс по ID. При нехватке записей подзапрос возвращает null.
        return connection.execute(f"""
            DELETE FROM {table} WHERE record_id <= (
                SELECT record_id FROM {table} ORDER BY record_id DESC LIMIT 1 OFFSET ?
            )
        """, (limit,)).rowcount

    def _audit(self, connection, code, description, details, actor=None):
        at = datetime.now(timezone.utc).isoformat(timespec="microseconds")
        self._insert(connection, "events", at, {
            "time": at, "code": code, "description": description, "success": True,
            "subsystem": "logging", "details": details, **(actor or {}),
        })

    def _rotate(self, connection, limits, *, check_packets=False, check_events=True):
        packet_count = self._trim(connection, "packets", limits["packet_limit"]) if check_packets else 0
        event_count = 0
        if check_events or packet_count:
            event_count = self._trim(connection, "events", limits["event_limit"] - bool(packet_count))
        if event_count or packet_count:
            if not packet_count:
                event_count += self._trim(connection, "events", limits["event_limit"] - 1)
            self._audit(connection, 600, "Удалены старые записи по лимиту журнала",
                        {"deleted_count": {"events": event_count, "packets": packet_count}})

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
        records.fields(params, set(), DEFAULT_LIMITS)
        if not params:
            raise records.InvalidParams("Укажите хотя бы один лимит")
        for key, value in params.items():
            records.integer(value, key, MIN_LIMITS[key], MAX_LIMIT)
        with closing(self.connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            old = self._read_limits(connection)
            limits = {**old, **params}
            if limits != old:
                connection.executemany("UPDATE limits SET value = ? WHERE name = ?",
                                       ((value, key) for key, value in params.items()))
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
