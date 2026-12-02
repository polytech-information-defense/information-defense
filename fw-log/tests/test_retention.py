import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from fw_log.__main__ import dispatch
from fw_log.journal import Journal


ACTOR = {"role": "rw", "user": "admin", "iface": "local_cli"}
EVENT = {"time": "2026-12-02T15:00:00Z", "code": 500, "description": "Проверка",
         "success": True, "subsystem": "integrity", "details": {}}
PACKET = {"time": EVENT["time"], "action": "drop", "rule_id": 0, "in_port": "port1",
          "out_ports": [], "protocols": ["Ethernet"], "src_mac": "02:00:00:00:00:01",
          "dst_mac": "02:00:00:00:00:02", "original": None, "translated": None,
          "dnat_rule_id": 0, "snat_rule_id": 0, "connection_state": None, "icmp": None}


class RetentionTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "log.sqlite3"
        self.journal = Journal(self.path)

    def request(self, command, params=None, *, trusted_peer=False, ctx=None):
        request = {"id": 1, "command": command, "params": {} if params is None else params}
        if ctx is not None:
            request["ctx"] = ctx
        return dispatch(self.journal, json.dumps(request).encode() + b"\n", trusted_peer=trusted_peer)

    def test_packet_clear_requires_trusted_write_actor_and_audits(self):
        self.journal.log_packet(PACKET)
        self.journal.log_event(EVENT)
        for trusted_peer, ctx in ((False, ACTOR), (True, None), (True, {**ACTOR, "role": "ro"}),
                                  (True, {**ACTOR, "iface": "unknown"})):
            with self.subTest(trusted_peer=trusted_peer, ctx=ctx):
                result = self.request("clear_packets", trusted_peer=trusted_peer, ctx=ctx)
                self.assertEqual(result["error"]["code"], "forbidden")
        self.assertEqual(self.request("clear_events", trusted_peer=True, ctx=ACTOR)["error"]["code"],
                         "unknown_command")
        self.assertEqual(self.request("clear_packets", trusted_peer=True, ctx=ACTOR)["result"], {"deleted_count": 1})
        self.journal = Journal(self.path)
        self.assertEqual(self.journal.list_packets({})["records"], [])
        audit, previous = self.journal.list_events({})["records"]
        self.assertEqual((audit["code"], audit["user"], audit["iface"], audit["details"]["deleted_count"]),
                         (411, "admin", "local_cli", 1))
        self.assertEqual(previous["code"], 500)

    def test_failed_audit_rolls_back_packet_clear(self):
        self.journal.log_packet(PACKET)
        with closing(self.journal.connect()) as connection, connection:
            connection.execute("""
                CREATE TRIGGER reject_clear_audit BEFORE INSERT ON events
                WHEN json_extract(NEW.payload, '$.code') = 411
                BEGIN SELECT RAISE(ABORT, 'audit failed'); END
            """)
        with self.assertLogs("fw-log", level="ERROR"):
            reply = self.request("clear_packets", trusted_peer=True, ctx=ACTOR)
        self.assertEqual(reply["error"]["code"], "storage_error")
        self.assertEqual(len(self.journal.list_packets({})["records"]), 1)
        self.assertEqual(self.journal.list_events({})["records"], [])

    def test_limits_and_rotation_persist_across_restart(self):
        for _ in range(3):
            self.journal.log_event(EVENT)
            self.journal.log_packet(PACKET)
        values = {"event_limit": 2, "packet_limit": 1}
        self.assertEqual(self.request("set_params", values, trusted_peer=True, ctx=ACTOR)["result"], values)
        self.journal = Journal(self.path)
        self.assertEqual(self.request("get_params")["result"], values)
        self.assertEqual([row["record_id"] for row in self.journal.list_packets({})["records"]], [3])
        audit, change = self.journal.list_events({})["records"]
        self.assertEqual((audit["code"], change["code"]), (600, 416))
        self.assertEqual(audit["details"]["deleted_count"], {"events": 3, "packets": 2})
        self.assertEqual(self.request("clear_packets", trusted_peer=True, ctx=ACTOR)["result"], {"deleted_count": 1})
        self.assertEqual([row["code"] for row in self.journal.list_events({})["records"]], [600, 411])

    def test_invalid_partial_limits_preserve_prior_settings(self):
        invalid_limits = ({}, {"event_limit": 1}, {"packet_limit": True}, {"packet_limit": 1_000_001})
        invalid_sizes = ({"max_bytes": value} for value in (0, -1, True, 1.5, "10", 1 << 63))
        for params in (*invalid_limits, *invalid_sizes):
            with self.subTest(params=params):
                reply = self.request("set_params", params, trusted_peer=True, ctx=ACTOR)
                self.assertEqual(reply["error"]["code"], "invalid_params")
        self.assertEqual(self.request("get_params")["result"], {"event_limit": 10_000, "packet_limit": 100_000})

    def test_byte_limit_applies_to_each_journal_and_persists_until_disabled(self):
        for _ in range(10):
            self.journal.log_event(EVENT)
            self.journal.log_packet(PACKET)
        cap = 1200
        reply = self.request("set_params", {"max_bytes": cap}, trusted_peer=True, ctx=ACTOR)
        self.assertEqual(reply["result"]["max_bytes"], cap)
        self.journal = Journal(self.path)
        self.assertEqual(self.request("get_params")["result"]["max_bytes"], cap)
        latest_notice = self.journal.list_events({})["records"][0]
        self.assertEqual(latest_notice["code"], 600)
        self.assertEqual(latest_notice["details"]["deleted_count"], {
            "events": 12 - len(self.journal.list_events({})["records"]),
            "packets": 10 - len(self.journal.list_packets({})["records"]),
        })
        self.assertEqual(self.journal.list_packets({})["records"][0]["record_id"], 10)
        packet_bytes, event_bytes = self.payload_totals()
        self.assertGreater(packet_bytes + event_bytes, cap)
        self.assertLessEqual(max(packet_bytes, event_bytes), cap)

        self.journal.log_packet(PACKET)
        self.journal.log_event(EVENT)
        self.assertLessEqual(max(self.payload_totals()), cap)
        reply = self.request("set_params", {"packet_limit": 15}, trusted_peer=True, ctx=ACTOR)
        self.assertEqual(reply["result"]["max_bytes"], cap)
        reply = self.request("set_params", {"max_bytes": None}, trusted_peer=True, ctx=ACTOR)
        self.assertEqual(reply["result"], {"event_limit": 10_000, "packet_limit": 15})
        for _ in range(20):
            self.journal.log_packet(PACKET)
        self.assertEqual(len(self.journal.list_packets({})["records"]), 15)
        self.assertGreater(self.payload_totals()[0], cap)

    def test_opening_legacy_database_counts_existing_unicode_payload_bytes(self):
        path = self.path.with_name("legacy.sqlite3")
        payload = json.dumps({**PACKET, "in_port": "вход" * 100}, ensure_ascii=False, separators=(",", ":"))
        with closing(sqlite3.connect(path)) as connection, connection:
            connection.execute("""
                CREATE TABLE packets (
                    record_id INTEGER PRIMARY KEY AUTOINCREMENT, time_utc TEXT NOT NULL, payload TEXT NOT NULL
                )
            """)
            connection.executemany("INSERT INTO packets(time_utc, payload) VALUES (?, ?)",
                                   [(PACKET["time"], payload)] * 2)
        self.journal = Journal(path)
        self.assertNotIn("max_bytes", self.journal.get_params({}))
        self.assertEqual(self.payload_totals()[0], 2 * len(payload.encode("utf-8")))
        self.journal.set_params({"max_bytes": 2 * len(payload)}, ACTOR)
        self.assertEqual([row["record_id"] for row in self.journal.list_packets({})["records"]], [2])
        self.assertEqual(self.payload_totals()[0], len(payload.encode("utf-8")))

    def test_cap_smaller_than_one_record_does_not_repeat_rotation(self):
        self.journal.set_params({"max_bytes": 1}, ACTOR)
        self.journal.log_event(EVENT)
        self.journal.log_packet(PACKET)
        self.assertEqual(self.payload_totals(), (0, 0))
        self.assertEqual(self.journal.list_events({})["records"], [])
        self.assertEqual(self.journal.list_packets({})["records"], [])

    def test_failed_rotation_audit_rolls_back_byte_limit_and_eviction(self):
        for _ in range(10):
            self.journal.log_packet(PACKET)
        before = self.payload_totals()
        with closing(self.journal.connect()) as connection, connection:
            connection.execute("""
                CREATE TRIGGER reject_rotation_audit BEFORE INSERT ON events
                WHEN json_extract(NEW.payload, '$.code') = 600
                BEGIN SELECT RAISE(ABORT, 'audit failed'); END
            """)
        with self.assertLogs("fw-log", level="ERROR"):
            reply = self.request("set_params", {"max_bytes": 1200}, trusted_peer=True, ctx=ACTOR)
        self.assertEqual(reply["error"]["code"], "storage_error")
        self.assertNotIn("max_bytes", self.journal.get_params({}))
        self.assertEqual(self.payload_totals(), before)
        self.assertEqual(self.journal.list_events({})["records"], [])

    def payload_totals(self):
        with closing(self.journal.connect()) as connection:
            return tuple(
                sum(len(body.encode("utf-8")) for body, in connection.execute(f"SELECT payload FROM {table}"))
                for table in ("packets", "events")
            )
