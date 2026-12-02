import json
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
        for params in ({}, {"event_limit": 1}, {"packet_limit": True}, {"packet_limit": 1_000_001}):
            with self.subTest(params=params):
                reply = self.request("set_params", params, trusted_peer=True, ctx=ACTOR)
                self.assertEqual(reply["error"]["code"], "invalid_params")
        self.assertEqual(self.request("get_params")["result"], {"event_limit": 10_000, "packet_limit": 100_000})
