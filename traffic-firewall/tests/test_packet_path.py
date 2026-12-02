import socket
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, call

from firewall.egress import fragment_for_mtu
from firewall.fragments import Reassembler
from firewall.ipv4 import checksum
from firewall.main import FirewallDaemon


ETHERNET = bytes.fromhex("0200000000020200000000010800")
SOURCE = "192.0.2.10"
DESTINATION = "192.0.2.20"


def frame(payload, protocol, *, source=SOURCE, destination=DESTINATION, flags=0):
    header = bytearray(struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 10, flags, 64, protocol, 0,
        socket.inet_aton(source), socket.inet_aton(destination),
    ))
    struct.pack_into("!H", header, 10, checksum(header))
    return ETHERNET + bytes(header) + payload


def udp(payload, *, flags=0):
    return frame(struct.pack("!HHHH", 51000, 9000, 8 + len(payload), 0) + payload, 17, flags=flags)


class PacketPathTest(unittest.TestCase):
    def setUp(self):
        state = tempfile.TemporaryDirectory()
        self.addCleanup(state.cleanup)
        path = Path(state.name)
        self.daemon = FirewallDaemon(
            {"port1": "src", "port2": "dst"}, path / "config.json", path / "filter.sock", path / "log.sock",
            integrity_controlled=True,
        )
        self.daemon.api_server.emergency = False
        self.daemon.journal.enqueue = Mock()
        for port in self.daemon.ports:
            self.daemon.packet_handlers[port] = Mock()
            self.daemon.packet_handlers[port].mtu.return_value = 1500
        self.egress = self.daemon.packet_handlers["port2"]

    def policy(self, kind, **rule):
        api = self.daemon.api_server
        result = api.request({"id": 1, "command": "add_rule", "params": {
            "expected_version": self.daemon.policy_engine.policy_version, "rule": {"type": kind, **rule},
        }})
        self.assertEqual(result["status"], "ok", result)

    def allow(self, **criteria):
        self.policy("filter", action="forward", out_ifaces=["port2"],
                    criteria={"in_ifaces": ["port1"], **criteria}, log=True)
        self.daemon.journal.enqueue.reset_mock()

    def test_bad_lengths_and_checksum_drop_before_policy(self):
        self.allow()
        valid = udp(b"check")
        bad_checksum = valid[:22] + b"\x00" + valid[23:]
        tcp = struct.pack("!HHII", 51000, 80, 0, 0) + bytes.fromhex("f002000000000000")
        invalid = (
            b"too short", bad_checksum, valid[:-1], frame(bytes.fromhex("0009000800090000"), 17),
            frame(tcp, 6), frame(b"\x08\x00\x00\x00", 1),
        )
        for data in invalid:
            self.daemon.process_frame(data, "port1")
        self.assertEqual(self.daemon.api_server.parse_errors, {"port1": len(invalid), "port2": 0})
        self.egress.send_packet.assert_not_called()
        self.daemon.journal.enqueue.assert_not_called()

        self.daemon.process_frame(valid + b"padding", "port1")
        self.egress.send_packet.assert_called_once_with(valid)

    def test_arps_use_only_link_criteria_and_bypass_nat(self):
        self.policy("dnat", to_ip="198.51.100.10")
        self.allow(src_mac="02:00:00:00:00:01")
        arp = ETHERNET[:12] + b"\x08\x06" + bytes(28)
        self.daemon.process_frame(arp, "port1")
        self.egress.send_packet.assert_called_once_with(arp)
        command, record = self.daemon.journal.enqueue.call_args.args
        self.assertEqual(command, "log_packet")
        self.assertEqual(record["protocols"], ["Ethernet", "ARP"])
        self.assertIsNone(record["original"])
        self.assertIsNone(record["translated"])
        self.assertEqual(record["dnat_rule_id"], 0)

    def test_ingress_reassembly_precedes_policy_and_df_drop_is_logged_once(self):
        self.allow(proto="udp", dst_port=9000)
        complete = udp(bytes(range(150)))
        fragments = fragment_for_mtu(complete, 76)
        self.egress.mtu.return_value = 92
        for part in reversed(fragments[1:]):
            self.daemon.process_frame(part, "port1")
        self.egress.send_packet.assert_not_called()
        self.daemon.journal.enqueue.assert_not_called()
        self.daemon.process_frame(fragments[0], "port1")
        emitted = [entry.args[0] for entry in self.egress.send_packet.call_args_list]
        self.assertGreater(len(emitted), 1)
        assembly = Reassembler()
        rebuilt = [data for part in emitted if (data := assembly.accept(part, "port2")) is not None]
        self.assertEqual(rebuilt, [complete])
        self.assertEqual(self.daemon.journal.enqueue.call_count, 1)

        self.egress.send_packet.reset_mock()
        self.daemon.journal.enqueue.reset_mock()
        self.daemon.process_frame(udp(bytes(range(150)), flags=0x4000), "port1")
        self.egress.send_packet.assert_not_called()
        self.assertEqual(self.daemon.journal.enqueue.call_args.args[1]["action"], "drop")
        self.assertEqual(self.daemon.journal.enqueue.call_count, 1)

    def test_integrity_blocking_discards_incomplete_assembly(self):
        self.allow()
        first, last = fragment_for_mtu(udp(bytes(range(70))), 68)
        self.daemon.process_frame(first, "port1")
        for enabled in (True, False):
            request = {"id": 1, "command": "set_emergency", "params": {"enabled": enabled},
                       "ctx": {"subsystem": "integrity"}}
            self.assertEqual(self.daemon.api_server.request(request)["status"], "ok")
        self.daemon.process_frame(last, "port1")
        self.egress.send_packet.assert_not_called()
        self.daemon.journal.enqueue.assert_not_called()

    def test_echo_reply_uses_the_state_created_by_the_request(self):
        self.policy("filter", action="forward", out_ifaces=["port2"],
                    criteria={"in_ifaces": ["port1"], "proto": "icmp"}, stateful=True)
        self.daemon.api_server.connections.settings["enabled"] = True
        ingress = self.daemon.packet_handlers["port1"]
        request = frame(bytes.fromhex("08000000002a0001"), 1)
        reply = frame(bytes.fromhex("00000000002a0001"), 1, source=DESTINATION, destination=SOURCE)
        self.daemon.process_frame(request, "port1")
        self.daemon.process_frame(reply, "port2")
        self.assertEqual(self.egress.send_packet.call_args_list, [call(request)])
        self.assertEqual(ingress.send_packet.call_args_list, [call(reply)])
        self.assertEqual(self.daemon.api_server.connections.snapshot()[0]["icmp_id"], 42)
