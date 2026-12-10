import struct
import unittest
from ipaddress import IPv4Address
from unittest.mock import Mock

from firewall.arp import NeighborTable


OWN_MAC = bytes.fromhex("020000000001")
NEIGHBOR_MAC = bytes.fromhex("020000000002")
OTHER_MAC = bytes.fromhex("020000000004")
OWN_IP = "192.0.2.1"
NEIGHBOR_IP = "192.0.2.2"


def reply(*, sender_mac=NEIGHBOR_MAC, sender_ip=NEIGHBOR_IP, target_mac=OWN_MAC,
          target_ip=OWN_IP, ethernet_dst=None, ethernet_src=None, operation=2, header=(1, 0x0800, 6, 4)):
    arp = struct.pack("!HHBBH6s4s6s4s", *header, operation, sender_mac, IPv4Address(sender_ip).packed,
                      target_mac, IPv4Address(target_ip).packed)
    return (ethernet_dst or target_mac) + (ethernet_src or sender_mac) + b"\x08\x06" + arp


class NeighborTableTest(unittest.TestCase):
    def setUp(self):
        self.time = 0.0
        self.table = NeighborTable(capacity=2, clock=lambda: self.time)
        self.send = Mock(return_value=True)

    def resolve(self, *, port="port1", next_hop=NEIGHBOR_IP, source_ip=OWN_IP, source_mac=OWN_MAC):
        resolved = Mock()
        drop = Mock()
        self.table.resolve(port, next_hop, source_ip, source_mac, self.send, resolved, drop)
        return resolved, drop

    def test_request_coalescing_and_independent_waiter_deadlines(self):
        first = self.resolve()
        self.time = 0.4
        others = [self.resolve(), self.resolve()]
        burst = self.resolve()
        burst[0].assert_not_called()
        burst[1].assert_called_once_with()
        self.send.assert_called_once()
        frame = self.send.call_args.args[0]
        self.assertEqual(frame, bytes.fromhex("ffffffffffff0200000000010806"
                                             "0001080006040001020000000001c0000201"
                                             "000000000000c0000202"))

        self.time = 1.0
        self.table.expire()
        first[0].assert_not_called()
        first[1].assert_called_once_with()
        self.assertTrue(self.table.receive("port1", reply() + bytes(18)))
        for resolved, drop in others:
            resolved.assert_called_once_with(NEIGHBOR_MAC)
            drop.assert_not_called()
        cached = self.resolve()
        cached[0].assert_called_once_with(NEIGHBOR_MAC)
        cached[1].assert_not_called()
        self.send.assert_called_once()

    def test_valid_reply_must_match_scoped_ethernet_and_arp_addresses(self):
        self.assertFalse(self.table.receive("port1", reply()))
        resolved, drop = self.resolve()
        self.assertFalse(self.table.receive("port2", reply()))
        miss = (
            reply()[:-1], reply() + bytes(19), reply(target_ip="192.0.2.3"), reply(sender_ip="192.0.2.5"),
            reply(target_mac=OTHER_MAC), reply(ethernet_src=OTHER_MAC), reply(ethernet_dst=OTHER_MAC),
            reply(sender_mac=b"\xff" * 6), reply(sender_mac=b"\0" * 6), reply(sender_mac=OWN_MAC),
            reply(sender_ip="224.0.0.1"), reply(operation=1), reply(header=(1, 0x0800, 5, 4)),
            reply(header=(2, 0x0800, 6, 4)), reply(header=(1, 0x86DD, 6, 4)),
        )
        for frame in miss:
            with self.subTest(frame=frame.hex()):
                self.assertFalse(self.table.receive("port1", frame))
        resolved.assert_not_called()
        drop.assert_not_called()
        self.assertTrue(self.table.receive("port1", reply()))
        resolved.assert_called_once_with(NEIGHBOR_MAC)
        self.assertFalse(self.table.receive("port1", reply(sender_mac=OTHER_MAC)))
        self.resolve()[0].assert_called_once_with(NEIGHBOR_MAC)

    def test_cache_expires_and_late_reply_cannot_reopen_expired_scope(self):
        first = self.resolve()
        self.time = 1.0
        self.assertFalse(self.table.receive("port1", reply()))
        first[0].assert_not_called()
        first[1].assert_called_once_with()
        second = self.resolve()
        self.assertTrue(self.table.receive("port1", reply()))
        second[0].assert_called_once_with(NEIGHBOR_MAC)
        self.time = 60.999
        self.resolve()[0].assert_called_once_with(NEIGHBOR_MAC)
        self.time = 61.0
        self.assertFalse(self.table.receive("port1", reply()))
        self.resolve()[0].assert_not_called()
        self.assertEqual(self.send.call_count, 3)

    def test_global_bound_and_version_clear_drop_pending_and_forget_cache(self):
        self.resolve()
        self.assertTrue(self.table.receive("port1", reply()))
        pending = self.resolve(port="port2")
        rejected = self.resolve(next_hop="192.0.2.3")
        rejected[1].assert_called_once_with()
        self.assertEqual(self.send.call_count, 2)

        self.table.clear()
        pending[0].assert_not_called()
        pending[1].assert_called_once_with()
        self.assertFalse(self.table.receive("port1", reply()))
        self.assertFalse(self.table.receive("port2", reply()))
        self.resolve()[0].assert_not_called()
        self.assertEqual(self.send.call_count, 3)

    def test_expired_entries_free_capacity_for_another_neighbor(self):
        first = self.resolve()
        second = self.resolve(port="port2")
        self.time = 1.0
        third = self.resolve(next_hop="192.0.2.3")
        first[1].assert_called_once_with()
        second[1].assert_called_once_with()
        third[1].assert_not_called()
        self.assertEqual(self.send.call_count, 3)

    def test_new_interface_identity_cancels_pending_resolution(self):
        stale = self.resolve()
        fresh = self.resolve(source_ip="192.0.2.11", source_mac=OTHER_MAC)
        stale[0].assert_not_called()
        stale[1].assert_called_once_with()
        self.assertFalse(self.table.receive("port1", reply()))
        self.assertTrue(self.table.receive("port1", reply(target_ip="192.0.2.11", target_mac=OTHER_MAC)))
        fresh[0].assert_called_once_with(NEIGHBOR_MAC)
        fresh[1].assert_not_called()

    def test_request_send_failure_cancels_waiter_immediately_and_allows_retry(self):
        self.send.side_effect = [OSError(), False, True]
        for _ in range(2):
            resolved, drop = self.resolve()
            resolved.assert_not_called()
            drop.assert_called_once_with()
            self.assertFalse(self.table.receive("port1", reply()))
        resolved, drop = self.resolve()
        self.assertTrue(self.table.receive("port1", reply()))
        resolved.assert_called_once_with(NEIGHBOR_MAC)
        drop.assert_not_called()

    def test_rejects_nonunicast_and_invalid_interface_values_without_sending(self):
        for kwargs in ({"next_hop": "224.0.0.1"}, {"next_hop": "255.255.255.255"}, {"next_hop": "::1"},
                       {"next_hop": OWN_IP}, {"source_ip": None}, {"source_ip": "0.0.0.0"},
                       {"source_mac": bytes.fromhex("010000000001")}, {"source_mac": b"\x02"}):
            with self.subTest(kwargs=kwargs):
                resolved, drop = self.resolve(**kwargs)
                resolved.assert_not_called()
                drop.assert_called_once_with()
        self.send.assert_not_called()
