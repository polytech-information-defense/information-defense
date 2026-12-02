import socket
import struct
import sys
import unittest
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import Mock, patch

from firewall import routing


def attribute(kind, value):
    size = 4 + len(value)
    return struct.pack("=HH", size, kind) + value + bytes((-size) % 4)


def route_reply(*attributes, route_kind=1, sequence=routing.LOOKUP_SEQUENCE):
    payload = struct.pack("=8BI", socket.AF_INET, 32, 0, 0, 254, 0, 0, route_kind, 0)
    payload += b"".join(attributes)
    return struct.pack("=IHHII", 16 + len(payload), 24, 0, sequence, 77) + payload


def ioctl_reply(family_or_flags, value=b""):
    return bytes(16) + struct.pack("=H", family_or_flags) + value.ljust(22, b"\0")


class RouteLookupTest(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.resolver = routing.RouteResolver()
        self.create_socket = stack.enter_context(patch.object(socket, "socket"))
        self.netlink = self.create_socket.return_value.__enter__.return_value
        stack.enter_context(patch.object(socket, "if_indextoname", return_value="svc2", create=True))
        stack.enter_context(patch.object(socket, "AF_NETLINK", 16, create=True))
        stack.enter_context(patch.object(socket, "NETLINK_ROUTE", 0, create=True))
        stack.enter_context(patch.object(socket, "MSG_TRUNC", 32, create=True))
        self.oif = attribute(4, struct.pack("=I", 7))

    def kernel_reply(self, payload, *, flags=0, peer=(0, 0)):
        self.netlink.recvmsg.return_value = (payload, [], flags, peer)

    def test_sends_destination_only_and_resolves_gateway_to_ifname(self):
        self.kernel_reply(route_reply(self.oif, attribute(5, b"\xc0\x00\x02\x01")))
        self.assertEqual(self.resolver.lookup("198.51.100.2"), routing.Route("svc2", "192.0.2.1"))
        self.netlink.bind.assert_called_once_with((0, 0))
        request, peer = self.netlink.sendto.call_args.args
        self.assertEqual(peer, (0, 0))
        self.assertEqual(struct.unpack_from("=IHHII", request), (36, 26, 1, 1, 0))
        self.assertEqual(struct.unpack_from("=8BI", request, 16), (socket.AF_INET, 32, 0, 0, 0, 0, 0, 0, 0))
        self.assertEqual(request[28:], attribute(1, b"\xc6\x33\x64\x02"))
        socket.if_indextoname.assert_called_once_with(7)

    def test_connected_route_has_no_gateway(self):
        self.kernel_reply(route_reply(attribute(15, struct.pack("=I", 254)), self.oif))
        self.assertEqual(self.resolver.lookup("192.0.2.2"), routing.Route("svc2", None))

    def test_rejects_non_unicast_malformed_or_unsupported_route(self):
        replies = (
            route_reply(self.oif, route_kind=2),
            route_reply(self.oif, route_kind=6),
            route_reply(),
            route_reply(self.oif, sequence=2),
            route_reply(self.oif)[:-1],
            route_reply(attribute(4, b"\x01")),
            route_reply(self.oif, self.oif),
            route_reply(self.oif, attribute(5, bytes(4))),
            route_reply(self.oif, attribute(18, b"\x0a\x00" + bytes(16))),
        )
        for reply in replies:
            with self.subTest(reply=reply):
                self.kernel_reply(reply)
                self.assertIsNone(self.resolver.lookup("192.0.2.2"))

    def test_rejects_non_kernel_or_truncated_response_and_timeout(self):
        for flags, peer in ((0, (1234, 0)), (socket.MSG_TRUNC, (0, 0))):
            self.kernel_reply(route_reply(self.oif), flags=flags, peer=peer)
            self.assertIsNone(self.resolver.lookup("192.0.2.2"))
        self.netlink.recvmsg.side_effect = TimeoutError
        self.assertIsNone(self.resolver.lookup("192.0.2.2"))

    def test_invalid_destination_is_rejected_without_opening_socket(self):
        for destination in ("invalid", "2001:db8::1", "192.0.2.1\0"):
            self.assertIsNone(self.resolver.lookup(destination))
        self.create_socket.assert_not_called()


class InterfaceLookupTest(unittest.TestCase):
    def setUp(self):
        self.resolver = routing.RouteResolver()
        stack = ExitStack()
        self.addCleanup(stack.close)
        create_socket = stack.enter_context(patch.object(socket, "socket"))
        create_socket.return_value.__enter__.return_value.fileno.return_value = 11
        self.ioctl = Mock()
        stack.enter_context(patch.dict(sys.modules, {"fcntl": SimpleNamespace(ioctl=self.ioctl)}))

    def test_reads_ipv4_mac_and_admin_state(self):
        self.ioctl.side_effect = [
            ioctl_reply(socket.AF_INET, b"\0\0\xc0\x00\x02\x02"),
            ioctl_reply(1, bytes.fromhex("020000000001")),
            ioctl_reply(1),
            ioctl_reply(0),
        ]
        self.assertEqual(self.resolver.address("svc1"), "192.0.2.2")
        self.assertEqual(self.resolver.mac("eth1"), bytes.fromhex("020000000001"))
        self.assertTrue(self.resolver.is_up("svc1"))
        self.assertFalse(self.resolver.is_up("svc1"))
        self.assertEqual([(fd, op) for fd, op, _ in (call.args for call in self.ioctl.call_args_list)], [
            (11, 0x8915), (11, 0x8927), (11, 0x8913), (11, 0x8913),
        ])
        self.assertEqual(self.ioctl.call_args.args[2], b"svc1".ljust(40, b"\0"))

    def test_invalid_interface_and_ioctl_error_fail_closed(self):
        self.assertIsNone(self.resolver.address("verylongifname1234"))
        self.assertIsNone(self.resolver.mac("svc1\0other"))
        self.ioctl.assert_not_called()
        self.ioctl.side_effect = OSError
        self.assertIsNone(self.resolver.address("missing"))
        self.assertIsNone(self.resolver.mac("missing"))
        self.assertFalse(self.resolver.is_up("missing"))


if __name__ == "__main__":
    unittest.main()
