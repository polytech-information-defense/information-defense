import errno
import os
import select
import socket
import struct
import sys
import time
import unittest
from contextlib import ExitStack
from unittest.mock import MagicMock, Mock, patch

from firewall import tap


class TestTapHandler(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.handler = tap.TapHandler('labtap0', '02:00:00:00:00:42')
        self.open = stack.enter_context(patch.object(tap.os, 'open', return_value=55))
        self.close = stack.enter_context(patch.object(tap.os, 'close'))
        stack.enter_context(patch.object(tap.os, 'O_NONBLOCK', 0x800, create=True))
        stack.enter_context(patch.object(tap.os, 'O_CLOEXEC', 0x80000, create=True))
        stack.enter_context(patch.object(tap.sys, 'platform', 'linux'))
        control = stack.enter_context(patch.object(tap.socket, 'socket', MagicMock()))
        control.return_value.__enter__.return_value.fileno.return_value = 56
        self.ioctl = Mock(side_effect=self._kernel_ioctl)
        stack.enter_context(patch.dict(sys.modules, {'fcntl': Mock(ioctl=self.ioctl)}))

    @staticmethod
    def _kernel_ioctl(fd, operation, request, mutate=False):
        if operation == tap.SIOCGIFFLAGS:
            flags = bytearray(request)
            struct.pack_into('=H', flags, tap.IFNAMSIZ, 0x1000)
            return bytes(flags)
        return 0

    def test_setup_sets_exact_name_mac_and_preserves_flags(self):
        self.assertEqual(self.handler.fileno(), -1)
        self.handler.setup()
        self.assertEqual(self.handler.fileno(), 55)
        self.open.assert_called_once_with('/dev/net/tun', os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC)
        calls = self.ioctl.call_args_list
        self.assertEqual([call.args[:2] for call in calls], [
            (55, tap.TUNSETIFF), (56, tap.SIOCSIFHWADDR),
            (56, tap.SIOCGIFFLAGS), (56, tap.SIOCSIFFLAGS),
        ])
        self.assertTrue(all(call.args[2][:tap.IFNAMSIZ].rstrip(b'\0') == b'labtap0' for call in calls))
        self.assertEqual(struct.unpack_from('=H', calls[0].args[2], tap.IFNAMSIZ)[0],
                         tap.IFF_TAP | tap.IFF_NO_PI | tap.IFF_TUN_EXCL)
        self.assertEqual(struct.unpack_from('=H6s', calls[1].args[2], tap.IFNAMSIZ),
                         (tap.ARPHRD_ETHER, b'\x02\0\0\0\0\x42'))
        self.assertEqual(struct.unpack_from('=H', calls[3].args[2], tap.IFNAMSIZ)[0], 0x1000 | tap.IFF_UP)
        with self.assertRaises(RuntimeError):
            self.handler.setup()
        self.handler.close()
        self.handler.close()
        self.assertEqual(self.handler.fileno(), -1)
        self.close.assert_called_once_with(55)

    def test_setup_failure_closes_fd(self):
        for operation, number in ((tap.TUNSETIFF, errno.EBUSY), (tap.SIOCSIFHWADDR, errno.EPERM)):
            with self.subTest(operation=operation):
                self.close.reset_mock()

                def ioctl(fd, requested, request, mutate=False):
                    if requested == operation:
                        raise OSError(number, 'ioctl failed')
                    return self._kernel_ioctl(fd, requested, request, mutate)

                self.ioctl.side_effect = ioctl
                with self.assertRaises(OSError) as raised:
                    self.handler.setup()
                self.assertEqual(raised.exception.errno, number)
                self.assertEqual(self.handler.fileno(), -1)
                self.close.assert_called_once_with(55)

    def test_read_and_send_nonblocking(self):
        self.assertIsNone(self.handler.receive_packet())
        self.assertFalse(self.handler.send_packet(b'frame'))
        self.handler.setup()
        with patch.object(tap.os, 'read', side_effect=[BlockingIOError(errno.EAGAIN, ''), b'frame']) as read:
            self.assertIsNone(self.handler.receive_packet())
            self.assertEqual(self.handler.receive_packet(), b'frame')
            read.assert_called_with(55, tap.MAX_FRAME_SIZE)
        with patch.object(tap.os, 'write', side_effect=[5, 2, BlockingIOError(errno.EAGAIN, '')]) as write:
            self.assertTrue(self.handler.send_packet(b'frame'))
            self.assertFalse(self.handler.send_packet(b'frame'))
            with self.assertLogs('firewall.tap', level='WARNING'):
                self.assertFalse(self.handler.send_packet(b'frame'))
            self.assertFalse(self.handler.send_packet(b''))
            self.assertEqual(write.call_count, 3)
        self.handler.close()

    def test_rejects_templates_and_nonindividual_mac(self):
        for name, mac in [('lab%d', '02:00:00:00:00:42'), ('labtap0', 'ff:ff:ff:ff:ff:ff')]:
            with self.subTest(name=name, mac=mac), self.assertRaises(ValueError):
                tap.TapHandler(name, mac)
        self.open.assert_not_called()


class TestTapKernel(unittest.TestCase):
    def test_exact_mac_and_bidirectional_ethernet_in_private_namespace(self):
        if sys.platform != 'linux' or os.geteuid() != 0 or not os.path.exists('/dev/net/tun'):
            self.skipTest('requires Linux root and /dev/net/tun')
        if os.path.samestat(os.stat('/proc/self/ns/net'), os.stat('/proc/1/ns/net')):
            self.skipTest('run via unshare --net in a disposable network namespace')

        import fcntl

        name, mac = 'fw-test-tap', '02:00:00:00:00:42'
        handler = tap.TapHandler(name, mac)
        handler.setup()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
                request = struct.pack('16s', name.encode()) + bytes(tap.IFREQ_SIZE - tap.IFNAMSIZ)
                hwaddr = fcntl.ioctl(control.fileno(), 0x8927, request)
                self.assertEqual(hwaddr[18:24], bytes.fromhex(mac.replace(':', '')))
                flags = fcntl.ioctl(control.fileno(), tap.SIOCGIFFLAGS, request)
                self.assertTrue(struct.unpack_from('=H', flags, tap.IFNAMSIZ)[0] & tap.IFF_UP)
            protocol = 0x88B5
            ethernet = bytes.fromhex('02000000004202000000004388b5')
            to_tap = ethernet + b'kernel-egress'.ljust(46, b'\0')
            to_kernel = ethernet + b'kernel-ingress'.ljust(46, b'\0')
            with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(protocol)) as raw:
                raw.bind((name, protocol))
                raw.settimeout(1)
                raw.send(to_tap)
                # Поднятие интерфейса также может вызвать отправку IPv6 multicast.
                deadline = time.monotonic() + 1
                while select.select([handler], [], [], max(0, deadline - time.monotonic()))[0]:
                    if handler.receive_packet() == to_tap:
                        break
                    if time.monotonic() >= deadline:
                        self.fail('TAP did not receive the fixture frame')
                else:
                    self.fail('TAP did not receive the fixture frame')
                self.assertTrue(handler.send_packet(to_kernel))
                self.assertEqual(raw.recv(65535), to_kernel)
        finally:
            handler.close()
        self.assertNotIn(name, dict(socket.if_nameindex()).values())


if __name__ == '__main__':
    unittest.main()
