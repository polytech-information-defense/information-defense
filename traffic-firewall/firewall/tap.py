"""Непостоянный Linux TAP для передачи Ethernet-кадров в стек изделия."""

import errno
import logging
import os
import re
import socket
import struct
import sys

logger = logging.getLogger(__name__)

TUNSETIFF = 0x400454CA
IFF_TAP = 0x0002
IFF_NO_PI = 0x1000
IFF_TUN_EXCL = 0x8000
IFF_UP = 0x0001
SIOCGIFFLAGS = 0x8913
SIOCSIFFLAGS = 0x8914
SIOCSIFHWADDR = 0x8924
ARPHRD_ETHER = 1
IFNAMSIZ = 16
IFREQ_SIZE = 40 if struct.calcsize('P') == 8 else 32
MAX_FRAME_SIZE = 65535 + 14
INTERFACE_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}')
MAC_ADDRESS = re.compile(r'(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}')


class TapHandler:
    def __init__(self, name: str, mac: str):
        if not isinstance(name, str) or INTERFACE_NAME.fullmatch(name) is None:
            raise ValueError('Недопустимое имя интерфейса TAP')
        if not isinstance(mac, str) or MAC_ADDRESS.fullmatch(mac) is None:
            raise ValueError('Для TAP требуется MAC-адрес порта Ethernet')
        address = bytes.fromhex(mac.replace(':', ''))
        if address[0] & 1 or not any(address):
            raise ValueError('Для TAP требуется индивидуальный ненулевой MAC-адрес')
        self.name = name
        self._name = name.encode('ascii')
        self._mac = address
        self._fd: int | None = None

    def _ifreq(self, value: bytes = b'') -> bytes:
        return struct.pack('16s', self._name) + value.ljust(IFREQ_SIZE - IFNAMSIZ, b'\0')

    def setup(self):
        if sys.platform != 'linux':
            raise OSError('TAP поддерживается на Linux')
        if self._fd is not None:
            raise RuntimeError('TAP уже открыт')
        import fcntl

        flags = IFF_TAP | IFF_NO_PI | IFF_TUN_EXCL
        request = bytearray(self._ifreq(struct.pack('=H', flags)))
        fd = os.open('/dev/net/tun', os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            fcntl.ioctl(fd, TUNSETIFF, request, True)
            if request[:IFNAMSIZ].split(b'\0', 1)[0] != self._name:
                raise OSError('Ядро не подтвердило имя TAP')
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
                interface = control.fileno()
                address = struct.pack('=H6s', ARPHRD_ETHER, self._mac)
                fcntl.ioctl(interface, SIOCSIFHWADDR, self._ifreq(address))
                result = fcntl.ioctl(interface, SIOCGIFFLAGS, self._ifreq())
                current_flags = struct.unpack_from('=H', result, IFNAMSIZ)[0]
                fcntl.ioctl(interface, SIOCSIFFLAGS, self._ifreq(struct.pack('=H', current_flags | IFF_UP)))
        except BaseException:
            # Без TUNSETPERSIST закрытие последнего дескриптора удаляет TAP.
            os.close(fd)
            raise
        self._fd = fd

    def fileno(self) -> int:
        return -1 if self._fd is None else self._fd

    def receive_packet(self) -> bytes | None:
        if self._fd is None:
            return None
        try:
            return os.read(self._fd, MAX_FRAME_SIZE) or None
        except OSError as error:
            if error.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR, errno.ENETDOWN):
                return None
            raise

    def send_packet(self, frame: bytes) -> bool:
        if self._fd is None or not frame:
            return False
        try:
            return os.write(self._fd, frame) == len(frame)
        except OSError as error:
            logger.warning('Передача через TAP %s не выполнена: %s', self.name, error)
            return False

    def close(self):
        if self._fd is not None:
            fd, self._fd = self._fd, None
            os.close(fd)
