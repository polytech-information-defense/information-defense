"""Приём и передача Ethernet-кадров через сокет Linux AF_PACKET."""

import errno
import logging
import socket
import struct

logger = logging.getLogger(__name__)

ETH_P_ALL = 0x0003
SOL_PACKET = 263
PACKET_ADD_MEMBERSHIP = 1
PACKET_MR_PROMISC = 1
PACKET_IGNORE_OUTGOING = 23
PACKET_OUTGOING = 4
SIOCGIFMTU = 0x8921


class PacketHandler:
    def __init__(self, interface: str):
        self.interface = interface
        self.sock: socket.socket | None = None

    def setup(self):
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        try:
            sock.bind((self.interface, ETH_P_ALL))
            index = socket.if_nametoindex(self.interface)
            membership = struct.pack('=iHH8s', index, PACKET_MR_PROMISC, 0, b'')
            # Режим привязан к сокету и снимается ядром при закрытии сокета.
            sock.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, membership)
            try:
                sock.setsockopt(SOL_PACKET, PACKET_IGNORE_OUTGOING, 1)
            except OSError as error:
                if error.errno not in (errno.ENOPROTOOPT, errno.EINVAL):
                    raise
                # На старых ядрах используем признак PACKET_OUTGOING из recvfrom.
            sock.setblocking(False)
        except OSError:
            sock.close()
            raise
        self.sock = sock

    def receive_packet(self) -> tuple[bytes, tuple] | None:
        if self.sock is None:
            return None
        try:
            frame, address = self.sock.recvfrom(65535 + 14)
        except BlockingIOError:
            return None
        except OSError as error:
            if error.errno != errno.ENETDOWN:
                raise
            # Linux keeps the socket bound and resumes reception when the port returns.
            return None
        if address[2] == PACKET_OUTGOING:
            return None
        return frame, address

    def mtu(self) -> int:
        import fcntl

        if self.sock is None:
            raise OSError('Сокет порта закрыт')
        request = struct.pack('16s24x', self.interface.encode())
        result = fcntl.ioctl(self.sock.fileno(), SIOCGIFMTU, request)
        return struct.unpack_from('=i', result, 16)[0]

    def send_packet(self, frame: bytes) -> bool:
        if self.sock is None:
            return False
        try:
            return self.sock.send(frame) == len(frame)
        except OSError as error:
            logger.warning('Передача через %s не выполнена: %s', self.interface, error)
            return False

    def close(self):
        if self.sock is not None:
            self.sock.close()
            self.sock = None
