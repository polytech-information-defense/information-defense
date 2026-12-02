"""Read IPv4 forwarding and link information from the local Linux namespace."""

import os
import socket
from dataclasses import dataclass
from struct import Struct, unpack_from


NLMSG_HEADER = Struct("=IHHII")
ROUTE_MESSAGE = Struct("=8BI")
ROUTE_ATTRIBUTE = Struct("=HH")
RTM_GETROUTE = 26
RTM_NEWROUTE = 24
NLM_F_REQUEST = 1
RTN_UNICAST = 1
RTA_DST = 1
RTA_OIF = 4
RTA_GATEWAY = 5
RTA_MULTIPATH = 9
RTA_VIA = 18
RTA_NEWDST = 19
RTA_ENCAP_TYPE = 21
RTA_ENCAP = 22
UNSUPPORTED_NEXTHOP = {RTA_MULTIPATH, RTA_VIA, RTA_NEWDST, RTA_ENCAP_TYPE, RTA_ENCAP}
LOOKUP_SEQUENCE = 1
SIOCGIFFLAGS = 0x8913
SIOCGIFADDR = 0x8915
SIOCGIFHWADDR = 0x8927
IFF_UP = 0x0001
ARPHRD_ETHER = 1
IFNAMSIZ = 16


@dataclass(frozen=True)
class Route:
    ifname: str
    gateway: str | None


def _route_reply(reply: bytes) -> Route | None:
    if len(reply) < NLMSG_HEADER.size + ROUTE_MESSAGE.size:
        return None
    length, kind, _, sequence, _ = NLMSG_HEADER.unpack_from(reply)
    if length != len(reply) or kind != RTM_NEWROUTE or sequence != LOOKUP_SEQUENCE:
        return None
    family, _, _, _, _, _, _, route_kind, _ = ROUTE_MESSAGE.unpack_from(reply, NLMSG_HEADER.size)
    if family != socket.AF_INET or route_kind != RTN_UNICAST:
        return None

    offset = NLMSG_HEADER.size + ROUTE_MESSAGE.size
    attributes = {}
    while offset < length:
        if length - offset < ROUTE_ATTRIBUTE.size:
            return None
        size, attribute = ROUTE_ATTRIBUTE.unpack_from(reply, offset)
        end = offset + size
        aligned_end = offset + ((size + 3) & ~3)
        if size < ROUTE_ATTRIBUTE.size or aligned_end > length or attribute in UNSUPPORTED_NEXTHOP:
            return None
        if attribute in (RTA_OIF, RTA_GATEWAY):
            if size != ROUTE_ATTRIBUTE.size + 4 or attribute in attributes:
                return None
            attributes[attribute] = reply[offset + ROUTE_ATTRIBUTE.size:end]
        offset = aligned_end

    if RTA_OIF not in attributes:
        return None
    (index,) = unpack_from("=I", attributes[RTA_OIF])
    if not index:
        return None
    gateway = attributes.get(RTA_GATEWAY)
    if gateway == b"\x00\x00\x00\x00":
        return None
    gateway_ip = None if gateway is None else socket.inet_ntop(socket.AF_INET, gateway)
    return Route(socket.if_indextoname(index), gateway_ip)


def _read_interface(interface: str, operation: int) -> bytes | None:
    if not isinstance(interface, str):
        return None
    try:
        name = os.fsencode(interface)
        if not 0 < len(name) < IFNAMSIZ or b"\0" in name:
            return None
        import fcntl

        # ifreq has a 16-byte name and a union of up to 24 bytes on 64-bit Linux.
        request = name.ljust(IFNAMSIZ + 24, b"\0")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
            return fcntl.ioctl(control.fileno(), operation, request)
    except (ImportError, OSError, UnicodeError):
        return None


class RouteResolver:
    """Resolve forwarding metadata without caches or modifying network state."""

    def lookup(self, destination: str) -> Route | None:
        try:
            address = socket.inet_pton(socket.AF_INET, destination)
            payload = (
                ROUTE_MESSAGE.pack(socket.AF_INET, 32, 0, 0, 0, 0, 0, 0, 0)
                + ROUTE_ATTRIBUTE.pack(ROUTE_ATTRIBUTE.size + len(address), RTA_DST)
                + address
            )
            request = NLMSG_HEADER.pack(
                NLMSG_HEADER.size + len(payload), RTM_GETROUTE, NLM_F_REQUEST, LOOKUP_SEQUENCE, 0
            ) + payload
            with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as control:
                control.settimeout(0.1)
                control.bind((0, 0))
                control.sendto(request, (0, 0))
                reply, _, flags, peer = control.recvmsg(65536)
                if peer != (0, 0) or flags & socket.MSG_TRUNC:
                    return None
                return _route_reply(reply)
        except (AttributeError, OSError, TypeError, ValueError):
            return None

    def address(self, interface: str) -> str | None:
        data = _read_interface(interface, SIOCGIFADDR)
        if data is None or unpack_from("=H", data, IFNAMSIZ)[0] != socket.AF_INET:
            return None
        return socket.inet_ntop(socket.AF_INET, data[IFNAMSIZ + 4:IFNAMSIZ + 8])

    def mac(self, interface: str) -> bytes | None:
        data = _read_interface(interface, SIOCGIFHWADDR)
        if data is None or unpack_from("=H", data, IFNAMSIZ)[0] != ARPHRD_ETHER:
            return None
        address = data[IFNAMSIZ + 2:IFNAMSIZ + 8]
        return address if any(address) and not address[0] & 1 else None

    def is_up(self, interface: str) -> bool:
        data = _read_interface(interface, SIOCGIFFLAGS)
        return data is not None and bool(unpack_from("=H", data, IFNAMSIZ)[0] & IFF_UP)
