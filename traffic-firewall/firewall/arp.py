"""Bounded per-port IPv4 neighbor resolution for the software firewall."""

import struct
from collections.abc import Callable
from dataclasses import dataclass, field
from ipaddress import IPv4Address
from math import inf
from time import monotonic


ETH_ARP = b"\x08\x06"
ETH_BROADCAST = b"\xff" * 6
ZERO_MAC = b"\0" * 6
ARP_HEADER = struct.Struct("!HHBBH6s4s6s4s")
ARP_ETHERNET_IPV4 = (1, 0x0800, 6, 4)
ARP_REQUEST = 1
ARP_REPLY = 2
ETHERNET_HEADER = 14
ETHERNET_MIN_FRAME = 60  # Обычный Ethernet-кадр без FCS.
TTL = 60.0
WAIT = 1.0
MAX_PER_NEIGHBOR = 3


def _unicast_mac(mac: bytes) -> bool:
    return isinstance(mac, bytes) and len(mac) == 6 and mac != ZERO_MAC and not mac[0] & 1


def _unicast_ipv4(packed: bytes) -> bool:
    return 0 < packed[0] < 224 and packed[0] != 127


@dataclass
class _Waiter:
    deadline: float
    resolved: Callable[[bytes], None]
    drop: Callable[[], None]


@dataclass
class _Neighbor:
    source_ip: bytes
    source_mac: bytes
    mac: bytes | None = None
    expires: float = 0.0
    waiting: list[_Waiter] = field(default_factory=list)


class NeighborTable:
    """Use under the dataplane lock. Callbacks run synchronously in the caller."""

    def __init__(self, *, capacity: int = 1024, clock: Callable[[], float] = monotonic):
        if type(capacity) is not int or capacity < 1:
            raise ValueError("ARP neighbor capacity must be positive")
        self.capacity = capacity
        self.clock = clock
        self._entries: dict[tuple[str, bytes], _Neighbor] = {}
        self._next_expiration = inf

    def resolve(self, port: str, next_hop: str, source_ip: str, source_mac: bytes,
                send_request: Callable[[bytes], bool], on_resolved: Callable[[bytes], None],
                on_drop: Callable[[], None]) -> None:
        """Resolve directly from cache or wait up to one second for a scoped reply."""
        try:
            target = IPv4Address(next_hop).packed
            source = IPv4Address(source_ip).packed
        except ValueError:
            on_drop()
            return
        if not (_unicast_ipv4(target) and _unicast_ipv4(source) and target != source and _unicast_mac(source_mac)):
            on_drop()
            return

        now = self.clock()
        key = (port, target)
        neighbor = self._active(key, now)
        if neighbor is not None and (neighbor.source_ip, neighbor.source_mac) != (source, source_mac):
            self._remove(key)
            neighbor = None
        if neighbor is not None:
            if neighbor.mac is not None:
                on_resolved(neighbor.mac)
            elif len(neighbor.waiting) == MAX_PER_NEIGHBOR:
                on_drop()
            else:
                neighbor.waiting.append(_Waiter(now + WAIT, on_resolved, on_drop))
            return

        if len(self._entries) >= self.capacity:
            self.expire()
        if len(self._entries) >= self.capacity:
            on_drop()
            return
        deadline = now + WAIT
        self._entries[key] = _Neighbor(source, source_mac, waiting=[_Waiter(deadline, on_resolved, on_drop)])
        self._next_expiration = min(self._next_expiration, deadline)
        arp = ARP_HEADER.pack(*ARP_ETHERNET_IPV4, ARP_REQUEST, source_mac, source, ZERO_MAC, target)
        try:
            sent = send_request(ETH_BROADCAST + source_mac + ETH_ARP + arp)
        except OSError:
            sent = False
        if not sent:
            self._remove(key)

    def receive(self, port: str, frame: bytes) -> bool:
        """Handle a valid scoped reply, leaving forwarding decisions to the caller."""
        if not ETHERNET_HEADER + ARP_HEADER.size <= len(frame) <= ETHERNET_MIN_FRAME or frame[12:14] != ETH_ARP:
            return False
        htype, ptype, hlen, plen, operation, sender_mac, sender_ip, target_mac, target_ip = (
            ARP_HEADER.unpack_from(frame, ETHERNET_HEADER)
        )
        if (htype, ptype, hlen, plen) != ARP_ETHERNET_IPV4 or operation != ARP_REPLY:
            return False
        if not _unicast_mac(sender_mac) or not _unicast_ipv4(sender_ip) or frame[6:12] != sender_mac:
            return False

        now = self.clock()
        key = (port, sender_ip)
        neighbor = self._active(key, now)
        if neighbor is None or (target_ip, target_mac) != (neighbor.source_ip, neighbor.source_mac):
            return False
        if frame[:6] != target_mac or sender_mac == target_mac:
            return False
        if neighbor.mac is not None and neighbor.mac != sender_mac:
            return False

        waiting, neighbor.waiting = neighbor.waiting, []
        neighbor.mac = sender_mac
        neighbor.expires = now + TTL
        for waiter in waiting:
            waiter.resolved(sender_mac)
        return True

    def _active(self, key: tuple[str, bytes], now: float) -> _Neighbor | None:
        neighbor = self._entries.get(key)
        if neighbor is None:
            return None
        if neighbor.mac is not None:
            if neighbor.expires > now:
                return neighbor
            del self._entries[key]
            return None

        waiting = neighbor.waiting
        neighbor.waiting = [waiter for waiter in waiting if waiter.deadline > now]
        if not neighbor.waiting:
            del self._entries[key]
        for waiter in waiting:
            if waiter.deadline <= now:
                waiter.drop()
        return neighbor if neighbor.waiting else None

    def _remove(self, key: tuple[str, bytes]) -> None:
        neighbor = self._entries.pop(key)
        for waiter in neighbor.waiting:
            waiter.drop()

    def expire(self) -> None:
        now = self.clock()
        if now < self._next_expiration:
            return
        # The earliest deadline controls sweeps in the packet loop and on saturation.
        self._next_expiration = inf
        for key in list(self._entries):
            neighbor = self._active(key, now)
            if neighbor is not None:
                deadline = neighbor.expires if neighbor.mac is not None else neighbor.waiting[0].deadline
                self._next_expiration = min(self._next_expiration, deadline)

    def clear(self) -> None:
        entries, self._entries = self._entries, {}
        self._next_expiration = inf
        for neighbor in entries.values():
            for waiter in neighbor.waiting:
                waiter.drop()
