"""Bounded IPv4 reassembly before NAT, state lookup or policy matching."""

from collections import OrderedDict
from dataclasses import dataclass, field
from struct import Struct, pack_into
from time import monotonic

from .ipv4 import ETHERNET_SIZE, checksum, is_ipv4


MIN_IP_HEADER = 20
MAX_IP_TOTAL = 65535
IP_HEADER = Struct("!BBHHHBBH4s4s")
RESERVED_OR_DF = 0xc000
MORE_FRAGMENTS = 0x2000
OFFSET_MASK = 0x1fff


@dataclass
class _Assembly:
    ingress: str
    deadline: float
    covered: int = 0
    received: int = 0
    end: int | None = None
    first_header: bytes | None = None
    payload: bytearray = field(default_factory=bytearray)

    def append(self, frame: bytes, header_end: int, offset: int, more: bool) -> bytes | None:
        fragment = memoryview(frame)[header_end:]
        last_byte = offset + len(fragment)
        if offset == 0:
            self.first_header = frame[:header_end]
        header_size = MIN_IP_HEADER if self.first_header is None else len(self.first_header) - ETHERNET_SIZE
        if max(last_byte, len(self.payload)) + header_size > MAX_IP_TOTAL:
            raise ValueError("Длина собранной датаграммы превышает 65535 байт")
        if self.end is not None and (not more or last_byte >= self.end):
            raise ValueError("Фрагмент не согласован с концом датаграммы")
        if not more:
            if len(self.payload) > last_byte:
                raise ValueError("Ранее полученный фрагмент выходит за конец датаграммы")
            self.end = last_byte

        # All fragment starts are 8-byte aligned. Only the final fragment may
        # end mid-block, so one bit per block suffices to detect overlap.
        count = (len(fragment) + 7) // 8
        blocks = ((1 << count) - 1) << (offset // 8)
        if self.covered & blocks:
            raise ValueError("Фрагменты датаграммы перекрываются")
        self.covered |= blocks
        if last_byte > len(self.payload):
            self.payload.extend(b"\0" * (last_byte - len(self.payload)))
        self.payload[offset:last_byte] = fragment
        self.received += len(fragment)

        if self.first_header is None or self.end != self.received:
            return None
        header = bytearray(self.first_header)
        pack_into("!H", header, ETHERNET_SIZE + 2, header_size + self.received)
        pack_into("!H", header, ETHERNET_SIZE + 6, 0)
        pack_into("!H", header, ETHERNET_SIZE + 10, 0)
        pack_into("!H", header, ETHERNET_SIZE + 10, checksum(bytes(header[ETHERNET_SIZE:])))
        return bytes(header) + self.payload


class Reassembler:
    """Store one bounded assembly per IPv4 key, with a non-renewable deadline."""

    def __init__(self, clock=monotonic, *, timeout=30, capacity=1024):
        if timeout <= 0 or type(capacity) is not int or capacity <= 0:
            raise ValueError("Тайм-аут и размер таблицы сборки должны быть положительными")
        self.clock = clock
        self.timeout = timeout
        self.capacity = capacity
        self._assemblies: OrderedDict[tuple[bytes, bytes, int, int], _Assembly] = OrderedDict()

    def expire(self) -> None:
        self._expire(self.clock())

    def _expire(self, now: float) -> None:
        while self._assemblies and next(iter(self._assemblies.values())).deadline <= now:
            self._assemblies.popitem(last=False)

    def clear(self) -> None:
        self._assemblies.clear()

    def accept(self, frame: bytes, ingress: str) -> bytes | None:
        """Consume an Ethernet II IPv4 fragment. None means no assembled frame."""
        if len(frame) < ETHERNET_SIZE + MIN_IP_HEADER or not is_ipv4(frame):
            raise ValueError("Ожидается фрагмент IPv4 в кадре Ethernet II")
        vihl, _, total, ident, flags_offset, _, protocol, _, src, dst = IP_HEADER.unpack_from(frame, ETHERNET_SIZE)
        if vihl >> 4 != 4:
            raise ValueError("Ожидается заголовок IPv4")
        key = (src, dst, protocol, ident)
        now = self.clock()
        self._expire(now)
        assembly = self._assemblies.get(key)
        offset = (flags_offset & OFFSET_MASK) * 8
        more = bool(flags_offset & MORE_FRAGMENTS)
        header_size = (vihl & 0x0f) * 4
        header_end = ETHERNET_SIZE + header_size
        size = total - header_size
        try:
            if header_size < MIN_IP_HEADER or total != len(frame) - ETHERNET_SIZE or size <= 0:
                raise ValueError("Некорректная длина заголовка или фрагмента IPv4")
            if checksum(frame[ETHERNET_SIZE:header_end]) != 0:
                raise ValueError("Некорректная контрольная сумма заголовка фрагмента")
            if flags_offset & RESERVED_OR_DF or (not offset and not more) or (more and size % 8):
                raise ValueError("Некорректные флаги, смещение или длина фрагмента")
            if offset + size + MIN_IP_HEADER > MAX_IP_TOTAL:
                raise ValueError("Длина собранной датаграммы превышает 65535 байт")
            if assembly is not None and assembly.ingress != ingress:
                raise ValueError("Фрагменты датаграммы поступили через разные входные порты")
            if assembly is None:
                if len(self._assemblies) >= self.capacity:
                    return None
                assembly = _Assembly(ingress, now + self.timeout)
                self._assemblies[key] = assembly
            assembled = assembly.append(frame, header_end, offset, more)
        except ValueError:
            self._assemblies.pop(key, None)
            raise
        if assembled is not None:
            del self._assemblies[key]
        return assembled
