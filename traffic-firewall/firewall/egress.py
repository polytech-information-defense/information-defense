"""Фрагментация IPv4-датаграмм по MTU выходного интерфейса."""

import struct

from .ipv4 import checksum


ETH_HEADER_LENGTH = 14
MIN_IP_HEADER_LENGTH = 20
IPV4_TYPE = b"\x08\x00"
DONT_FRAGMENT = 0x4000
MORE_FRAGMENTS = 0x2000
FRAGMENT_OFFSET_MASK = 0x1FFF


def _copied_options(options: bytes) -> bytes | None:
    copied = bytearray()
    position = 0
    while position < len(options):
        kind = options[position]
        # EOL terminates the option list. NOP carries no length and is not copied.
        if kind == 0:
            break
        if kind == 1:
            position += 1
            continue
        if position + 1 >= len(options):
            return None
        end = position + options[position + 1]
        if end < position + 2 or end > len(options):
            return None
        if kind & 0x80:
            # Preserve the option's alignment within the IPv4 header.
            copied.extend(b"\x01" * ((position - len(copied)) % 4))
            copied.extend(options[position:end])
        position = end
    copied.extend(bytes(-len(copied) % 4))
    return bytes(copied)


def fragment_for_mtu(frame: bytes, mtu: int) -> list[bytes]:
    """Apply the IP MTU to a complete, validated Ethernet-II/IPv4 frame."""
    if frame[12:14] != IPV4_TYPE:
        return [frame]
    ethernet = frame[:ETH_HEADER_LENGTH]
    ip = frame[ETH_HEADER_LENGTH:]
    if len(ip) < MIN_IP_HEADER_LENGTH or ip[0] >> 4 != 4:
        return []
    header_length = (ip[0] & 15) * 4
    total_length, _, flags_offset = struct.unpack_from("!HHH", ip, 2)
    if not MIN_IP_HEADER_LENGTH <= header_length <= total_length <= len(ip):
        return []
    if total_length <= mtu:
        return [frame]
    if flags_offset & (DONT_FRAGMENT | MORE_FRAGMENTS | FRAGMENT_OFFSET_MASK):
        return []

    copied_options = _copied_options(ip[MIN_IP_HEADER_LENGTH:header_length])
    if copied_options is None:
        return []
    base_header = ip[:MIN_IP_HEADER_LENGTH]
    next_header = base_header + copied_options
    current_header = ip[:header_length]
    payload = ip[header_length:total_length]
    fragments = []
    offset = 0
    while offset < len(payload):
        available = mtu - len(current_header)
        size = len(payload) - offset
        if size > available:
            size = available // 8 * 8
        if size <= 0:
            return []

        end = offset + size
        header = bytearray(current_header)
        header[0] = 0x40 | (len(header) // 4)
        struct.pack_into("!H", header, 2, len(header) + size)
        fragment_flags = MORE_FRAGMENTS if end < len(payload) else 0
        struct.pack_into("!H", header, 6, fragment_flags | (offset // 8))
        struct.pack_into("!H", header, 10, 0)
        struct.pack_into("!H", header, 10, checksum(bytes(header)))
        fragments.append(ethernet + bytes(header) + payload[offset:end])
        current_header = next_header
        offset = end
    return fragments
