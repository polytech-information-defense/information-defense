"""Корректировка контрольных сумм IPv4 после NAT по RFC 1624."""

import ipaddress
from struct import iter_unpack, pack, pack_into, unpack_from

from .conntrack import endpoints
from .policy_engine import ParsedPacket


ETHERNET_HEADER = 14
ETHERTYPE_IPV4 = b'\x08\x00'
TCP, UDP, ICMP = 6, 17, 1


def adjust_checksum(value: int, before: bytes, after: bytes) -> int:
    if before == after:
        return value

    total = value ^ 0xffff
    for (old,), (new,) in zip(iter_unpack('!H', before), iter_unpack('!H', after), strict=True):
        if old != new:
            total += (old ^ 0xffff) + new
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return total ^ 0xffff


def translate_frame(frame: bytes, original: ParsedPacket, translated: ParsedPacket) -> bytes | None:
    if endpoints(original) == endpoints(translated):
        return frame

    ip = ETHERNET_HEADER
    if len(frame) < ip + 20 or frame[12:14] != ETHERTYPE_IPV4 or frame[ip] >> 4 != 4:
        return None
    header_len = (frame[ip] & 15) * 4
    ip_len, _, flags_offset = unpack_from('!HHH', frame, ip + 2)
    if not 20 <= header_len <= ip_len <= len(frame) - ip or flags_offset & 0x3fff:
        return None
    try:
        old_addresses = ipaddress.IPv4Address(original.src_ip).packed + ipaddress.IPv4Address(original.dst_ip).packed
        new_addresses = (ipaddress.IPv4Address(translated.src_ip).packed +
                         ipaddress.IPv4Address(translated.dst_ip).packed)
    except ipaddress.AddressValueError:
        return None
    if frame[ip + 12:ip + 20] != old_addresses:
        return None

    transport = ip + header_len
    transport_len = ip_len - header_len
    protocol = frame[ip + 9]
    outgoing = bytearray(frame)
    if protocol in (TCP, UDP):
        checksum_offset = 16 if protocol == TCP else 6
        if transport_len < (20 if protocol == TCP else 8):
            return None
        ports = (original.src_port, original.dst_port, translated.src_port, translated.dst_port)
        if any(type(port) is not int or not 0 <= port <= 65535 for port in ports):
            return None
        old_ports = pack('!HH', original.src_port, original.dst_port)
        new_ports = pack('!HH', translated.src_port, translated.dst_port)
        if frame[transport:transport + 4] != old_ports:
            return None
        offset = transport + checksum_offset
        old_checksum, = unpack_from('!H', frame, offset)
        if protocol == TCP or old_checksum != 0:
            checksum = adjust_checksum(old_checksum, old_addresses + old_ports, new_addresses + new_ports)
            pack_into('!H', outgoing, offset, (checksum or 0xffff) if protocol == UDP else checksum)
        outgoing[transport:transport + 4] = new_ports
    elif (protocol != ICMP or transport_len < 8 or frame[transport] not in (0, 8)
          or any(port is not None for port in (original.src_port, original.dst_port,
                                               translated.src_port, translated.dst_port))):
        return None

    old_ip_checksum, = unpack_from('!H', frame, ip + 10)
    pack_into('!H', outgoing, ip + 10, adjust_checksum(old_ip_checksum, old_addresses, new_addresses))
    outgoing[ip + 12:ip + 20] = new_addresses
    return bytes(outgoing)
