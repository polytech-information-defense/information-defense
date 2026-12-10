"""Ethernet and IPv4 validation at the filtering boundary."""

import socket
import struct

from .policy_engine import ParsedPacket


ETHERNET_SIZE = 14
ETHERTYPE_IPV4 = b'\x08\x00'
PROTOCOLS = {1: 'icmp', 6: 'tcp', 17: 'udp'}


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b'\x00'
    total = sum(word for (word,) in struct.iter_unpack('!H', data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def is_ipv4(frame: bytes) -> bool:
    return frame[12:14] == ETHERTYPE_IPV4


def is_fragment(frame: bytes) -> bool:
    return is_ipv4(frame) and len(frame) >= 22 and bool(int.from_bytes(frame[20:22], 'big') & 0x3FFF)


def validate_frame(frame: bytes) -> bytes:
    if len(frame) < ETHERNET_SIZE:
        raise ValueError('Неполный заголовок Ethernet')
    if not is_ipv4(frame):
        return frame

    ip = frame[ETHERNET_SIZE:]
    if len(ip) < 20 or ip[0] >> 4 != 4:
        raise ValueError('Некорректная версия или длина заголовка IPv4')
    header_length = (ip[0] & 15) * 4
    total_length = int.from_bytes(ip[2:4], 'big')
    if not 20 <= header_length <= total_length <= len(ip):
        raise ValueError('Некорректная длина датаграммы IPv4')
    if checksum(ip[:header_length]) != 0:
        raise ValueError('Некорректная контрольная сумма IPv4')
    return frame[:ETHERNET_SIZE + total_length]


def decode_frame(frame: bytes, in_port: str) -> ParsedPacket:
    frame = validate_frame(frame)
    packet = ParsedPacket(src_mac=frame[6:12].hex(':'), dst_mac=frame[:6].hex(':'),
                          in_iface=in_port, raw_data=frame)
    if not is_ipv4(frame):
        return packet
    if is_fragment(frame):
        raise ValueError('Транспортный заголовок проверяется после сборки')

    ip = frame[ETHERNET_SIZE:]
    packet.src_ip = socket.inet_ntoa(ip[12:16])
    packet.dst_ip = socket.inet_ntoa(ip[16:20])
    proto = ip[9]
    packet.proto = PROTOCOLS.get(proto, str(proto))
    transport = ip[(ip[0] & 15) * 4:]
    if proto == 6:
        if len(transport) < 20 or not 20 <= (transport[12] >> 4) * 4 <= len(transport):
            raise ValueError('Некорректная длина заголовка TCP')
        packet.src_port, packet.dst_port, packet.tcp_seq, packet.tcp_ack = struct.unpack_from('!HHII', transport)
        packet.tcp_flags = ((transport[12] & 1) << 8) | transport[13]
        packet.tcp_payload_bytes = len(transport) - (transport[12] >> 4) * 4
    elif proto == 17:
        if len(transport) < 8:
            raise ValueError('Неполный заголовок UDP')
        packet.src_port, packet.dst_port, length = struct.unpack_from('!HHH', transport)
        if length != len(transport):
            raise ValueError('Некорректная длина UDP')
    elif proto == 1:
        if len(transport) < 8:
            raise ValueError('Неполный заголовок ICMPv4')
        packet.icmp_type, packet.icmp_code = transport[:2]
        if packet.icmp_type in (0, 8) and packet.icmp_code == 0:
            packet.icmp_id = int.from_bytes(transport[4:6], 'big')
    return packet
