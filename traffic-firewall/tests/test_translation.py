import unittest
from dataclasses import replace
from ipaddress import IPv4Address
from struct import iter_unpack, pack, pack_into, unpack_from

from firewall.policy_engine import ParsedPacket
from firewall.translation import adjust_checksum, translate_frame


ETHERNET = bytes.fromhex('0200000000020200000000010800')
OPTIONS = bytes.fromhex('01010000')
TCP, UDP, ICMP = 6, 17, 1
ORIGINAL = ParsedPacket(
    src_mac='02:00:00:00:00:01',
    dst_mac='02:00:00:00:00:02',
    src_ip='192.0.2.1', dst_ip='192.0.2.2',
    src_port=12000, dst_port=9000,
)


def checksum(data):
    if len(data) % 2:
        data += b'\x00'
    total = sum(word for word, in iter_unpack('!H', data))
    while total > 0xffff:
        total = (total & 0xffff) + (total >> 16)
    return total ^ 0xffff


def addresses(packet):
    return IPv4Address(packet.src_ip).packed + IPv4Address(packet.dst_ip).packed


def pseudo_header(address_bytes, proto, transport_length):
    return address_bytes + pack('!BBH', 0, proto, transport_length)


def ipv4_frame(packet, protocol, transport, options=OPTIONS):
    header_len = 20 + len(options)
    ip_header = bytearray(pack('!BBHHHBBH', 0x40 | (header_len // 4), 0x10,
                               header_len + len(transport), 123, 0x4000, 64, protocol, 0)
                          + addresses(packet) + options)
    pack_into('!H', ip_header, 10, checksum(ip_header))
    return ETHERNET + bytes(ip_header) + transport


def udp_segment(packet, payload, checksummed=True):
    wire = bytearray(pack('!HHHH', packet.src_port, packet.dst_port, 8 + len(payload), 0) + payload)
    if checksummed:
        value = checksum(pseudo_header(addresses(packet), UDP, len(wire)) + wire)
        pack_into('!H', wire, 6, value or 0xffff)
    return bytes(wire)


def tcp_segment(packet, payload):
    wire = bytearray(pack('!HHIIHHHH', packet.src_port, packet.dst_port, 100, 0, 0x5002, 1024, 0, 0) + payload)
    value = checksum(pseudo_header(addresses(packet), TCP, len(wire)) + wire)
    pack_into('!H', wire, 16, value)
    return bytes(wire)


def split_ip(frame):
    ip = frame[len(ETHERNET):]
    return ip[:(ip[0] & 15) * 4], ip[(ip[0] & 15) * 4:]


class TranslationTest(unittest.TestCase):
    def test_rfc_1624_zero_boundary(self):
        self.assertEqual(adjust_checksum(0xdd2f, b'\x55\x55', b'\x32\x85'), 0)

    def test_tcp_and_udp_update_addresses_ports_and_both_checksums(self):
        translated = replace(ORIGINAL, src_ip='198.51.100.10', dst_ip='198.51.100.20',
                             src_port=22000, dst_port=9900)
        payload = b'lab'
        for protocol, make_segment in ((TCP, tcp_segment), (UDP, udp_segment)):
            with self.subTest(protocol=protocol):
                incoming = ipv4_frame(ORIGINAL, protocol, make_segment(ORIGINAL, payload))
                output = translate_frame(incoming, ORIGINAL, translated)
                self.assertEqual(output[:14], incoming[:14])
                self.assertEqual(len(output), len(incoming))
                ip_header, transport = split_ip(output)
                initial_header, _ = split_ip(incoming)
                self.assertEqual(ip_header[:10], initial_header[:10])
                self.assertEqual(ip_header[12:20], addresses(translated))
                self.assertEqual(ip_header[20:], OPTIONS)
                self.assertEqual(checksum(ip_header), 0)
                self.assertEqual(transport, make_segment(translated, payload))

    def test_udp_zero_checksum_stays_zero(self):
        translated = replace(ORIGINAL, dst_ip='198.51.100.20', dst_port=9900)
        packet = ipv4_frame(ORIGINAL, UDP, udp_segment(ORIGINAL, b'lab', checksummed=False))
        ip_header, transport = split_ip(translate_frame(packet, ORIGINAL, translated))
        self.assertEqual(checksum(ip_header), 0)
        self.assertEqual(transport, udp_segment(translated, b'lab', checksummed=False))

    def test_udp_computed_zero_transmits_all_ones(self):
        translated = replace(ORIGINAL, dst_port=9900)
        without_data = udp_segment(translated, b'\x00\x00', checksummed=False)
        payload = pack('!H', checksum(pseudo_header(addresses(translated), UDP, len(without_data)) + without_data))
        original_wire = udp_segment(ORIGINAL, payload)
        self.assertNotEqual(unpack_from('!H', original_wire, 6)[0], 0xffff)
        output = translate_frame(ipv4_frame(ORIGINAL, UDP, original_wire), ORIGINAL, translated)
        ip_header, transport = split_ip(output)
        self.assertEqual(checksum(ip_header), 0)
        self.assertEqual(unpack_from('!H', transport, 6)[0], 0xffff)
        self.assertEqual(checksum(pseudo_header(addresses(translated), UDP, len(transport)) + transport), 0)

    def test_incremental_update_does_not_replace_an_invalid_nonzero_transport_checksum(self):
        translated = replace(ORIGINAL, dst_ip='198.51.100.20')
        for proto, offset, make_segment in ((TCP, 16, tcp_segment), (UDP, 6, udp_segment)):
            with self.subTest(proto=proto):
                transport = bytearray(make_segment(ORIGINAL, b'lab'))
                original_checksum, = unpack_from('!H', transport, offset)
                pack_into('!H', transport, offset, (original_checksum ^ 1) or 2)
                expected_residual = checksum(pseudo_header(addresses(ORIGINAL), proto, len(transport)) + transport)
                self.assertNotEqual(expected_residual, 0)
                packet = ipv4_frame(ORIGINAL, proto, transport)
                _, outgoing = split_ip(translate_frame(packet, ORIGINAL, translated))
                self.assertEqual(checksum(pseudo_header(addresses(translated), proto, len(outgoing)) + outgoing),
                                 expected_residual)

    def test_icmp_echo_uses_address_only_and_preserves_icmp_bytes(self):
        original = replace(ORIGINAL, src_port=None, dst_port=None)
        translated = replace(original, dst_ip='198.51.100.20')
        for kind in (0, 8):
            with self.subTest(kind=kind):
                message = bytearray(pack('!BBHHH', kind, 0, 0, 456, 2) + b'echo')
                pack_into('!H', message, 2, checksum(message))
                packet = ipv4_frame(original, ICMP, message)
                ip_header, transport = split_ip(translate_frame(packet, original, translated))
                self.assertEqual(ip_header[12:20], addresses(translated))
                self.assertEqual(checksum(ip_header), 0)
                self.assertEqual(transport, message)
                self.assertIsNone(translate_frame(packet, original, replace(translated, src_port=2)))

    def test_unchanged_opaque_frames_and_unsupported_rewrite(self):
        original = replace(ORIGINAL, src_port=None, dst_port=None)
        translated = replace(original, dst_ip='198.51.100.20')
        opaque = ETHERNET[:12] + b'\x08\x06' + b'opaque'
        self.assertIs(translate_frame(opaque, original, original), opaque)
        self.assertIsNone(translate_frame(opaque, original, translated))
        for protocol, message in ((ICMP, pack('!BBHHH', 3, 0, 0, 0, 0)), (99, b'opaque')):
            with self.subTest(protocol=protocol):
                wire = ipv4_frame(original, protocol, message)
                self.assertIs(translate_frame(wire, original, original), wire)
                self.assertIsNone(translate_frame(wire, original, translated))


if __name__ == '__main__':
    unittest.main()
