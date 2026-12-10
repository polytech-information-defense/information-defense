import struct
import unittest

from firewall.egress import fragment_for_mtu
from firewall.ipv4 import checksum


ETHERNET = bytes.fromhex("0200000000020200000000010800")


def frame(payload, *, flags=0, options=b""):
    header = bytearray(bytes.fromhex("450000000123000040110000c0000201c0000202") + options)
    header[0] = 0x40 | (len(header) // 4)
    struct.pack_into("!H", header, 2, len(header) + len(payload))
    struct.pack_into("!H", header, 6, flags)
    struct.pack_into("!H", header, 10, checksum(bytes(header)))
    return ETHERNET + bytes(header) + payload


class FragmentationTest(unittest.TestCase):
    def test_exact_mtu_and_opaque_ethernet(self):
        ipv4 = frame(bytes(1480), flags=0x4000)
        self.assertEqual(fragment_for_mtu(ipv4, 1500), [ipv4])
        vlan = ETHERNET[:12] + bytes.fromhex("810000010800") + bytes(1490)
        self.assertEqual(fragment_for_mtu(vlan, 576), [vlan])

    def test_large_datagram_fragments_with_aligned_offsets_and_preserved_payload(self):
        payload = bytes(range(256)) * 255 + bytes(235)
        fragments = fragment_for_mtu(frame(payload), 1500)
        expected_sizes = [1480] * 44 + [395]
        self.assert_fragments(fragments, 1500, payload, expected_sizes)

    def test_df_and_header_that_leaves_no_aligned_payload(self):
        self.assertEqual(fragment_for_mtu(frame(bytes(100), flags=0x4000), 68), [])
        self.assertEqual(fragment_for_mtu(frame(bytes(100)), 27), [])
        self.assert_fragments(fragment_for_mtu(frame(bytes(17)), 28), 28, bytes(17), [8, 8, 1])

    def test_copied_options_change_later_header_lengths(self):
        # A non-copy option leaves a copied Router Alert option at header offset 20 + 4.
        options = bytes.fromhex("0703040194040000")
        payload = bytes(range(79))
        fragments = fragment_for_mtu(frame(payload, options=options), 48)
        self.assert_fragments(fragments, 48, payload, [16, 24, 24, 15])
        self.assertEqual(fragments[0][34:42], options)
        for fragment in fragments[1:]:
            self.assertEqual(fragment[34:38], bytes.fromhex("94040000"))

    def test_malformed_option_cannot_be_copied(self):
        datagram = frame(bytes(100), options=bytes.fromhex("94050000"))
        self.assertEqual(fragment_for_mtu(datagram, 80), [])
        self.assertEqual(fragment_for_mtu(datagram, 124), [datagram])

    def test_alignment_of_later_copied_options_is_preserved(self):
        options = bytes.fromhex("070b0400000000000000009404000000")
        payload = bytes(range(33))
        fragments = fragment_for_mtu(frame(payload, options=options), 48)
        self.assert_fragments(fragments, 48, payload, [8, 16, 9])
        self.assertEqual(fragments[0][34:50], options)
        for fragment in fragments[1:]:
            self.assertEqual(fragment[34:42], bytes.fromhex("0101019404000000"))

    def assert_fragments(self, fragments, mtu, payload, expected_sizes):
        self.assertEqual(len(fragments), len(expected_sizes))
        payloads = []
        offset = 0
        for index, (fragment, expected_size) in enumerate(zip(fragments, expected_sizes, strict=True)):
            self.assertEqual(fragment[:14], ETHERNET)
            ip = fragment[14:]
            header_length = (ip[0] & 15) * 4
            datagram_length, identification, flags_offset = struct.unpack_from("!HHH", ip, 2)
            self.assertEqual(datagram_length, len(ip))
            self.assertLessEqual(datagram_length, mtu)
            self.assertEqual(identification, 0x123)
            self.assertEqual(ip[8:10], bytes((64, 17)))
            self.assertEqual(ip[12:20], bytes.fromhex("c0000201c0000202"))
            self.assertEqual(checksum(ip[:header_length]), 0)
            more = 0x2000 if index < len(fragments) - 1 else 0
            self.assertEqual(flags_offset, more | (offset // 8))
            self.assertEqual(len(ip[header_length:]), expected_size)
            payloads.append(ip[header_length:])
            offset += expected_size
        self.assertEqual(b"".join(payloads), payload)
