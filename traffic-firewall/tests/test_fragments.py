import struct
import unittest

from firewall.fragments import Reassembler
from firewall.ipv4 import ETHERNET_SIZE, checksum


ETHERNET = bytes.fromhex("0200000000020200000000010800")
OTHER_ETHERNET = bytes.fromhex("0200000000040200000000030800")


def fragment(payload, *, offset=0, more=False, identifier=7, options=b"", ethernet=ETHERNET):
    header = bytearray(bytes.fromhex("450000000000000040110000c0000201c0000202") + options)
    header[0] = 0x40 | (len(header) // 4)
    flags_offset = offset // 8 | (0x2000 if more else 0)
    struct.pack_into("!HHH", header, 2, len(header) + len(payload), identifier, flags_offset)
    struct.pack_into("!H", header, 10, checksum(bytes(header)))
    return ethernet + bytes(header) + payload


class ReassemblerTest(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.reassembler = Reassembler(clock=lambda: self.now, capacity=2)
        self.first = fragment(b"abcdefgh", more=True)
        self.last = fragment(b"ijk", offset=8)

    def test_in_order_fragments(self):
        self.assertIsNone(self.reassembler.accept(self.first, "port1"))
        self.assertEqual(self.reassembler.accept(self.last, "port1"), fragment(b"abcdefghijk"))

    def test_out_of_order_keeps_zero_offset_header_and_waits_for_gap(self):
        options = bytes.fromhex("01010000")
        self.assertIsNone(self.reassembler.accept(fragment(b"qrs", offset=16, ethernet=OTHER_ETHERNET), "port1"))
        self.assertIsNone(self.reassembler.accept(fragment(b"abcdefgh", more=True, options=options), "port1"))
        middle = fragment(b"ijklmnop", offset=8, more=True, ethernet=OTHER_ETHERNET)
        frame = self.reassembler.accept(middle, "port1")
        self.assertEqual(frame, fragment(b"abcdefghijklmnopqrs", options=options))
        self.assertEqual(checksum(frame[ETHERNET_SIZE:ETHERNET_SIZE + 24]), 0)

    def test_duplicate_discards_previous_assembly(self):
        self.assertIsNone(self.reassembler.accept(self.first, "port1"))
        with self.assertRaises(ValueError):
            self.reassembler.accept(self.first, "port1")
        self.assertIsNone(self.reassembler.accept(self.last, "port1"))
        self.assertEqual(self.reassembler.accept(self.first, "port1"), fragment(b"abcdefghijk"))

    def test_mixed_ingress_discards_previous_assembly(self):
        self.assertIsNone(self.reassembler.accept(self.first, "port1"))
        with self.assertRaises(ValueError):
            self.reassembler.accept(self.last, "port2")
        self.assertIsNone(self.reassembler.accept(self.last, "port2"))
        self.assertEqual(self.reassembler.accept(self.first, "port2"), fragment(b"abcdefghijk"))

    def test_rejects_invalid_fragment_length_and_inconsistent_end(self):
        invalid_fragments = (
            fragment(b"123", offset=8, more=True),
            fragment(b"12345678", offset=65528),
            fragment(b"12345678", offset=8),
        )
        later = fragment(b"qrs", offset=16)
        for invalid in invalid_fragments:
            with self.subTest(invalid=invalid):
                self.reassembler.clear()
                self.assertIsNone(self.reassembler.accept(later, "port1"))
                with self.assertRaises(ValueError):
                    self.reassembler.accept(invalid, "port1")
                self.assertIsNone(self.reassembler.accept(self.first, "port1"))
                self.assertIsNone(self.reassembler.accept(fragment(b"ijklmnop", offset=8, more=True), "port1"))

    def test_first_header_options_count_toward_total_length_limit(self):
        self.assertIsNone(self.reassembler.accept(fragment(b"xyz", offset=65512), "port1"))
        with self.assertRaises(ValueError):
            self.reassembler.accept(fragment(b"abcdefgh", more=True, options=bytes(4)), "port1")
        self.assertIsNone(self.reassembler.accept(self.first, "port1"))
        self.assertEqual(self.reassembler.accept(self.last, "port1"), fragment(b"abcdefghijk"))

    def test_expires_at_deadline_from_first_fragment(self):
        middle = fragment(b"ijklmnop", offset=8, more=True)
        final = fragment(b"qrs", offset=16)
        self.assertIsNone(self.reassembler.accept(self.first, "port1"))
        self.now = 29
        self.assertIsNone(self.reassembler.accept(middle, "port1"))
        self.now = 30
        self.reassembler.expire()
        self.assertIsNone(self.reassembler.accept(final, "port1"))
        self.assertIsNone(self.reassembler.accept(self.first, "port1"))
        self.assertEqual(self.reassembler.accept(middle, "port1"), fragment(b"abcdefghijklmnopqrs"))

    def test_capacity_keeps_existing_assemblies_and_clear_removes_them(self):
        for identifier in (7, 8, 9):
            self.assertIsNone(self.reassembler.accept(fragment(b"abcdefgh", more=True, identifier=identifier), "port1"))
        self.assertEqual(self.reassembler.accept(self.last, "port1"), fragment(b"abcdefghijk"))
        self.assertIsNone(self.reassembler.accept(fragment(b"ijk", offset=8, identifier=9), "port1"))
        self.reassembler.clear()
        self.assertIsNone(self.reassembler.accept(fragment(b"ijk", offset=8, identifier=8), "port1"))


if __name__ == "__main__":
    unittest.main()
