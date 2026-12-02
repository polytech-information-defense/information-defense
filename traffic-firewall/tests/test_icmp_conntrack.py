import unittest
from dataclasses import replace
from unittest.mock import Mock

from firewall.conntrack import ConnectionTable, direction, progress_flow
from firewall.policy_engine import ParsedPacket


def echo(identifier=17):
    return ParsedPacket(src_mac='02:00:00:00:00:01', dst_mac='02:00:00:00:00:02',
                        src_ip='192.0.2.1', dst_ip='198.51.100.2', in_iface='port1',
                        proto='icmp', icmp_type=8, icmp_code=0, icmp_id=identifier)


def reply(packet):
    return replace(packet, src_ip=packet.dst_ip, dst_ip=packet.src_ip, in_iface='port2', icmp_type=0)


class TestIcmpConnectionTable(unittest.TestCase):
    def setUp(self):
        self.clock = Mock(return_value=100)
        self.table = ConnectionTable({'enabled': True, 'timeouts': {'icmp': 3, 'udp': 20}}, self.clock)

    def test_echo_session_checks_direction_identifier_and_icmp_timeout(self):
        request = echo(identifier=0)
        response = reply(request)
        self.assertIsNone(self.table.find(response))
        self.assertIsNone(self.table.admit(response, 'port1', 10, True))
        new = self.table.admit(request, 'port2', 10, True)
        self.assertEqual(self.table.snapshot(), [])
        self.table.apply(new)
        entry, forward = self.table.find(response)
        self.assertFalse(forward)
        self.assertIsNone(self.table.find(replace(response, icmp_type=8)))
        self.assertIsNone(self.table.find(replace(response, icmp_id=1)))
        self.assertIsNone(self.table.find(replace(response, in_iface='port3')))
        self.assertIsNone(progress_flow(entry, False, replace(response, icmp_type=8)))
        self.assertIsNone(progress_flow(entry, True, response))

        data, = self.table.snapshot()
        self.assertEqual((data['proto'], data['icmp_id'], data['remaining_seconds']), ('icmp', 0, 3))
        self.assertEqual(data['original'], {'src_ip': '192.0.2.1', 'dst_ip': '198.51.100.2',
                                            'src_port': None, 'dst_port': None})
        self.clock.return_value = 102
        self.table.apply(progress_flow(entry, False, response))
        self.assertEqual(self.table.snapshot()[0]['remaining_seconds'], 3)
        self.clock.return_value = 105
        self.assertIsNone(self.table.find(response))
        self.assertIsNone(self.table.find(request))

    def test_invalid_or_non_echo_messages_never_create_state(self):
        for invalid in (
            replace(echo(), icmp_type=3), replace(echo(), icmp_type=11), replace(echo(), icmp_code=1),
            echo(identifier=None), echo(identifier=True), echo(identifier=-1), echo(identifier=65536),
        ):
            with self.subTest(packet=invalid):
                self.assertIsNone(direction(invalid))
                self.assertIsNone(self.table.admit(invalid, 'port2', 10, True))
        request = echo()
        for invalid_translation in (replace(request, icmp_id=8), replace(request, icmp_type=0)):
            self.assertIsNone(self.table.admit(request, 'port2', 10, True, translated=invalid_translation))
        self.assertEqual(self.table.snapshot(), [])

    def test_address_nat_binds_reverse_reply_and_rejects_duplicate_alias(self):
        request = echo(identifier=65535)
        translated = replace(request, src_ip='203.0.113.1', dst_ip='203.0.113.2')
        new = self.table.admit(request, 'port2', 10, True, translated=translated,
                               dnat_rule_id=2, snat_rule_id=3)
        self.table.apply(new)
        self.assertIsNone(self.table.find(reply(request)))
        entry, forward = self.table.find(reply(translated))
        self.assertFalse(forward)
        self.assertEqual(entry.output_endpoints(forward), {'src_ip': '198.51.100.2', 'dst_ip': '192.0.2.1',
                                                            'src_port': None, 'dst_port': None})
        data, = self.table.snapshot()
        self.assertEqual((data['icmp_id'], data['dnat_rule_id'], data['snat_rule_id']), (65535, 2, 3))
        self.assertEqual(data['translated']['src_ip'], translated.src_ip)
        self.assertEqual(data['translated']['dst_ip'], translated.dst_ip)

        other = replace(request, src_ip='192.0.2.9')
        self.assertIsNone(self.table.admit(other, 'port2', 11, True, translated=translated))
        self.assertEqual(len(self.table.snapshot()), 1)
        self.assertEqual(self.table.delete(entry.entry_id), 1)
        self.assertIsNone(self.table.find(reply(translated)))
        self.assertIsNotNone(self.table.admit(other, 'port2', 11, True, translated=translated))


if __name__ == '__main__':
    unittest.main()
