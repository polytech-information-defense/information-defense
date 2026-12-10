import unittest
from dataclasses import replace
from unittest.mock import Mock

from firewall.api_server import parse_rule, parse_tables
from firewall.conntrack import ConnectionTable, direction
from firewall.policy_engine import Action, NatTranslationError, ParsedPacket, PolicyEngine


PORTS = {'port1', 'port2', 'port3'}
UDP = {'proto': 'udp'}


class NatVariantsTest(unittest.TestCase):
    def setUp(self):
        self.engine = PolicyEngine()
        self.packet = ParsedPacket(
            src_mac='02:00:00:00:00:01', dst_mac='02:00:00:00:00:02', in_iface='port1',
            src_ip='192.0.2.10', dst_ip='192.0.2.99', src_port=9010, dst_port=9000, proto='udp',
        )

    def install(self, kind, **data):
        rule = parse_rule(kind, data, 1, PORTS)
        getattr(self.engine, f'add_{kind}_rule')(rule)
        return rule

    def test_port_only_translation_preserves_both_addresses(self):
        self.install('dnat', criteria=UDP, to_port=13000)
        self.install('snat', criteria=UDP, to_port=14000)
        packet = replace(self.packet)
        self.assertEqual(self.engine.apply_dnat(packet), 1)
        self.assertEqual(self.engine.apply_snat(packet, 'port2'), 1)
        self.assertEqual((packet.src_ip, packet.dst_ip), (self.packet.src_ip, self.packet.dst_ip))
        self.assertEqual((packet.src_port, packet.dst_port), (14000, 13000))

    def test_dnat_range_is_deterministic_before_filtering(self):
        ports = [13000, 13003]
        self.install('dnat', criteria=UDP, to_ip='192.0.2.20', to_port=ports)
        expected = replace(self.packet)
        self.engine.apply_dnat(expected)
        self.assertTrue(ports[0] <= expected.dst_port <= ports[1])
        self.install('filter', action='forward', out_ifaces=['port2'],
                     criteria={'proto': 'udp', 'dst_ip': '192.0.2.20', 'dst_port': expected.dst_port})
        ports[0] = 9000
        tables = parse_tables(self.engine.get_policy(), PORTS)
        self.assertEqual(tables['dnat'][0].to_port, [13000, 13003])
        for _ in range(3):
            result = self.engine.process_packet(replace(self.packet))
            self.assertEqual((result.action, result.dnat_rule_id), (Action.FORWARD, 1))
            self.assertEqual(result.modified_packet.dst_port, expected.dst_port)

    def test_snat_reuses_stable_start_and_probes_around_an_active_connection(self):
        self.install('snat', criteria=UDP, to_ip='iface', to_port=[14000, 14003])
        resolve = Mock(return_value='192.0.2.30')
        initial = replace(self.packet)
        self.engine.apply_snat(initial, 'port2', resolve_ip=resolve)
        self.assertEqual(initial.src_ip, '192.0.2.30')

        connections = ConnectionTable({'enabled': True})
        competing = replace(self.packet, src_ip='192.0.2.11')
        connections.apply(connections.admit(competing, 'port2', 4, True, translated=initial))
        attempted = []

        def candidate_free(candidate, out_iface):
            self.assertEqual((candidate.src_ip, out_iface), ('192.0.2.30', 'port2'))
            attempted.append(candidate.src_port)
            return direction(candidate).reverse(out_iface) not in connections.index

        packet = replace(self.packet)
        self.assertEqual(self.engine.apply_snat(packet, 'port2', resolve_ip=resolve,
                                                port_available=candidate_free), 1)
        expected = initial.src_port + 1 if initial.src_port < 14003 else 14000
        self.assertEqual(attempted, [initial.src_port, expected])
        self.assertEqual(packet.src_port, expected)

        connections.clear()
        fresh = replace(self.packet)
        self.engine.apply_snat(fresh, 'port2', resolve_ip=resolve, port_available=candidate_free)
        self.assertEqual(fresh.src_port, initial.src_port)

    def test_snat_range_failure_wraps_once_and_leaves_packet_unchanged(self):
        self.install('snat', criteria=UDP, to_ip='192.0.2.30', to_port=[14000, 14003])
        attempted = []

        def candidate_free(candidate, out_iface):
            attempted.append(candidate.src_port)
            return False

        packet = replace(self.packet)
        with self.assertRaisesRegex(NatTranslationError, 'исчерпан'):
            self.engine.apply_snat(packet, 'port2', port_available=candidate_free)
        self.assertEqual(packet, self.packet)
        self.assertEqual(sorted(attempted), [14000, 14001, 14002, 14003])

    def test_missing_egress_address_does_not_fall_through_to_another_rule(self):
        self.install('snat', criteria=UDP, to_ip='iface', to_port=14000)
        self.engine.add_snat_rule(parse_rule('snat', {'to_ip': '192.0.2.40'}, 2, PORTS))
        packet = replace(self.packet)
        for ip in (None, '', '0.0.0.0', '2001:db8::1'):
            with self.subTest(ip=ip):
                with self.assertRaises(NatTranslationError):
                    self.engine.apply_snat(packet, 'port2', resolve_ip=Mock(return_value=ip))
                self.assertEqual(packet, self.packet)
        with self.assertRaises(NatTranslationError):
            self.engine.apply_snat(packet, 'port2', resolve_ip=Mock(side_effect=OSError))
        self.assertEqual(packet, self.packet)

    def test_nat_rejects_missing_inapplicable_and_invalid_targets(self):
        for kind, data in (
            ('dnat', {}),
            ('dnat', {'to_ip': 'iface'}),
            ('dnat', {'criteria': {'proto': 'icmp'}, 'to_port': [1, 2]}),
            ('snat', {'criteria': UDP, 'to_port': [1, 65536]}),
            ('snat', {'criteria': UDP, 'to_port': [True, 5]}),
            ('snat', {'to_port': [1, 2]}),
            ('snat', {'action': 'skip', 'to_ip': 'iface'}),
        ):
            with self.subTest(kind=kind, data=data):
                with self.assertRaises(ValueError):
                    parse_rule(kind, data, 1, PORTS)


if __name__ == '__main__':
    unittest.main()
