import json
import tempfile
import unittest
from pathlib import Path
from threading import Lock
from unittest.mock import Mock

from firewall.api_server import ApiServer, parse_rule, parse_tables
from firewall.config import ConfigManager
from firewall.policy_engine import Action, ParsedPacket, PolicyEngine


class TestPortRanges(unittest.TestCase):
    ports = {'port1', 'port2'}

    def test_api_round_trip_preserves_ranges_and_scalar_ports(self):
        specifications = {
            'filter': {'action': 'forward', 'out_ifaces': ['port2']},
            'dnat': {'to_ip': '192.0.2.20', 'to_port': 9000},
            'snat': {'to_ip': '192.0.2.30', 'to_port': 3000},
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            policy_path = root / 'policy.json'
            config = ConfigManager(str(policy_path))
            engine = PolicyEngine()
            api = ApiServer(engine, root / 'filter.sock', config, config.load_config(), self.ports, Lock(), Mock())
            for kind, fields in specifications.items():
                reply = api.request({'id': 1, 'command': 'add_rule', 'params': {
                    'expected_version': engine.policy_version,
                    'rule': {'type': kind, 'criteria': {'proto': 6, 'src_port': [1, 65535], 'dst_port': 80}, **fields},
                }})
                self.assertEqual(reply['status'], 'ok', reply)
            policy = api.request({'id': 2, 'command': 'get_policy', 'params': {}})['result']
            stored = json.loads(policy_path.read_bytes())
            reloaded = parse_tables(stored, self.ports)
            for kind in specifications:
                with self.subTest(kind=kind):
                    self.assertEqual(stored[kind], policy[kind])
                    self.assertEqual(policy[kind][0]['criteria']['src_port'], [1, 65535])
                    self.assertEqual(policy[kind][0]['criteria']['dst_port'], 80)
                    self.assertEqual(reloaded[kind][0].criteria.src_port, [1, 65535])
                    self.assertEqual(reloaded[kind][0].criteria.dst_port, 80)

    def test_inclusive_ranges_match_at_each_policy_stage(self):
        engine = PolicyEngine()
        engine.dnat_rules = [parse_rule('dnat', {
            'criteria': {'proto': '17', 'dst_port': [8000, 8002]}, 'to_ip': '192.0.2.20', 'to_port': 9000,
        }, 1, self.ports)]
        engine.filter_rules = [parse_rule('filter', {
            'criteria': {'proto': 'udp', 'src_port': [1000, 1002], 'dst_port': [9000, 9000]},
            'action': 'forward', 'out_ifaces': ['port2'],
        }, 2, self.ports)]
        engine.snat_rules = [parse_rule('snat', {
            'criteria': {'proto': 'udp', 'src_port': [1001, 1002], 'out_ifaces': ['port2']},
            'to_ip': '192.0.2.30', 'to_port': 3000,
        }, 3, self.ports)]

        def process(src_port, dst_port, proto='udp'):
            return engine.process_packet(ParsedPacket(
                src_mac='02:00:00:00:00:01', dst_mac='02:00:00:00:00:02',
                src_ip='192.0.2.10', dst_ip='192.0.2.99', in_iface='port1',
                proto=proto, src_port=src_port, dst_port=dst_port,
            ))

        for src, dst, snat in ((1000, 8000, 0), (1001, 8001, 3), (1002, 8002, 3)):
            with self.subTest(src=src, dst=dst):
                result = process(src, dst)
                self.assertEqual((result.action, result.dnat_rule_id, result.rule_id, result.snat_rule_id),
                                 (Action.FORWARD, 1, 2, snat))
                self.assertEqual(result.modified_packet.dst_port, 9000)
                self.assertEqual(result.modified_packet.src_port, 3000 if snat else src)
        for src, dst in ((999, 8002), (1003, 8000), (1001, 7999), (1001, 8003), (None, 8000)):
            with self.subTest(src=src, dst=dst):
                self.assertEqual(process(src, dst).action, Action.DROP)
        self.assertEqual(process(1001, 8001, proto='tcp').action, Action.DROP)

    def test_rejects_invalid_ranges_and_preserves_nat_target_validation(self):
        for invalid in ([2, 1], [0, 2], [1, 65536], [True, 2], [1, False], [1, '2'], [1, 2.0],
                        [1], [1, 2, 3], [], '1-2', True):
            with self.subTest(value=invalid):
                with self.assertRaisesRegex(ValueError, 'src_port'):
                    parse_rule('filter', {'criteria': {'proto': 'tcp', 'src_port': invalid}}, 1, self.ports)
        for proto in (None, 'icmp', 255):
            with self.subTest(proto=proto):
                with self.assertRaisesRegex(ValueError, 'dst_port'):
                    parse_rule('dnat', {'criteria': {'proto': proto, 'dst_port': [1, 2]}}, 1, self.ports)
        for kind in ('dnat', 'snat'):
            with self.subTest(kind=kind):
                with self.assertRaisesRegex(ValueError, 'to_port'):
                    parse_rule(kind, {'criteria': {'proto': 'tcp'}, 'to_ip': '192.0.2.20', 'to_port': [3, 2]},
                               1, self.ports)
