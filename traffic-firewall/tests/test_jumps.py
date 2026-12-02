import tempfile
import unittest
from pathlib import Path
from threading import Lock
from unittest.mock import Mock, patch

from firewall.api_server import ApiServer, parse_tables
from firewall.config import ConfigManager
from firewall.policy_engine import Action, FilterRule, MatchCriteria, ParsedPacket, PolicyEngine


PORTS = {'port1', 'port2'}
JUMP = {'type': 'filter', 'action': 'jump', 'jump_to': 3}
FORWARD = {'type': 'filter', 'action': 'forward', 'out_ifaces': ['port2']}
DROP = {'type': 'filter', 'action': 'drop'}


class TestJumpProcessing(unittest.TestCase):
    def setUp(self):
        self.engine = PolicyEngine()
        self.packet = ParsedPacket(
            src_mac='02:00:00:00:00:10', dst_mac='02:00:00:00:00:20',
            src_ip='192.0.2.10', dst_ip='192.0.2.20', proto='udp',
            src_port=9010, dst_port=9000, in_iface='port1',
        )

    def test_chained_jump_resumes_above_gaps_and_skips_inactive_and_unmatched_rules(self):
        for rule in (
            FilterRule(2, action=Action.JUMP, jump_to=10),
            FilterRule(5, action=Action.FORWARD, out_ifaces=['port2']),
            FilterRule(11, active=False),
            FilterRule(12, criteria=MatchCriteria(proto='tcp')),
            FilterRule(18, action=Action.JUMP, jump_to=25),
            FilterRule(21),
            FilterRule(25, action=Action.FORWARD, out_ifaces=['port2']),
        ):
            self.engine.add_filter_rule(rule)
        result = self.engine.process_packet(self.packet)
        self.assertEqual((result.action, result.rule_id, result.out_ifaces), (Action.FORWARD, 25, ['port2']))

        self.engine.delete_filter_rule(25)
        result = self.engine.process_packet(self.packet)
        self.assertEqual((result.action, result.rule_id, result.out_ifaces), (Action.DROP, 0, []))

    def test_jump_to_drop_applies_the_drop_and_never_uses_snat(self):
        jump = FilterRule(1, criteria=MatchCriteria(proto='udp'), action=Action.JUMP, jump_to=4)
        forward = FilterRule(2, action=Action.FORWARD, out_ifaces=['port2'])
        for rule in (jump, forward, FilterRule(4)):
            self.engine.add_filter_rule(rule)
        with patch.object(self.engine, 'apply_snat') as snat:
            result = self.engine.process_packet(self.packet)
        self.assertEqual((result.action, result.rule_id, result.out_ifaces), (Action.DROP, 4, []))
        snat.assert_not_called()

        jump.active = False
        result = self.engine.process_packet(self.packet)
        self.assertEqual((result.action, result.rule_id), (Action.FORWARD, 2))
        jump.active = True
        jump.criteria.proto = 'tcp'
        result = self.engine.process_packet(self.packet)
        self.assertEqual((result.action, result.rule_id), (Action.FORWARD, 2))


class TestJumpPolicyApi(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name)
        self.config_file = path / 'policy.json'
        self.config_manager = ConfigManager(str(self.config_file))
        self.engine = PolicyEngine()
        self.journal = Mock()
        self.api = ApiServer(self.engine, path / 'filter.sock', self.config_manager,
                             self.config_manager.load_config(), PORTS, Lock(), self.journal)

    def call(self, command, **params):
        return self.api.request({'id': 'jump', 'command': command, 'params': params})

    def mutate(self, command, **params):
        return self.call(command, expected_version=self.engine.policy_version, **params)

    def test_rejects_malformed_jumps_without_saving_or_auditing(self):
        for rule in (
            *(dict(JUMP, jump_to=target) for target in (None, True, 0, 1, '3', 3.0)),
            dict(JUMP, out_ifaces=['port2']),
            dict(JUMP, stateful=True),
            dict(FORWARD, jump_to=3),
            dict(DROP, jump_to=3),
            dict(JUMP, type='dnat'),
        ):
            with self.subTest(rule=rule):
                reply = self.mutate('add_rule', rule=rule)
                self.assertEqual(reply['error']['code'], 'invalid_params')
        self.assertFalse(self.config_file.exists())
        self.assertEqual(self.engine.policy_version, 1)
        self.journal.enqueue.assert_not_called()

    def test_move_retains_numeric_target_and_rejects_invalid_reorder_atomically(self):
        for rule in (JUMP, DROP, FORWARD):
            self.assertEqual(self.mutate('add_rule', rule=rule)['status'], 'ok')
        reply = self.mutate('move_rule', type='filter', id=2, position=1)
        self.assertEqual(reply['result'], {'type': 'filter', 'id': 1, 'version': 5})
        baseline = self.call('get_config')['result']
        self.assertEqual((baseline['filter'][1]['id'], baseline['filter'][1]['jump_to']), (2, 3))
        saved = self.config_file.read_bytes()
        self.journal.reset_mock()
        with patch.object(self.api.connections, 'clear', wraps=self.api.connections.clear) as clear:
            # Changing the position of another rule shifts the jump to its own target number.
            self.assertEqual(self.mutate('move_rule', type='filter', id=3, position=1)['error']['code'],
                             'invalid_params')
            self.assertEqual(self.mutate('update_rule', type='filter', id=2,
                                         rule=dict(JUMP, jump_to=1))['error']['code'], 'invalid_params')
            clear.assert_not_called()
        self.assertEqual(self.call('get_config')['result'], baseline)
        self.assertEqual(self.config_file.read_bytes(), saved)
        self.journal.enqueue.assert_not_called()

        self.assertEqual(self.mutate('delete_rule', type='filter', id=3)['status'], 'ok')
        reloaded = parse_tables(self.config_manager.load_config(), PORTS)
        self.assertEqual(reloaded['filter'][1].jump_to, 3)

    def test_snapshot_validates_jump_against_explicit_rule_id(self):
        active = self.call('get_config')['result']
        snapshot = {name: value for name, value in active.items() if name != 'version'}
        snapshot['filter'] = [dict(JUMP, id=5, active=False)]
        self.assertEqual(self.call('validate_config', config=snapshot)['error']['code'], 'invalid_params')
        self.assertEqual(self.mutate('apply_config', config=snapshot)['error']['code'], 'invalid_params')
        self.assertEqual(self.call('get_config')['result'], active)
        self.assertFalse(self.config_file.exists())

        snapshot['filter'] = [dict(FORWARD, id=10), dict(JUMP, id=5, jump_to=9)]
        self.assertEqual(self.call('validate_config', config=snapshot)['result'], {'valid': True})
        reply = self.mutate('apply_config', config=snapshot)['result']
        self.assertEqual(reply['version'], 2)
        self.assertEqual([(rule['id'], rule['jump_to']) for rule in reply['filter']], [(5, 9), (10, None)])


if __name__ == '__main__':
    unittest.main()
