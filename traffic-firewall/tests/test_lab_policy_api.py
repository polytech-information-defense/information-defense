"""Проверки изменения и сохранения действующей политики стенда."""

import json
import tempfile
import unittest
from importlib.util import find_spec
from pathlib import Path
from threading import Lock
from unittest.mock import Mock, patch

from firewall.api_server import ApiServer
from firewall.config import ConfigManager
from firewall.policy_engine import Action, ParsedPacket, PolicyEngine


class TestLabPolicyApi(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.policy_file = Path(directory.name) / 'policy.json'
        self.config = ConfigManager(str(self.policy_file))
        self.engine = PolicyEngine()
        self.journal = Mock()
        self.journal.lost_packet_records = 0
        self.api_socket = Path(directory.name) / 'filter.sock'
        self.api = self.make_api()
        self.rule = {
            'type': 'filter', 'action': 'forward', 'out_ifaces': ['port2'],
            'criteria': {'in_ifaces': ['port1'], 'proto': 'udp', 'dst_port': 9000}, 'log': True,
        }

    def make_api(self, *, integrity_controlled=False):
        return ApiServer(self.engine, self.api_socket, self.config, self.config.load_config(),
                         {'port1', 'port2'}, Lock(), self.journal,
                         integrity_controlled=integrity_controlled)

    def add_rule(self, ctx=None):
        return self.call('add_rule', {'expected_version': 1, 'rule': self.rule}, ctx=ctx)

    def call(self, command, params, ctx=None):
        request = {'id': 'test', 'command': command, 'params': params}
        if ctx is not None:
            request['ctx'] = ctx
        return self.api.request(request)

    def test_persists_applied_policy_and_rejects_stale_request(self):
        reply = self.add_rule({'role': 'rw', 'user': 'operator'})
        self.assertEqual(reply['result'], {'type': 'filter', 'id': 1, 'version': 2})
        on_disk = self.policy_file.read_bytes()
        self.assertEqual(json.loads(on_disk)['filter'], self.engine.get_policy()['filter'])
        event_command, event = self.journal.enqueue.call_args.args
        self.assertEqual((event_command, event['code'], event['user']), ('log_event', 300, 'operator'))

        self.assertEqual(self.add_rule()['error']['code'], 'version_conflict')
        self.assertEqual(self.engine.policy_version, 2)
        self.assertEqual(self.policy_file.read_bytes(), on_disk)
        self.journal.enqueue.assert_called_once()

    def test_rejects_invalid_port_and_read_only_session(self):
        self.assertEqual(self.add_rule({'role': 'ro'})['error']['code'], 'forbidden')
        self.rule['out_ifaces'] = ['unknown']
        self.assertEqual(self.add_rule()['error']['code'], 'invalid_params')
        self.assertFalse(self.policy_file.exists())
        self.assertEqual(self.engine.filter_rules, [])
        self.journal.enqueue.assert_not_called()

    def test_save_failure_does_not_apply_rule(self):
        with patch.object(self.config, 'save_config', return_value=False):
            self.assertEqual(self.add_rule()['error']['code'], 'internal')
        self.assertEqual(self.engine.policy_version, 1)
        self.assertEqual(self.engine.filter_rules, [])
        self.journal.enqueue.assert_not_called()

    def test_move_renumbers_in_place_using_existing_numbers(self):
        def mutate(command, **params):
            return self.call(command, {'expected_version': self.engine.policy_version, **params})['result']

        first = mutate('add_rule', rule=self.rule)['id']
        middle = mutate('add_rule', rule=dict(self.rule, action='drop', out_ifaces=[]))['id']
        last = mutate('add_rule', rule=dict(self.rule, action='drop', out_ifaces=[]))['id']
        mutate('delete_rule', type='filter', id=middle)
        mutate('add_rule', rule={'type': 'dnat', 'to_ip': '192.0.2.90'})
        dnat_before = self.engine.get_policy()['dnat']
        moved = mutate('move_rule', type='filter', id=last, position=1)
        self.assertEqual(moved, {'type': 'filter', 'id': first, 'version': 7})
        self.assertEqual([(rule.id, rule.action) for rule in self.engine.filter_rules],
                         [(first, Action.DROP), (last, Action.FORWARD)])
        response = self.call('get_rule', {'type': 'filter', 'id': first}, ctx={'role': 'ro'})['result']
        self.assertEqual((response['version'], response['rule']['action']), (7, 'drop'))
        self.assertEqual(self.engine.get_policy()['dnat'], dnat_before)
        on_disk = json.loads(self.policy_file.read_bytes())
        self.assertEqual(on_disk['filter'], self.engine.get_policy()['filter'])
        self.assertEqual(on_disk['dnat'], dnat_before)
        event = self.journal.enqueue.call_args.args[1]
        self.assertEqual((event['code'], event['details']['previous_rule_id'], event['details']['rule_id']),
                         (303, last, first))

    def test_successful_mutations_only_invalidate_connections(self):
        first = self.add_rule()['result']['id']
        packet = ParsedPacket(src_mac='02:00:00:00:00:01', dst_mac='02:00:00:00:00:02',
                              src_ip='192.0.2.10', dst_ip='192.0.2.20', src_port=9010, dst_port=9000,
                              in_iface='port1', proto='udp')
        self.api.connections.apply(self.api.connections.admit(packet, 'port2', first, True))
        saved = self.policy_file.read_bytes()
        params = {'type': 'filter', 'id': first, 'expected_version': 2}
        self.assertEqual(self.call('move_rule', dict(params, position=2))['error']['code'], 'invalid_params')
        self.assertEqual(self.call('move_rule', dict(params, position=True))['error']['code'], 'invalid_params')
        self.assertEqual(self.call('set_enabled', dict(params, enabled=0))['error']['code'], 'invalid_params')
        self.assertEqual(self.call('set_enabled', dict(params, enabled=False, expected_version=1))['error']['code'],
                         'version_conflict')
        self.assertEqual(self.call('set_enabled', dict(params, enabled=False), ctx={'role': 'ro'})['error']['code'],
                         'forbidden')
        with patch.object(self.config, 'save_config', return_value=False):
            self.assertEqual(self.call('set_enabled', dict(params, enabled=False))['error']['code'], 'internal')
        self.assertEqual(self.policy_file.read_bytes(), saved)
        self.assertEqual(self.engine.policy_version, 2)
        self.assertIsNotNone(self.api.connections.find(packet))
        self.journal.enqueue.assert_called_once()
        self.assertEqual(self.call('set_enabled', dict(params, enabled=False))['result']['version'], 3)
        self.assertFalse(self.engine.filter_rules[0].active)
        self.assertEqual(self.api.connections.snapshot(), [])
        self.assertEqual(self.journal.enqueue.call_args.args[1]['code'], 304)
        update = dict(params, expected_version=3, rule={'action': 'drop'})
        self.assertEqual(self.call('update_rule', update)['result']['version'], 4)
        self.assertEqual(self.engine.filter_rules[0].action, Action.DROP)
        self.assertFalse(self.engine.filter_rules[0].log)
        self.assertEqual(self.journal.enqueue.call_args.args[1]['code'], 301)

    def test_apply_complete_config_canonicalizes_and_replaces_all_tables(self):
        self.add_rule()
        current = self.call('get_config', {})['result']
        self.assertEqual(set(current), {'version', 'filter', 'dnat', 'snat', 'conntrack'})
        candidate = {
            'filter': [{'id': 12, 'action': 'drop'}, {'id': 3, 'action': 'drop'}],
            'dnat': [{'id': 10, 'to_ip': '192.0.2.20'}],
            'snat': [{'id': 10, 'to_ip': '192.0.2.30', 'criteria': {'out_ifaces': ['port2']}}],
            'conntrack': dict(current['conntrack'], enabled=True, max_entries=30),
        }
        self.journal.reset_mock()
        with patch.object(self.api.connections, 'clear', wraps=self.api.connections.clear) as clear:
            result = self.call('apply_config', {'expected_version': 2, 'config': candidate})['result']
            clear.assert_called_once()
        self.assertEqual(result, self.call('get_config', {})['result'])
        self.assertEqual(result['version'], 3)
        self.assertEqual([rule['id'] for rule in result['filter']], [3, 12])
        self.assertEqual(result['dnat'][0]['to_ip'], '192.0.2.20')
        self.assertEqual(result['snat'][0]['criteria']['out_ifaces'], ['port2'])
        self.assertEqual(result['conntrack'], candidate['conntrack'])
        persisted = self.config.load_config()
        self.assertEqual(persisted, result | {'interfaces': {'port1': 'eth1', 'port2': 'eth2'}})
        self.journal.enqueue.assert_not_called()
        canonical = {key: value for key, value in persisted.items() if key not in ('version', 'interfaces')}
        on_disk = self.policy_file.read_bytes()
        validated = self.call('validate_config', {'config': canonical}, ctx={'role': 'rw'})
        self.assertEqual(validated['result'], {'valid': True})
        self.assertEqual(self.policy_file.read_bytes(), on_disk)
        with patch.object(self.api.connections, 'clear', wraps=self.api.connections.clear) as clear:
            reapplied = self.call('apply_config', {'expected_version': 3, 'config': canonical})['result']
            self.assertEqual(reapplied['version'], 4)
            clear.assert_called_once()

    def test_invalid_or_failed_apply_preserves_disk_settings_rules_and_flows(self):
        self.add_rule()
        baseline = self.call('get_config', {})['result']
        persisted = self.policy_file.read_bytes()
        self.journal.reset_mock()
        packet = ParsedPacket(src_mac='02:00:00:00:00:01', dst_mac='02:00:00:00:00:02',
                              src_ip='192.0.2.10', dst_ip='192.0.2.20', src_port=9010, dst_port=9000,
                              in_iface='port1', proto='udp')
        self.api.connections.apply(self.api.connections.admit(packet, 'port2', 1, True))
        complete = {key: baseline[key] for key in ('filter', 'dnat', 'snat', 'conntrack')}
        incomplete = {'filter': [], 'dnat': [], 'conntrack': baseline['conntrack']}
        criteria = {'out_ifaces': ['unknown']}
        for invalid in (incomplete, dict(complete, conntrack={'enabled': False}),
                        dict(complete, conntrack=dict(baseline['conntrack'], timeouts={'udp': 10})),
                        dict(complete, filter=[], snat=[{'id': 1, 'to_ip': '192.0.2.25', 'criteria': criteria}]),
                        dict(complete, dnat=[{'id': 1, 'to_ip': '192.0.2.25'}, {'id': 1, 'to_ip': '192.0.2.55'}])):
            with self.subTest(invalid=invalid):
                reply = self.call('apply_config', {'expected_version': 2, 'config': invalid})
                self.assertEqual(reply['error']['code'], 'invalid_params')
                validation = self.call('validate_config', {'config': invalid})
                self.assertEqual(validation['error'], reply['error'])
        self.assertEqual(self.call('apply_config', {'expected_version': 1, 'config': complete})['error']['code'],
                         'version_conflict')
        self.assertEqual(self.call('apply_config', {'expected_version': 2, 'config': complete},
                                   ctx={'role': 'ro'})['error']['code'], 'forbidden')
        with patch.object(self.config, 'save_config', return_value=False):
            reply = self.call('apply_config', {'expected_version': 2, 'config': dict(complete, filter=[])})
            self.assertEqual(reply['error']['code'], 'internal')
        self.assertEqual(self.policy_file.read_bytes(), persisted)
        self.assertEqual(self.call('get_config', {})['result'], baseline)
        self.assertIsNotNone(self.api.connections.find(packet))
        self.journal.enqueue.assert_not_called()

    def test_conntrack_change_invalidates_earlier_config_version(self):
        before = self.call('get_config', {})['result']
        candidate = {key: value for key, value in before.items() if key != 'version'}
        changed = self.call('set_conntrack_config', {'timeouts': {'udp': 10}})['result']
        self.assertEqual(changed['timeouts']['udp'], 10)
        current = self.call('get_config', {})['result']
        self.assertEqual(current['version'], before['version'] + 1)
        self.assertEqual(current['conntrack'], changed)
        self.assertEqual(self.config.load_config()['version'], current['version'])
        self.assertEqual(self.call('apply_config', {'expected_version': before['version'],
                                                    'config': candidate})['error']['code'], 'version_conflict')
        self.call('set_conntrack_config', {'timeouts': {'udp': 10}})
        self.assertEqual(self.call('get_config', {})['result'], current)
        with patch.object(self.config, 'save_config', return_value=False):
            self.assertEqual(self.call('set_conntrack_config', {'enabled': True})['error']['code'], 'internal')
        self.assertEqual(self.call('get_config', {})['result'], current)

    def test_controlled_mode_starts_closed_and_accepts_only_integrity_commands(self):
        status = {'id': 'status', 'command': 'get_status', 'params': {}}
        normal = {'emergency': False, 'version': 1, 'lost_packet_records': 0,
                  'parse_errors': {'port1': 0, 'port2': 0}}
        emergency = {**normal, 'emergency': True}
        self.assertEqual(self.api.request(status)['result'], normal)
        request = {'id': 'probe', 'command': 'set_emergency', 'params': {'enabled': False},
                   'ctx': {'subsystem': 'integrity'}}
        self.assertEqual(self.api.request(request)['error']['code'], 'invalid_state')

        self.api = self.make_api(integrity_controlled=True)
        self.assertEqual(self.api.request(status)['result'], emergency)
        self.assertEqual(self.api.request(dict(request, ctx={'role': 'rw'}))['error']['code'], 'forbidden')
        self.assertEqual(self.api.request(dict(request, params={'enabled': 0}))['error']['code'], 'invalid_params')
        self.assertEqual(self.api.request(status)['result'], emergency)
        self.assertEqual(self.api.request(request)['result'], {'enabled': False})
        self.assertEqual(self.api.request(status)['result'], normal)
        self.assertEqual(self.api.request(dict(request, params={'enabled': True}))['result'], {'enabled': True})
        self.journal.lost_packet_records = 7
        self.assertEqual(self.api.request(status)['result'], {**emergency, 'lost_packet_records': 7})
        self.journal.enqueue.assert_not_called()

    @unittest.skipUnless(find_spec('scapy'), 'Scapy требуется для проверки обработки кадров')
    def test_emergency_stops_frame_before_parsing_and_reopen_restores_forwarding(self):
        from scapy.layers.inet import IP, UDP
        from scapy.layers.l2 import Ether

        from firewall.main import FirewallDaemon

        self.add_rule()
        daemon = FirewallDaemon({'port1': 'left', 'port2': 'right'}, self.policy_file, self.api_socket,
                                self.api_socket.with_name('log.sock'), integrity_controlled=True)
        egress = Mock()
        egress.mtu.return_value = 1500
        daemon.packet_handlers['port2'] = egress
        frame = bytes(Ether(src='02:00:00:00:00:01', dst='02:00:00:00:00:02') /
                      IP(src='192.0.2.1', dst='192.0.2.2') / UDP(sport=12345, dport=9000) / b'lab')
        request = {'id': 'probe', 'command': 'set_emergency', 'params': {'enabled': False},
                   'ctx': {'subsystem': 'integrity'}}

        with patch.object(daemon, 'parse_frame', wraps=daemon.parse_frame) as parse:
            daemon.process_frame(frame, 'port1')
            parse.assert_not_called()
            egress.send_packet.assert_not_called()
            self.assertEqual(daemon.api_server.request(request)['result'], {'enabled': False})
            daemon.process_frame(frame, 'port1')
            parse.assert_called_once_with(frame, 'port1')
            egress.send_packet.assert_called_once_with(frame)
            self.assertEqual(daemon.api_server.request(dict(request, params={'enabled': True}))['result'],
                             {'enabled': True})
            daemon.process_frame(frame, 'port1')
            parse.assert_called_once()
            egress.send_packet.assert_called_once()
