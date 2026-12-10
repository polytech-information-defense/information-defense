"""Проверки таблицы состояний и привязки сеанса к фактической пересылке."""

import json
import tempfile
import unittest
from dataclasses import replace
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import Mock, patch

from firewall.conntrack import ACK, FIN, RST, SYN, ConnectionTable, endpoints, progress_flow
from firewall.policy_engine import ParsedPacket


def packet(proto='udp'):
    return ParsedPacket(src_mac='02:00:00:00:00:01', dst_mac='02:00:00:00:00:02',
                        src_ip='192.0.2.1', dst_ip='192.0.2.2', src_port=1234,
                        dst_port=9000, proto=proto, in_iface='port1')


def reply(original, **fields):
    return replace(original, in_iface='port2', src_ip=original.dst_ip, dst_ip=original.src_ip,
                   src_port=original.dst_port, dst_port=original.src_port, **fields)


class TestConnectionTable(unittest.TestCase):
    def setUp(self):
        self.clock = Mock(return_value=100)
        self.table = ConnectionTable({'enabled': True, 'timeouts': {'udp': 2}, 'max_entries': 1}, self.clock)

    def test_udp_pins_directions_and_admission_limit_uses_expiry(self):
        first = packet()
        self.assertIsNone(self.table.find(reply(first)))
        new = self.table.admit(first, 'port2', 10, True)
        self.assertEqual(self.table.snapshot(), [])
        self.table.apply(new)
        entry, forward = self.table.find(reply(first))
        self.assertFalse(forward)
        self.assertEqual(entry.rule_id, 10)
        self.assertIsNone(self.table.find(replace(reply(first), in_iface='port3')))
        second = replace(first, src_port=1235)
        self.assertIsNone(self.table.admit(second, 'port2', 10, True))
        self.clock.return_value = 101
        self.table.apply(progress_flow(entry, forward, reply(first)))
        self.clock.return_value = 102
        self.assertEqual(self.table.snapshot()[0]['remaining_seconds'], 1)
        self.clock.return_value = 103
        self.assertIsNotNone(self.table.admit(second, 'port2', 10, True))
        self.assertIsNone(self.table.find(reply(first)))

    def test_expired_nat_tuple_can_be_reassigned_without_old_reverse_entry(self):
        table = ConnectionTable({'enabled': True, 'timeouts': {'udp': 2}, 'max_entries': 2}, self.clock)
        first = packet()
        second = replace(first, src_ip='192.0.2.9', src_port=2234)
        translated = replace(first, src_ip='203.0.113.1', dst_ip='198.51.100.2',
                             src_port=42000, dst_port=9001)
        reverse = reply(translated)
        table.apply(table.admit(first, 'port2', 10, True, translated=translated,
                                dnat_rule_id=2, snat_rule_id=3))
        old, forward = table.find(reverse)
        self.assertFalse(forward)
        self.assertIsNone(table.find(reply(first)))
        self.assertIsNone(table.find(replace(reverse, in_iface='port3')))
        self.assertIsNone(table.admit(second, 'port2', 11, True, translated=translated))
        self.assertEqual(len(table.snapshot()), 1)

        self.clock.return_value = 103
        fresh = table.admit(second, 'port2', 11, True, translated=translated,
                            dnat_rule_id=2, snat_rule_id=3)
        self.assertIsNotNone(fresh)
        table.apply(fresh)
        self.assertIsNone(table.find(first))
        new, forward = table.find(reverse)
        self.assertFalse(forward)
        self.assertNotEqual(new.entry_id, old.entry_id)
        self.assertEqual(table.snapshot()[0]['original'], endpoints(second))
        self.assertEqual(table.delete(new.entry_id), 1)
        self.assertIsNone(table.find(reverse))

    def test_tcp_requires_handshake_and_closes_after_fin_ack(self):
        first = replace(packet('tcp'), tcp_flags=SYN, tcp_seq=50)
        self.assertIsNone(self.table.admit(replace(first, tcp_flags=ACK), 'port2', 10, True))
        self.assertIsNone(self.table.admit(replace(first, tcp_flags=SYN | ACK), 'port2', 10, True))
        self.table.apply(self.table.admit(first, 'port2', 10, True))
        entry, _ = self.table.find(first)
        deadline = entry.deadline
        self.clock.return_value += 1
        self.table.apply(progress_flow(entry, True, first))
        self.assertEqual(self.table.find(first)[0].deadline, deadline)
        bad_syn_ack = reply(first, tcp_flags=SYN | ACK, tcp_seq=80, tcp_ack=52)
        self.assertIsNone(progress_flow(entry, False, bad_syn_ack))
        syn_ack = replace(bad_syn_ack, tcp_ack=51)
        received = progress_flow(entry, False, syn_ack)
        self.assertEqual(received.logged_state, 'not_established')
        self.table.apply(received)
        entry, _ = self.table.find(first)
        ack = replace(first, tcp_flags=ACK, tcp_seq=51, tcp_ack=81)
        self.assertEqual(progress_flow(entry, True, ack).logged_state, 'established')
        self.table.apply(progress_flow(entry, True, ack))
        entry, _ = self.table.find(first)
        self.assertEqual(progress_flow(entry, False, reply(ack, tcp_flags=RST)).logged_state, 'interrupted')
        fin = replace(ack, tcp_flags=FIN | ACK)
        self.table.apply(progress_flow(entry, True, fin))
        entry, _ = self.table.find(first)
        fin_ack = reply(fin, tcp_flags=FIN | ACK, tcp_seq=81, tcp_ack=52)
        self.table.apply(progress_flow(entry, False, fin_ack))
        entry, _ = self.table.find(first)
        self.assertEqual(entry.tcp_state, 'FIN_WAIT')
        last_ack = replace(ack, tcp_seq=52, tcp_ack=82)
        self.table.apply(progress_flow(entry, True, last_ack))
        self.assertEqual(self.table.snapshot(), [])


@unittest.skipUnless(find_spec('scapy'), 'Scapy требуется для проверки обработки кадров')
class TestLiveConntrack(unittest.TestCase):
    def setUp(self):
        from firewall.main import FirewallDaemon

        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name)
        self.ports = {'port1': 'left', 'port2': 'right', 'port3': 'third'}
        self.daemon = FirewallDaemon(self.ports, self.path / 'policy.json', self.path / 'filter.sock',
                                    self.path / 'log.sock', integrity_controlled=True)
        for port in self.ports:
            self.daemon.packet_handlers[port] = Mock()
            self.daemon.packet_handlers[port].mtu.return_value = 1500
        self.daemon.journal = self.daemon.api_server.journal = self.journal = Mock()
        self.call('set_emergency', {'enabled': False}, {'subsystem': 'integrity'})
        self.call('set_conntrack_config', {'enabled': True, 'timeouts': {'udp': 2}})
        self.udp_rule = self.add_rule('filter', {'proto': 'udp', 'in_ifaces': ['port1'], 'dst_port': 9000},
                                      action='forward', out_ifaces=['port2'], stateful=True, log=True)

    def call(self, command, params=None, ctx=None):
        request = {'id': 'test', 'command': command, 'params': params or {}}
        if ctx is not None:
            request['ctx'] = ctx
        return self.daemon.api_server.request(request)

    def add_rule(self, kind, criteria, **fields):
        result = self.call('add_rule', {
            'expected_version': self.daemon.policy_engine.policy_version,
            'rule': {'type': kind, 'criteria': criteria, **fields},
        })
        self.assertEqual(result['status'], 'ok', result)
        return result['result']

    @staticmethod
    def frame(original):
        from scapy.layers.inet import IP, TCP, UDP
        from scapy.layers.l2 import Ether

        ethernet = Ether(src=original.src_mac, dst=original.dst_mac)
        network = IP(src=original.src_ip, dst=original.dst_ip)
        if original.proto == 'tcp':
            return bytes(ethernet / network / TCP(sport=original.src_port, dport=original.dst_port,
                                                  flags=original.tcp_flags, seq=original.tcp_seq,
                                                  ack=original.tcp_ack))
        return bytes(ethernet / network / UDP(sport=original.src_port, dport=original.dst_port) / b'lab')

    def double_nat(self, original):
        dnat = self.add_rule('dnat', {'proto': original.proto, 'in_ifaces': ['port1'],
                                      'dst_ip': original.dst_ip, 'dst_port': original.dst_port},
                             to_ip='198.51.100.2', to_port=9000)
        snat = self.add_rule('snat', {'proto': original.proto, 'out_ifaces': ['port2']},
                             to_ip='203.0.113.1', to_port=42000)
        translated = replace(original, src_ip='203.0.113.1', dst_ip='198.51.100.2',
                             src_port=42000, dst_port=9000)
        return translated, dnat['id'], snat['id']

    def assert_forwarded_as(self, send, expected, out_port):
        send.assert_called_once()
        packet = self.daemon.parse_frame(send.call_args.args[0], out_port)
        self.assertIsNotNone(packet)
        self.assertEqual(endpoints(packet), endpoints(expected))

    def test_state_created_and_refreshed_only_after_successful_frame(self):
        original = packet()
        outbound = self.daemon.packet_handlers['port2']
        inbound = self.daemon.packet_handlers['port1']
        self.daemon.process_frame(self.frame(reply(original)), 'port2')
        inbound.send_packet.assert_not_called()
        outbound.send_packet.return_value = False
        self.daemon.process_frame(self.frame(original), 'port1')
        self.assertEqual(self.call('get_conntrack')['result']['entries'], [])

        clock = Mock(return_value=200)
        self.daemon.api_server.connections.clock = clock
        outbound.send_packet.return_value = True
        self.daemon.process_frame(self.frame(original), 'port1')
        entry = self.call('get_conntrack')['result']['entries'][0]
        self.assertEqual((entry['proto'], entry['in_port'], entry['out_port']), ('udp', 'port1', 'port2'))
        self.assertEqual(self.journal.enqueue.call_args.args[1]['connection_state'], 'established')
        self.daemon.process_frame(self.frame(reply(original)), 'port3')
        inbound.send_packet.assert_not_called()

        clock.return_value = 201
        inbound.send_packet.return_value = False
        self.daemon.process_frame(self.frame(reply(original)), 'port2')
        self.assertEqual(self.call('get_conntrack')['result']['entries'][0]['remaining_seconds'], 1)
        inbound.send_packet.return_value = True
        self.daemon.process_frame(self.frame(reply(original)), 'port2')
        self.assertEqual(self.call('get_conntrack')['result']['entries'][0]['remaining_seconds'], 2)
        self.assertEqual(self.journal.enqueue.call_args.args[1]['rule_id'], entry['rule_id'])
        self.assertEqual(self.call('delete_conntrack', {'entry_id': entry['entry_id']})['result'], {'removed': 1})
        self.assertEqual(self.journal.enqueue.call_args.args[1]['code'], 407)
        inbound.send_packet.reset_mock()
        self.daemon.process_frame(self.frame(reply(original)), 'port2')
        inbound.send_packet.assert_not_called()

    def test_failed_conntrack_config_save_preserves_current_state(self):
        original = packet()
        self.daemon.process_frame(self.frame(original), 'port1')
        self.assertEqual(len(self.call('get_conntrack')['result']['entries']), 1)
        with patch.object(self.daemon.config_manager, 'save_config', return_value=False):
            self.assertEqual(self.call('set_conntrack_config', {'enabled': False})['error']['code'], 'internal')
        self.assertEqual(len(self.call('get_conntrack')['result']['entries']), 1)

        self.call('set_emergency', {'enabled': True}, {'subsystem': 'integrity'})
        self.assertEqual(self.call('get_conntrack')['result']['entries'], [])

        data = json.loads((self.path / 'policy.json').read_bytes())
        self.assertIs(data['conntrack']['enabled'], True)
        self.assertEqual(data['conntrack']['timeouts']['udp'], 2)

    def test_udp_double_nat_records_translation_and_reuses_state_in_both_directions(self):
        original = replace(packet(), dst_port=8999)
        translated, dnat_id, snat_id = self.double_nat(original)
        outbound = self.daemon.packet_handlers['port2'].send_packet
        inbound = self.daemon.packet_handlers['port1'].send_packet
        outbound.return_value = inbound.return_value = True
        self.daemon.process_frame(self.frame(original), 'port1')
        self.assert_forwarded_as(outbound, translated, 'port2')
        entry, = self.call('get_conntrack')['result']['entries']
        self.assertEqual(entry['original'], endpoints(original))
        self.assertEqual(entry['translated'], endpoints(translated))
        expected_rules = (self.udp_rule['id'], dnat_id, snat_id)
        fields = ('rule_id', 'dnat_rule_id', 'snat_rule_id')
        self.assertEqual(tuple(entry[key] for key in fields), expected_rules)

        def verify_log(before, after, out_port):
            command, record = self.journal.enqueue.call_args.args
            self.assertEqual(command, 'log_packet')
            self.assertEqual((record['action'], record['out_ports']), ('pass', [out_port]))
            self.assertEqual((record['original'], record['translated']), (endpoints(before), endpoints(after)))
            self.assertEqual(tuple(record[key] for key in fields), expected_rules)
            self.assertEqual(record['connection_state'], 'established')

        verify_log(original, translated, 'port2')
        outbound.reset_mock()
        with patch.object(self.daemon.policy_engine, 'process_packet',
                          side_effect=AssertionError('Активный сеанс должен использовать сохранённое правило')):
            self.daemon.process_frame(self.frame(original), 'port1')
            self.assert_forwarded_as(outbound, translated, 'port2')
            verify_log(original, translated, 'port2')
            self.daemon.process_frame(self.frame(reply(translated)), 'port2')
            self.assert_forwarded_as(inbound, reply(original), 'port1')
            verify_log(reply(translated), reply(original), 'port1')

        self.assertEqual(self.call('delete_conntrack', {'entry_id': entry['entry_id']})['result'], {'removed': 1})
        inbound.reset_mock()
        self.daemon.process_frame(self.frame(reply(translated)), 'port2')
        inbound.assert_not_called()
        self.assertEqual(self.call('get_conntrack')['result']['entries'], [])

    def test_udp_double_nat_rejects_unadmitted_collision_and_failed_delivery(self):
        original = replace(packet(), dst_port=8999)
        translated, _, _ = self.double_nat(original)
        outbound = self.daemon.packet_handlers['port2'].send_packet
        denied = replace(original, dst_port=8998)
        self.daemon.process_frame(self.frame(denied), 'port1')
        outbound.assert_not_called()
        self.assertEqual(self.journal.enqueue.call_args.args[1]['action'], 'drop')
        self.assertEqual(self.call('get_conntrack')['result']['entries'], [])

        outbound.return_value = False
        self.daemon.process_frame(self.frame(original), 'port1')
        self.assert_forwarded_as(outbound, translated, 'port2')
        self.assertEqual(self.call('get_conntrack')['result']['entries'], [])

        # A distinct original endpoint shares the exact translated forward/reverse path.
        outbound.return_value = True
        self.daemon.process_frame(self.frame(original), 'port1')
        active, = self.call('get_conntrack')['result']['entries']
        outbound.reset_mock()
        collision = replace(original, src_ip='192.0.2.9', src_port=2234)
        self.daemon.process_frame(self.frame(collision), 'port1')
        outbound.assert_not_called()
        self.assertEqual(self.journal.enqueue.call_args.args[1]['action'], 'drop')
        entry, = self.call('get_conntrack')['result']['entries']
        self.assertEqual(entry['entry_id'], active['entry_id'])
        self.assertEqual(entry['original'], endpoints(original))
        self.assertEqual(entry['translated'], endpoints(translated))

    def test_tcp_double_nat_rewrites_admitted_handshake(self):
        self.add_rule('filter', {'proto': 'tcp', 'in_ifaces': ['port1'], 'dst_port': 9000},
                      action='forward', out_ifaces=['port2'], stateful=True, log=True)
        original = replace(packet('tcp'), dst_port=8999, tcp_flags=SYN, tcp_seq=50)
        translated, dnat_id, snat_id = self.double_nat(original)
        outbound = self.daemon.packet_handlers['port2'].send_packet
        inbound = self.daemon.packet_handlers['port1'].send_packet
        outbound.return_value = inbound.return_value = True
        self.daemon.process_frame(self.frame(original), 'port1')
        self.assert_forwarded_as(outbound, translated, 'port2')

        reverse = reply(translated, tcp_flags=SYN | ACK, tcp_seq=80, tcp_ack=51)
        self.daemon.process_frame(self.frame(replace(reverse, tcp_ack=52)), 'port2')
        inbound.assert_not_called()
        self.daemon.process_frame(self.frame(reverse), 'port2')
        self.assert_forwarded_as(inbound, reply(original), 'port1')
        decoded = self.daemon.parse_frame(inbound.call_args.args[0], 'port1')
        self.assertEqual((decoded.tcp_flags, decoded.tcp_seq, decoded.tcp_ack), (SYN | ACK, 80, 51))

        outbound.reset_mock()
        final_ack = replace(original, tcp_flags=ACK, tcp_seq=51, tcp_ack=81)
        self.daemon.process_frame(self.frame(final_ack), 'port1')
        self.assert_forwarded_as(outbound, translated, 'port2')
        entry, = self.call('get_conntrack')['result']['entries']
        self.assertEqual((entry['tcp_state'], entry['dnat_rule_id'], entry['snat_rule_id']),
                         ('ESTABLISHED', dnat_id, snat_id))
        self.assertEqual(self.journal.enqueue.call_args.args[1]['connection_state'], 'established')
