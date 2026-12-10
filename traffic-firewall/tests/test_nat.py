"""Проверки правил NAT, Ethernet-кадров и журнала стенда."""

import ipaddress
import json
import tempfile
import unittest
from dataclasses import replace
from importlib.util import find_spec
from pathlib import Path
from threading import Lock
from unittest.mock import Mock

from firewall.api_server import ApiServer
from firewall.config import ConfigManager
from firewall.policy_engine import PolicyEngine


class TestLabNat(unittest.TestCase):
    ports = {'port1': 'left', 'port2': 'right', 'port3': 'third'}

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.policy_file = root / 'policy.json'
        self.api_socket = root / 'filter.sock'
        self.log_socket = root / 'log.sock'
        config = ConfigManager(str(self.policy_file))
        self.engine = PolicyEngine()
        self.journal = Mock()
        self.api = ApiServer(self.engine, self.api_socket, config, config.load_config(), set(self.ports),
                             Lock(), self.journal)

    def add(self, kind, criteria, **fields):
        return self.api.request({
            'id': 1, 'command': 'add_rule',
            'params': {'expected_version': self.engine.policy_version,
                       'rule': {'type': kind, 'criteria': criteria, **fields}},
        })

    def test_tables_persist_independently_and_validate_snat_egress(self):
        self.assertEqual(self.add('dnat', {}, to_ip='192.0.2.20')['result'],
                         {'id': 1, 'type': 'dnat', 'version': 2})
        self.assertEqual(self.add('dnat', {'out_ifaces': ['port2']}, to_ip='192.0.2.20')['status'], 'error')
        self.assertEqual(self.add('snat', {}, to_ip='192.0.2.30', to_port=9000)['status'], 'error')
        self.assertEqual(self.add('snat', {}, to_ip='2001:db8::1')['status'], 'error')
        self.assertEqual(self.add('snat', {'proto': 'udp', 'out_ifaces': ['port2']}, to_ip='192.0.2.30',
                                  to_port=9000)['result'], {'id': 1, 'type': 'snat', 'version': 3})
        reply = self.api.request({'id': 2, 'command': 'delete_rule',
                                  'params': {'type': 'dnat', 'id': 1, 'expected_version': 3}})
        self.assertEqual(reply['result'], {'id': 1, 'type': 'dnat', 'version': 4})
        self.assertEqual(self.engine.dnat_rules, [])
        self.assertEqual(self.engine.snat_rules[0].out_ifaces, ['port2'])
        on_disk = json.loads(self.policy_file.read_bytes())
        self.assertEqual(on_disk['version'], 4)
        self.assertEqual(on_disk['dnat'], [])
        self.assertEqual(on_disk['snat'], self.engine.get_policy()['snat'])
        events = [entry.args[1] for entry in self.journal.enqueue.call_args_list]
        self.assertEqual([(event['code'], event['details']['rule_type']) for event in events],
                         [(305, 'dnat'), (305, 'snat'), (307, 'dnat')])

    def test_mutations_on_each_nat_table(self):
        for kind in ('dnat', 'snat'):
            with self.subTest(kind=kind):
                self.add(kind, {}, to_ip='192.0.2.20')
                self.add(kind, {}, to_ip='192.0.2.30')

                def mutate(command, rule_id, **params):
                    return self.api.request({'id': 1, 'command': command,
                                             'params': dict(params, type=kind, id=rule_id,
                                                            expected_version=self.engine.policy_version)})['result']

                mutate('update_rule', 2, rule={'to_ip': '192.0.2.40'})
                self.assertEqual(self.journal.enqueue.call_args.args[1]['code'], 306)
                mutate('set_enabled', 2, enabled=False)
                self.assertEqual(self.journal.enqueue.call_args.args[1]['code'], 309)
                self.assertEqual(mutate('move_rule', 2, position=1)['id'], 1)
                self.assertEqual(self.journal.enqueue.call_args.args[1]['code'], 308)
                result = self.api.request({'id': 1, 'command': 'get_rule', 'params': {'type': kind, 'id': 1}})['result']
                self.assertEqual((result['rule']['type'], result['rule']['to_ip'], result['rule']['active']),
                                 (kind, '192.0.2.40', False))
        saved = json.loads(self.policy_file.read_bytes())
        for kind in ('dnat', 'snat'):
            self.assertEqual(saved[kind], self.engine.get_policy()[kind])

    @unittest.skipUnless(find_spec('scapy'), 'Scapy требуется для проверки Ethernet-кадров')
    def test_dnat_then_filter_and_per_egress_snat(self):
        from scapy.layers.inet import IP, UDP
        from scapy.layers.l2 import Ether
        from scapy.utils import checksum

        from firewall.main import FirewallDaemon

        dnat = self.add('dnat', {'proto': 'udp', 'dst_ip': '192.0.2.99'}, to_ip='192.0.2.20')['result']
        rule = self.add('filter', {'proto': 'udp', 'dst_ip': '192.0.2.20', 'dst_port': 9000},
                        action='forward', out_ifaces=['port2', 'port3'], log=True)['result']
        snat = self.add('snat', {'proto': 'udp', 'dst_ip': '192.0.2.20', 'out_ifaces': ['port2']},
                        to_ip='192.0.2.30', to_port=7777)['result']
        daemon = FirewallDaemon(self.ports, self.policy_file, self.api_socket, self.log_socket)
        daemon.journal = journal = Mock()
        for port in ('port2', 'port3'):
            daemon.packet_handlers[port] = Mock()
            daemon.packet_handlers[port].mtu.return_value = 1500
        ethernet = Ether(src='02:00:00:00:00:01', dst='02:00:00:00:00:02')
        ip = IP(src='192.0.2.1', dst='192.0.2.99')
        frame = bytes(ethernet / ip / UDP(sport=6543, dport=9000) / b'lab')
        daemon.process_frame(frame, 'port1')
        for port, source, sport in (('port2', '192.0.2.30', 7777), ('port3', '192.0.2.1', 6543)):
            outgoing = daemon.packet_handlers[port].send_packet.call_args.args[0]
            packet = Ether(outgoing)
            self.assertEqual((packet.src, packet.dst), (ethernet.src, ethernet.dst))
            self.assertEqual((packet[IP].src, packet[IP].dst), (source, '192.0.2.20'))
            self.assertEqual((packet[UDP].sport, packet[UDP].dport), (sport, 9000))
            ihl = packet[IP].ihl * 4
            data = outgoing[14:14 + packet[IP].len]
            pseudo = (ipaddress.IPv4Address(source).packed + ipaddress.IPv4Address('192.0.2.20').packed
                      + bytes((0, 17)) + packet[UDP].len.to_bytes(2, 'big'))
            self.assertEqual(checksum(data[:ihl]), 0)
            self.assertEqual(checksum(pseudo + data[ihl:]), 0)
        records = [call.args[1] for call in journal.enqueue.call_args_list]
        self.assertEqual([(record['rule_id'], record['dnat_rule_id'], record['snat_rule_id'], record['out_ports'])
                          for record in records], [(rule['id'], dnat['id'], snat['id'], ['port2']),
                                                   (rule['id'], dnat['id'], 0, ['port3'])])
        self.assertEqual(records[0]['original'], {'src_ip': '192.0.2.1', 'dst_ip': '192.0.2.99',
                                                  'src_port': 6543, 'dst_port': 9000})
        self.assertEqual(records[0]['translated'], {'src_ip': '192.0.2.30', 'dst_ip': '192.0.2.20',
                                                    'src_port': 7777, 'dst_port': 9000})

        journal.reset_mock()
        daemon.process_frame(bytes(ethernet / ip / UDP(sport=6543, dport=9001) / b'lab'), 'port1')
        daemon.packet_handlers['port2'].send_packet.assert_called_once()
        daemon.packet_handlers['port3'].send_packet.assert_called_once()
        dropped = journal.enqueue.call_args.args[1]
        self.assertEqual((dropped['action'], dropped['out_ports']), ('drop', []))
        self.assertEqual((dropped['dnat_rule_id'], dropped['snat_rule_id']), (dnat['id'], 0))
        self.assertEqual(dropped['translated']['src_ip'], '192.0.2.1')
        self.assertEqual(dropped['translated']['dst_ip'], '192.0.2.20')

    @unittest.skipUnless(find_spec('scapy'), 'Scapy требуется для проверки Ethernet-кадров')
    def test_rebuilds_tcp_and_preserves_icmp_echo_checksum(self):
        from scapy.layers.inet import ICMP, IP, TCP
        from scapy.layers.l2 import Ether
        from scapy.utils import checksum

        from firewall.main import FirewallDaemon

        layer2 = Ether(src='02:00:00:00:00:01', dst='02:00:00:00:00:02')
        network = IP(src='192.0.2.1', dst='192.0.2.99')
        for transport in (TCP(sport=8001, dport=8002), ICMP(type=8)):
            with self.subTest(protocol=transport.name):
                original_wire = bytes(layer2 / network / transport / b'lab')
                packet = FirewallDaemon.parse_frame(original_wire, 'port1')
                translated = replace(packet, src_ip='192.0.2.30', dst_ip='192.0.2.20')
                if isinstance(transport, TCP):
                    translated.dst_port = 9000
                wire = FirewallDaemon.translate_frame(original_wire, packet, translated)
                decoded = Ether(wire)
                header_length = decoded[IP].ihl * 4
                data = wire[14:14 + decoded[IP].len]
                pseudo = b''
                if isinstance(transport, TCP):
                    pseudo = data[12:20] + bytes((0, 6)) + (len(data) - header_length).to_bytes(2, 'big')
                    self.assertEqual(decoded[TCP].dport, 9000)
                self.assertEqual(checksum(data[:header_length]), 0)
                self.assertEqual(checksum(pseudo + data[header_length:]), 0)
