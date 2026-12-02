"""Автономный прогон фильтрации на выделенных портах Linux-стенда."""

import argparse
import logging
import os
import re
import selectors
import signal
import struct
from dataclasses import replace
from datetime import datetime, timezone
from threading import Lock

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether

from .api_server import ApiServer, RULE_TABLES, parse_tables
from .config import ConfigManager
from .conntrack import endpoints, progress_flow
from .journal import Journal
from .packet_handler import PacketHandler
from .policy_engine import Action, ParsedPacket, PolicyEngine

logger = logging.getLogger(__name__)
TRANSPORT = {1: ('icmp', ICMP), 6: ('tcp', TCP), 17: ('udp', UDP)}


class FirewallDaemon:
    def __init__(self, ports, config_path, api_socket, log_socket, *, integrity_controlled=False,
                 hold_for_management=False):
        self.ports = ports
        self.config_manager = ConfigManager(config_path)
        config = self.config_manager.load_config()
        version = config.get('version', 1)
        if type(version) is not int or version < 1:
            raise ValueError('Версия политики должна быть положительным целым числом')
        self.policy_engine = PolicyEngine()
        for kind, rules in parse_tables(config, set(ports)).items():
            setattr(self.policy_engine, RULE_TABLES[kind], rules)
        self.policy_engine.policy_version = version
        self.policy_engine.conntrack_enabled = False
        self.policy_lock = Lock()
        self.journal = Journal(log_socket)
        self.api_server = ApiServer(self.policy_engine, api_socket, self.config_manager, config,
                                    set(ports), self.policy_lock, self.journal,
                                    integrity_controlled=integrity_controlled, hold_for_management=hold_for_management)
        self.packet_handlers = {port: PacketHandler(iface) for port, iface in ports.items()}
        self.running = False

    def start(self):
        signal.signal(signal.SIGINT, self.request_stop)
        signal.signal(signal.SIGTERM, self.request_stop)
        self.running = True
        self.journal.start()
        try:
            with selectors.DefaultSelector() as selector:
                for port, handler in self.packet_handlers.items():
                    handler.setup()
                    selector.register(handler.sock, selectors.EVENT_READ, port)
                self.api_server.start()
                logger.info('Автономная фильтрация готова: %s', self.ports)
                while self.running:
                    for registered, _ in selector.select(timeout=0.2):
                        if not self.running:
                            break
                        port = registered.data
                        received = self.packet_handlers[port].receive_packet()
                        if received is not None:
                            frame, _ = received
                            self.process_frame(frame, port)
        finally:
            self.stop()

    def request_stop(self, _signum, _frame):
        self.running = False

    def stop(self):
        self.api_server.stop()
        for handler in self.packet_handlers.values():
            handler.close()
        self.journal.stop()

    def process_frame(self, frame: bytes, in_port: str):
        with self.policy_lock:
            if self.api_server.emergency or self.api_server.startup_held:
                return
            packet = self.parse_frame(frame, in_port)
            if packet is None:
                return
            connections = self.api_server.connections
            existing = connections.find(packet)
            if existing is not None:
                entry, forward = existing
                out_port = entry.outbound.port if forward else entry.inbound.port
                progress = progress_flow(entry, forward, packet)
                translated = packet
                sent = False
                if progress is not None:
                    translated = replace(packet, **entry.output_endpoints(forward))
                    outgoing = self.translate_frame(frame, packet, translated)
                    sent = outgoing is not None and self.packet_handlers[out_port].send_packet(outgoing)
                if sent:
                    connections.apply(progress)
                if entry.log:
                    dnat_rule_id, snat_rule_id = (entry.dnat_rule_id, entry.snat_rule_id) if progress else (0, 0)
                    self.log_packet(packet, translated, entry.rule_id, dnat_rule_id,
                                    snat_rule_id, [out_port] if sent else [],
                                    progress.logged_state if sent else None)
                return

            original = replace(packet)
            result = self.policy_engine.process_packet(packet, defer_snat=True)
            matched = next((rule for rule in self.policy_engine.filter_rules if rule.id == result.rule_id), None)
            should_log = matched is None or matched.log
            track = matched is not None and matched.stateful and connections.settings['enabled']
            state = 'not_established' if track else None
            outputs = {}
            if result.action == Action.FORWARD:
                for port in result.out_ifaces:
                    if port == in_port:
                        continue
                    translated = replace(packet)
                    snat_rule_id = self.policy_engine.apply_snat(translated, port)
                    progress = None
                    if track:
                        progress = connections.admit(original, port, result.rule_id, should_log,
                                                     translated=translated, dnat_rule_id=result.dnat_rule_id,
                                                     snat_rule_id=snat_rule_id)
                        if progress is None:
                            continue
                    outgoing = self.translate_frame(frame, original, translated)
                    if outgoing is not None and self.packet_handlers[port].send_packet(outgoing):
                        if progress is not None:
                            connections.apply(progress)
                            state = progress.logged_state
                        key = (tuple(endpoints(translated).values()), snat_rule_id)
                        _, ports = outputs.setdefault(key, (translated, []))
                        ports.append(port)
        if should_log:
            if not outputs:
                self.log_packet(original, packet, result.rule_id, result.dnat_rule_id, 0, [], state)
            for (_, snat_rule_id), (translated, ports) in outputs.items():
                self.log_packet(original, translated, result.rule_id, result.dnat_rule_id, snat_rule_id, ports, state)

    @staticmethod
    def translate_frame(frame: bytes, original: ParsedPacket, translated: ParsedPacket) -> bytes | None:
        if endpoints(original) == endpoints(translated):
            return frame
        ethernet = Ether(frame)
        ip = ethernet[IP]
        transport = ip.payload
        # Поддерживаем TCP/UDP и ICMP Echo без изменения вложенных пакетов.
        if isinstance(transport, (TCP, UDP)):
            transport.sport = translated.src_port
            transport.dport = translated.dst_port
            del transport.chksum
        elif not isinstance(transport, ICMP) or transport.type not in (0, 8):
            return None
        ip.src = translated.src_ip
        ip.dst = translated.dst_ip
        del ip.chksum
        return bytes(ethernet)

    @staticmethod
    def parse_frame(frame: bytes, in_port: str) -> ParsedPacket | None:
        try:
            ethernet = Ether(frame)
            ip = ethernet.payload
            if ethernet.type != 0x0800 or not isinstance(ip, IP) or ip.version != 4:
                return None
            if ip.frag or ip.flags.MF or ip.ihl < 5 or not ip.ihl * 4 <= ip.len <= len(frame) - 14:
                return None
            transport = ip.payload
            name, layer = TRANSPORT.get(ip.proto, (str(ip.proto), None))
            if layer is not None and not isinstance(transport, layer):
                return None
            if layer is UDP and not 8 <= transport.len == ip.len - ip.ihl * 4:
                return None
            if layer is TCP and not 20 <= transport.dataofs * 4 <= ip.len - ip.ihl * 4:
                return None
            return ParsedPacket(
                src_mac=ethernet.src, dst_mac=ethernet.dst, src_ip=ip.src, dst_ip=ip.dst,
                proto=name, in_iface=in_port, raw_data=frame,
                src_port=transport.sport if layer in (TCP, UDP) else None,
                dst_port=transport.dport if layer in (TCP, UDP) else None,
                icmp_type=transport.type if layer is ICMP else None,
                icmp_code=transport.code if layer is ICMP else None,
                tcp_flags=int(transport.flags) if layer is TCP else 0,
                tcp_seq=transport.seq if layer is TCP else 0,
                tcp_ack=transport.ack if layer is TCP else 0,
                tcp_payload_bytes=ip.len - ip.ihl * 4 - transport.dataofs * 4 if layer is TCP else 0,
            )
        except (ValueError, TypeError, IndexError, AttributeError, struct.error):
            return None

    def log_packet(self, original: ParsedPacket, translated: ParsedPacket,
                   rule_id: int, dnat_rule_id: int, snat_rule_id: int, out_ports: list[str], connection_state=None):
        self.journal.enqueue('log_packet', {
            'time': datetime.now(timezone.utc).isoformat(timespec='milliseconds'),
            'action': 'pass' if out_ports else 'drop', 'rule_id': rule_id,
            'in_port': original.in_iface, 'out_ports': out_ports,
            'protocols': ['Ethernet', 'IPv4', original.proto.upper()],
            'src_mac': original.src_mac, 'dst_mac': original.dst_mac,
            'original': endpoints(original), 'translated': endpoints(translated),
            'dnat_rule_id': dnat_rule_id, 'snat_rule_id': snat_rule_id, 'connection_state': connection_state,
            'icmp': {'type': original.icmp_type, 'code': original.icmp_code} if original.proto == 'icmp' else None,
        })


def main():
    parser = argparse.ArgumentParser(description='Фильтрация для автономного стенда Linux')
    parser.add_argument('--port', action='append', metavar='PORT=IFACE', required=True)
    parser.add_argument('--config', required=True)
    parser.add_argument('--api-socket', required=True)
    parser.add_argument('--log-socket', required=True)
    parser.add_argument('--standalone-lab', action='store_true', help='Запуск в выделенном сетевом пространстве имён')
    parser.add_argument('--integrity-controlled', action='store_true',
                        help='Начать в блокировке и ждать успешной проверки целостности')
    parser.add_argument('--hold-for-management', action='store_true',
                        help='Дождаться применения конфигурации при запуске')
    args = parser.parse_args()
    if args.hold_for_management and not args.integrity_controlled:
        parser.error('--hold-for-management требует --integrity-controlled')
    if not args.standalone_lab:
        parser.error('Для автономного прогона требуется --standalone-lab')
    if not hasattr(os, 'geteuid') or os.geteuid() != 0:
        parser.error('Стенд запускается с правами root внутри выделенного сетевого пространства имён Linux')
    try:
        if os.path.samestat(os.stat('/proc/self/ns/net'), os.stat('/proc/1/ns/net')):
            parser.error('Запустите экран в отдельном сетевом пространстве имён Linux')
    except OSError as error:
        parser.error(f'Не удалось проверить сетевое пространство имён: {error}')

    ports = {}
    for mapping in args.port:
        port, _, iface = mapping.partition('=')
        if not re.fullmatch(r'port[1-6]', port) or not iface or port in ports or iface in ports.values():
            parser.error('--port принимает уникальные пары port1=eth1 … port6=eth6')
        ports[port] = iface
    if len(ports) < 2:
        parser.error('Для демонстрации нужны минимум два порта')

    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    try:
        FirewallDaemon(ports, args.config, args.api_socket, args.log_socket,
                       integrity_controlled=args.integrity_controlled,
                       hold_for_management=args.hold_for_management).start()
    except (OSError, ValueError) as error:
        logger.error('%s', error)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
