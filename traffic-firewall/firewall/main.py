"""Автономный прогон фильтрации на выделенных портах Linux-стенда."""

import argparse
import logging
import os
import re
import selectors
import signal
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from struct import pack_into, unpack_from
from threading import Lock

from .api_server import ApiServer, RULE_TABLES, parse_tables
from .arp import NeighborTable
from .config import ConfigManager
from .conntrack import Progress, direction, endpoints, logical_port, progress_flow
from .egress import fragment_for_mtu
from .fragments import Reassembler
from .ipv4 import decode_frame, is_fragment, is_ipv4, validate_frame
from .journal import Journal
from .packet_handler import PacketHandler
from .policy_engine import Action, NatTranslationError, ParsedPacket, PolicyEngine
from .routing import RouteResolver
from .tap import TapHandler
from .translation import adjust_checksum, translate_frame

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Output:
    wire: bytes
    packet: ParsedPacket
    port: str
    snat_rule_id: int
    progress: Progress | None


class FirewallDaemon:
    def __init__(self, ports, config_path, api_socket, log_socket, *, integrity_controlled=False,
                 hold_for_management=False, tap_ports=None):
        self.ports = ports
        self.tap_ports = dict(tap_ports or {})
        self.tap_handlers = {}
        self.mac_addresses = {}
        self.routes = RouteResolver()
        self.neighbors = NeighborTable()
        self.pending_states = set()
        self.config_manager = ConfigManager(config_path)
        config = self.config_manager.load_config()
        version = config.get('version', 1)
        if type(version) is not int or version < 1:
            raise ValueError('Версия политики должна быть положительным целым числом')
        self.policy_engine = PolicyEngine()
        policy_ports = set(ports) | ({'local'} if self.tap_ports else set())
        for kind, rules in parse_tables(config, policy_ports).items():
            setattr(self.policy_engine, RULE_TABLES[kind], rules)
        self.policy_engine.policy_version = version
        self.last_policy_version = version
        self.policy_engine.conntrack_enabled = False
        self.policy_lock = Lock()
        self.journal = Journal(log_socket)
        self.fragments = Reassembler()
        self.api_server = ApiServer(self.policy_engine, api_socket, self.config_manager, config,
                                    policy_ports, self.policy_lock, self.journal,
                                    integrity_controlled=integrity_controlled, hold_for_management=hold_for_management,
                                    discard_fragments=self.clear_pending)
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
                    mac = self.routes.mac(self.ports[port])
                    if mac is None:
                        raise OSError(f'Не удалось получить MAC-адрес порта {port}')
                    self.mac_addresses[port] = mac
                    selector.register(handler.sock, selectors.EVENT_READ, (port, False))
                    if port in self.tap_ports:
                        tap = TapHandler(self.tap_ports[port], mac.hex(':'))
                        tap.setup()
                        self.tap_handlers[port] = tap
                        selector.register(tap.fileno(), selectors.EVENT_READ, (port, True))
                self.api_server.start()
                logger.info('Автономная фильтрация готова: %s', self.ports)
                while self.running:
                    ready = selector.select(timeout=0.2)
                    with self.policy_lock:
                        self.maintain_pending()
                    for registered, _ in ready:
                        if not self.running:
                            break
                        port, from_tap = registered.data
                        if from_tap:
                            frame = self.tap_handlers[port].receive_packet()
                        else:
                            received = self.packet_handlers[port].receive_packet()
                            frame = None if received is None else received[0]
                        if frame is not None:
                            self.process_frame(frame, port, from_tap=from_tap)
        finally:
            self.stop()

    def request_stop(self, _signum, _frame):
        self.running = False

    def stop(self):
        self.api_server.stop()
        self.clear_pending()
        for handler in self.tap_handlers.values():
            handler.close()
        for handler in self.packet_handlers.values():
            handler.close()
        self.journal.stop()

    def clear_pending(self):
        self.fragments.clear()
        self.neighbors.clear()
        self.pending_states.clear()

    def maintain_pending(self):
        if self.last_policy_version != self.policy_engine.policy_version:
            self.clear_pending()
            self.last_policy_version = self.policy_engine.policy_version
        else:
            self.fragments.expire()
            self.neighbors.expire()

    def process_frame(self, frame: bytes, in_port: str, *, from_tap=False):
        with self.policy_lock:
            self.maintain_pending()
            if self.api_server.emergency or self.api_server.startup_held:
                return
            ingress = f'local:{in_port}' if from_tap else in_port
            if is_fragment(frame):
                try:
                    frame = self.fragments.accept(validate_frame(frame), ingress)
                except ValueError:
                    self.api_server.parse_errors[in_port] += 1
                    return
                if frame is None:
                    return
            packet = self.parse_frame(frame, logical_port(ingress))
            if packet is None:
                self.api_server.parse_errors[in_port] += 1
                return
            if not from_tap and packet.raw_data[12:14] == b'\x08\x06':
                self.neighbors.receive(in_port, packet.raw_data)
            connections = self.api_server.connections
            existing = connections.find(replace(packet, in_iface=ingress))
            if existing is not None:
                self.forward_existing(packet, ingress, *existing)
            else:
                self.forward_new(packet, ingress)

    def forward_existing(self, packet, ingress, entry, forward):
        connections = self.api_server.connections
        output = entry.outbound.port if forward else entry.inbound.port
        progress = progress_flow(entry, forward, packet)
        if progress is None:
            if entry.log:
                self.log_packet(packet, packet, entry.rule_id, 0, 0, [])
            return
        translated = replace(packet, **entry.output_endpoints(forward))
        wire = self.translate_frame(packet.raw_data, packet, translated)
        incoming = entry.inbound if forward else entry.outbound

        def finish(prepared):
            current = connections.active(incoming)
            update = (progress_flow(current, forward, packet)
                      if current is not None and current.entry_id == entry.entry_id else None)
            sent = prepared is not None and update is not None and self.send_datagram(prepared, output)
            if sent:
                connections.apply(update)
            if entry.log:
                self.log_packet(packet, translated, entry.rule_id, entry.dnat_rule_id, entry.snat_rule_id,
                                [logical_port(output)] if sent else [], update.logged_state if sent else None)

        self.prepare_output(wire, translated, ingress, output, finish)

    def forward_new(self, original, ingress):
        connections = self.api_server.connections
        packet = replace(original)
        result = self.policy_engine.process_packet(packet, defer_snat=True)
        matched = next((rule for rule in self.policy_engine.filter_rules if rule.id == result.rule_id), None)
        should_log = matched is None or matched.log
        track = (matched is not None and matched.stateful and connections.settings['enabled']
                 and (packet.proto != 'icmp' or packet.icmp_id is not None))
        incoming = replace(original, in_iface=ingress)
        outputs = []
        if result.action == Action.FORWARD:
            for selected in result.out_ifaces:
                port = self.output_port(ingress, selected)
                if port is None:
                    continue
                translated = replace(packet)
                try:
                    snat = self.policy_engine.apply_snat(
                        translated, logical_port(port),
                        resolve_ip=lambda _: self.routes.address(self.service_device(port)),
                        port_available=lambda candidate, _: self.nat_port_available(candidate, port),
                    )
                except NatTranslationError:
                    continue
                wire = self.translate_frame(original.raw_data, original, translated)
                if wire is None:
                    continue
                progress = None
                if track:
                    progress = connections.admit(incoming, port, result.rule_id, should_log, translated=translated,
                                                 dnat_rule_id=result.dnat_rule_id, snat_rule_id=snat)
                    if progress is None:
                        continue
                    keys = (progress.entry.inbound, progress.entry.outbound)
                    if self.pending_states.intersection(keys):
                        continue
                    self.pending_states.update(keys)
                outputs.append(Output(wire, translated, port, snat, progress))

        delivered = {}
        remaining = len(outputs)
        state = 'not_established' if track else None

        def publish():
            if not should_log:
                return
            if not delivered:
                self.log_packet(original, packet, result.rule_id, result.dnat_rule_id, 0, [], state)
            for (_, snat), (translated, ports) in delivered.items():
                self.log_packet(original, translated, result.rule_id, result.dnat_rule_id, snat, ports, state)

        def finish(output, prepared):
            nonlocal remaining, state
            progress = output.progress
            if progress is not None:
                keys = (progress.entry.inbound, progress.entry.outbound)
                self.pending_states.difference_update(keys)
                if len(connections.entries) >= connections.settings['max_entries']:
                    connections.expire()
                if any(connections.active(key) is not None for key in keys) or (
                    len(connections.entries) >= connections.settings['max_entries']
                ):
                    prepared = None
            if prepared is not None and self.send_datagram(prepared, output.port):
                if progress is not None:
                    connections.apply(progress)
                    state = progress.logged_state
                key = (tuple(endpoints(output.packet).values()), output.snat_rule_id)
                _, ports = delivered.setdefault(key, (output.packet, []))
                ports.append(logical_port(output.port))
            remaining -= 1
            if remaining == 0:
                publish()

        if not outputs:
            publish()
        for output in outputs:
            self.prepare_output(output.wire, output.packet, ingress, output.port,
                                lambda prepared, candidate=output: finish(candidate, prepared))

    def output_port(self, ingress, selected):
        if logical_port(ingress) == 'local':
            return selected if selected == ingress.split(':', 1)[1] else None
        if selected == 'local':
            return f'local:{ingress}' if ingress in self.tap_handlers else None
        return selected if selected != ingress else None

    def nat_port_available(self, candidate, port):
        key = direction(candidate)
        if key is None:
            return False
        reverse = key.reverse(port)
        return reverse not in self.pending_states and self.api_server.connections.active(reverse) is None

    def service_device(self, port):
        physical = port.split(':', 1)[-1]
        return self.tap_ports.get(physical, self.ports[physical])

    def next_hop(self, port, destination):
        route = self.routes.lookup(destination)
        if route is None:
            return None
        if route.ifname == self.service_device(port) and route.gateway is not None:
            return route.gateway
        return destination

    def prepare_output(self, wire, translated, ingress, output, finish):
        if wire is None or not self.output_enabled(output):
            finish(None)
            return
        if not is_ipv4(wire) or logical_port(output) == 'local' or wire[:6] != self.mac_addresses.get(ingress):
            finish(wire)
            return
        if wire[22] <= 1:
            finish(None)
            return
        source_mac = self.mac_addresses.get(output)
        source_ip = self.routes.address(self.service_device(output))
        destination = translated.dst_ip
        next_hop = self.next_hop(output, destination)
        if source_mac is None or source_ip is None or next_hop is None:
            finish(None)
            return

        policy_version = self.policy_engine.policy_version

        def resolved(neighbor):
            if (self.api_server.emergency or self.policy_engine.policy_version != policy_version
                    or self.routes.address(self.service_device(output)) != source_ip
                    or self.next_hop(output, destination) != next_hop):
                finish(None)
                return
            routed = bytearray(wire)
            routed[:12] = neighbor + source_mac
            old_word = wire[22:24]
            routed[22] -= 1
            old_sum, = unpack_from('!H', wire, 24)
            pack_into('!H', routed, 24, adjust_checksum(old_sum, old_word, routed[22:24]))
            finish(bytes(routed))

        self.neighbors.resolve(output, next_hop, source_ip, source_mac, self.packet_handlers[output].send_packet,
                               resolved, lambda: finish(None))

    def send_datagram(self, frame: bytes, port: str) -> bool:
        physical = port.split(':', 1)[-1]
        if not self.output_enabled(port):
            return False
        if logical_port(port) == 'local':
            tap = self.tap_handlers.get(physical)
            return tap is not None and tap.send_packet(frame)
        handler = self.packet_handlers[port]
        if not is_ipv4(frame):
            return handler.send_packet(frame)
        try:
            parts = fragment_for_mtu(frame, handler.mtu())
        except OSError:
            return False
        return bool(parts) and all(handler.send_packet(part) for part in parts)

    def output_enabled(self, port):
        physical = port.split(':', 1)[-1]
        if physical in self.mac_addresses and not self.routes.is_up(self.ports[physical]):
            return False
        return physical not in self.tap_ports or self.routes.is_up(self.tap_ports[physical])

    translate_frame = staticmethod(translate_frame)

    @staticmethod
    def parse_frame(frame: bytes, in_port: str) -> ParsedPacket | None:
        try:
            return decode_frame(frame, in_port)
        except ValueError:
            return None

    def log_packet(self, original: ParsedPacket, translated: ParsedPacket,
                   rule_id: int, dnat_rule_id: int, snat_rule_id: int, out_ports: list[str], connection_state=None):
        l3 = original.src_ip is not None
        protocols = ['Ethernet']
        if l3:
            protocols.extend(('IPv4', original.proto.upper()))
        else:
            ether_type = int.from_bytes(original.raw_data[12:14], 'big')
            name = {0x0806: 'ARP', 0x8100: '802.1Q'}.get(ether_type)
            if name is not None:
                protocols.append(name)
        self.journal.enqueue('log_packet', {
            'time': datetime.now(timezone.utc).isoformat(timespec='milliseconds'),
            'action': 'pass' if out_ports else 'drop', 'rule_id': rule_id,
            'in_port': original.in_iface, 'out_ports': out_ports,
            'protocols': protocols,
            'src_mac': original.src_mac, 'dst_mac': original.dst_mac,
            'original': endpoints(original) if l3 else None, 'translated': endpoints(translated) if l3 else None,
            'dnat_rule_id': dnat_rule_id, 'snat_rule_id': snat_rule_id, 'connection_state': connection_state,
            'icmp': {'type': original.icmp_type, 'code': original.icmp_code} if original.proto == 'icmp' else None,
        })


def main():
    parser = argparse.ArgumentParser(description='Фильтрация для автономного стенда Linux')
    parser.add_argument('--port', action='append', metavar='PORT=IFACE', required=True)
    parser.add_argument('--tap', action='append', default=[], metavar='PORT=IFACE',
                        help='Создать парный служебный TAP для каждого порта')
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
    tap_ports = {}
    for mapping in args.tap:
        port, _, iface = mapping.partition('=')
        if (port not in ports or port in tap_ports or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}', iface)
                or iface in tap_ports.values() or iface in ports.values()):
            parser.error('--tap требует уникальную пару настроенного порта и нового интерфейса TAP')
        tap_ports[port] = iface
    if tap_ports and tap_ports.keys() != ports.keys():
        parser.error('Для служебных интерфейсов укажите TAP для каждого порта')

    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    try:
        FirewallDaemon(ports, args.config, args.api_socket, args.log_socket,
                       integrity_controlled=args.integrity_controlled,
                        hold_for_management=args.hold_for_management, tap_ports=tap_ports).start()
    except (OSError, ValueError) as error:
        logger.error('%s', error)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
