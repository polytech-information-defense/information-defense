"""Таблица UDP, TCP и ICMP Echo. Доступ защищает общий замок политики."""

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from math import ceil
from time import monotonic
from uuid import uuid4

from .policy_engine import ParsedPacket

DEFAULT_TIMEOUTS = {'tcp_established': 3600, 'tcp_other': 120, 'tcp_syn': 5, 'udp': 60, 'icmp': 30}
MAX_ENTRIES = 65536
FIN, SYN, RST, ACK = 1, 2, 4, 16
CONTROL_FLAGS = FIN | SYN | RST | ACK
SEQUENCE_MASK = (1 << 32) - 1
ECHO_REPLY, ECHO_REQUEST = 0, 8


def endpoints(packet: ParsedPacket) -> dict:
    return {'src_ip': packet.src_ip, 'dst_ip': packet.dst_ip,
            'src_port': packet.src_port, 'dst_port': packet.dst_port}


def logical_port(port: str) -> str:
    return 'local' if port.startswith('local:') else port


@dataclass(frozen=True)
class Direction:
    port: str
    proto: str
    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    icmp_id: int | None = None
    icmp_type: int | None = None

    def reverse(self, port):
        echo = self.icmp_type
        if self.proto == 'icmp':
            echo = ECHO_REPLY if echo == ECHO_REQUEST else ECHO_REQUEST
        return Direction(port, self.proto, self.dst_ip, self.src_ip, self.dst_port, self.src_port,
                         self.icmp_id, echo)

    def endpoints(self):
        return {'src_ip': self.src_ip, 'dst_ip': self.dst_ip,
                'src_port': self.src_port, 'dst_port': self.dst_port}


def direction(packet: ParsedPacket) -> Direction | None:
    if packet.proto == 'icmp':
        if (packet.icmp_code != 0 or packet.icmp_type not in (ECHO_REQUEST, ECHO_REPLY)
                or type(packet.icmp_id) is not int or not 0 <= packet.icmp_id <= 65535):
            return None
        return Direction(packet.in_iface, packet.proto, packet.src_ip, packet.dst_ip,
                         None, None, packet.icmp_id, packet.icmp_type)
    if packet.proto not in ('tcp', 'udp') or not packet.src_port or not packet.dst_port:
        return None
    return Direction(packet.in_iface, packet.proto, packet.src_ip, packet.dst_ip, packet.src_port, packet.dst_port)


@dataclass(frozen=True)
class Entry:
    entry_id: str
    inbound: Direction
    outbound: Direction
    rule_id: int
    log: bool
    created_at: str
    deadline: float
    tcp_state: str | None = None
    initiator_next: int = 0
    responder_next: int = 0
    fin_ends: tuple[int | None, int | None] = (None, None)
    fin_acked: tuple[bool, bool] = (False, False)
    dnat_rule_id: int = 0
    snat_rule_id: int = 0

    def output_endpoints(self, forward: bool) -> dict:
        # Индекс ответа хранит обратную пару уже преобразованных адресов и портов.
        opposite = self.outbound if forward else self.inbound
        return opposite.reverse(opposite.port).endpoints()


@dataclass(frozen=True)
class Progress:
    """Разрешённый переход, который применяется после успешной передачи."""

    entry: Entry
    refresh: bool = True
    remove: bool = False
    interrupted: bool = False

    @property
    def logged_state(self):
        if self.interrupted:
            return 'interrupted'
        if self.entry.tcp_state in ('SYN_SENT', 'SYN_RECEIVED'):
            return 'not_established'
        return 'established'


def configuration(current: dict, changes: dict) -> dict:
    if not isinstance(changes, dict) or changes.keys() - {'enabled', 'timeouts', 'max_entries'}:
        raise ValueError('Неизвестные настройки контроля состояний')
    enabled = changes.get('enabled', current.get('enabled', False))
    if type(enabled) is not bool:
        raise ValueError('enabled должен быть логическим значением')
    limit = changes.get('max_entries', current.get('max_entries', MAX_ENTRIES))
    if type(limit) is not int or not 1 <= limit <= MAX_ENTRIES:
        raise ValueError(f'max_entries должен быть целым числом от 1 до {MAX_ENTRIES}')
    updates = changes.get('timeouts', {})
    if not isinstance(updates, dict) or updates.keys() - DEFAULT_TIMEOUTS.keys():
        raise ValueError('Неизвестные тайм-ауты контроля состояний')
    if any(type(value) is not int or not 1 <= value <= 86400 for value in updates.values()):
        raise ValueError('Тайм-ауты задаются целым числом секунд от 1 до 86400')
    timeouts = dict(current.get('timeouts', DEFAULT_TIMEOUTS))
    timeouts.update(updates)
    return {'enabled': enabled, 'timeouts': timeouts, 'max_entries': limit}


class ConnectionTable:
    def __init__(self, config: dict, clock=monotonic):
        self.settings = configuration({}, config)
        self.clock = clock
        self.entries: dict[str, Entry] = {}
        self.index: dict[Direction, str] = {}

    def get_settings(self):
        return dict(self.settings, timeouts=self.settings['timeouts'].copy())

    def configure(self, settings: dict) -> int:
        changed = settings != self.settings
        self.settings = settings
        return self.clear() if changed else 0

    def clear(self) -> int:
        count = len(self.entries)
        self.entries.clear()
        self.index.clear()
        return count

    def delete(self, entry_id: str) -> int:
        entry = self.entries.pop(entry_id, None)
        if entry is None:
            return 0
        self.index.pop(entry.inbound)
        self.index.pop(entry.outbound)
        return 1

    def expire(self) -> None:
        now = self.clock()
        for entry in tuple(self.entries.values()):
            if entry.deadline <= now:
                self.delete(entry.entry_id)

    def active(self, key: Direction | None) -> Entry | None:
        entry_id = self.index.get(key)
        if entry_id is None:
            return None
        entry = self.entries[entry_id]
        if entry.deadline <= self.clock():
            self.delete(entry_id)
            return None
        return entry

    def find(self, packet: ParsedPacket) -> tuple[Entry, bool] | None:
        key = direction(packet)
        entry = self.active(key)
        return None if entry is None else (entry, entry.inbound == key)

    def admit(self, packet: ParsedPacket, out_port: str, rule_id: int, log: bool, *,
              translated: ParsedPacket | None = None, dnat_rule_id: int = 0,
              snat_rule_id: int = 0) -> Progress | None:
        key = direction(packet)
        final = direction(packet if translated is None else translated)
        if key is None or final is None or final.proto != key.proto or out_port == key.port:
            return None
        if key.proto == 'icmp' and (
            key.icmp_type != ECHO_REQUEST or final.icmp_type != ECHO_REQUEST or key.icmp_id != final.icmp_id
        ):
            return None
        if key.proto == 'tcp' and (packet.tcp_flags & CONTROL_FLAGS != SYN or packet.tcp_payload_bytes):
            return None
        if len(self.entries) >= self.settings['max_entries']:
            self.expire()
            if len(self.entries) >= self.settings['max_entries']:
                return None
        reverse = final.reverse(out_port)
        if self.active(key) is not None or self.active(reverse) is not None:
            return None
        return Progress(Entry(uuid4().hex, key, reverse, rule_id, log,
                              datetime.now(timezone.utc).isoformat(), 0.0,
                              tcp_state='SYN_SENT' if key.proto == 'tcp' else None,
                              initiator_next=(packet.tcp_seq + 1) & SEQUENCE_MASK,
                              dnat_rule_id=dnat_rule_id, snat_rule_id=snat_rule_id))

    def apply(self, progress: Progress) -> None:
        entry = progress.entry
        if progress.remove:
            self.delete(entry.entry_id)
            return
        if progress.refresh:
            timeout = {
                None: entry.inbound.proto, 'SYN_SENT': 'tcp_syn', 'SYN_RECEIVED': 'tcp_other',
                'ESTABLISHED': 'tcp_established', 'FIN_WAIT': 'tcp_other',
            }[entry.tcp_state]
            entry = replace(entry, deadline=self.clock() + self.settings['timeouts'][timeout])
        self.entries[entry.entry_id] = entry
        self.index[entry.inbound] = entry.entry_id
        self.index[entry.outbound] = entry.entry_id

    def snapshot(self):
        self.expire()
        now = self.clock()
        result = []
        for entry in self.entries.values():
            snapshot = {
                'entry_id': entry.entry_id, 'proto': entry.inbound.proto,
                'original': entry.inbound.endpoints(), 'translated': entry.output_endpoints(forward=True),
                'in_port': logical_port(entry.inbound.port), 'out_port': logical_port(entry.outbound.port),
                'tcp_state': entry.tcp_state, 'rule_id': entry.rule_id,
                'dnat_rule_id': entry.dnat_rule_id, 'snat_rule_id': entry.snat_rule_id,
                'created_at': entry.created_at, 'remaining_seconds': max(0, ceil(entry.deadline - now)),
            }
            if entry.inbound.proto == 'icmp':
                snapshot['icmp_id'] = entry.inbound.icmp_id
            result.append(snapshot)
        return result


def progress_flow(entry: Entry, forward: bool, packet: ParsedPacket) -> Progress | None:
    if entry.inbound.proto == 'udp':
        return Progress(entry)
    if entry.inbound.proto == 'icmp':
        expected = entry.inbound if forward else entry.outbound
        return Progress(entry) if direction(packet) == expected else None

    flags = packet.tcp_flags & CONTROL_FLAGS
    seq, ack = packet.tcp_seq, packet.tcp_ack
    retransmitted_syn = forward and flags == SYN and (seq + 1) & SEQUENCE_MASK == entry.initiator_next
    if entry.tcp_state in ('SYN_SENT', 'SYN_RECEIVED'):
        if retransmitted_syn and not packet.tcp_payload_bytes:
            return Progress(entry, refresh=False)
        if not forward and flags == (RST | ACK) and ack == entry.initiator_next:
            return Progress(entry, remove=True, interrupted=True)
        if not forward and flags == (SYN | ACK) and ack == entry.initiator_next and not packet.tcp_payload_bytes:
            responder_next = (seq + 1) & SEQUENCE_MASK
            if entry.tcp_state == 'SYN_SENT':
                return Progress(replace(entry, tcp_state='SYN_RECEIVED', responder_next=responder_next))
            if responder_next == entry.responder_next:
                return Progress(entry, refresh=False)
        if (entry.tcp_state == 'SYN_RECEIVED' and forward and flags == ACK
                and seq == entry.initiator_next and ack == entry.responder_next):
            return Progress(replace(entry, tcp_state='ESTABLISHED'))
        return None

    if flags & SYN or flags & RST and flags & FIN or not flags & (ACK | RST):
        return None
    if flags & RST:
        return Progress(entry, remove=True, interrupted=True)

    own = 0 if forward else 1
    other = 1 - own
    ends, acknowledged = list(entry.fin_ends), list(entry.fin_acked)
    if flags & FIN:
        fin_end = (seq + packet.tcp_payload_bytes + 1) & SEQUENCE_MASK
        if ends[own] is not None and ends[own] != fin_end:
            return None
        ends[own] = fin_end
    if ends[other] is not None and ack == ends[other]:
        acknowledged[other] = True
    if any(end is not None for end in ends):
        entry = replace(entry, tcp_state='FIN_WAIT', fin_ends=tuple(ends), fin_acked=tuple(acknowledged))
    return Progress(entry, remove=all(acknowledged))
