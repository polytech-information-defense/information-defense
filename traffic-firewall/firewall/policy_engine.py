"""
Движок фильтрации, NAT и контроля состояний (ФЛТ, НАТ, СОС, СТР).
"""

import time
import ipaddress
import logging
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, field
from enum import Enum

logger = logging.getLogger(__name__)


# === Структуры данных (СТР-02, СТР-03, СТР-04) ===

class Action(Enum):
    FORWARD = "forward"
    JUMP = "jump"
    DROP = "drop"


class NatAction(Enum):
    TRANSLATE = "translate"
    SKIP = "skip"


@dataclass
class MatchCriteria:
    """Критерии отбора пакетов (СТР-05, ФЛТ-04)."""
    in_ifaces: List[str] = field(default_factory=lambda: ["any"])
    src_mac: Optional[str] = None
    dst_mac: Optional[str] = None
    src_ip: Optional[str] = None  # CIDR или IP
    dst_ip: Optional[str] = None
    proto: Optional[str] = None  # tcp, udp, icmp или номер
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    icmp_type: Optional[int] = None
    icmp_code: Optional[int] = None


@dataclass
class FilterRule:
    """Правило фильтрации (СТР-02, ФЛТ-07)."""
    id: int
    active: bool = True
    criteria: MatchCriteria = field(default_factory=MatchCriteria)
    action: Action = Action.DROP
    out_ifaces: List[str] = field(default_factory=list)
    jump_to: Optional[int] = None
    stateful: bool = False
    log: bool = False
    comment: str = ""


@dataclass
class DnatRule:
    """Правило DNAT (СТР-03)."""
    id: int
    active: bool = True
    criteria: MatchCriteria = field(default_factory=MatchCriteria)
    action: NatAction = NatAction.TRANSLATE
    to_ip: Optional[str] = None
    to_port: Optional[int] = None
    comment: str = ""


@dataclass
class SnatRule:
    """Правило SNAT (СТР-04)."""
    id: int
    active: bool = True
    criteria: MatchCriteria = field(default_factory=MatchCriteria)
    action: NatAction = NatAction.TRANSLATE
    to_ip: Optional[str] = None
    to_port: Optional[int] = None
    comment: str = ""
    out_ifaces: List[str] = field(default_factory=list)


@dataclass
class ConnTrackEntry:
    """Запись таблицы состояний (СОС-03)."""
    proto: str
    original_src_ip: str
    original_dst_ip: str
    original_src_port: int
    original_dst_port: int
    translated_src_ip: str
    translated_dst_ip: str
    translated_src_port: int
    translated_dst_port: int
    in_iface: str
    out_iface: str
    rule_id: int
    dnat_rule_id: int
    snat_rule_id: int
    created_at: float
    timeout: int
    tcp_state: str = "ESTABLISHED"


@dataclass
class ParsedPacket:
    """Разобранный пакет для обработки."""
    src_mac: str
    dst_mac: str
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    proto: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    icmp_type: Optional[int] = None
    icmp_code: Optional[int] = None
    in_iface: str = ""
    raw_data: bytes = b""
    tcp_flags: int = 0
    tcp_seq: int = 0
    tcp_ack: int = 0
    tcp_payload_bytes: int = 0


@dataclass
class ProcessingResult:
    """Результат обработки пакета."""
    action: Action
    out_ifaces: List[str] = field(default_factory=list)
    rule_id: int = 0
    dnat_rule_id: int = 0
    snat_rule_id: int = 0
    modified_packet: Optional[ParsedPacket] = None


class PolicyEngine:
    """Движок обработки пакетов (ФЛТ, НАТ, СОС)."""

    def __init__(self):
        # Таблицы правил (СТР-01)
        self.filter_rules: List[FilterRule] = []
        self.dnat_rules: List[DnatRule] = []
        self.snat_rules: List[SnatRule] = []

        # Таблица состояний (СОС)
        self.conntrack_table: Dict[str, ConnTrackEntry] = {}
        self.conntrack_enabled: bool = True

        # Версия политики (АПИ-07)
        self.policy_version: int = 1

        # Настройки таймаутов (СОС-04)
        self.timeouts = {
            'tcp_established': 3600,
            'tcp_other': 120,
            'tcp_syn': 5,
            'udp': 60,
            'icmp': 30
        }
        self.max_conntrack_entries: int = 65536

    def _matches_criteria(self, packet: ParsedPacket, criteria: MatchCriteria) -> bool:
        """
        Проверка соответствия пакета критериям (СТР-05, ФЛТ-04).
        """
        # Проверка входного интерфейса
        if "any" not in criteria.in_ifaces:
            if packet.in_iface not in criteria.in_ifaces:
                return False

        # Проверка MAC-адресов
        if criteria.src_mac and packet.src_mac != criteria.src_mac:
            return False
        if criteria.dst_mac and packet.dst_mac != criteria.dst_mac:
            return False

        # Проверка IP-адресов (с поддержкой CIDR)
        if criteria.src_ip:
            if not self._ip_in_network(packet.src_ip, criteria.src_ip):
                return False
        if criteria.dst_ip:
            if not self._ip_in_network(packet.dst_ip, criteria.dst_ip):
                return False

        # Проверка протокола
        if criteria.proto:
            if packet.proto != criteria.proto:
                return False

        # Проверка портов (только для TCP/UDP)
        if criteria.src_port and packet.src_port != criteria.src_port:
            return False
        if criteria.dst_port and packet.dst_port != criteria.dst_port:
            return False

        # Проверка ICMP типа и кода
        if criteria.icmp_type is not None and packet.icmp_type != criteria.icmp_type:
            return False
        if criteria.icmp_code is not None and packet.icmp_code != criteria.icmp_code:
            return False

        return True

    def _ip_in_network(self, ip: Optional[str], network: str) -> bool:
        """Проверка вхождения IP в сеть (CIDR)."""
        if not ip:
            return False
        try:
            if '/' in network:
                return ipaddress.ip_address(ip) in ipaddress.ip_network(network, strict=False)
            else:
                return ip == network
        except ValueError:
            return False

    def _get_conntrack_key(self, packet: ParsedPacket) -> str:
        """Формирование ключа для таблицы состояний."""
        return f"{packet.src_ip}:{packet.src_port}-{packet.dst_ip}:{packet.dst_port}-{packet.proto}"

    def _cleanup_conntrack(self) -> None:
        """Удаление устаревших записей таблицы состояний (СОС-04)."""
        now = time.time()
        expired_keys = []

        for key, entry in self.conntrack_table.items():
            if now - entry.created_at > entry.timeout:
                expired_keys.append(key)

        for key in expired_keys:
            del self.conntrack_table[key]
            logger.debug(f"Удалена устаревшая запись conntrack: {key}")

    def apply_dnat(self, packet: ParsedPacket) -> int:
        for rule in self.dnat_rules:
            if rule.active and self._matches_criteria(packet, rule.criteria):
                if rule.action == NatAction.SKIP:
                    return 0
                if rule.to_ip is not None:
                    packet.dst_ip = rule.to_ip
                if rule.to_port is not None:
                    packet.dst_port = rule.to_port
                return rule.id
        return 0

    def apply_snat(self, packet: ParsedPacket, out_iface: Optional[str]) -> int:
        for rule in self.snat_rules:
            if rule.out_ifaces and out_iface not in rule.out_ifaces:
                continue
            if rule.active and self._matches_criteria(packet, rule.criteria):
                if rule.action == NatAction.SKIP:
                    return 0
                if rule.to_ip is not None:
                    packet.src_ip = rule.to_ip
                if rule.to_port is not None:
                    packet.src_port = rule.to_port
                return rule.id
        return 0

    def process_packet(self, packet: ParsedPacket, *, defer_snat=False) -> ProcessingResult:
        """
        Обработка пакета согласно ОБР-09.

        Returns:
            ProcessingResult с действием и параметрами
        """
        # Очистка устаревших записей conntrack
        self._cleanup_conntrack()

        # Шаг 1: Проверка таблицы состояний (СОС-02)
        if self.conntrack_enabled:
            conntrack_key = self._get_conntrack_key(packet)
            reverse_key = f"{packet.dst_ip}:{packet.dst_port}-{packet.src_ip}:{packet.src_port}-{packet.proto}"

            # Проверка прямого направления
            if conntrack_key in self.conntrack_table:
                entry = self.conntrack_table[conntrack_key]
                entry.created_at = time.time()  # Обновление таймаута

                return ProcessingResult(
                    action=Action.FORWARD,
                    out_ifaces=[entry.out_iface],
                    rule_id=entry.rule_id,
                    dnat_rule_id=entry.dnat_rule_id,
                    snat_rule_id=entry.snat_rule_id,
                    modified_packet=packet
                )

            # Проверка обратного направления (ответный пакет)
            if reverse_key in self.conntrack_table:
                entry = self.conntrack_table[reverse_key]
                entry.created_at = time.time()

                # Обратная трансляция (СОС-02, НАТ-12)
                packet.src_ip = entry.original_src_ip
                packet.dst_ip = entry.original_dst_ip
                packet.src_port = entry.original_src_port
                packet.dst_port = entry.original_dst_port

                return ProcessingResult(
                    action=Action.FORWARD,
                    out_ifaces=[entry.in_iface],
                    rule_id=entry.rule_id,
                    dnat_rule_id=entry.dnat_rule_id,
                    snat_rule_id=entry.snat_rule_id,
                    modified_packet=packet
                )

        # Шаг 2: Применение DNAT (НАТ-02)
        dnat_rule_id = self.apply_dnat(packet)

        # Шаг 3: Применение политики фильтрации (ФЛТ-02)
        for rule in self.filter_rules:
            if not rule.active:
                continue

            if not self._matches_criteria(packet, rule.criteria):
                continue

            # Найдено подходящее правило
            logger.debug(f"Применено правило фильтрации #{rule.id}: {rule.action.value}")

            if rule.action == Action.DROP:
                return ProcessingResult(
                    action=Action.DROP,
                    rule_id=rule.id,
                    dnat_rule_id=dnat_rule_id,
                    modified_packet=packet
                )

            elif rule.action == Action.JUMP:
                # Переход к правилу с номером >= jump_to (ФЛТ-09)
                if rule.jump_to:
                    for jump_rule in self.filter_rules:
                        if jump_rule.id >= rule.jump_to:
                            if self._matches_criteria(packet, jump_rule.criteria):
                                return self._process_with_rule(packet, jump_rule, dnat_rule_id, defer_snat)
                    # Если не найдено - удаление (ФЛТ-03)
                    return ProcessingResult(
                        action=Action.DROP,
                        rule_id=0,
                        dnat_rule_id=dnat_rule_id,
                        modified_packet=packet
                    )

            elif rule.action == Action.FORWARD:
                return self._process_with_rule(packet, rule, dnat_rule_id, defer_snat)

        # ФЛТ-03: пакет удаляется, если не найдено правило
        return ProcessingResult(
            action=Action.DROP,
            rule_id=0,
            dnat_rule_id=dnat_rule_id,
            modified_packet=packet
        )

    def _process_with_rule(self, packet: ParsedPacket, rule: FilterRule, dnat_rule_id: int,
                           defer_snat: bool) -> ProcessingResult:
        """Обработка пакета с применённым правилом FORWARD."""
        # Применение SNAT (НАТ-02)
        primary_egress = rule.out_ifaces[0] if rule.out_ifaces else None
        snat_rule_id = 0 if defer_snat else self.apply_snat(packet, primary_egress)

        # Создание записи в таблице состояний (СОС-01)
        if self.conntrack_enabled and rule.stateful:
            self._create_conntrack_entry(packet, rule, dnat_rule_id, snat_rule_id)

        return ProcessingResult(
            action=Action.FORWARD,
            out_ifaces=rule.out_ifaces,
            rule_id=rule.id,
            dnat_rule_id=dnat_rule_id,
            snat_rule_id=snat_rule_id,
            modified_packet=packet
        )

    def _create_conntrack_entry(self, packet: ParsedPacket, rule: FilterRule,
                                 dnat_rule_id: int, snat_rule_id: int) -> None:
        """Создание записи в таблице состояний (СОС-01, СОС-03)."""
        # Проверка максимального размера таблицы
        if len(self.conntrack_table) >= self.max_conntrack_entries:
            logger.warning("Таблица состояний заполнена, новая запись не создана")
            return

        # Определение таймаута по протоколу
        timeout = self.timeouts.get('udp', 60)
        if packet.proto == 'tcp':
            timeout = self.timeouts.get('tcp_established', 3600)
        elif packet.proto == 'icmp':
            timeout = self.timeouts.get('icmp', 30)

        key = self._get_conntrack_key(packet)

        entry = ConnTrackEntry(
            proto=packet.proto or "unknown",
            original_src_ip=packet.src_ip or "0.0.0.0",
            original_dst_ip=packet.dst_ip or "0.0.0.0",
            original_src_port=packet.src_port or 0,
            original_dst_port=packet.dst_port or 0,
            translated_src_ip=packet.src_ip or "0.0.0.0",
            translated_dst_ip=packet.dst_ip or "0.0.0.0",
            translated_src_port=packet.src_port or 0,
            translated_dst_port=packet.dst_port or 0,
            in_iface=packet.in_iface,
            out_iface=rule.out_ifaces[0] if rule.out_ifaces else "",
            rule_id=rule.id,
            dnat_rule_id=dnat_rule_id,
            snat_rule_id=snat_rule_id,
            created_at=time.time(),
            timeout=timeout
        )

        self.conntrack_table[key] = entry
        logger.debug(f"Создана запись conntrack: {key}")

    # === Методы управления правилами (АПИ-05) ===

    def add_filter_rule(self, rule: FilterRule) -> None:
        """Добавление правила фильтрации."""
        self.filter_rules.append(rule)
        self.filter_rules.sort(key=lambda r: r.id)
        self.policy_version += 1
        logger.info(f"Добавлено правило фильтрации #{rule.id}")

    def add_dnat_rule(self, rule: DnatRule) -> None:
        """Добавление правила DNAT."""
        self.dnat_rules.append(rule)
        self.dnat_rules.sort(key=lambda r: r.id)
        self.policy_version += 1
        logger.info(f"Добавлено правило DNAT #{rule.id}")

    def add_snat_rule(self, rule: SnatRule) -> None:
        """Добавление правила SNAT."""
        self.snat_rules.append(rule)
        self.snat_rules.sort(key=lambda r: r.id)
        self.policy_version += 1
        logger.info(f"Добавлено правило SNAT #{rule.id}")

    def delete_filter_rule(self, rule_id: int) -> bool:
        """Удаление правила фильтрации."""
        initial_len = len(self.filter_rules)
        self.filter_rules = [r for r in self.filter_rules if r.id != rule_id]
        if len(self.filter_rules) < initial_len:
            self.policy_version += 1
            return True
        return False

    def get_policy(self) -> Dict[str, Any]:
        """Получение всей политики (АПИ-05, АПИ-07)."""
        return {
            'version': self.policy_version,
            'filter': [self._rule_to_dict(r) for r in self.filter_rules],
            'dnat': [self._dnat_rule_to_dict(r) for r in self.dnat_rules],
            'snat': [self._snat_rule_to_dict(r) for r in self.snat_rules],
            'conntrack_enabled': self.conntrack_enabled,
            'conntrack_entries': len(self.conntrack_table)
        }

    def _rule_to_dict(self, rule: FilterRule) -> Dict[str, Any]:
        """Сериализация правила фильтрации."""
        return {
            'id': rule.id,
            'active': rule.active,
            'criteria': {
                'in_ifaces': rule.criteria.in_ifaces,
                'src_mac': rule.criteria.src_mac,
                'dst_mac': rule.criteria.dst_mac,
                'src_ip': rule.criteria.src_ip,
                'dst_ip': rule.criteria.dst_ip,
                'proto': rule.criteria.proto,
                'src_port': rule.criteria.src_port,
                'dst_port': rule.criteria.dst_port,
                'icmp_type': rule.criteria.icmp_type,
                'icmp_code': rule.criteria.icmp_code
            },
            'action': rule.action.value,
            'out_ifaces': rule.out_ifaces,
            'jump_to': rule.jump_to,
            'stateful': rule.stateful,
            'log': rule.log,
            'comment': rule.comment
        }

    def _dnat_rule_to_dict(self, rule: DnatRule) -> Dict[str, Any]:
        """Сериализация правила DNAT."""
        return {
            'id': rule.id,
            'active': rule.active,
            'criteria': {
                'in_ifaces': rule.criteria.in_ifaces,
                'src_ip': rule.criteria.src_ip,
                'dst_ip': rule.criteria.dst_ip,
                'proto': rule.criteria.proto,
                'src_port': rule.criteria.src_port,
                'dst_port': rule.criteria.dst_port
            },
            'action': rule.action.value,
            'to_ip': rule.to_ip,
            'to_port': rule.to_port,
            'comment': rule.comment
        }

    def _snat_rule_to_dict(self, rule: SnatRule) -> Dict[str, Any]:
        """Сериализация правила SNAT."""
        return {
            'id': rule.id,
            'active': rule.active,
            'criteria': {
                'in_ifaces': rule.criteria.in_ifaces,
                'out_ifaces': rule.out_ifaces or None,
                'src_ip': rule.criteria.src_ip,
                'dst_ip': rule.criteria.dst_ip,
                'proto': rule.criteria.proto,
                'src_port': rule.criteria.src_port,
                'dst_port': rule.criteria.dst_port
            },
            'action': rule.action.value,
            'to_ip': rule.to_ip,
            'to_port': rule.to_port,
            'comment': rule.comment
        }
