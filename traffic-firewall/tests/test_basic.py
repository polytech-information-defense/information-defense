"""
Базовые тесты фильтрации.
"""

import unittest
import sys
import os

# Добавление пути к проекту
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from firewall.policy_engine import (
    PolicyEngine, FilterRule, DnatRule, SnatRule,
    MatchCriteria, Action, NatAction, ParsedPacket
)


class TestBasicFiltering(unittest.TestCase):
    """Тесты базовой фильтрации."""

    def setUp(self):
        """Инициализация движка перед каждым тестом."""
        self.engine = PolicyEngine()

    def test_drop_by_default(self):
        """ФЛТ-03: пакет без правила удаляется."""
        packet = ParsedPacket(
            src_mac="00:11:22:33:44:55",
            dst_mac="ff:ff:ff:ff:ff:ff",
            src_ip="10.0.1.1",
            dst_ip="10.0.2.1",
            proto="tcp",
            src_port=12345,
            dst_port=80,
            in_iface="eth1"
        )

        result = self.engine.process_packet(packet)

        self.assertEqual(result.action, Action.DROP)
        self.assertEqual(result.rule_id, 0)

    def test_allow_tcp(self):
        """ФЛТ-02: разрешить TCP от 10.0.1.1."""
        rule = FilterRule(
            id=1,
            active=True,
            criteria=MatchCriteria(
                src_ip="10.0.1.1",
                proto="tcp"
            ),
            action=Action.FORWARD,
            out_ifaces=["eth2"]
        )
        self.engine.add_filter_rule(rule)

        packet = ParsedPacket(
            src_mac="00:11:22:33:44:55",
            dst_mac="ff:ff:ff:ff:ff:ff",
            src_ip="10.0.1.1",
            dst_ip="10.0.2.1",
            proto="tcp",
            src_port=12345,
            dst_port=80,
            in_iface="eth1"
        )

        result = self.engine.process_packet(packet)

        self.assertEqual(result.action, Action.FORWARD)
        self.assertEqual(result.out_ifaces, ["eth2"])
        self.assertEqual(result.rule_id, 1)

    def test_drop_icmp(self):
        """ФЛТ-04: блокировать ICMP."""
        rule = FilterRule(
            id=1,
            active=True,
            criteria=MatchCriteria(proto="icmp"),
            action=Action.DROP
        )
        self.engine.add_filter_rule(rule)

        packet = ParsedPacket(
            src_mac="00:11:22:33:44:55",
            dst_mac="ff:ff:ff:ff:ff:ff",
            src_ip="10.0.1.1",
            dst_ip="10.0.2.1",
            proto="icmp",
            icmp_type=8,
            icmp_code=0,
            in_iface="eth1"
        )

        result = self.engine.process_packet(packet)

        self.assertEqual(result.action, Action.DROP)
        self.assertEqual(result.rule_id, 1)

    def test_inactive_rule(self):
        """ФЛТ-07: неактивное правило не применяется."""
        rule = FilterRule(
            id=1,
            active=False,  # Неактивно
            criteria=MatchCriteria(),
            action=Action.FORWARD,
            out_ifaces=["eth2"]
        )
        self.engine.add_filter_rule(rule)

        packet = ParsedPacket(
            src_mac="00:11:22:33:44:55",
            dst_mac="ff:ff:ff:ff:ff:ff",
            src_ip="10.0.1.1",
            dst_ip="10.0.2.1",
            proto="tcp",
            in_iface="eth1"
        )

        result = self.engine.process_packet(packet)

        # Должно быть DROP, так как правило неактивно
        self.assertEqual(result.action, Action.DROP)

    def test_cidr_matching(self):
        """ФЛТ-04: проверка соответствия CIDR."""
        rule = FilterRule(
            id=1,
            active=True,
            criteria=MatchCriteria(src_ip="10.0.1.0/24"),
            action=Action.FORWARD,
            out_ifaces=["eth2"]
        )
        self.engine.add_filter_rule(rule)

        # Пакет из подсети
        packet = ParsedPacket(
            src_mac="00:11:22:33:44:55",
            dst_mac="ff:ff:ff:ff:ff:ff",
            src_ip="10.0.1.50",  # В подсети 10.0.1.0/24
            dst_ip="10.0.2.1",
            proto="tcp",
            in_iface="eth1"
        )

        result = self.engine.process_packet(packet)
        self.assertEqual(result.action, Action.FORWARD)

        # Пакет вне подсети
        packet2 = ParsedPacket(
            src_mac="00:11:22:33:44:55",
            dst_mac="ff:ff:ff:ff:ff:ff",
            src_ip="10.0.2.50",  # Вне подсети
            dst_ip="10.0.2.1",
            proto="tcp",
            in_iface="eth1"
        )

        result2 = self.engine.process_packet(packet2)
        self.assertEqual(result2.action, Action.DROP)


class TestNAT(unittest.TestCase):
    """Тесты NAT (НАТ)."""

    def setUp(self):
        self.engine = PolicyEngine()

    def test_dnat(self):
        """НАТ-02: DNAT трансляция."""
        dnat_rule = DnatRule(
            id=1,
            active=True,
            criteria=MatchCriteria(dst_ip="10.0.2.1"),
            action=NatAction.TRANSLATE,
            to_ip="192.168.1.100",
            to_port=8080
        )
        self.engine.add_dnat_rule(dnat_rule)

        filter_rule = FilterRule(
            id=1,
            active=True,
            criteria=MatchCriteria(),
            action=Action.FORWARD,
            out_ifaces=["eth2"]
        )
        self.engine.add_filter_rule(filter_rule)

        packet = ParsedPacket(
            src_mac="00:11:22:33:44:55",
            dst_mac="ff:ff:ff:ff:ff:ff",
            src_ip="10.0.1.1",
            dst_ip="10.0.2.1",
            proto="tcp",
            src_port=12345,
            dst_port=80,
            in_iface="eth1"
        )

        result = self.engine.process_packet(packet)

        self.assertEqual(result.action, Action.FORWARD)
        self.assertEqual(packet.dst_ip, "192.168.1.100")
        self.assertEqual(packet.dst_port, 8080)
        self.assertEqual(result.dnat_rule_id, 1)

    def test_snat(self):
        """НАТ-02: SNAT трансляция."""
        filter_rule = FilterRule(
            id=1,
            active=True,
            criteria=MatchCriteria(),
            action=Action.FORWARD,
            out_ifaces=["eth2"]
        )
        self.engine.add_filter_rule(filter_rule)

        snat_rule = SnatRule(
            id=1,
            active=True,
            criteria=MatchCriteria(src_ip="10.0.1.1"),
            action=NatAction.TRANSLATE,
            to_ip="10.0.2.100"
        )
        self.engine.add_snat_rule(snat_rule)

        packet = ParsedPacket(
            src_mac="00:11:22:33:44:55",
            dst_mac="ff:ff:ff:ff:ff:ff",
            src_ip="10.0.1.1",
            dst_ip="10.0.2.1",
            proto="tcp",
            src_port=12345,
            dst_port=80,
            in_iface="eth1"
        )

        result = self.engine.process_packet(packet)

        self.assertEqual(result.action, Action.FORWARD)
        self.assertEqual(packet.src_ip, "10.0.2.100")
        self.assertEqual(result.snat_rule_id, 1)


class TestConntrack(unittest.TestCase):
    """Тесты таблицы состояний (СОС)."""

    def setUp(self):
        self.engine = PolicyEngine()

    def test_stateful_tcp(self):
        """СОС-01: создание записи для TCP SYN."""
        rule = FilterRule(
            id=1,
            active=True,
            criteria=MatchCriteria(proto="tcp"),
            action=Action.FORWARD,
            out_ifaces=["eth2"],
            stateful=True
        )
        self.engine.add_filter_rule(rule)

        # Первый пакет (SYN)
        packet1 = ParsedPacket(
            src_mac="00:11:22:33:44:55",
            dst_mac="ff:ff:ff:ff:ff:ff",
            src_ip="10.0.1.1",
            dst_ip="10.0.2.1",
            proto="tcp",
            src_port=12345,
            dst_port=80,
            in_iface="eth1"
        )

        result1 = self.engine.process_packet(packet1)
        self.assertEqual(result1.action, Action.FORWARD)

        # Проверка создания записи conntrack
        self.assertGreater(len(self.engine.conntrack_table), 0)

        # Второй пакет (ответный)
        packet2 = ParsedPacket(
            src_mac="ff:ff:ff:ff:ff:ff",
            dst_mac="00:11:22:33:44:55",
            src_ip="10.0.2.1",
            dst_ip="10.0.1.1",
            proto="tcp",
            src_port=80,
            dst_port=12345,
            in_iface="eth2"
        )

        result2 = self.engine.process_packet(packet2)
        self.assertEqual(result2.action, Action.FORWARD)

    def test_conntrack_disabled(self):
        """СОС-05: отключение контроля состояний."""
        self.engine.conntrack_enabled = False

        rule = FilterRule(
            id=1,
            active=True,
            criteria=MatchCriteria(proto="tcp"),
            action=Action.FORWARD,
            out_ifaces=["eth2"],
            stateful=True
        )
        self.engine.add_filter_rule(rule)

        packet = ParsedPacket(
            src_mac="00:11:22:33:44:55",
            dst_mac="ff:ff:ff:ff:ff:ff",
            src_ip="10.0.1.1",
            dst_ip="10.0.2.1",
            proto="tcp",
            src_port=12345,
            dst_port=80,
            in_iface="eth1"
        )

        self.engine.process_packet(packet)

        # Таблица состояний должна быть пуста
        self.assertEqual(len(self.engine.conntrack_table), 0)


if __name__ == '__main__':
    unittest.main()
