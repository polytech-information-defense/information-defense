"""
Парсинг конфигурации.
"""

import json
import logging
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Dict, Any
from .policy_engine import (
    PolicyEngine, FilterRule, DnatRule, SnatRule,
    MatchCriteria, Action, NatAction
)

logger = logging.getLogger(__name__)


class ConfigManager:
    """Менеджер конфигурации."""

    def __init__(self, config_path: str = "/etc/firewall/config.json"):
        """
        Инициализация менеджера конфигурации.

        Args:
            config_path: путь к файлу конфигурации
        """
        self.config_path = Path(config_path)
        self.default_config = self._get_default_config()

    def _get_default_config(self) -> Dict[str, Any]:
        """
        Конфигурация по умолчанию.
        Пустая политика, весь трафик удаляется.
        """
        return {
            'version': 1,
            'filter': [],
            'dnat': [],
            'snat': [],
            'conntrack': {
                'enabled': False,
                'timeouts': {
                    'tcp_established': 3600,
                    'tcp_other': 120,
                    'tcp_syn': 5,
                    'udp': 60,
                    'icmp': 30
                },
                'max_entries': 65536
            },
            'interfaces': {
                'port1': 'eth1',
                'port2': 'eth2'
            }
        }

    def load_config(self) -> Dict[str, Any]:
        """
        Загрузка конфигурации из файла.
        Если файл не существует, используется конфигурация по умолчанию.
        """
        try:
            with self.config_path.open(encoding='utf-8') as stream:
                config = json.load(stream)
        except FileNotFoundError:
            return self._get_default_config()
        if not isinstance(config, dict):
            raise ValueError('Файл политики должен содержать объект JSON')
        logger.info('Конфигурация загружена из %s', self.config_path)
        return config

    def save_config(self, config: Dict[str, Any]) -> bool:
        """
        Сохранение конфигурации в файл.

        Args:
            config: словарь конфигурации

        Returns:
            True если успешно
        """
        temporary = None
        try:
            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            with NamedTemporaryFile(
                mode='w', encoding='utf-8', dir=self.config_path.parent,
                prefix=f'.{self.config_path.name}.', delete=False,
            ) as stream:
                temporary = Path(stream.name)
                json.dump(config, stream, indent=2, ensure_ascii=False)
                stream.write('\n')
                stream.flush()
                os.fsync(stream.fileno())
            temporary.replace(self.config_path)
            logger.info('Конфигурация сохранена в %s', self.config_path)
            return True
        except (OSError, ValueError, TypeError) as error:
            logger.error('Ошибка сохранения конфигурации: %s', error)
            return False
        finally:
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError as error:
                    logger.warning('Не удалось удалить временный файл %s: %s', temporary, error)

    def apply_config(self, policy_engine: PolicyEngine, config: Dict[str, Any]) -> None:
        """
        Применение конфигурации к движку политики (СТР-06, СТР-07).
        Атомарная замена всех таблиц.
        """
        # Очистка текущих правил
        policy_engine.filter_rules.clear()
        policy_engine.dnat_rules.clear()
        policy_engine.snat_rules.clear()
        policy_engine.conntrack_table.clear()

        # Применение правил фильтрации
        for rule_data in config.get('filter', []):
            rule = self._parse_filter_rule(rule_data)
            policy_engine.filter_rules.append(rule)

        # Применение правил DNAT
        for rule_data in config.get('dnat', []):
            rule = self._parse_dnat_rule(rule_data)
            policy_engine.dnat_rules.append(rule)

        # Применение правил SNAT
        for rule_data in config.get('snat', []):
            rule = self._parse_snat_rule(rule_data)
            policy_engine.snat_rules.append(rule)

        # Сортировка по ID
        policy_engine.filter_rules.sort(key=lambda r: r.id)
        policy_engine.dnat_rules.sort(key=lambda r: r.id)
        policy_engine.snat_rules.sort(key=lambda r: r.id)

        # Применение настроек conntrack
        conntrack_config = config.get('conntrack', {})
        policy_engine.conntrack_enabled = conntrack_config.get('enabled', True)
        policy_engine.timeouts = conntrack_config.get('timeouts', policy_engine.timeouts)
        policy_engine.max_conntrack_entries = conntrack_config.get('max_entries', 65536)

        # Обновление версии политики
        policy_engine.policy_version = config.get('version', 1)

        logger.info(f"Конфигурация применена (версия {policy_engine.policy_version})")

    def _parse_filter_rule(self, data: Dict[str, Any]) -> FilterRule:
        """Парсинг правила фильтрации из JSON."""
        criteria_data = data.get('criteria', {})
        criteria = MatchCriteria(
            in_ifaces=criteria_data.get('in_ifaces', ['any']),
            src_mac=criteria_data.get('src_mac'),
            dst_mac=criteria_data.get('dst_mac'),
            src_ip=criteria_data.get('src_ip'),
            dst_ip=criteria_data.get('dst_ip'),
            proto=criteria_data.get('proto'),
            src_port=criteria_data.get('src_port'),
            dst_port=criteria_data.get('dst_port'),
            icmp_type=criteria_data.get('icmp_type'),
            icmp_code=criteria_data.get('icmp_code')
        )

        return FilterRule(
            id=data['id'],
            active=data.get('active', True),
            criteria=criteria,
            action=Action(data.get('action', 'drop')),
            out_ifaces=data.get('out_ifaces', []),
            jump_to=data.get('jump_to'),
            stateful=data.get('stateful', False),
            log=data.get('log', False),
            comment=data.get('comment', '')
        )

    def _parse_dnat_rule(self, data: Dict[str, Any]) -> DnatRule:
        """Парсинг правила DNAT из JSON."""
        criteria_data = data.get('criteria', {})
        criteria = MatchCriteria(
            in_ifaces=criteria_data.get('in_ifaces', ['any']),
            src_ip=criteria_data.get('src_ip'),
            dst_ip=criteria_data.get('dst_ip'),
            proto=criteria_data.get('proto'),
            src_port=criteria_data.get('src_port'),
            dst_port=criteria_data.get('dst_port')
        )

        return DnatRule(
            id=data['id'],
            active=data.get('active', True),
            criteria=criteria,
            action=NatAction(data.get('action', 'translate')),
            to_ip=data.get('to_ip'),
            to_port=data.get('to_port'),
            comment=data.get('comment', '')
        )

    def _parse_snat_rule(self, data: Dict[str, Any]) -> SnatRule:
        """Парсинг правила SNAT из JSON."""
        criteria_data = data.get('criteria', {})
        criteria = MatchCriteria(
            in_ifaces=criteria_data.get('in_ifaces', ['any']),
            src_ip=criteria_data.get('src_ip'),
            dst_ip=criteria_data.get('dst_ip'),
            proto=criteria_data.get('proto'),
            src_port=criteria_data.get('src_port'),
            dst_port=criteria_data.get('dst_port')
        )

        return SnatRule(
            id=data['id'],
            active=data.get('active', True),
            criteria=criteria,
            action=NatAction(data.get('action', 'translate')),
            to_ip=data.get('to_ip'),
            to_port=data.get('to_port'),
            comment=data.get('comment', ''),
            out_ifaces=criteria_data.get('out_ifaces') or [],
        )

    def get_config_from_policy(self, policy_engine: PolicyEngine) -> Dict[str, Any]:
        """Получение конфигурации из текущего состояния движка."""
        return {
            'version': policy_engine.policy_version,
            'filter': [policy_engine._rule_to_dict(r) for r in policy_engine.filter_rules],
            'dnat': [policy_engine._dnat_rule_to_dict(r) for r in policy_engine.dnat_rules],
            'snat': [policy_engine._snat_rule_to_dict(r) for r in policy_engine.snat_rules],
            'conntrack': {
                'enabled': policy_engine.conntrack_enabled,
                'timeouts': policy_engine.timeouts,
                'max_entries': policy_engine.max_conntrack_entries
            }
        }
