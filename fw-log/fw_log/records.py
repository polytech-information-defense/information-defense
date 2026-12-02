"""Проверка записей и фильтров на границе API регистрации."""

import ipaddress
import re
from datetime import datetime, timezone


MAX_INTEGER = (1 << 63) - 1
MAC = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", re.IGNORECASE | re.ASCII)
EVENT_FIELDS = {"time", "code", "description", "success", "subsystem", "details"}
EVENT_OPTIONAL = {"user", "ip", "iface", "initiator_subsystem"}
PACKET_FIELDS = {
    "time", "action", "rule_id", "in_port", "out_ports", "protocols", "src_mac", "dst_mac",
    "original", "translated", "dnat_rule_id", "snat_rule_id", "connection_state", "icmp",
}
ADDRESS_FIELDS = {"src_ip", "dst_ip", "src_port", "dst_port"}
CONNECTION_STATES = {"established", "not_established", "interrupted"}


class InvalidParams(ValueError):
    """Параметры запроса не соответствуют контракту."""


def fields(value, required, optional=()):
    if not isinstance(value, dict):
        raise InvalidParams("Ожидается объект JSON")
    missing = required - value.keys()
    unknown = value.keys() - required - set(optional)
    if missing:
        raise InvalidParams(f"Не заданы поля {', '.join(sorted(missing))}")
    if unknown:
        raise InvalidParams(f"Неизвестные поля {', '.join(sorted(unknown))}")


def string(value, name):
    if not isinstance(value, str) or not value.strip():
        raise InvalidParams(f"Поле {name} должно быть непустой строкой")
    return value


def integer(value, name, minimum=0, maximum=MAX_INTEGER):
    if type(value) is not int or not minimum <= value <= maximum:
        raise InvalidParams(f"Поле {name} должно быть целым числом от {minimum} до {maximum}")
    return value


def choice(value, name, options):
    if not isinstance(value, str) or value not in options:
        raise InvalidParams(f"Допустимые значения поля {name}: {', '.join(sorted(options))}")
    return value


def time_utc(value, name):
    try:
        time = datetime.fromisoformat(string(value, name))
        if time.utcoffset() is not None:
            return time.astimezone(timezone.utc).isoformat(timespec="microseconds")
    except (ValueError, OverflowError):
        pass
    raise InvalidParams(f"Поле {name} должно содержать дату и время ISO 8601 с часовым поясом")


def mac_address(value, name):
    if not isinstance(value, str) or MAC.fullmatch(value) is None:
        raise InvalidParams(f"Поле {name} должно содержать MAC-адрес")
    return value.lower()


def ipv4(value, name):
    try:
        return str(ipaddress.IPv4Address(string(value, name)))
    except ValueError:
        raise InvalidParams(f"Поле {name} должно содержать IPv4-адрес") from None


def string_list(value, name):
    if not isinstance(value, list):
        raise InvalidParams(f"Поле {name} должно быть массивом строк")
    for item in value:
        string(item, name)


def event(params):
    fields(params, EVENT_FIELDS, EVENT_OPTIONAL)
    at = time_utc(params["time"], "time")
    integer(params["code"], "code")
    if type(params["success"]) is not bool:
        raise InvalidParams("Поле success должно быть логическим")
    if not isinstance(params["details"], dict):
        raise InvalidParams("Поле details должно быть объектом JSON")
    for name in {"description", "subsystem"} | (EVENT_OPTIONAL & params.keys()):
        string(params[name], name)
    if "ip" in params:
        try:
            ipaddress.ip_address(params["ip"])
        except ValueError:
            raise InvalidParams("Поле ip должно содержать IP-адрес") from None
    return at, params


def addresses(value):
    fields(value, ADDRESS_FIELDS)
    for name in ("src_ip", "dst_ip"):
        ipv4(value[name], name)
    for name in ("src_port", "dst_port"):
        if value[name] is not None:
            integer(value[name], name, maximum=65535)


def packet(params):
    fields(params, PACKET_FIELDS)
    at = time_utc(params["time"], "time")
    choice(params["action"], "action", {"pass", "drop"})
    string(params["in_port"], "in_port")
    string_list(params["out_ports"], "out_ports")
    string_list(params["protocols"], "protocols")
    if params["action"] == "drop" and params["out_ports"]:
        raise InvalidParams("Для действия drop поле out_ports должно быть пустым")
    for name in ("rule_id", "dnat_rule_id", "snat_rule_id"):
        integer(params[name], name)

    original, translated = params["original"], params["translated"]
    if (original is None) != (translated is None):
        raise InvalidParams("Поля original и translated должны быть двумя объектами или двумя null")
    if original is not None:
        addresses(original)
        addresses(translated)

    if params["connection_state"] is not None:
        choice(params["connection_state"], "connection_state", CONNECTION_STATES)
    icmp = params["icmp"]
    if icmp is not None:
        fields(icmp, {"type", "code"})
        integer(icmp["type"], "icmp.type", maximum=255)
        integer(icmp["code"], "icmp.code", maximum=255)

    return at, {
        **params,
        "src_mac": mac_address(params["src_mac"], "src_mac"),
        "dst_mac": mac_address(params["dst_mac"], "dst_mac"),
    }
