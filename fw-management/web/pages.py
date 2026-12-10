"""Русскоязычные страницы локального управления."""

import json
from html import escape


STYLE = """
* { box-sizing: border-box; }
body { margin: 0; background: #f3f5f8; color: #172431; font: 1rem/1.5 system-ui, sans-serif; }
header { background: #172431; color: white; }
main, .bar { width: min(100% - 2rem, 66rem); margin: auto; }
.bar { min-height: 4rem; display: flex; align-items: center; justify-content: space-between;
       gap: .75rem; flex-wrap: wrap; padding: .65rem 0; }
main { padding: 2rem 0; }
h1 { margin: 0 0 .75rem; line-height: 1.15; }
h2 { margin: 0 0 .8rem; font-size: 1.2rem; }
a { color: #175c82; }
nav { display: flex; gap: .85rem; flex-wrap: wrap; padding-bottom: 1rem; }
nav a[aria-current] { color: #172431; font-weight: 700; }
section { background: white; border: 1px solid #d5dfe6; border-radius: .65rem;
          margin: 0 0 1rem; padding: 1rem 1.25rem; }
.narrow { max-width: 29rem; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(9rem, 1fr)); gap: .7rem; }
label { display: block; margin: .4rem 0; }
input, select, textarea, button { font: inherit; }
input:not([type=hidden]), select, textarea { display: block; width: 100%; padding: .35rem .5rem; border: 1px solid #8398a4;
                                border-radius: .3rem; background: white; color: #172431; }
input[type=checkbox] { display: inline; width: auto; }
button { padding: .35rem .8rem; border: 1px solid #175c82; border-radius: .3rem;
         background: #175c82; color: white; cursor: pointer; }
.bar button { border-color: #9eb4c2; background: transparent; }
.table { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; }
td, th { text-align: left; vertical-align: top; border-bottom: 1px solid #d5dfe6; padding: .4rem .65rem; }
td:first-child, th:first-child { padding-left: 0; }
.muted { color: #465e6c; }
pre { overflow-wrap: anywhere; white-space: pre-wrap; margin: .4rem 0; }
"""

NAV = {"/": "Политика", "/events": "Журнал событий", "/packets": "Журнал пакетов",
       "/states": "Состояния", "/network": "Сеть", "/config": "Конфигурация",
       "/integrity": "Целостность", "/system": "Система", "/accounts": "Администраторы"}
ROLE = {"ro": "Только чтение", "rw": "Чтение и запись"}
ACTION = {"forward": "Передать", "pass": "Передан", "drop": "Удалить", "translate": "Преобразовать", "skip": "Пропустить NAT"}
PORTS = tuple(f"port{index}" for index in range(1, 7))
SYSTEM_UNITS = {"filter": "Фильтрация", "log": "Регистрация", "management": "Управление", "integrity": "Целостность"}


def page(title, content, *, identity=None, active=None):
    account = ""
    nav = ""
    if identity is not None:
        account = (f'<span>{escape(identity["login"])} · {ROLE[identity["role"]]}</span>'
                   '<form action="/logout" method="post"><button type="submit">Выйти</button></form>')
        links = []
        for path, label in NAV.items():
            current = ' aria-current="page"' if active == path else ''
            links.append(f'<a href="{path}"{current}>{label}</a>')
        nav = '<nav aria-label="Разделы управления">' + ''.join(links) + '</nav>'
    return f'''<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)} · Межсетевой экран</title><style>{STYLE}</style></head>
<body><header><div class="bar"><strong>Межсетевой экран</strong>{account}</div></header>
<main>{nav}<h1>{escape(title)}</h1>{content}</main></body></html>'''


def login():
    return page("Вход", '''<section class="narrow"><form method="post" action="/login">
      <label>Логин<input name="login" autocomplete="username" required autofocus></label>
      <label>Пароль<input type="password" name="password" autocomplete="current-password" required></label>
      <button type="submit">Войти</button></form></section>''')


def error(message):
    return page("Операция недоступна", f'<p>{escape(message)}</p><p><a href="/">Вернуться к управлению</a></p>')


def table(headings, rows):
    if not rows:
        return '<p class="muted">Записей пока нет.</p>'
    columns = ''.join(f'<th scope="col">{escape(heading)}</th>' for heading in headings)
    body = ''.join('<tr>' + ''.join(f'<td>{escape(str(value))}</td>' for value in row) + '</tr>' for row in rows)
    return f'<div class="table"><table><thead><tr>{columns}</tr></thead><tbody>{body}</tbody></table></div>'


def policy(identity, result):
    version = escape(str(result["version"]))
    filter_rows = []
    for rule in result.get("filter", []):
        match = json.dumps(rule.get("criteria", {}), ensure_ascii=False)
        outlets = ", ".join(rule.get("out_ifaces", [])) or "—"
        active = "Да" if rule.get("active", True) else "Нет"
        action = ACTION.get(rule.get("action"), rule.get("action", "—"))
        if rule.get("action") == "jump":
            action = f"Перейти к правилу с номера {rule['jump_to']}"
        filter_rows.append((rule["id"], active, match, action, outlets))
    content = (f'<p class="muted">Версия политики {version}</p><section><h2>Правила фильтрации</h2>'
               + table(("№", "Включено", "Условия", "Действие", "Выходы"), filter_rows) + '</section>')
    for kind in ("dnat", "snat"):
        nat = result.get(kind, [])
        if nat:
            rows = [(rule["id"], "Да" if rule["active"] else "Нет", json.dumps(rule.get("criteria", {}), ensure_ascii=False),
                     ACTION.get(rule["action"], rule["action"]), rule.get("to_ip") or "—",
                     rule.get("to_port") or "—") for rule in nat]
            columns = ("№", "Включено", "Условия", "Действие", "Адрес", "Порт")
            content += f'<section><h2>{kind.upper()}</h2>' + table(columns, rows) + '</section>'
    if identity["role"] == "rw":
        content += rule_form(version)
        content += policy_operations(version)
    return page("Политика доступа", content, identity=identity, active="/")


def rule_form(version):
    in_ports = ''.join(f'<option>{item}</option>' for item in PORTS)
    egress = ''.join(f'<option{" selected" if item == "port2" else ""}>{item}</option>' for item in PORTS)
    return f'''<section><h2>Добавить правило</h2><form action="/policy" method="post">
      <input type="hidden" name="expected_version" value="{version}">
      <div class="grid">
      <label>Протокол<select name="protocol"><option value="udp">UDP</option><option value="tcp">TCP</option></select></label>
      <label>Входной интерфейс<select name="in_port">{in_ports}</select></label>
      <label>Порт назначения<input name="destination_port" type="number" min="1" max="65535" required></label>
      <label>Действие<select name="action"><option value="forward">Передать</option><option value="drop">Удалить</option></select></label>
      <label>Выход при передаче<select name="out_port">{egress}</select></label>
      </div><button type="submit">Добавить</button></form></section>'''


def form(action, fields, label, *, get=False):
    method = "get" if get else "post"
    return (f'<form method="{method}" action="{action}"><div class="grid">{fields}</div>'
            f'<button type="submit">{label}</button></form>')


def field(label, name, *, kind="text", required=False, value=""):
    needed = " required" if required else ""
    return (f'<label>{label}<input type="{kind}" name="{name}" value="{escape(str(value))}"{needed}></label>')


def select_field(label, name, options):
    items = "".join(f'<option value="{value}">{caption}</option>' for value, caption in options)
    return f'<label>{label}<select name="{name}">{items}</select></label>'


def confirmation(label):
    return f'<label><input type="checkbox" name="confirm" value="yes" required> {label}</label>'


def policy_operations(version):
    version_input = f'<input type="hidden" name="expected_version" value="{version}">'
    target = (select_field("Таблица", "type", (("filter", "Фильтрация"), ("dnat", "DNAT"), ("snat", "SNAT")))
              + field("Номер правила", "id", kind="number", required=True))
    payload = '<label>Правило JSON<textarea name="rule" rows="5" required></textarea></label>'
    operations = (
        ("Создать правило из JSON", "/policy/add", payload, "Добавить"),
        ("Заменить правило", "/policy/update", target + payload, "Сохранить"),
        ("Переместить правило", "/policy/move",
         target + field("Позиция в таблице", "position", kind="number", required=True), "Переместить"),
        ("Изменить активность", "/policy/enabled",
         target + select_field("Состояние", "enabled", (("true", "Включено"), ("false", "Отключено"))), "Применить"),
        ("Удалить правило", "/policy/delete", target, "Удалить"),
    )
    return ("<section><h2>Операции с правилами</h2>"
            + "".join(f'<details><summary>{title}</summary>{form(path, version_input + fields, button)}</details>'
                      for title, path, fields, button in operations) + "</section>")


def accounts(identity, users, sessions):
    content = '<section><h2>Учётные записи</h2>' + table(
        ("Логин", "Роль", "Защищена"),
        [(row["login"], ROLE[row["role"]], "Да" if row["protected"] else "—") for row in users["users"]],
    ) + '</section><section><h2>Активные сеансы</h2>' + table(
        ("Идентификатор", "Логин", "Роль", "Канал", "IP", "Время входа"),
        [(row["session_id"], row["login"], ROLE[row["role"]], row["iface"], row.get("ip", "—"), row["started"])
         for row in sessions["sessions"]],
    ) + "</section>"
    own = field("Текущий пароль", "current_password", kind="password", required=True)
    own += field("Новый пароль", "new_password", kind="password", required=True)
    content += '<section><h2>Сменить свой пароль</h2><p>После смены войдите заново.</p>'
    content += form("/accounts/password", own, "Сменить пароль") + "</section>"
    if identity["role"] == "rw":
        login = field("Логин", "login", required=True)
        role = (("ro", ROLE["ro"]), ("rw", ROLE["rw"]))
        new = login + select_field("Роль", "role", role) + field("Пароль", "password", kind="password", required=True)
        edit = login + select_field("Роль", "role", (("", "Сохранить роль"), *role))
        edit += field("Новый пароль", "password", kind="password")
        delete = login + confirmation("Удалить указанную учётную запись")
        revoke = field("Идентификатор сеанса", "session_id", required=True) + confirmation("Завершить сеанс")
        actions = (("Добавить администратора", "/accounts/add", new, "Добавить"),
                   ("Редактировать администратора", "/accounts/edit", edit, "Сохранить"),
                   ("Удалить администратора", "/accounts/delete", delete, "Удалить"),
                   ("Завершить сеанс", "/sessions/revoke", revoke, "Завершить"))
        content += "<section>" + "".join(
            f'<details><summary>{title}</summary>{form(path, fields, button)}</details>'
            for title, path, fields, button in actions
        ) + "</section>"
    return page(NAV["/accounts"], content, identity=identity, active="/accounts")


def endpoints(mapping):
    if not isinstance(mapping, dict):
        return "—"
    src_ip, dst_ip, src_port, dst_port = (mapping.get(key) for key in ("src_ip", "dst_ip", "src_port", "dst_port"))
    if src_port is not None:
        src_ip = f"{src_ip}:{src_port}"
    if dst_port is not None:
        dst_ip = f"{dst_ip}:{dst_port}"
    return f"{src_ip} → {dst_ip}"


def journal_filters(path):
    fields = field("Начало UTC", "from") + field("Конец UTC", "to")
    if path == "/events":
        fields += field("Код события", "code", kind="number")
    else:
        fields += select_field("Действие", "action", (("", "Все"), ("pass", "Передан"), ("drop", "Удалён")))
        fields += select_field("Адреса", "address_view", (("original", "До NAT"), ("translated", "После NAT")))
        fields += "".join(field(label, key, kind=kind) for label, key, kind in (
            ("Правило", "rule_id", "number"), ("Вход", "in_port", "text"), ("Выход", "out_port", "text"),
            ("MAC источника", "src_mac", "text"), ("MAC назначения", "dst_mac", "text"),
            ("IP источника", "src_ip", "text"), ("IP назначения", "dst_ip", "text"),
            ("Порт источника", "src_port", "number"), ("Порт назначения", "dst_port", "number"),
        ))
    return ("<details><summary>Фильтры</summary><p>Время укажите в ISO 8601, например 2026-12-02T09:00:00Z.</p>"
            + form(path, fields, "Применить фильтры", get=True) + "</details>")


def journal(path, identity, result, limits=None):
    if path == "/events":
        columns = ("Время", "Код", "Подсистема", "Операция", "Результат")
        rows = [(row["time"], row["code"], row["subsystem"], row["description"],
                 "Успех" if row["success"] else "Отказ") for row in result["records"]]
    elif path == "/packets":
        columns = ("Время", "Действие", "Правило", "Вход и выходы", "До NAT", "После NAT", "DNAT", "SNAT")
        rows = [(row["time"], "Передан" if row["action"] == "pass" else "Удалён", row["rule_id"],
                 row["in_port"] + " → " + (", ".join(row["out_ports"]) or "—"),
                 endpoints(row["original"]), endpoints(row["translated"]),
                 row.get("dnat_rule_id") or "—", row.get("snat_rule_id") or "—") for row in result["records"]]
    content = '<section>' + journal_filters(path) + table(columns, rows) + '</section>'
    if limits is not None:
        content += '<section><h2>Лимиты хранения</h2>' + table(
            ("События", "Пакеты"), [(limits["event_limit"], limits["packet_limit"])],
        )
        if identity["role"] == "rw":
            fields = field("Лимит событий", "event_limit", kind="number") + field("Лимит пакетов", "packet_limit", kind="number")
            content += form("/journal-limits", fields, "Обновить лимиты")
            content += form("/packets/clear", confirmation("Удалить все записи о пакетах"), "Очистить журнал пакетов")
        content += "</section>"
    return page(NAV[path], content, identity=identity, active=path)


def states(identity, result, settings):
    columns = ("Идентификатор", "Протокол", "Состояние TCP", "ID ICMP", "Правило", "DNAT", "SNAT",
               "До NAT", "После NAT", "Вход и выход", "Создан", "Осталось, с")
    rows = [(row.get("entry_id", "—"), row.get("proto", "—"), row.get("tcp_state") or "—", row.get("icmp_id", "—"),
             row.get("rule_id", "—"), row.get("dnat_rule_id") or "—", row.get("snat_rule_id") or "—",
             endpoints(row.get("original")), endpoints(row.get("translated")),
             f'{row.get("in_port", "—")} → {row.get("out_port", "—")}',
             row.get("created_at", "—"), row.get("remaining_seconds", "—")) for row in result["entries"]]
    content = "<section>" + table(columns, rows) + '</section><section><h2>Настройки</h2>'
    timeouts = (("tcp_syn", "TCP SYN"), ("tcp_other", "TCP прочие"),
                ("tcp_established", "TCP установлен"), ("udp", "UDP"), ("icmp", "ICMP"))
    content += table(("Режим", "Максимум записей", *(label for _, label in timeouts)),
                     [("Включён" if settings["enabled"] else "Отключён", settings["max_entries"],
                       *(settings["timeouts"][key] for key, _ in timeouts))])
    if identity["role"] == "rw":
        mode = select_field("Режим", "enabled", (("", "Сохранить"), ("true", "Включить"), ("false", "Отключить")))
        fields = mode + field("Максимум записей", "max_entries", kind="number")
        fields += "".join(field(f"{label}, с", key, kind="number") for key, label in timeouts)
        content += form("/state-config", fields, "Сохранить настройки")
        content += form("/states/delete", field("Идентификатор записи", "entry_id", required=True), "Удалить запись")
        content += form("/states/clear", "", "Очистить таблицу состояний")
    return page(NAV["/states"], content + "</section>", identity=identity, active="/states")


def integrity(identity, status):
    check = status.get("last_check") or {}
    content = '<section>' + table(("Режим", "Последняя проверка", "Нарушения", "Период, мин"), [
        ("Штатный" if status["mode"] == "normal" else "Аварийный", check.get("time", "—"),
         status["violations"], status["period_min"]),
    ])
    content += form("/integrity/check", "", "Проверить целостность")
    if identity["role"] == "rw":
        content += form("/integrity/period", field("Период, мин", "period_min", kind="number", required=True),
                        "Сохранить период")
    return page(NAV["/integrity"], content + '</section>', identity=identity, active="/integrity")


def system(identity, info, clock, settings):
    cpu, memory = info["cpu"], info["memory"]
    usage = cpu["usage_percent"]
    losses = info["lost_packet_records"]
    rows = [
        ("Дата и время", clock["time"]),
        ("Часовой пояс", clock["timezone"]),
        ("Процессор", cpu["model"] or "Недоступно"),
        ("Загрузка процессора", "Недоступно" if usage is None else f"{usage:.1f} %"),
        ("Память", f'{memory["used_bytes"] / 2**20:.1f} из {memory["total_bytes"] / 2**20:.1f} МиБ'),
        ("Потерянные записи о пакетах", "Недоступно" if losses is None else losses),
    ]
    content = '<section><h2>Состояние</h2>' + table(("Показатель", "Значение"), rows) + '</section>'
    unit_rows = [(label, "Работает" if info["subsystems"][key] == "active" else "Недоступна")
                 for key, label in SYSTEM_UNITS.items()]
    content += '<section><h2>Подсистемы</h2>' + table(("Подсистема", "Состояние"), unit_rows) + '</section>'
    interface_rows = [(item.get("port", "—"), item.get("ifname", "—"), link_status(item.get("admin_up")),
                       link_status(item.get("link_up")), ", ".join(item.get("ipv4") or ()) or "—")
                      for item in info["interfaces"]]
    content += '<section><h2>Интерфейсы</h2>' + table(
        ("Порт", "Интерфейс Linux", "Включён", "Есть связь", "IPv4"), interface_rows) + '</section>'
    params = [('Тайм-аут сеанса, с', settings['session_timeout_s']),
              ('Лимит каждого журнала, МБ', settings['log_size_mb']),
              ('Период проверки целостности, мин', settings['integrity_period_min'])]
    content += '<section><h2>Параметры</h2>' + table(
        ("Параметр", "Значение"), [(label, "—" if value is None else value) for label, value in params])
    if identity["role"] == "rw":
        fields = field("Тайм-аут сеанса, мин", "session_timeout_min", kind="number")
        fields += field("Лимит каждого журнала, МБ", "log_size_mb", kind="number")
        fields += field("Период целостности, мин", "integrity_period_min", kind="number")
        content += form("/system/params", fields, "Сохранить параметры")
    content += '</section>'
    if identity["role"] == "rw":
        content += system_controls()
    return page(NAV["/system"], content, identity=identity, active="/system")


def system_controls():
    clock = field("Дата и время устройства (ГГГГ-ММ-ДД ЧЧ:ММ:СС)", "time", required=True)
    unit = select_field("Подсистема", "subsystem", SYSTEM_UNITS.items())
    content = '<section><h2>Управление устройством</h2>'
    content += form("/system/time", clock, "Установить время")
    content += form("/system/restart", unit, "Перезапустить подсистему")
    content += form("/system/reboot", confirmation("Подтверждаю перезагрузку устройства"), "Перезагрузить")
    content += form("/system/shutdown", confirmation("Подтверждаю выключение устройства"), "Выключить")
    return content + '</section>'


def configuration(identity, source, result):
    links = []
    for name, label in (("current", "Текущая"), ("saved", "Сохранённая")):
        current = ' aria-current="page"' if source == name else ''
        links.append(f'<a href="/config/{name}"{current}>{label}</a>')
    content = '<nav aria-label="Вид конфигурации">' + ''.join(links) + '</nav><section>'
    version = None if result is None else result.get("policy_version")
    if result is None:
        content += '<p>Сохранённая конфигурация отсутствует.</p>'
    else:
        if version is not None:
            content += f'<p class="muted">Версия политики {version}</p>'
        snapshot = escape(json.dumps(result["config"], ensure_ascii=False, indent=2, sort_keys=True))
        content += f'<pre>{snapshot}</pre>'
    content += '</section>'
    if source == "current" and identity["role"] == "rw":
        content += '<section><h2>Сохранить</h2>' + form("/config/save", "", "Сохранить снимок") + '</section>'
        if version is not None:
            fields = f'<input type="hidden" name="expected_version" value="{version}">'
            fields += select_field("Источник", "source", (("saved", "Сохранённая"), ("default", "По умолчанию")))
            fields += confirmation("Заменить текущую конфигурацию")
            content += '<section><h2>Применить</h2>' + form("/config/apply", fields, "Применить") + '</section>'
    return page(NAV["/config"], content, identity=identity, active="/config")


def link_status(up):
    if up is True:
        return "Да"
    if up is False:
        return "Нет"
    return "—"


def network(identity, interfaces=None, routes=None):
    if interfaces is None:
        content = "<section><p>Просмотр и изменение сети недоступны на этом стенде.</p></section>"
        return page(NAV["/network"], content, identity=identity, active="/network")

    ports = interfaces["interfaces"]
    port_rows = [
        (item["port"], item["ifname"], item["mac"] or "—", link_status(item["admin_up"]),
         link_status(item["link_up"]), item["speed_mbps"] or "—", ", ".join(item["ipv4"]) or "—",
         item["rx_packets"], item["tx_packets"], item.get("parse_errors", "—"))
        for item in ports
    ]
    port_columns = ("Порт", "Интерфейс Linux", "MAC", "Включён", "Есть связь",
                    "Мбит/с", "IPv4", "Принято", "Передано", "Ошибки разбора")
    route_rows = [(route["destination"], route["gateway"] or "—", route["port"],
                   "Управление" if route["managed"] else "Автоматически")
                  for route in routes["routes"]]
    route_columns = ("Назначение", "Шлюз", "Порт", "Источник")
    content = '<section><h2>Интерфейсы</h2>' + table(port_columns, port_rows) + '</section>'
    content += '<section><h2>Маршруты IPv4</h2>' + table(route_columns, route_rows) + '</section>'
    if identity["role"] == "rw" and ports:
        port_options = tuple((name, name) for name in PORTS if any(item["port"] == name for item in ports))
        if port_options:
            content += network_forms(port_options)
    return page(NAV["/network"], content, identity=identity, active="/network")


def network_forms(ports):
    port = select_field("Порт", "port", ports)
    state = select_field("Состояние", "state", (("up", "Включить"), ("down", "Выключить")))
    address = field("IPv4 с префиксом (пусто — удалить)", "cidr")
    route = (field("Сеть назначения IPv4 или default", "destination", required=True) + port
             + field("Шлюз IPv4 (необязательно)", "gateway"))
    content = '<section><h2>Настроить интерфейс</h2>'
    content += form("/network/interfaces/state", port + state, "Изменить состояние")
    content += form("/network/interfaces/address", port + address, "Установить адрес")
    content += '</section><section><h2>Настроить маршруты</h2>'
    content += form("/network/routes/add", route, "Добавить маршрут")
    content += form("/network/routes/delete", route, "Удалить маршрут")
    return content + '</section>'
