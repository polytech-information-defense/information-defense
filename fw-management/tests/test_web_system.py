import unittest

from web import pages
from web.__main__ import RequestHandler, check_system_params, form_operation, public_system_change
from web.broker import WebError


CLOCK = {"time": "2026-12-03 14:30:00", "timezone": "UTC"}
SETTINGS = {"session_timeout_s": 900, "log_size_mb": None, "integrity_period_min": None}
INFO = {
    "cpu": {"model": "<VM>", "usage_percent": 12.5, "private": "ignored"},
    "memory": {"total_bytes": 2**30, "used_bytes": 2**28},
    "interfaces": [{"ifname": "ens3", "private": "ignored"}],
    "subsystems": {"filter": "active", "log": "unavailable", "management": "active", "integrity": "unavailable"},
    "lost_packet_records": None,
}


class SystemWebTest(unittest.TestCase):
    def test_system_page_renders_partial_data_and_role_controls(self):
        for role in ("ro", "rw"):
            with self.subTest(role=role):
                html = pages.system({"login": "admin", "role": role}, INFO, CLOCK, SETTINGS)
                self.assertIn("&lt;VM&gt;", html)
                self.assertNotIn("<VM>", html)
                for text in ("ens3", "UTC", "Потерянные записи о пакетах"):
                    self.assertIn(text, html)
                for action in ("time", "params", "shutdown", "reboot", "restart"):
                    self.assertEqual(f'action="/system/{action}"' in html, role == "rw")
                self.assertEqual(html.count('name="confirm" value="yes" required'), 2 if role == "rw" else 0)

    def test_system_api_reads_only_public_fields(self):
        handler = object.__new__(RequestHandler)
        handler.is_api = True
        commands = {"get_system_time": CLOCK, "get_system_params": SETTINGS, "get_system_info": INFO}
        calls = []
        outputs = []

        def call(command, params):
            calls.append((command, params))
            return {**commands[command], "private": "ignored"}

        handler.authenticated_call = call
        handler.success = outputs.append
        for endpoint in ("time", "params", "info"):
            handler.get(f"/system/{endpoint}")
        self.assertEqual(calls, [(name, {}) for name in commands])
        self.assertEqual(outputs[:2], [CLOCK, SETTINGS])
        self.assertEqual(outputs[2]["cpu"], {"model": "<VM>", "usage_percent": 12.5})
        self.assertEqual(outputs[2]["interfaces"], [{"ifname": "ens3"}])
        self.assertNotIn("private", outputs[2])

    def test_power_forms_send_explicit_confirmation_to_management(self):
        for endpoint in ("shutdown", "reboot"):
            with self.subTest(endpoint=endpoint):
                handler = object.__new__(RequestHandler)
                handler.is_api = False
                response = {"action": endpoint, "accepted": True}
                calls = []
                outputs = []

                def call(sent_command, params):
                    calls.append((sent_command, params))
                    if not params["confirm"]:
                        raise WebError(400, "confirmation_required", "Подтвердите операцию")
                    return {**response, "private": "ignored"}

                handler.authenticated_call = call
                handler.success = lambda result, *, redirect: outputs.append((result, redirect))
                handler.body = lambda **_kwargs: {}
                with self.assertRaises(WebError) as error:
                    handler.post(f"/system/{endpoint}")
                self.assertEqual(error.exception.code, "confirmation_required")
                handler.body = lambda **_kwargs: {"confirm": "yes"}
                handler.post(f"/system/{endpoint}")
                command = f"{endpoint}_system"
                self.assertEqual(calls, [(command, {"confirm": False}), (command, {"confirm": True})])
                self.assertEqual(outputs, [(response, "/system")])

    def test_system_rejects_malformed_requests_and_acknowledgements(self):
        with self.assertRaises(WebError):
            check_system_params("/system/restart", {"subsystem": ["filter"]})
        with self.assertRaises(WebError):
            check_system_params("/system/reboot", {"confirm": "yes"})
        with self.assertRaises(WebError):
            public_system_change("/system/restart", {"subsystem": "log"}, {"accepted": True, "subsystem": "filter"})
        self.assertEqual(form_operation("/system/params", {"session_timeout_min": "3", "log_size_mb": ""}),
                         ({"session_timeout_min": 3}, "/system"))
