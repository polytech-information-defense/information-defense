import asyncio
import unittest

from mgmt.configuration import Configuration, defaults, filter_config
from mgmt.errors import Rejected


class ConfigurationTest(unittest.IsolatedAsyncioTestCase):
    async def test_lost_logging_reply_is_confirmed_by_rereading(self):
        desired = defaults(False)
        desired["logging"]["packet_limit"] = 200
        previous = {"policy_version": 3, "config": defaults(False)}
        calls = []

        async def exchange(socket, command, params, ctx):
            calls.append((socket, command, params))
            if command == "validate_config":
                return {"valid": True}
            if command == "set_params":
                raise Rejected("subsystem_unavailable", "Lost reply")
            return desired["logging"]

        result = await Configuration("unused", "filter", "logger", None, exchange).apply(previous, desired, {})
        self.assertEqual(result, {"policy_version": 3, "config": desired})
        self.assertEqual(calls, [
            ("filter", "validate_config", {"config": filter_config(desired)}),
            ("logger", "set_params", desired["logging"]),
            ("logger", "get_params", {}),
        ])

    async def test_unknown_logging_result_does_not_report_success(self):
        desired = defaults(False)
        desired["logging"]["packet_limit"] = 200
        previous = {"policy_version": 3, "config": defaults(False)}

        async def exchange(socket, command, params, ctx):
            if command == "validate_config":
                return {"valid": True}
            raise Rejected("subsystem_unavailable", "No reply")

        with self.assertRaises(Rejected) as failure:
            await Configuration("unused", "filter", "logger", None, exchange).apply(previous, desired, {})
        self.assertEqual(failure.exception.code, "apply_incomplete")

    async def test_logging_failure_restores_network_settings(self):
        class Network:
            def __init__(self):
                self.applied = []

            def validate(self, config):
                return config

            async def apply(self, config):
                self.applied.append(config)

        before = {"interfaces": [{"port": "port1", "state": "up", "cidr": None}], "routes": []}
        after = {"interfaces": [{"port": "port1", "state": "up", "cidr": "192.0.2.1/24"}], "routes": []}
        original = dict(defaults(False), schema_version=2, network=before)
        desired = dict(original, network=after, logging={"event_limit": 100, "packet_limit": 1000})

        async def exchange(socket, command, params, ctx):
            if command == "validate_config":
                return {"valid": True}
            if command == "set_params":
                raise Rejected("storage_error", "The database refused the write")
            return original["logging"]

        network = Network()
        configuration = Configuration("unused", "filter", "logger", None, exchange, network)
        with self.assertRaises(Rejected) as failure:
            await configuration.apply({"policy_version": 3, "config": original}, desired, {})
        self.assertEqual(failure.exception.code, "storage_error")
        self.assertEqual(network.applied, [after, before])

    async def test_request_deadline_does_not_interrupt_configuration_write(self):
        original = defaults(False)
        desired = dict(original, logging={"event_limit": 100, "packet_limit": 1000})
        write_started = asyncio.Event()
        write_released = asyncio.Event()

        async def exchange(socket, command, params, ctx):
            if command == "validate_config":
                return {"valid": True}
            write_started.set()
            await write_released.wait()
            return params

        configuration = Configuration("unused", "filter", "logger", None, exchange)
        applying = asyncio.create_task(configuration.apply({"policy_version": 3, "config": original}, desired, {}))
        await write_started.wait()
        applying.cancel()
        write_released.set()
        self.assertEqual(await applying, {"policy_version": 3, "config": desired})
