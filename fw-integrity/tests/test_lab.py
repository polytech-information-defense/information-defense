import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fw_integrity.actions import SystemTrafficControl
from fw_integrity.config import Settings
from fw_integrity.constants import Event, Mode
from fw_integrity.lab import LabScope
from fw_integrity.manifest import ManifestError
from fw_integrity.service import IntegrityService, initialize_reference
from fw_integrity.store import StateStore

from helpers import FakeEvents


class TestLab(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        root = Path(private.name).resolve()
        self.fixture = root / "fixture.conf"
        self.fixture.write_text("test data", encoding="utf-8")
        self.settings = Settings(
            config_path=root / "integrity.json",
            manifest_path=root / "manifest.json",
            state_dir=root / "state",
            socket_path=root / "integrity.sock",
            socket_group=None,
            log_socket=root / "log.sock",
            filter_socket=root / "filter.sock",
            emergency_stop_units=(),
        )
        self.settings.config_path.write_text("{}", encoding="utf-8")
        self.settings.manifest_path.write_text(json.dumps({"static": [str(self.fixture)]}), encoding="utf-8")
        self.lab = LabScope.from_settings(self.settings)

    async def test_clean_hash_does_not_open_without_matching_gate_reply(self):
        initialize_reference(self.settings, lab=self.lab)
        traffic = SystemTrafficControl(self.settings.filter_socket, (), require_ack=True,
                                       retries=1, retry_delay=0)
        events = FakeEvents()
        service = IntegrityService(self.settings, events, traffic, lab=self.lab)
        with patch("fw_integrity.actions.call", return_value={"enabled": True}) as request:
            result = await service.startup()
        self.assertTrue(result.ok)
        self.assertIs(StateStore(self.settings.state_dir).load().mode, Mode.EMERGENCY)
        self.assertEqual([x.args[2] for x in request.await_args_list],
                         [{"enabled": True}, {"enabled": False}, {"enabled": True}])
        self.assertEqual(events.codes(), [Event.CHECK_OK, Event.EMERGENCY_LEAVE])
        self.assertFalse(events.items[-1]["success"])

        with patch("fw_integrity.actions.call", return_value={"enabled": False}):
            await service.run_check("request")
        self.assertIs(StateStore(self.settings.state_dir).load().mode, Mode.NORMAL)
        self.assertTrue(events.items[-1]["success"])

    def test_manifest_outside_disposable_directory_is_rejected(self):
        outside = self.settings.config_path.parent.parent / "other-lab.conf"
        self.settings.manifest_path.write_text(json.dumps({"static": [str(outside)]}), encoding="utf-8")
        with self.assertRaises(ManifestError):
            initialize_reference(self.settings, lab=self.lab)
        self.assertFalse((self.settings.state_dir / "reference.json").exists())
