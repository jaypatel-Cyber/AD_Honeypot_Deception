#!/usr/bin/env python3
# Author: Jay Patel
# tests/test_webhook_alerter.py — runnable without pytest: python test_webhook_alerter.py

import json
import os
import sys
import unittest
from unittest.mock import patch, MagicMock
from io import BytesIO

# Add parent deception package to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from deception.webhook_alerter import (
    build_discord_payload,
    build_slack_payload,
    send_webhook,
    build_test_alert,
    MITRE_DESCRIPTIONS,
)


class TestBuildDiscordPayload(unittest.TestCase):
    def setUp(self):
        self.alert = {
            "type":            "credential_use_attempt",
            "severity":        "critical",
            "account":         "CORP\\svc_backup_admin",
            "source_ip":       "10.0.0.100",
            "source_host":     "CORP-WS-01",
            "mitre_technique": "T1078.002",
            "timestamp":       "2024-01-15T14:23:11Z",
            "raw":             {"event_id": 4625},
        }

    def test_payload_structure(self):
        payload = build_discord_payload(self.alert)
        self.assertIn("embeds", payload)
        self.assertIn("username", payload)
        self.assertEqual(len(payload["embeds"]), 1)

    def test_critical_severity_is_red(self):
        payload = build_discord_payload(self.alert)
        self.assertEqual(payload["embeds"][0]["color"], 0xFF0000)

    def test_high_severity_color(self):
        alert = dict(self.alert, severity="high")
        payload = build_discord_payload(alert)
        self.assertEqual(payload["embeds"][0]["color"], 0xFF6600)

    def test_title_contains_alert_type(self):
        payload = build_discord_payload(self.alert)
        title = payload["embeds"][0]["title"]
        self.assertIn("CREDENTIAL_USE_ATTEMPT", title)

    def test_mitre_field_in_embed(self):
        payload = build_discord_payload(self.alert)
        fields = payload["embeds"][0]["fields"]
        mitre_field = next((f for f in fields if "MITRE" in f["name"]), None)
        self.assertIsNotNone(mitre_field)
        self.assertIn("T1078.002", mitre_field["value"])

    def test_unknown_technique_handled(self):
        alert = dict(self.alert, mitre_technique="T9999.999")
        payload = build_discord_payload(alert)
        # Should not raise
        self.assertIn("embeds", payload)


class TestBuildSlackPayload(unittest.TestCase):
    def setUp(self):
        self.alert = {
            "type":            "canary_file_access",
            "severity":        "high",
            "account":         "N/A",
            "source_ip":       "10.0.0.55",
            "source_host":     "CORP-WS-55",
            "mitre_technique": "T1083",
            "timestamp":       "2024-01-15T10:00:00Z",
        }

    def test_payload_has_blocks(self):
        payload = build_slack_payload(self.alert)
        self.assertIn("blocks", payload)
        self.assertIsInstance(payload["blocks"], list)

    def test_header_block_present(self):
        payload = build_slack_payload(self.alert)
        header = payload["blocks"][0]
        self.assertEqual(header["type"], "header")

    def test_warning_emoji_for_high(self):
        payload = build_slack_payload(self.alert)
        header_text = payload["blocks"][0]["text"]["text"]
        self.assertIn(":warning:", header_text)

    def test_critical_emoji(self):
        alert = dict(self.alert, severity="critical")
        payload = build_slack_payload(alert)
        self.assertIn(":rotating_light:", payload["blocks"][0]["text"]["text"])


class TestSendWebhook(unittest.TestCase):
    def test_empty_url_returns_false(self):
        result = send_webhook("", {"test": True}, "TestPlatform")
        self.assertFalse(result)

    @patch("deception.webhook_alerter.urllib.request.urlopen")
    def test_successful_post(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.status = 204
        mock_resp.__enter__ = lambda s: mock_resp
        mock_resp.__exit__ = MagicMock(return_value=False)
        mock_urlopen.return_value = mock_resp

        result = send_webhook("http://fake-webhook.test/hook", {"content": "test"}, "Discord")
        self.assertTrue(result)

    @patch("deception.webhook_alerter.urllib.request.urlopen")
    def test_http_error_returns_false(self, mock_urlopen):
        import urllib.error
        mock_urlopen.side_effect = urllib.error.HTTPError(
            url="http://fake", code=400, msg="Bad Request", hdrs={}, fp=None
        )
        result = send_webhook("http://fake-webhook.test/hook", {}, "Discord")
        self.assertFalse(result)

    @patch("deception.webhook_alerter.urllib.request.urlopen")
    def test_connection_error_returns_false(self, mock_urlopen):
        import urllib.error
        mock_urlopen.side_effect = urllib.error.URLError(reason="Connection refused")
        result = send_webhook("http://unreachable/hook", {}, "Slack")
        self.assertFalse(result)


class TestBuildTestAlert(unittest.TestCase):
    def test_required_fields(self):
        alert = build_test_alert()
        required = ["type", "severity", "account", "source_ip", "source_host",
                    "mitre_technique", "timestamp", "raw"]
        for field in required:
            self.assertIn(field, alert, f"Missing field: {field}")

    def test_severity_is_critical(self):
        alert = build_test_alert()
        self.assertEqual(alert["severity"], "critical")

    def test_mitre_is_known(self):
        alert = build_test_alert()
        self.assertIn(alert["mitre_technique"], MITRE_DESCRIPTIONS)


if __name__ == "__main__":
    loader = unittest.TestLoader()
    suite  = loader.loadTestsFromModule(sys.modules[__name__])
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
