#!/usr/bin/env python3
# Author: Jay Patel
# tests/test_alert_enricher.py — runnable without pytest: python test_alert_enricher.py

import json
import os
import sys
import unittest
from unittest.mock import patch
from datetime import datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from deception.alert_enricher import (
    enrich_alert,
    geoip_lookup,
    reverse_dns,
    infer_attack_stage,
    _is_private_ip,
    MITRE_KILL_CHAIN,
)

BASE_ALERT = {
    "type":            "credential_use_attempt",
    "severity":        "high",
    "account":         "CORP\\svc_backup_admin",
    "source_ip":       "10.0.0.50",
    "source_host":     "WS-50",
    "mitre_technique": "T1078.002",
    "event_id":        4625,
    "timestamp":       "2024-01-15T14:23:11Z",
    "raw":             {"event_id": 4625},
}


class TestIsPrivateIp(unittest.TestCase):
    def test_10_range(self):
        self.assertTrue(_is_private_ip("10.0.0.1"))
        self.assertTrue(_is_private_ip("10.255.255.255"))

    def test_172_16_range(self):
        self.assertTrue(_is_private_ip("172.16.0.1"))
        self.assertTrue(_is_private_ip("172.31.255.255"))

    def test_172_32_public(self):
        self.assertFalse(_is_private_ip("172.32.0.1"))

    def test_192_168_range(self):
        self.assertTrue(_is_private_ip("192.168.1.1"))

    def test_loopback(self):
        self.assertTrue(_is_private_ip("127.0.0.1"))

    def test_public_ip(self):
        self.assertFalse(_is_private_ip("8.8.8.8"))
        self.assertFalse(_is_private_ip("1.2.3.4"))


class TestGeoipLookup(unittest.TestCase):
    def test_private_ip_returns_private_status(self):
        result = geoip_lookup("192.168.1.1")
        self.assertEqual(result["status"], "private")

    @patch("deception.alert_enricher.urllib.request.urlopen")
    def test_public_ip_calls_api(self, mock_urlopen):
        from io import BytesIO
        fake_response = json.dumps({
            "status": "success",
            "country": "United States",
            "city": "New York",
            "isp": "Test ISP",
            "query": "8.8.8.8"
        }).encode()
        mock_resp = unittest.mock.MagicMock()
        mock_resp.read.return_value = fake_response
        mock_resp.__enter__ = lambda s: mock_resp
        mock_resp.__exit__ = unittest.mock.MagicMock(return_value=False)
        mock_urlopen.return_value = mock_resp

        result = geoip_lookup("8.8.8.8")
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["country"], "United States")

    @patch("deception.alert_enricher.urllib.request.urlopen")
    def test_api_error_returns_error_dict(self, mock_urlopen):
        import urllib.error
        mock_urlopen.side_effect = urllib.error.URLError("Connection refused")
        result = geoip_lookup("1.2.3.4")
        self.assertEqual(result["status"], "error")


class TestInferAttackStage(unittest.TestCase):
    def test_4625_lateral_movement(self):
        alert = dict(BASE_ALERT, event_id=4625)
        stage = infer_attack_stage(alert)
        self.assertIn("Lateral Movement", stage)

    def test_4624_successful_logon(self):
        alert = dict(BASE_ALERT, event_id=4624)
        stage = infer_attack_stage(alert)
        self.assertIn("SUCCESSFUL", stage)

    def test_4776_ntlm(self):
        alert = dict(BASE_ALERT, event_id=4776)
        stage = infer_attack_stage(alert)
        self.assertIn("Mimikatz", stage)

    def test_4768_kerberos(self):
        alert = dict(BASE_ALERT, event_id=4768)
        stage = infer_attack_stage(alert)
        self.assertIn("Kerberos", stage)

    def test_canary_type(self):
        alert = dict(BASE_ALERT, type="canary_file_access", event_id=0)
        stage = infer_attack_stage(alert)
        self.assertIn("canary", stage.lower())


class TestEnrichAlert(unittest.TestCase):
    @patch("deception.alert_enricher.geoip_lookup")
    @patch("deception.alert_enricher.reverse_dns")
    @patch("deception.alert_enricher.abuseipdb_lookup")
    def test_enrichment_keys_present(self, mock_abuse, mock_rdns, mock_geo):
        mock_geo.return_value   = {"status": "private"}
        mock_rdns.return_value  = "ws-50.corp.local"
        mock_abuse.return_value = {"available": False}

        result = enrich_alert(BASE_ALERT)
        self.assertIn("enrichment", result)
        enrichment = result["enrichment"]
        self.assertIn("enriched_at", enrichment)
        self.assertIn("attack_stage", enrichment)
        self.assertIn("rdns", enrichment)

    @patch("deception.alert_enricher.geoip_lookup")
    @patch("deception.alert_enricher.reverse_dns")
    @patch("deception.alert_enricher.abuseipdb_lookup")
    def test_severity_upgraded_for_4624(self, mock_abuse, mock_rdns, mock_geo):
        mock_geo.return_value   = {"status": "private"}
        mock_rdns.return_value  = None
        mock_abuse.return_value = {"available": False, "abuse_score": 0}

        alert = dict(BASE_ALERT, event_id=4624, severity="high")
        result = enrich_alert(alert)
        self.assertEqual(result["severity"], "critical")
        self.assertIn("severity_reason", result["enrichment"])

    @patch("deception.alert_enricher.geoip_lookup")
    @patch("deception.alert_enricher.reverse_dns")
    @patch("deception.alert_enricher.abuseipdb_lookup")
    def test_high_abuse_score_upgrades_severity(self, mock_abuse, mock_rdns, mock_geo):
        mock_geo.return_value   = {"status": "success", "country": "XX", "city": "Y", "isp": "Z"}
        mock_rdns.return_value  = None
        mock_abuse.return_value = {"available": True, "abuse_score": 90}

        alert = dict(BASE_ALERT, event_id=4625, severity="high")
        result = enrich_alert(alert)
        self.assertEqual(result["severity"], "critical")

    @patch("deception.alert_enricher.geoip_lookup")
    @patch("deception.alert_enricher.reverse_dns")
    @patch("deception.alert_enricher.abuseipdb_lookup")
    def test_mitre_detail_injected(self, mock_abuse, mock_rdns, mock_geo):
        mock_geo.return_value   = {"status": "private"}
        mock_rdns.return_value  = None
        mock_abuse.return_value = {"available": False}

        result = enrich_alert(BASE_ALERT)
        self.assertIn("mitre_detail", result["enrichment"])
        self.assertIn("phase", result["enrichment"]["mitre_detail"])

    @patch("deception.alert_enricher.geoip_lookup")
    @patch("deception.alert_enricher.reverse_dns")
    @patch("deception.alert_enricher.abuseipdb_lookup")
    def test_na_source_ip_skips_lookups(self, mock_abuse, mock_rdns, mock_geo):
        alert = dict(BASE_ALERT, source_ip="N/A")
        enrich_alert(alert)
        mock_geo.assert_not_called()
        mock_rdns.assert_not_called()

    def test_original_alert_not_mutated(self):
        # enrich_alert should return a new dict, not modify the original
        original = dict(BASE_ALERT)
        with patch("deception.alert_enricher.geoip_lookup", return_value={"status": "private"}), \
             patch("deception.alert_enricher.reverse_dns", return_value=None), \
             patch("deception.alert_enricher.abuseipdb_lookup", return_value={"available": False}):
            enrich_alert(BASE_ALERT)
        self.assertNotIn("enrichment", BASE_ALERT)


if __name__ == "__main__":
    loader = unittest.TestLoader()
    suite  = loader.loadTestsFromModule(sys.modules[__name__])
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
