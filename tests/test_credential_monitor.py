#!/usr/bin/env python3
# Author: Jay Patel
# tests/test_credential_monitor.py — runnable without pytest: python test_credential_monitor.py

import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from deception.credential_monitor import (
    check_event_log_simulation,
    HONEYPOT_ACCOUNTS,
    MONITORED_EVENT_IDS,
    MITRE_MAP,
)

# ── Fixtures ─────────────────────────────────────────────────────────────────
SAMPLE_EVENTS = [
    {
        "id": "evt-001",
        "event_id": 4625,
        "target_account": "svc_backup_admin",
        "source_ip": "10.0.0.50",
        "source_host": "WS-50",
        "timestamp": "2024-01-15T10:00:00Z",
    },
    {
        "id": "evt-002",
        "event_id": 4624,
        "target_account": "da_helpdesk_tier2",
        "source_ip": "10.0.0.51",
        "source_host": "WS-51",
        "timestamp": "2024-01-15T10:01:00Z",
    },
    {
        "id": "evt-003",
        "event_id": 4625,
        "target_account": "regular_user",          # NOT a honeypot account
        "source_ip": "10.0.0.52",
        "source_host": "WS-52",
        "timestamp": "2024-01-15T10:02:00Z",
    },
    {
        "id": "evt-004",
        "event_id": 9999,                           # NOT a monitored event ID
        "target_account": "svc_backup_admin",
        "source_ip": "10.0.0.53",
        "source_host": "WS-53",
        "timestamp": "2024-01-15T10:03:00Z",
    },
]


class TestSimulationMonitor(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False
        )
        json.dump(SAMPLE_EVENTS, self.tmp)
        self.tmp.close()
        self.sim_path = self.tmp.name

    def tearDown(self):
        os.unlink(self.sim_path)

    def test_detects_honeypot_account_hit(self):
        seen: set[str] = set()
        hits = check_event_log_simulation(self.sim_path, HONEYPOT_ACCOUNTS, seen)
        accounts_hit = [h["account"] for h in hits]
        self.assertIn("svc_backup_admin", accounts_hit)

    def test_ignores_non_honeypot_account(self):
        seen: set[str] = set()
        hits = check_event_log_simulation(self.sim_path, HONEYPOT_ACCOUNTS, seen)
        accounts_hit = [h["account"] for h in hits]
        self.assertNotIn("regular_user", accounts_hit)

    def test_ignores_unmonitored_event_id(self):
        seen: set[str] = set()
        hits = check_event_log_simulation(self.sim_path, HONEYPOT_ACCOUNTS, seen)
        # evt-004 has event_id 9999 which is not in MONITORED_EVENT_IDS
        evt_ids = [h["event_id"] for h in hits]
        self.assertNotIn(9999, evt_ids)

    def test_deduplicates_seen_ids(self):
        seen: set[str] = {"evt-001"}   # Pre-populate with evt-001
        hits = check_event_log_simulation(self.sim_path, HONEYPOT_ACCOUNTS, seen)
        ids = [h["raw"]["id"] for h in hits]
        self.assertNotIn("evt-001", ids)

    def test_seen_ids_updated_after_detection(self):
        seen: set[str] = set()
        check_event_log_simulation(self.sim_path, HONEYPOT_ACCOUNTS, seen)
        self.assertIn("evt-001", seen)
        self.assertIn("evt-002", seen)

    def test_hit_has_required_fields(self):
        seen: set[str] = set()
        hits = check_event_log_simulation(self.sim_path, HONEYPOT_ACCOUNTS, seen)
        self.assertGreater(len(hits), 0)
        required = ["type", "severity", "account", "source_ip", "source_host",
                    "mitre_technique", "event_id", "timestamp"]
        for field in required:
            self.assertIn(field, hits[0], f"Hit missing field: {field}")

    def test_severity_is_critical(self):
        seen: set[str] = set()
        hits = check_event_log_simulation(self.sim_path, HONEYPOT_ACCOUNTS, seen)
        for hit in hits:
            self.assertEqual(hit["severity"], "critical")

    def test_case_insensitive_account_match(self):
        # Accounts stored in mixed case should still match
        events = [
            {"id": "case-001", "event_id": 4625,
             "target_account": "SVC_BACKUP_ADMIN",
             "source_ip": "10.0.0.99", "source_host": "WS-99",
             "timestamp": "2024-01-15T11:00:00Z"}
        ]
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump(events, f)
            path = f.name
        try:
            seen: set[str] = set()
            hits = check_event_log_simulation(path, HONEYPOT_ACCOUNTS, seen)
            self.assertEqual(len(hits), 1)
        finally:
            os.unlink(path)

    def test_empty_log_file_returns_empty_list(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump([], f)
            path = f.name
        try:
            hits = check_event_log_simulation(path, HONEYPOT_ACCOUNTS, set())
            self.assertEqual(hits, [])
        finally:
            os.unlink(path)

    def test_nonexistent_log_returns_empty_list(self):
        hits = check_event_log_simulation("/nonexistent/path.json", HONEYPOT_ACCOUNTS, set())
        self.assertEqual(hits, [])

    def test_mitre_technique_mapped(self):
        seen: set[str] = set()
        hits = check_event_log_simulation(self.sim_path, HONEYPOT_ACCOUNTS, seen)
        for hit in hits:
            self.assertIn(hit["mitre_technique"], MITRE_MAP.values())


class TestConstants(unittest.TestCase):
    def test_honeypot_accounts_not_empty(self):
        self.assertGreater(len(HONEYPOT_ACCOUNTS), 0)

    def test_monitored_event_ids_are_ints(self):
        for eid in MONITORED_EVENT_IDS:
            self.assertIsInstance(eid, int)

    def test_critical_event_ids_covered(self):
        for eid in (4625, 4624, 4648, 4768, 4769, 4776):
            self.assertIn(eid, MONITORED_EVENT_IDS)


if __name__ == "__main__":
    loader = unittest.TestLoader()
    suite  = loader.loadTestsFromModule(sys.modules[__name__])
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
