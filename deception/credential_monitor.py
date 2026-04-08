#!/usr/bin/env python3
# Author: Jay Patel
# credential_monitor.py
# Monitors Windows Security Event Log for honeypot account activity.
# Any logon attempt (success or failure) against a honeypot account name
# immediately fires a webhook alert — bypassing SIEM entirely.
#
# On non-Windows (Linux/Mac) hosts: reads from a JSON event log file for simulation.
# MITRE ATT&CK: T1003.001 (Credential Dumping), T1078.002 (Valid Accounts)
# Usage: python credential_monitor.py [--poll-interval 30] [--json]

import json
import logging
import os
import sys
import argparse
import time
import socket
from datetime import datetime, timezone
from typing import Optional

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
log = logging.getLogger(__name__)

# ─── Honeypot account names to watch ────────────────────────────────────────
# Must match exactly what was planted by Deploy-HoneypotCredentials.ps1
HONEYPOT_ACCOUNTS: list[str] = [
    "svc_backup_admin",
    "da_helpdesk_tier2",
    "admin_jay_temp",
    "svc_sql_sa",
    "emerg_da",
]

# Windows Event IDs relevant to credential use
MONITORED_EVENT_IDS: dict[int, str] = {
    4625: "Failed Logon",
    4624: "Successful Logon",
    4648: "Logon Using Explicit Credentials",
    4768: "Kerberos TGT Request",
    4769: "Kerberos Service Ticket Request",
    4776: "NTLM Authentication Attempt",
}

MITRE_MAP: dict[int, str] = {
    4625: "T1078.002",
    4624: "T1078.002",
    4648: "T1078.002",
    4768: "T1558.003",
    4769: "T1558.003",
    4776: "T1003.001",
}

HONEYPOT_LOG_PATH: str = os.environ.get(
    "HONEYPOT_LOG_PATH",
    r"C:\ProgramData\DeceptionTech\deployed_honeypots.json"
)
POLL_INTERVAL_DEFAULT: int = int(os.environ.get("POLL_INTERVAL", "30"))


def load_honeypot_accounts() -> list[str]:
    """Load planted account names from the deployment record, supplementing defaults."""
    accounts = list(HONEYPOT_ACCOUNTS)
    try:
        if os.path.exists(HONEYPOT_LOG_PATH):
            with open(HONEYPOT_LOG_PATH) as f:
                records = json.load(f)
            for r in records:
                username = r.get("username", "").split("\\")[-1]
                if username and username not in accounts:
                    accounts.append(username)
            log.info("[+] Loaded %d honeypot accounts from deployment record", len(accounts))
    except (json.JSONDecodeError, OSError) as exc:
        log.warning("Could not load deployment record: %s — using defaults", exc)
    return accounts


def check_event_log_windows(accounts: list[str], seen_record_ids: set[int]) -> list[dict]:
    """
    Query Windows Security Event Log via ctypes/win32evtlog.
    Returns list of new alert dicts for honeypot account hits.
    Falls back gracefully if win32evtlog is unavailable.
    """
    hits: list[dict] = []

    try:
        import win32evtlog       # type: ignore
        import win32con          # type: ignore
        import win32security     # type: ignore
    except ImportError:
        log.debug("win32evtlog not available — use the JSON simulation mode on this host")
        return hits

    try:
        hand = win32evtlog.OpenEventLog(None, "Security")
        flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ

        events = win32evtlog.ReadEventLog(hand, flags, 0)
        win32evtlog.CloseEventLog(hand)

        for evt in (events or []):
            if evt.EventID not in MONITORED_EVENT_IDS:
                continue
            if evt.RecordNumber in seen_record_ids:
                continue

            # Extract the account name from the event strings
            strings = evt.StringInserts or []
            target_account = ""
            if len(strings) > 5:
                target_account = strings[5]  # SubjectAccountName for most logon events
            elif len(strings) > 1:
                target_account = strings[1]

            if target_account.lower() in [a.lower() for a in accounts]:
                seen_record_ids.add(evt.RecordNumber)
                hits.append({
                    "type":            "credential_use_attempt",
                    "severity":        "critical",
                    "account":         target_account,
                    "source_ip":       strings[18] if len(strings) > 18 else "N/A",
                    "source_host":     strings[13] if len(strings) > 13 else socket.gethostname(),
                    "mitre_technique": MITRE_MAP.get(evt.EventID, "T1078.002"),
                    "event_id":        evt.EventID,
                    "event_desc":      MONITORED_EVENT_IDS.get(evt.EventID, "Unknown"),
                    "timestamp":       evt.TimeGenerated.isoformat(),
                    "raw": {
                        "record_number": evt.RecordNumber,
                        "event_id":      evt.EventID,
                        "source":        evt.SourceName,
                        "strings":       list(strings[:20]),
                    }
                })

    except Exception as exc:
        log.error("Event log read error: %s", exc)

    return hits


def check_event_log_simulation(
    sim_log_path: str,
    accounts: list[str],
    seen_ids: set[str]
) -> list[dict]:
    """
    Reads a JSON simulation file (sample_data/sample_event_log.json).
    Used on Linux/Mac or in test environments without a live Windows event log.
    """
    hits: list[dict] = []

    if not os.path.exists(sim_log_path):
        return hits

    try:
        with open(sim_log_path) as f:
            events = json.load(f)
    except (json.JSONDecodeError, OSError) as exc:
        log.error("Sim log read error: %s", exc)
        return hits

    for evt in events:
        evt_id   = str(evt.get("id", ""))
        account  = evt.get("target_account", "")
        event_id = evt.get("event_id", 0)

        if evt_id in seen_ids:
            continue
        if account.lower() not in [a.lower() for a in accounts]:
            continue
        if event_id not in MONITORED_EVENT_IDS:
            continue

        seen_ids.add(evt_id)
        hits.append({
            "type":            "credential_use_attempt",
            "severity":        "critical",
            "account":         account,
            "source_ip":       evt.get("source_ip", "N/A"),
            "source_host":     evt.get("source_host", "SIM-HOST"),
            "mitre_technique": MITRE_MAP.get(event_id, "T1078.002"),
            "event_id":        event_id,
            "event_desc":      MONITORED_EVENT_IDS.get(event_id, "Unknown"),
            "timestamp":       evt.get("timestamp", datetime.now(timezone.utc).isoformat()),
            "raw":             evt,
        })

    return hits


def dispatch_alert(alert: dict) -> None:
    """Import and call webhook_alerter to fire the alert."""
    try:
        sys.path.insert(0, os.path.dirname(__file__))
        from webhook_alerter import send_alert  # type: ignore
        results = send_alert(alert)
        for platform, ok in results.items():
            log.info("[%s] %s webhook: %s", "+" if ok else "-", platform, "SENT" if ok else "FAILED")
    except ImportError:
        log.error("webhook_alerter.py not found — printing alert to stdout")
        print(json.dumps(alert, indent=2))


def run_monitor(
    poll_interval: int,
    sim_log_path: Optional[str],
    json_output: bool
) -> None:
    """Main polling loop."""
    accounts       = load_honeypot_accounts()
    seen_record_ids: set[int] = set()
    seen_sim_ids:   set[str]  = set()
    is_windows      = sys.platform == "win32"

    log.info("[*] Honeypot credential monitor started")
    log.info("[*] Watching %d accounts: %s", len(accounts), ", ".join(accounts))
    log.info("[*] Poll interval: %ds | Mode: %s", poll_interval, "Windows Event Log" if is_windows else "Simulation")

    while True:
        try:
            if is_windows:
                hits = check_event_log_windows(accounts, seen_record_ids)
            else:
                path = sim_log_path or os.path.join(
                    os.path.dirname(__file__), "..", "sample_data", "sample_event_log.json"
                )
                hits = check_event_log_simulation(path, accounts, seen_sim_ids)

            for hit in hits:
                log.warning(
                    "[!!] HONEYPOT HIT: account=%s  ip=%s  event=%d (%s)",
                    hit["account"], hit["source_ip"], hit["event_id"], hit["event_desc"]
                )
                if json_output:
                    print(json.dumps(hit))
                dispatch_alert(hit)

            if not hits:
                log.debug("No honeypot activity detected (poll %ds)", poll_interval)

        except KeyboardInterrupt:
            log.info("[*] Monitor stopped by user")
            break
        except Exception as exc:
            log.error("Monitor loop error: %s", exc)

        time.sleep(poll_interval)


def main() -> None:
    parser = argparse.ArgumentParser(description="Honeypot Credential Monitor")
    parser.add_argument("--poll-interval", type=int, default=POLL_INTERVAL_DEFAULT,
                        help="Seconds between Event Log polls (default: 30)")
    parser.add_argument("--sim-log", type=str, default=None,
                        help="Path to simulation JSON log (non-Windows mode)")
    parser.add_argument("--json", action="store_true",
                        help="Emit hit records as JSON to stdout")
    parser.add_argument("--once", action="store_true",
                        help="Run one poll then exit (useful for testing)")
    args = parser.parse_args()

    if args.once:
        accounts = load_honeypot_accounts()
        seen: set[int] = set()
        hits = check_event_log_windows(accounts, seen) if sys.platform == "win32" else \
               check_event_log_simulation(args.sim_log or "sample_data/sample_event_log.json", accounts, set())
        if args.json:
            print(json.dumps(hits, indent=2))
        else:
            log.info("Found %d honeypot hits", len(hits))
        return

    run_monitor(
        poll_interval=args.poll_interval,
        sim_log_path=args.sim_log,
        json_output=args.json
    )


if __name__ == "__main__":
    main()
