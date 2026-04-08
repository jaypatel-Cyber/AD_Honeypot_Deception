#!/usr/bin/env python3
# Author: Jay Patel
# webhook_alerter.py
# Sends high-priority deception alerts to Discord and/or Slack webhooks.
# Bypasses SIEM entirely — direct push to ops channel the moment honeypot is triggered.
#
# MITRE ATT&CK context: T1003 (Credential Dumping), T1078 (Valid Accounts)
# Usage: python webhook_alerter.py --test
#        python webhook_alerter.py --alert '{"type":"credential_use","account":"svc_backup_admin"}'

import json
import logging
import os
import sys
import argparse
import socket
import urllib.request
import urllib.error
from datetime import datetime, timezone
from typing import Optional

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
log = logging.getLogger(__name__)

DISCORD_WEBHOOK_URL: str = os.environ.get("DISCORD_WEBHOOK_URL", "")
SLACK_WEBHOOK_URL:   str = os.environ.get("SLACK_WEBHOOK_URL",   "")
ALERT_SEVERITY_COLOR: dict[str, int] = {
    "critical": 0xFF0000,   # Red
    "high":     0xFF6600,   # Orange
    "medium":   0xFFCC00,   # Yellow
    "info":     0x00AAFF,   # Blue
}

# MITRE ATT&CK technique descriptions for enrichment
MITRE_DESCRIPTIONS: dict[str, str] = {
    "T1003.001": "OS Credential Dumping: LSASS Memory",
    "T1078.002": "Valid Accounts: Domain Accounts",
    "T1021.002": "Remote Services: SMB/Windows Admin Shares",
    "T1083":     "File and Directory Discovery",
    "T1135":     "Network Share Discovery",
    "T1552.001": "Unsecured Credentials: Credentials In Files",
}


def build_discord_payload(alert: dict) -> dict:
    """Construct a Discord embed payload from a normalized alert dict."""
    severity  = alert.get("severity", "high")
    color     = ALERT_SEVERITY_COLOR.get(severity, 0xFF0000)
    technique = alert.get("mitre_technique", "")
    desc      = MITRE_DESCRIPTIONS.get(technique, "Unknown technique")

    fields = [
        {"name": "Alert Type",      "value": f"`{alert.get('type', 'unknown')}`",         "inline": True},
        {"name": "Severity",        "value": f"`{severity.upper()}`",                      "inline": True},
        {"name": "Source Host",     "value": f"`{alert.get('source_host', 'unknown')}`",   "inline": True},
        {"name": "Honeypot Account","value": f"`{alert.get('account', 'N/A')}`",           "inline": True},
        {"name": "Source IP",       "value": f"`{alert.get('source_ip', 'N/A')}`",         "inline": True},
        {"name": "MITRE ATT&CK",    "value": f"`{technique}` — {desc}",                    "inline": False},
        {"name": "Raw Details",     "value": f"```{json.dumps(alert.get('raw', {}), indent=2)[:900]}```", "inline": False},
    ]

    embed = {
        "title":       f"🍯 HONEYPOT TRIGGERED — {alert.get('type', 'UNKNOWN').upper()}",
        "description": (
            f"Deception credential or canary token accessed.\n"
            f"**Timestamp**: {alert.get('timestamp', datetime.now(timezone.utc).isoformat())}\n"
            f"**This alert bypasses SIEM — direct deception layer notification**"
        ),
        "color":  color,
        "fields": fields,
        "footer": {
            "text": "AD Honeypot Deception Tech | Jay Patel Portfolio"
        },
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    return {
        "username":   "Honeypot Sentinel",
        "avatar_url": "https://cdn.discordapp.com/embed/avatars/4.png",
        "embeds":     [embed],
    }


def build_slack_payload(alert: dict) -> dict:
    """Construct a Slack Block Kit payload from a normalized alert dict."""
    severity  = alert.get("severity", "high")
    technique = alert.get("mitre_technique", "")

    emoji_map = {"critical": ":rotating_light:", "high": ":warning:", "medium": ":large_yellow_circle:", "info": ":information_source:"}
    emoji = emoji_map.get(severity, ":warning:")

    blocks = [
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": f"{emoji} HONEYPOT TRIGGERED — {alert.get('type', 'UNKNOWN').upper()}"
            }
        },
        {"type": "divider"},
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*Alert Type:*\n`{alert.get('type', 'N/A')}`"},
                {"type": "mrkdwn", "text": f"*Severity:*\n`{severity.upper()}`"},
                {"type": "mrkdwn", "text": f"*Honeypot Account:*\n`{alert.get('account', 'N/A')}`"},
                {"type": "mrkdwn", "text": f"*Source IP:*\n`{alert.get('source_ip', 'N/A')}`"},
                {"type": "mrkdwn", "text": f"*Source Host:*\n`{alert.get('source_host', 'N/A')}`"},
                {"type": "mrkdwn", "text": f"*MITRE:*\n`{technique}` — {MITRE_DESCRIPTIONS.get(technique, 'N/A')}"},
            ]
        },
        {
            "type": "context",
            "elements": [
                {
                    "type": "mrkdwn",
                    "text": f"AD Honeypot Deception Tech | {alert.get('timestamp', datetime.now(timezone.utc).isoformat())}"
                }
            ]
        }
    ]

    return {"blocks": blocks}


def send_webhook(url: str, payload: dict, platform: str) -> bool:
    """POST JSON payload to a webhook URL. Returns True on success."""
    if not url:
        log.warning("%s webhook URL not configured (set env var)", platform)
        return False

    data = json.dumps(payload).encode("utf-8")
    req  = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "User-Agent": "DeceptionTech/1.0"},
        method="POST"
    )

    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            log.info("[+] %s alert sent (HTTP %d)", platform, resp.status)
            return True
    except urllib.error.HTTPError as exc:
        log.error("[-] %s HTTP error: %d %s", platform, exc.code, exc.reason)
        return False
    except urllib.error.URLError as exc:
        log.error("[-] %s connection error: %s", platform, exc.reason)
        return False


def send_alert(alert: dict) -> dict[str, bool]:
    """Send alert to all configured webhook destinations. Returns per-platform results."""
    results: dict[str, bool] = {}

    if DISCORD_WEBHOOK_URL:
        payload = build_discord_payload(alert)
        results["discord"] = send_webhook(DISCORD_WEBHOOK_URL, payload, "Discord")

    if SLACK_WEBHOOK_URL:
        payload = build_slack_payload(alert)
        results["slack"] = send_webhook(SLACK_WEBHOOK_URL, payload, "Slack")

    if not results:
        log.warning("No webhook URLs configured. Set DISCORD_WEBHOOK_URL or SLACK_WEBHOOK_URL.")
        results = {"none": False}

    return results


def build_test_alert() -> dict:
    return {
        "type":            "credential_use_attempt",
        "severity":        "critical",
        "account":         "CORP\\svc_backup_admin",
        "source_ip":       "192.168.1.105",
        "source_host":     socket.gethostname(),
        "mitre_technique": "T1078.002",
        "timestamp":       datetime.now(timezone.utc).isoformat(),
        "raw": {
            "event_id":  4625,
            "logon_type": 3,
            "failure_reason": "Unknown user name or bad password"
        }
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Honeypot Webhook Alerter")
    group  = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--test",  action="store_true", help="Send a test alert to configured webhooks")
    group.add_argument("--alert", type=str,            help="JSON alert payload to send")
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    args = parser.parse_args()

    if args.test:
        alert = build_test_alert()
        log.info("[*] Sending test alert...")
    else:
        try:
            alert = json.loads(args.alert)
        except json.JSONDecodeError as exc:
            log.error("Invalid JSON alert payload: %s", exc)
            sys.exit(1)

    results = send_alert(alert)

    if args.json:
        print(json.dumps({"alert": alert, "delivery": results}, indent=2))
    else:
        for platform, success in results.items():
            status = "[+]" if success else "[-]"
            log.info("%s %s: %s", status, platform, "delivered" if success else "FAILED")

    if not any(results.values()):
        sys.exit(1)


if __name__ == "__main__":
    main()
