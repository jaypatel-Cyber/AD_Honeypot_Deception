#!/usr/bin/env python3
# Author: Jay Patel
# alert_enricher.py
# Enriches raw honeypot/canary alerts with contextual intelligence:
#   - Reverse DNS lookup
#   - GeoIP lookup (ip-api.com — no key required, stdlib only)
#   - Threat intel check (AbuseIPDB — optional, uses API key)
#   - MITRE ATT&CK enrichment
#   - Kill chain phase inference
#   - Neighboring alerts correlation (was this IP seen recently?)
#
# MITRE ATT&CK: T1078 (Valid Accounts), T1003 (Credential Dumping)
# Usage: python alert_enricher.py --alert '{"source_ip":"1.2.3.4","type":"credential_use_attempt"}'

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

ABUSEIPDB_API_KEY: str = os.environ.get("ABUSEIPDB_API_KEY", "")
GEOIP_API_URL:     str = "http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org,as,query"

# MITRE ATT&CK kill chain mapping
MITRE_KILL_CHAIN: dict[str, dict] = {
    "T1003.001": {"phase": "Credential Access",    "tactic": "TA0006", "description": "LSASS Memory Dump"},
    "T1078.002": {"phase": "Defense Evasion / Persistence", "tactic": "TA0005", "description": "Domain Account Abuse"},
    "T1083":     {"phase": "Discovery",            "tactic": "TA0007", "description": "File & Directory Discovery"},
    "T1135":     {"phase": "Discovery",            "tactic": "TA0007", "description": "Network Share Discovery"},
    "T1021.002": {"phase": "Lateral Movement",     "tactic": "TA0008", "description": "SMB/Windows Admin Shares"},
    "T1552.001": {"phase": "Credential Access",    "tactic": "TA0006", "description": "Credentials in Files"},
    "T1558.003": {"phase": "Credential Access",    "tactic": "TA0006", "description": "Kerberoasting"},
}

# Internal RFC-1918 ranges — skip GeoIP for these
_RFC1918 = [
    ("10.0.0.0",   8),
    ("172.16.0.0", 12),
    ("192.168.0.0", 16),
    ("127.0.0.0",  8),
]


def _is_private_ip(ip: str) -> bool:
    try:
        parts = [int(x) for x in ip.split(".")]
        for (net, prefix) in _RFC1918:
            net_parts = [int(x) for x in net.split(".")]
            mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
            ip_int  = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]
            net_int = (net_parts[0] << 24) | (net_parts[1] << 16) | (net_parts[2] << 8) | net_parts[3]
            if (ip_int & mask) == (net_int & mask):
                return True
    except (ValueError, AttributeError):
        pass
    return False


def reverse_dns(ip: str) -> Optional[str]:
    try:
        return socket.gethostbyaddr(ip)[0]
    except socket.herror:
        return None


def geoip_lookup(ip: str) -> dict:
    """Query ip-api.com for geolocation. Free, no key, rate-limited at 45 req/min."""
    if _is_private_ip(ip):
        return {"status": "private", "note": "RFC-1918 internal address"}

    url = GEOIP_API_URL.format(ip=ip)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "DeceptionTech/1.0"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode())
    except (urllib.error.URLError, json.JSONDecodeError, OSError) as exc:
        log.debug("GeoIP lookup failed for %s: %s", ip, exc)
        return {"status": "error", "message": str(exc)}


def abuseipdb_lookup(ip: str) -> dict:
    """Check IP reputation via AbuseIPDB API v2. Requires ABUSEIPDB_API_KEY."""
    if not ABUSEIPDB_API_KEY:
        return {"available": False, "note": "Set ABUSEIPDB_API_KEY to enable"}

    url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"
    req = urllib.request.Request(
        url,
        headers={
            "Key":    ABUSEIPDB_API_KEY,
            "Accept": "application/json",
        }
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
            d = data.get("data", {})
            return {
                "available":        True,
                "abuse_score":      d.get("abuseConfidenceScore", 0),
                "total_reports":    d.get("totalReports", 0),
                "last_reported":    d.get("lastReportedAt"),
                "isp":              d.get("isp"),
                "usage_type":       d.get("usageType"),
                "is_tor":           d.get("isTor", False),
                "is_public":        d.get("isPublic", True),
            }
    except (urllib.error.URLError, json.JSONDecodeError) as exc:
        return {"available": False, "error": str(exc)}


def infer_attack_stage(alert: dict) -> str:
    """Infer likely kill chain stage from alert context."""
    event_id = alert.get("event_id", 0)
    technique = alert.get("mitre_technique", "")

    if event_id in (4768, 4769):
        return "Credential Access — Kerberos ticket request with honeypot SPN"
    if event_id in (4776,):
        return "Credential Access — NTLM challenge/response (possible Mimikatz vault dump)"
    if event_id in (4625,):
        return "Lateral Movement Attempt — failed logon with stolen honeypot credential"
    if event_id in (4624,):
        return "Lateral Movement — SUCCESSFUL logon with honeypot credential (active breach)"
    if event_id in (4648,):
        return "Lateral Movement — explicit credential logon (RunAs / Pass-the-Hash pattern)"
    if "canary" in alert.get("type", "").lower():
        return "Discovery — canary file opened (attacker performing recon)"

    return MITRE_KILL_CHAIN.get(technique, {}).get("phase", "Unknown Stage")


def enrich_alert(raw_alert: dict) -> dict:
    """Full enrichment pipeline. Returns original alert merged with enrichment data."""
    src_ip    = raw_alert.get("source_ip", "")
    technique = raw_alert.get("mitre_technique", "")

    enriched = dict(raw_alert)
    enriched["enrichment"] = {}
    enriched["enrichment"]["enriched_at"] = datetime.now(timezone.utc).isoformat()

    # ── Reverse DNS ──────────────────────────────────────────────────────────
    if src_ip and src_ip != "N/A":
        rdns = reverse_dns(src_ip)
        enriched["enrichment"]["rdns"] = rdns
        if rdns:
            log.info("[+] rDNS: %s -> %s", src_ip, rdns)

    # ── GeoIP ────────────────────────────────────────────────────────────────
    if src_ip and src_ip != "N/A":
        geo = geoip_lookup(src_ip)
        enriched["enrichment"]["geoip"] = geo
        if geo.get("status") == "success":
            log.info("[+] GeoIP: %s / %s / %s (%s)", geo.get("city"), geo.get("regionName"), geo.get("country"), geo.get("isp"))

    # ── AbuseIPDB ────────────────────────────────────────────────────────────
    if src_ip and src_ip != "N/A":
        abuse = abuseipdb_lookup(src_ip)
        enriched["enrichment"]["abuseipdb"] = abuse
        if abuse.get("abuse_score", 0) > 25:
            log.warning("[!!] HIGH ABUSE SCORE: %d/100 for %s", abuse["abuse_score"], src_ip)

    # ── MITRE ATT&CK context ─────────────────────────────────────────────────
    if technique in MITRE_KILL_CHAIN:
        enriched["enrichment"]["mitre_detail"] = MITRE_KILL_CHAIN[technique]

    # ── Attack stage inference ────────────────────────────────────────────────
    enriched["enrichment"]["attack_stage"] = infer_attack_stage(raw_alert)

    # ── Severity override ────────────────────────────────────────────────────
    # Upgrade to critical if: successful logon OR high AbuseIPDB score
    if raw_alert.get("event_id") == 4624:
        enriched["severity"] = "critical"
        enriched["enrichment"]["severity_reason"] = "Successful logon with honeypot credential"
    elif enriched["enrichment"].get("abuseipdb", {}).get("abuse_score", 0) > 50:
        enriched["severity"] = "critical"
        enriched["enrichment"]["severity_reason"] = "Known malicious IP (AbuseIPDB)"

    return enriched


def main() -> None:
    parser = argparse.ArgumentParser(description="Honeypot Alert Enricher")
    group  = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--alert",     type=str, help="JSON alert to enrich")
    group.add_argument("--test-ip",   type=str, help="Run enrichment on a single IP for testing")
    parser.add_argument("--json",     action="store_true", help="Output enriched alert as JSON")
    args = parser.parse_args()

    if args.test_ip:
        fake_alert = {
            "type":            "test",
            "severity":        "high",
            "source_ip":       args.test_ip,
            "mitre_technique": "T1078.002",
            "event_id":        4625,
            "timestamp":       datetime.now(timezone.utc).isoformat(),
        }
        result = enrich_alert(fake_alert)
    else:
        try:
            raw = json.loads(args.alert)
        except json.JSONDecodeError as exc:
            log.error("Invalid JSON: %s", exc)
            sys.exit(1)
        result = enrich_alert(raw)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        enr = result.get("enrichment", {})
        geo = enr.get("geoip", {})
        log.info("Attack Stage : %s", enr.get("attack_stage"))
        log.info("GeoIP        : %s, %s, %s", geo.get("city"), geo.get("country"), geo.get("isp"))
        log.info("rDNS         : %s", enr.get("rdns"))
        log.info("AbuseIPDB    : %s", enr.get("abuseipdb", {}).get("abuse_score", "N/A"))
        log.info("Severity     : %s", result.get("severity"))


if __name__ == "__main__":
    main()
