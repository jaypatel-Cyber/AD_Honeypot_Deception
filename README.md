# Project 5 — Active Directory Honeypot & Deception Technology

| | |
|---|---|
| **Role Focus** | Insider Threat Analyst · SOC Engineer |
| **Difficulty** | ⬛⬛⬛⬛⬜ Advanced |
| **Status** | Complete |

---

## What This Is

A production-grade deception technology stack for Active Directory environments.
The system plants fake high-privilege credentials and honeytoken files across the
network. The moment an attacker (or automated worm) touches any of them, a
**silent, high-priority webhook fires directly to Discord or Slack** — completely
bypassing the SIEM so the alert cannot be suppressed or drowned out by noise.

This is not a SIEM rule. It is a dedicated out-of-band deception layer that
answers a different question: **"Is someone actively hunting in my environment
*right now*?"**

---

## Architecture

```
┌─────────────── DEPLOY PHASE ─────────────────────────────────────────────┐
│                                                                            │
│  Invoke-DeceptionDeploy.ps1                                                │
│     ├── Deploy-HoneypotCredentials.ps1                                     │
│     │    └── Windows Credential Manager  ← Mimikatz vault::list bait      │
│     │         svc_backup_admin / da_helpdesk_tier2 / svc_sql_sa           │
│     └── New-CanaryToken.ps1                                                │
│          └── Canary files on disk    ← IT_Admin_Passwords_TEMP.txt        │
│               Registry canary key   ← HKLM\...\HoneypotCreds              │
│                                                                            │
└───────────────────────────────────────┬──────────────────────────────────-┘
                    Attacker extracts credentials / opens canary file
                                        │
┌─────────────── DETECT PHASE ──────────▼──────────────────────────────────┐
│                                                                            │
│  Windows Event Log          Canary File Callback                           │
│  [4624/4625/4648/4768]      GET :8888/canary/hit?token=xxx                 │
│        │                              │                                    │
│        ▼                              ▼                                    │
│  credential_monitor.py ◄──── canary_listener.py                           │
│        │                              │                                    │
│        └──────────┬───────────────────┘                                   │
│                   ▼                                                        │
│          alert_enricher.py   [GeoIP · rDNS · AbuseIPDB · MITRE]           │
│                   │                                                        │
│                   ▼                                                        │
│          webhook_alerter.py                                                │
│           ├── Discord embed (instant, rich, silent)                        │
│           └── Slack Block Kit (instant, rich, silent)                      │
│                                                                            │
└────────────────────────────────────────────────────────────────────────── ┘
```

---

## Stack

| Component | Tool | Role |
|-----------|------|------|
| Deception deploy | PowerShell 5.1+ | Plants fake creds & canary files |
| Credential storage | Windows Credential Manager (`cmdkey`) | Bait for Mimikatz vault dumps |
| Canary files | PowerShell + File System Auditing | Honeytoken documents with tracking URLs |
| AD simulation | Samba 4 (Docker) | Miniature Domain Controller for lab use |
| Event monitoring | Python 3.12 / `win32evtlog` | Polls Security Event Log for honeypot hits |
| Canary listener | Python `http.server` (stdlib) | Receives HTTP callbacks from opened canary files |
| Alert enrichment | Python / `ip-api.com` / AbuseIPDB | GeoIP, rDNS, abuse score, MITRE mapping |
| Webhook delivery | Python `urllib` (stdlib, no requests) | Discord + Slack embed payloads |
| Container lab | Docker Compose | Isolated AD + monitor stack |
| Detection rules | Sigma YAML | SIEM-compatible detection on top of deception layer |

---

## Repository Layout

```
Project_5_AD_Honeypot_Deception/
├── scripts/
│   ├── Invoke-DeceptionDeploy.ps1          # Master orchestration
│   ├── Deploy-HoneypotCredentials.ps1      # Plants fake creds into Credential Manager
│   ├── New-CanaryToken.ps1                 # Deploys canary honeytoken files
│   └── Remove-HoneypotCredentials.ps1      # Clean teardown
├── deception/
│   ├── webhook_alerter.py                  # Discord + Slack webhook sender
│   ├── credential_monitor.py               # Windows Event Log monitor
│   ├── canary_listener.py                  # HTTP canary callback server
│   └── alert_enricher.py                   # GeoIP / rDNS / AbuseIPDB enrichment
├── sigma_rules/
│   ├── honeypot_account_logon.yml          # Any logon on honeypot accounts
│   ├── canary_file_access.yml              # Canary file / registry key access
│   └── lateral_movement_fake_creds.yml     # SMB/Kerberos with honeypot creds
├── sample_data/
│   ├── sample_event_log.json               # 5 simulated attack events
│   ├── sample_alert.json                   # Enriched alert output example
│   └── canary_hit.json                     # Canary token registry
├── tests/
│   ├── test_webhook_alerter.py
│   ├── test_credential_monitor.py
│   └── test_alert_enricher.py
├── docs/architecture.md
├── docker-compose.yml
├── Dockerfile
└── .env.example
```

---

## Setup

### 1. Configure webhooks

```bash
cp .env.example .env
# Edit .env:
#   DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/YOUR_ID/YOUR_TOKEN
#   SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
```

### 2. Test the webhook pipeline

```bash
python deception/webhook_alerter.py --test
```

### 3. Start the lab environment (Docker)

```bash
docker-compose up -d
# Samba AD DC:        10.10.0.10
# Canary listener:    http://localhost:8888
# Credential monitor: running in simulation mode
```

### 4. Deploy deception layer (Windows — requires Admin)

```powershell
# Full deployment: credentials + canary files + audit policies
.\scripts\Invoke-DeceptionDeploy.ps1 -Domain CORP -StartMonitor

# Preview without changes
.\scripts\Invoke-DeceptionDeploy.ps1 -WhatIf

# Deploy with AD account creation (requires RSAT)
.\scripts\Invoke-DeceptionDeploy.ps1 -Domain CORP -WithADAccounts -StartMonitor
```

### 5. Run credential monitor standalone

```bash
# Windows: live Event Log
python deception/credential_monitor.py --poll-interval 30

# Any OS: simulation mode with sample data
python deception/credential_monitor.py --sim-log sample_data/sample_event_log.json

# Single poll + JSON output (CI/testing)
python deception/credential_monitor.py --once --json
```

### 6. Test canary listener

```bash
# Start listener
python deception/canary_listener.py --port 8888

# Simulate a canary hit (new terminal)
curl "http://localhost:8888/canary/hit?token=test123&file=IT_Admin_Passwords_TEMP.txt"
```

### 7. Enrich an alert

```bash
python deception/alert_enricher.py \
  --alert '{"source_ip":"8.8.8.8","event_id":4625,"mitre_technique":"T1078.002"}' \
  --json
```

### 8. Run tests

```bash
python tests/test_webhook_alerter.py
python tests/test_credential_monitor.py
python tests/test_alert_enricher.py
```

### 9. Clean up deception assets

```powershell
.\scripts\Remove-HoneypotCredentials.ps1 -All
```

---

## MITRE ATT&CK Coverage

| Technique | ID | Detection |
|-----------|-----|-----------|
| OS Credential Dumping: LSASS Memory | T1003.001 | Credential Manager bait triggers 4625/4776 on use |
| Valid Accounts: Domain Accounts | T1078.002 | Logon events against honeypot account names |
| Remote Services: SMB/Admin Shares | T1021.002 | Event 5140 with honeypot subject account |
| File and Directory Discovery | T1083 | Event 4663 on canary files |
| Network Share Discovery | T1135 | SMB enumeration hitting canary share |
| Credentials in Files | T1552.001 | Canary file HTTP callback on open |
| Kerberoasting | T1558.003 | Events 4768/4769 for honeypot SPNs |

---

## Discord Alert Example

```
╔══════════════════════════════════════════════════════╗
║  🍯 HONEYPOT TRIGGERED — CREDENTIAL_USE_ATTEMPT       ║
║  Deception credential or canary token accessed.       ║
║  Timestamp: 2024-01-15T14:23:11Z                      ║
║  This alert bypasses SIEM — direct deception layer    ║
╠══════════════════════════════════════════════════════╣
║  Alert Type   │ credential_use_attempt                ║
║  Severity     │ CRITICAL                              ║
║  Account      │ CORP\svc_backup_admin                 ║
║  Source IP    │ 10.10.0.105                           ║
║  Source Host  │ CORP-WS-105                           ║
║  MITRE        │ T1078.002 — Domain Account Abuse      ║
╚══════════════════════════════════════════════════════╝
```

---

## Skills Demonstrated

| Skill | Evidence |
|-------|---------|
| Deception technology design | Multi-layer honeypot: credential bait, canary files, registry markers |
| Active Directory security | Fake DA accounts, Credential Manager planting, Kerberos SPN traps |
| Windows internals | `cmdkey`, Credential Vault, Security Event Log, audit policy configuration |
| Out-of-band alerting | Webhook pipeline that fires before SIEM can be tampered with |
| Threat intelligence enrichment | GeoIP, rDNS, AbuseIPDB, MITRE ATT&CK kill chain inference |
| Sigma rule authoring | 3 production rules covering cred dump, file access, lateral movement |
| Python (stdlib only) | 4 modules — monitor, listener, enricher, alerter — zero pip dependencies |
| PowerShell automation | 4 scripts with `SupportsShouldProcess`, audit rules, remote deployment |
| Insider threat thinking | Detects threats that have already bypassed perimeter controls |
| Docker lab environment | Samba AD DC + monitoring stack with health checks and named volumes |
