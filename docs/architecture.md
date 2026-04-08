# Architecture — AD Honeypot & Deception Technology

## Overview

A two-phase deception system: **Deploy** plants fake assets into the environment;
**Monitor** watches for any interaction and fires an out-of-band alert instantly.

---

## Full Architecture Diagram

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                      DECEPTION TECHNOLOGY ARCHITECTURE                       │
│                                                                               │
│  ┌─────────── DEPLOY PHASE ──────────────┐                                   │
│  │                                        │                                   │
│  │  Invoke-DeceptionDeploy.ps1            │                                   │
│  │           │                            │                                   │
│  │   ┌───────┴───────────────────┐        │                                   │
│  │   │                           │        │                                   │
│  │   ▼                           ▼        │                                   │
│  │  Deploy-HoneypotCredentials  New-CanaryToken                               │
│  │  .ps1                        .ps1      │                                   │
│  │   │                           │        │                                   │
│  │   ▼                           ▼        │                                   │
│  │  Windows Credential Manager  Canary Files on Disk                          │
│  │  (Vault::list / sekurlsa)    (IT_Admin_Passwords.txt)                      │
│  │  [svc_backup_admin]          [DomainAdmins_Export.csv]                     │
│  │  [da_helpdesk_tier2]         [VPN_Credentials_Backup.txt]                  │
│  │  [svc_sql_sa]                [Financial_Projections.lnk]                   │
│  │   │                           │                                            │
│  │   └─────────── Registry Canary Key ──────────────────┐                    │
│  │                HKLM\...\HoneypotCreds                 │                    │
│  └────────────────────────────────────────────────────────┘                   │
│                                                                               │
│  ┌────────────────── ATTACKER ACTIONS ─────────────────────────────────────┐ │
│  │                                                                           │ │
│  │  1. Mimikatz vault::list   ──→  Extracts honeypot credentials            │ │
│  │  2. Pass-the-Hash / RunAs  ──→  Attempts lateral movement                │ │
│  │  3. File recon (dir /s)    ──→  Opens canary file                        │ │
│  │  4. Kerberoasting          ──→  Requests TGT for honeypot SPN            │ │
│  │                                                                           │ │
│  └───────────────────────────────────────────────────────────────────────── ┘ │
│                         │                        │                            │
│                         ▼                        ▼                            │
│  ┌───────────── DETECT PHASE ────────────────────────────────────────────── ┐ │
│  │                                                                           │ │
│  │  Windows Event Log              HTTP callback to Canary Server            │ │
│  │  [4624/4625/4648/4768/4769]     :8888/canary/hit?token=xxx                │ │
│  │         │                                  │                              │ │
│  │         ▼                                  ▼                              │ │
│  │  credential_monitor.py ◄──────── canary_listener.py                      │ │
│  │         │                                  │                              │ │
│  │         └──────────────┬───────────────────┘                             │ │
│  │                        ▼                                                  │ │
│  │               alert_enricher.py                                           │ │
│  │               [GeoIP | rDNS | AbuseIPDB | MITRE mapping]                 │ │
│  │                        │                                                  │ │
│  │                        ▼                                                  │ │
│  │               webhook_alerter.py                                          │ │
│  │                        │                                                  │ │
│  │         ┌──────────────┴──────────────────┐                              │ │
│  │         ▼                                  ▼                              │ │
│  │    Discord Webhook                  Slack Webhook                         │ │
│  │    (instant alert)                  (instant alert)                       │ │
│  │    — bypasses SIEM —               — bypasses SIEM —                     │ │
│  │                                                                           │ │
│  └─────────────────────────────────────────────────────────────────────────-┘ │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Component Table

| Component | File | Role |
|-----------|------|------|
| Master deploy | `scripts/Invoke-DeceptionDeploy.ps1` | Orchestrates full deception layer deployment |
| Credential planting | `scripts/Deploy-HoneypotCredentials.ps1` | Plants fake DA credentials into Windows Credential Manager |
| Canary token deploy | `scripts/New-CanaryToken.ps1` | Creates honeytoken files with embedded tracking URLs |
| Cleanup | `scripts/Remove-HoneypotCredentials.ps1` | Safe removal of all planted deception assets |
| Event monitor | `deception/credential_monitor.py` | Polls Windows Security Event Log for honeypot account usage |
| Canary server | `deception/canary_listener.py` | HTTP server that receives callbacks from opened canary files |
| Alert enricher | `deception/alert_enricher.py` | Enriches hits with GeoIP, rDNS, AbuseIPDB, MITRE context |
| Webhook alerter | `deception/webhook_alerter.py` | Fires Discord/Slack webhook with rich embed payload |

---

## Alert Flow: Credential Dump → Lateral Movement Attempt

```
T+0s   Mimikatz vault::list runs on compromised workstation
         └─→ Extracts: CORP\svc_backup_admin : B@ckup$vc2024!Corp

T+1s   Attacker tries: net use \\CORP-DC01\C$ /user:CORP\svc_backup_admin <pass>
         └─→ Windows generates Event 4625 (Failed Logon) on CORP-DC01

T+31s  credential_monitor.py polls Event Log (30s interval)
         └─→ Matches svc_backup_admin against honeypot account list
         └─→ Calls alert_enricher.py: resolves IP, queries GeoIP
         └─→ Calls webhook_alerter.py

T+31s  Discord/Slack receives rich embed:
         [!!] HONEYPOT TRIGGERED — CREDENTIAL_USE_ATTEMPT
         Account: CORP\svc_backup_admin
         Source:  10.10.0.105 (CORP-WS-105)
         MITRE:   T1078.002 — Domain Account Abuse
         Stage:   Lateral Movement Attempt
```

---

## Alert Flow: Canary File Access

```
T+0s   Attacker runs: dir C:\Users\Public /s
         └─→ Sees: IT_Admin_Passwords_TEMP.txt
         └─→ Opens file / cat file

T+0s   File system audit (Event 4663) triggered immediately
         OR
T+0s   LNK shortcut opened → PowerShell silently calls:
         http://10.10.0.20:8888/canary/hit?token=a1b2c3d4&file=...

T+0s   canary_listener.py receives HTTP callback
         └─→ Logs hit to canary_hits.jsonl
         └─→ Fires webhook_alerter.py in background thread
         └─→ Returns transparent 1×1 GIF (attacker sees no alert)

T+1s   Discord/Slack receives alert:
         [!!] CANARY HIT — canary_file_access
         File: IT_Admin_Passwords_TEMP.txt
         Source IP: 10.10.0.105
         MITRE: T1552.001 — Credentials in Files
```

---

## MITRE ATT&CK Coverage

| Technique | ID | Detection Method |
|-----------|-----|-----------------|
| OS Credential Dumping: LSASS Memory | T1003.001 | Credential Manager vault extract → failed logon (4625/4776) |
| Valid Accounts: Domain Accounts | T1078.002 | Logon events with honeypot account names |
| Remote Services: SMB/Admin Shares | T1021.002 | SMB Tree Connect (5140) to admin shares |
| File and Directory Discovery | T1083 | File system audit event 4663 on canary files |
| Network Share Discovery | T1135 | SMB enumeration hitting canary share |
| Credentials in Files | T1552.001 | Canary file HTTP callback |
| Kerberoasting | T1558.003 | Kerberos TGT/TGS requests (4768/4769) for honeypot SPNs |
