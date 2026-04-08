# Author: Jay Patel
# Invoke-DeceptionDeploy.ps1
# Master orchestration script — runs the full deception technology deployment:
#   1. Deploy honeypot credentials to Credential Manager
#   2. Plant canary token files
#   3. Create fake honeypot AD accounts (if -WithADAccounts)
#   4. Configure Windows audit policies
#   5. Start the Python canary listener and credential monitor
#
# Usage: .\Invoke-DeceptionDeploy.ps1 -Domain CORP -ComputerName @("WS01","WS02") -WithADAccounts

[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory = $false)]
    [string[]]$ComputerName = @($env:COMPUTERNAME),

    [Parameter(Mandatory = $false)]
    [string]$Domain = $env:USERDOMAIN,

    [Parameter(Mandatory = $false)]
    [string]$PythonPath = "python",

    [switch]$WithADAccounts,
    [switch]$StartMonitor,
    [switch]$WhatIf
)

Set-StrictMode -Version Latest
$ScriptRoot = $PSScriptRoot

function Write-Step {
    param([int]$Step, [int]$Total, [string]$Message)
    Write-Host "  [$Step/$Total] $Message" -ForegroundColor Cyan
}

function Enable-AuditPolicies {
    Write-Host "  [*] Configuring Windows Audit Policies..." -ForegroundColor White
    $policies = @(
        "auditpol /set /subcategory:`"Logon`" /success:enable /failure:enable",
        "auditpol /set /subcategory:`"Account Logon`" /success:enable /failure:enable",
        "auditpol /set /subcategory:`"Credential Validation`" /success:enable /failure:enable",
        "auditpol /set /subcategory:`"File System`" /success:enable /failure:enable",
        "auditpol /set /subcategory:`"Registry`" /success:enable /failure:enable",
        "auditpol /set /subcategory:`"Kerberos Authentication Service`" /success:enable /failure:enable",
        "auditpol /set /subcategory:`"Kerberos Service Ticket Operations`" /success:enable /failure:enable"
    )
    foreach ($cmd in $policies) {
        if ($WhatIf) {
            Write-Host "      [WHATIF] $cmd" -ForegroundColor DarkYellow
        } else {
            Invoke-Expression $cmd | Out-Null
        }
    }
    Write-Host "      [+] Audit policies configured" -ForegroundColor Green
}

function New-HoneypotADAccounts {
    # Creates fake AD accounts that appear to be privileged but trigger alerts when logged in
    # Requires RSAT Active Directory module
    param([string]$DomainName)

    if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
        Write-Host "      [-] ActiveDirectory module not available. Skipping AD account creation." -ForegroundColor Yellow
        Write-Host "         Install RSAT: Add-WindowsFeature RSAT-AD-PowerShell" -ForegroundColor Gray
        return
    }

    Import-Module ActiveDirectory

    $HoneypotADAccounts = @(
        @{
            SamAccountName = "svc_backup_admin"
            Name           = "Backup Service Admin"
            Description    = "Backup automation service account (IT Ops)"
            Path           = "OU=ServiceAccounts,DC=$DomainName,DC=local"
            Password       = "B@ckup$vc2024!Corp"
        },
        @{
            SamAccountName = "da_helpdesk_tier2"
            Name           = "Helpdesk Tier2 DA"
            Description    = "Elevated helpdesk escalation account"
            Path           = "OU=ServiceAccounts,DC=$DomainName,DC=local"
            Password       = "H3lpD3sk@dmin#2024"
        }
    )

    foreach ($acct in $HoneypotADAccounts) {
        try {
            $existing = Get-ADUser -Filter { SamAccountName -eq $acct.SamAccountName } -ErrorAction SilentlyContinue
            if ($existing) {
                Write-Host "      [~] Already exists: $($acct.SamAccountName)" -ForegroundColor Yellow
                continue
            }

            $securePass = ConvertTo-SecureString $acct.Password -AsPlainText -Force
            New-ADUser `
                -SamAccountName $acct.SamAccountName `
                -Name           $acct.Name `
                -Description    $acct.Description `
                -Path           $acct.Path `
                -AccountPassword $securePass `
                -Enabled        $true `
                -PasswordNeverExpires $true

            Write-Host "      [+] Created honeypot AD account: $($acct.SamAccountName)" -ForegroundColor Green

            # Set a fine-grained audit on this specific account
            # Any logon attempt (4624/4625) for these accounts is instantly suspicious
        }
        catch {
            Write-Host "      [-] Failed to create $($acct.SamAccountName): $_" -ForegroundColor Red
        }
    }
}

function Start-PythonMonitor {
    param([string]$Python)

    $monitorScript = Join-Path (Split-Path $ScriptRoot) "deception\credential_monitor.py"
    $listenerScript = Join-Path (Split-Path $ScriptRoot) "deception\canary_listener.py"

    if (Test-Path $monitorScript) {
        Write-Host "      [*] Starting credential monitor..." -ForegroundColor Cyan
        Start-Process -FilePath $Python -ArgumentList $monitorScript -WindowStyle Hidden
        Write-Host "      [+] Credential monitor started (background)" -ForegroundColor Green
    }

    if (Test-Path $listenerScript) {
        Write-Host "      [*] Starting canary listener on :8888..." -ForegroundColor Cyan
        Start-Process -FilePath $Python -ArgumentList $listenerScript -WindowStyle Hidden
        Write-Host "      [+] Canary listener started on http://localhost:8888" -ForegroundColor Green
    }
}

function Main {
    Write-Host ""
    Write-Host "  ┌─────────────────────────────────────────────────┐" -ForegroundColor DarkCyan
    Write-Host "  │  AD Honeypot & Deception Technology - Deploy     │" -ForegroundColor DarkCyan
    Write-Host "  │  Author: Jay Patel  |  Defensive Use Only        │" -ForegroundColor DarkCyan
    Write-Host "  └─────────────────────────────────────────────────┘" -ForegroundColor DarkCyan
    Write-Host ""

    $totalSteps = if ($WithADAccounts) { 5 } else { 4 }
    $step = 1

    # ── Step 1: Audit Policies ───────────────────────────────────────────────
    Write-Step $step $totalSteps "Enabling Windows Audit Policies"
    Enable-AuditPolicies
    $step++

    # ── Step 2: Honeypot Credentials ────────────────────────────────────────
    Write-Step $step $totalSteps "Deploying Honeypot Credentials to Credential Manager"
    $credScript = Join-Path $ScriptRoot "Deploy-HoneypotCredentials.ps1"
    if (Test-Path $credScript) {
        $whatIfFlag = if ($WhatIf) { "-WhatIf" } else { "" }
        & $credScript -ComputerName $ComputerName -Domain $Domain $whatIfFlag
    }
    $step++

    # ── Step 3: Canary Tokens ────────────────────────────────────────────────
    Write-Step $step $totalSteps "Deploying Canary Token Files"
    $canaryScript = Join-Path $ScriptRoot "New-CanaryToken.ps1"
    if (Test-Path $canaryScript) {
        $whatIfFlag = if ($WhatIf) { "-WhatIf" } else { "" }
        & $canaryScript -Domain $Domain $whatIfFlag
    }
    $step++

    # ── Step 4 (optional): AD Accounts ──────────────────────────────────────
    if ($WithADAccounts) {
        Write-Step $step $totalSteps "Creating Honeypot AD Accounts"
        New-HoneypotADAccounts -DomainName $Domain
        $step++
    }

    # ── Step 5: Start Monitors ───────────────────────────────────────────────
    Write-Step $step $totalSteps "Starting Python Monitor & Canary Listener"
    if ($StartMonitor) {
        Start-PythonMonitor -Python $PythonPath
    } else {
        Write-Host "      [~] Skipped (use -StartMonitor to auto-start)" -ForegroundColor Yellow
        Write-Host "      [*] Manual start: python deception/credential_monitor.py" -ForegroundColor Gray
    }

    Write-Host ""
    Write-Host "  ════════════════════════════════════════════" -ForegroundColor DarkGreen
    Write-Host "  Deception layer deployed successfully" -ForegroundColor Green
    Write-Host "  Targets    : $($ComputerName -join ', ')" -ForegroundColor White
    Write-Host "  Alert dest : Set DISCORD_WEBHOOK_URL / SLACK_WEBHOOK_URL in .env" -ForegroundColor White
    Write-Host "  ════════════════════════════════════════════" -ForegroundColor DarkGreen
    Write-Host ""
}

Main
