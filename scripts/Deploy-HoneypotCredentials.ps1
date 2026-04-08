# Author: Jay Patel
# Deploy-HoneypotCredentials.ps1
# Plants fake high-privilege credentials into Windows Credential Manager on target workstations.
# When an attacker runs Mimikatz vault::list or sekurlsa::logonpasswords, these appear as
# real domain admin credentials. Any use attempt triggers an authentication failure alert.
#
# MITRE ATT&CK: T1003.001 (LSASS Memory), T1078.002 (Valid Accounts - Domain)
# Usage: .\Deploy-HoneypotCredentials.ps1 -ComputerName WORKSTATION01 -Domain CORP
#
# DEFENSIVE USE ONLY - Authorized deception technology deployment

[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory = $false)]
    [string[]]$ComputerName = @($env:COMPUTERNAME),

    [Parameter(Mandatory = $false)]
    [string]$Domain = $env:USERDOMAIN,

    [Parameter(Mandatory = $false)]
    [string]$ConfigFile = "$PSScriptRoot\..\deception_config.json",

    [switch]$Verbose,
    [switch]$WhatIf
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ─── Honeypot credential definitions ────────────────────────────────────────
# These look like real DA/service accounts but are monitored dummies.
# Naming conventions mimic real enterprise patterns to be convincing.
$HoneypotAccounts = @(
    @{
        Target   = "CORP-DC01"                          # Looks like domain controller
        Username = "$Domain\svc_backup_admin"           # Convincing service account name
        Password = "B@ckup$vc2024!Corp"                 # Complex-looking password
        Note     = "Backup service - DO NOT SHARE"      # Comment adds realism
    },
    @{
        Target   = "CORP-FILESERVER"
        Username = "$Domain\da_helpdesk_tier2"
        Password = "H3lpD3sk@dmin#2024"
        Note     = "Helpdesk escalation account"
    },
    @{
        Target   = "CORPVPN.internal"
        Username = "$Domain\admin_jay_temp"
        Password = "TempAdm1n!Reset99"
        Note     = "Temp admin - expires EOD"
    },
    @{
        Target   = "\\CORP-SQL01\ADMIN$"
        Username = "$Domain\svc_sql_sa"
        Password = "SQL$@Admin2024Corp!"
        Note     = "SQL SA account for maintenance"
    }
)

function Write-Banner {
    Write-Host ""
    Write-Host "  ██╗  ██╗ ██████╗ ███╗   ██╗███████╗██╗   ██╗██████╗  ██████╗ ████████╗" -ForegroundColor DarkRed
    Write-Host "  ██║  ██║██╔═══██╗████╗  ██║██╔════╝╚██╗ ██╔╝██╔══██╗██╔═══██╗╚══██╔══╝" -ForegroundColor DarkRed
    Write-Host "  ███████║██║   ██║██╔██╗ ██║█████╗   ╚████╔╝ ██████╔╝██║   ██║   ██║   " -ForegroundColor Red
    Write-Host "  ██╔══██║██║   ██║██║╚██╗██║██╔══╝    ╚██╔╝  ██╔═══╝ ██║   ██║   ██║   " -ForegroundColor Red
    Write-Host "  ██║  ██║╚██████╔╝██║ ╚████║███████╗   ██║   ██║     ╚██████╔╝   ██║   " -ForegroundColor DarkRed
    Write-Host "  ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝      ╚═════╝    ╚═╝   " -ForegroundColor DarkRed
    Write-Host ""
    Write-Host "  AD Honeypot Credential Deployment  |  Deception Technology v1.0" -ForegroundColor Yellow
    Write-Host "  [!!] AUTHORIZED DEFENSIVE USE ONLY" -ForegroundColor Yellow
    Write-Host ""
}

function Test-AdminPrivilege {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]$identity
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Deploy-CredentialToHost {
    param(
        [string]$TargetComputer,
        [hashtable]$Credential
    )

    $scriptBlock = {
        param($cred)
        # cmdkey stores credentials in Windows Credential Manager (Vault)
        # Mimikatz vault::list and vault::cred will extract these
        # sekurlsa::logonpasswords may also surface them depending on auth context
        $result = & cmdkey /add:$($cred.Target) /user:$($cred.Username) /pass:$($cred.Password) 2>&1
        return @{
            Target   = $cred.Target
            Username = $cred.Username
            Success  = ($LASTEXITCODE -eq 0)
            Output   = $result
        }
    }

    if ($TargetComputer -eq $env:COMPUTERNAME) {
        return & $scriptBlock -cred $Credential
    }
    else {
        return Invoke-Command -ComputerName $TargetComputer -ScriptBlock $scriptBlock -ArgumentList $Credential
    }
}

function Register-HoneypotAudit {
    # Write deployment record to a local JSON log so the monitor knows what to watch for
    param([string]$Computer, [hashtable]$Credential, [datetime]$DeployedAt)

    $logPath = "$env:ProgramData\DeceptionTech\deployed_honeypots.json"
    $logDir  = Split-Path $logPath

    if (-not (Test-Path $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }

    $existing = if (Test-Path $logPath) { Get-Content $logPath | ConvertFrom-Json } else { @() }
    $entry = [PSCustomObject]@{
        computer    = $Computer
        target      = $Credential.Target
        username    = $Credential.Username
        deployed_at = $DeployedAt.ToString("o")
        active      = $true
    }
    $existing += $entry
    $existing | ConvertTo-Json -Depth 5 | Set-Content $logPath
}

function Set-HoneypotRegistryMarker {
    # Drop a canary registry key — any reads of this path are suspicious
    # Attackers running reg query or registry-based recon will touch this
    param([string]$Username)

    $regPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\HoneypotCreds"
    if (-not (Test-Path $regPath)) {
        New-Item -Path $regPath -Force | Out-Null
    }
    Set-ItemProperty -Path $regPath -Name "LastAdmin" -Value $Username -Type String
    Set-ItemProperty -Path $regPath -Name "CacheExpiry" -Value (Get-Date).AddDays(30).ToString("o") -Type String

    # Audit the key so any read generates Event 4663
    $acl = Get-Acl $regPath
    $auditRule = New-Object System.Security.AccessControl.RegistryAuditRule(
        "Everyone",
        "ReadKey",
        "ContainerInherit,ObjectInherit",
        "None",
        "Success,Failure"
    )
    $acl.AddAuditRule($auditRule)
    Set-Acl -Path $regPath -AclObject $acl
}

function Main {
    Write-Banner

    if (-not (Test-AdminPrivilege)) {
        Write-Host "  [!!] ERROR: Must run as Administrator" -ForegroundColor Red
        exit 1
    }

    $deployedCount = 0
    $failedCount   = 0

    foreach ($computer in $ComputerName) {
        Write-Host "  [*] Targeting: $computer" -ForegroundColor Cyan

        foreach ($cred in $HoneypotAccounts) {
            if ($WhatIf) {
                Write-Host "      [WHATIF] Would plant: $($cred.Username) -> $($cred.Target)" -ForegroundColor DarkYellow
                continue
            }

            try {
                $result = Deploy-CredentialToHost -TargetComputer $computer -Credential $cred

                if ($result.Success) {
                    Write-Host "      [+] Planted: $($cred.Username) -> $($cred.Target)" -ForegroundColor Green
                    Register-HoneypotAudit -Computer $computer -Credential $cred -DeployedAt (Get-Date)
                    $deployedCount++
                }
                else {
                    Write-Host "      [-] Failed:  $($cred.Username) ($($result.Output))" -ForegroundColor Red
                    $failedCount++
                }
            }
            catch {
                Write-Host "      [!!] Exception on $($cred.Username): $_" -ForegroundColor Red
                $failedCount++
            }
        }

        # Plant registry marker on each host
        try {
            Set-HoneypotRegistryMarker -Username $HoneypotAccounts[0].Username
            Write-Host "      [+] Registry canary marker set" -ForegroundColor Green
        }
        catch {
            Write-Host "      [-] Registry marker failed: $_" -ForegroundColor DarkYellow
        }
    }

    Write-Host ""
    Write-Host "  ─────────────────────────────────────────" -ForegroundColor DarkGray
    Write-Host "  Deployment Summary" -ForegroundColor White
    Write-Host "  Planted : $deployedCount credentials" -ForegroundColor Green
    Write-Host "  Failed  : $failedCount" -ForegroundColor $(if ($failedCount -gt 0) { "Red" } else { "Green" })
    Write-Host "  Log     : $env:ProgramData\DeceptionTech\deployed_honeypots.json" -ForegroundColor Gray
    Write-Host "  ─────────────────────────────────────────" -ForegroundColor DarkGray
    Write-Host ""
    Write-Host "  [*] Monitor with: python deception/credential_monitor.py" -ForegroundColor Cyan
}

Main
