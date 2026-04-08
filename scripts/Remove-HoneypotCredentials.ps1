# Author: Jay Patel
# Remove-HoneypotCredentials.ps1
# Cleanly removes all honeypot credentials, canary files, and registry markers
# deployed by the deception technology suite.
#
# Usage: .\Remove-HoneypotCredentials.ps1 -ComputerName WORKSTATION01
# Usage: .\Remove-HoneypotCredentials.ps1 -All

[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory = $false)]
    [string[]]$ComputerName = @($env:COMPUTERNAME),

    [switch]$All,
    [switch]$RemoveCanaryFiles,
    [switch]$RemoveRegistryMarkers,
    [switch]$WhatIf
)

Set-StrictMode -Version Latest

$HoneypotTargets = @("CORP-DC01", "CORP-FILESERVER", "CORPVPN.internal", "\\CORP-SQL01\ADMIN$")

function Remove-CredentialManagerEntries {
    param([string]$Computer)

    $scriptBlock = {
        param($targets)
        $results = @()
        foreach ($target in $targets) {
            $out = & cmdkey /delete:$target 2>&1
            $results += @{ Target = $target; Removed = ($LASTEXITCODE -eq 0); Output = $out }
        }
        return $results
    }

    if ($Computer -eq $env:COMPUTERNAME) {
        return & $scriptBlock -targets $HoneypotTargets
    }
    return Invoke-Command -ComputerName $Computer -ScriptBlock $scriptBlock -ArgumentList (,$HoneypotTargets)
}

function Remove-CanaryFiles {
    $logPath = "$env:ProgramData\DeceptionTech\canary_tokens.json"
    if (-not (Test-Path $logPath)) {
        Write-Host "      [~] No canary token record found at $logPath" -ForegroundColor Yellow
        return
    }

    $tokens = Get-Content $logPath | ConvertFrom-Json
    foreach ($token in $tokens) {
        if (Test-Path $token.file) {
            if ($WhatIf) {
                Write-Host "      [WHATIF] Would remove: $($token.file)" -ForegroundColor DarkYellow
            } else {
                Remove-Item $token.file -Force -ErrorAction SilentlyContinue
                Write-Host "      [+] Removed: $($token.file)" -ForegroundColor Green
            }
        }
    }

    if (-not $WhatIf) {
        Remove-Item $logPath -Force -ErrorAction SilentlyContinue
        Write-Host "      [+] Canary record cleared" -ForegroundColor Green
    }
}

function Remove-RegistryMarkers {
    $regPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\HoneypotCreds"
    if (Test-Path $regPath) {
        if ($WhatIf) {
            Write-Host "      [WHATIF] Would remove registry key: $regPath" -ForegroundColor DarkYellow
        } else {
            Remove-Item $regPath -Recurse -Force
            Write-Host "      [+] Registry canary key removed" -ForegroundColor Green
        }
    } else {
        Write-Host "      [~] Registry canary key not found (already clean)" -ForegroundColor Yellow
    }
}

function Main {
    Write-Host ""
    Write-Host "  [*] Deception Tech Cleanup" -ForegroundColor Cyan
    Write-Host "  Targets: $($ComputerName -join ', ')" -ForegroundColor Gray
    Write-Host ""

    foreach ($computer in $ComputerName) {
        Write-Host "  ── $computer ────────────────────────────" -ForegroundColor DarkGray

        # Remove Credential Manager entries
        Write-Host "  [*] Removing honeypot credentials..." -ForegroundColor White
        $results = Remove-CredentialManagerEntries -Computer $computer
        foreach ($r in $results) {
            $status = if ($r.Removed) { "[+]" } else { "[-]" }
            $color  = if ($r.Removed) { "Green" } else { "Yellow" }
            Write-Host "      $status $($r.Target)" -ForegroundColor $color
        }
    }

    if ($All -or $RemoveCanaryFiles) {
        Write-Host "  [*] Removing canary files..." -ForegroundColor White
        Remove-CanaryFiles
    }

    if ($All -or $RemoveRegistryMarkers) {
        Write-Host "  [*] Removing registry markers..." -ForegroundColor White
        Remove-RegistryMarkers
    }

    # Clear main deployment log
    $deployLog = "$env:ProgramData\DeceptionTech\deployed_honeypots.json"
    if ((-not $WhatIf) -and (Test-Path $deployLog)) {
        Remove-Item $deployLog -Force
        Write-Host "  [+] Deployment log cleared" -ForegroundColor Green
    }

    Write-Host ""
    Write-Host "  [+] Cleanup complete" -ForegroundColor Green
    Write-Host ""
}

Main
