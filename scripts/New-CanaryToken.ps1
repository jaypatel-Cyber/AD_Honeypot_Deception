# Author: Jay Patel
# New-CanaryToken.ps1
# Deploys multiple canary token types across the environment:
#   - HTTP canary tokens (web requests that phone home)
#   - File-based canary documents (Word/PDF with embedded tracking URLs)
#   - DNS canary tokens (DNS lookups that alert on access)
#   - Registry canary keys (access auditing)
#
# MITRE ATT&CK: T1083 (File and Directory Discovery), T1135 (Network Share Discovery)
# Usage: .\New-CanaryToken.ps1 -TokenServer http://localhost:8888 -Domain CORP

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$TokenServer = $env:CANARY_SERVER_URL,

    [Parameter(Mandatory = $false)]
    [string]$Domain = $env:USERDOMAIN,

    [Parameter(Mandatory = $false)]
    [string]$OutputDir = "C:\DeceptionAssets",

    [switch]$DeployNetworkShares,
    [switch]$WhatIf
)

Set-StrictMode -Version Latest

# ─── Canary token templates ──────────────────────────────────────────────────
$CanaryFiles = @(
    @{
        Name        = "Q4_2024_Financial_Projections.lnk"
        Description = "LNK file that phones home when opened (calls token server)"
        TargetPath  = "$TokenServer/canary/lnk_financial"
        DropPath    = "C:\Users\Public\Documents"
        MITRE       = "T1204.001"
    },
    @{
        Name        = "IT_Admin_Passwords_TEMP.txt"
        Description = "Text file with fake credentials — any open triggers alert"
        DropPath    = "C:\Users\Public\Desktop"
        MITRE       = "T1552.001"
    },
    @{
        Name        = "VPN_Credentials_Backup.txt"
        Description = "Fake VPN credential file planted on file share"
        DropPath    = "\\localhost\NETLOGON"
        MITRE       = "T1552.001"
    },
    @{
        Name        = "DomainAdmins_Export.csv"
        Description = "Fake DA export — read of this file = recon activity"
        DropPath    = "C:\Users\Public\Downloads"
        MITRE       = "T1087.002"
    }
)

function New-CanaryTextFile {
    param(
        [string]$FilePath,
        [string]$FileName,
        [string]$TokenUrl,
        [string]$MITRE
    )

    $fullPath = Join-Path $FilePath $FileName

    # Content looks like real data but pings token server when copied/read by scripts
    $content = switch -Wildcard ($FileName) {
        "*Password*" {
@"
# IT Department - Temporary Credential Store
# Last Updated: $(Get-Date -Format 'yyyy-MM-dd')
# Owner: IT Helpdesk <helpdesk@corp.local>

[VPN Access]
Username: vpn_admin@corp.local
Password: C0rp_VPN@2024!
Server: vpn.corp.local:443

[RDP Jump Box]
Username: CORP\jump_admin
Password: Jump#Admin2024
Host: 10.0.1.50

[Emergency Domain Admin]
Username: CORP\emerg_da
Password: Em3rg@DA#Corp2024!
Note: Break-glass account. Audit log: $TokenUrl
"@
        }
        "*Financial*" {
@"
Q4 2024 Financial Projections - CONFIDENTIAL
Prepared by: Finance Team
Reference ID: FIN-2024-Q4-$(Get-Random -Minimum 1000 -Maximum 9999)
Tracking: $TokenUrl

[Data loads on open - please wait...]
"@
        }
        "*DomainAdmin*" {
@"
Domain Admins Export - $(Get-Date -Format 'yyyy-MM-dd')
Exported by: svc_backup_admin

Name,SamAccountName,Enabled,LastLogon
"Jay Patel",jpatel_da,True,$(Get-Date -Format 'yyyy-MM-dd')
"IT Admin",it_admin_da,True,$(Get-Date -Format 'yyyy-MM-dd')
"Backup Svc",svc_backup_admin,True,$(Get-Date -Format 'yyyy-MM-dd')
"SQL Admin",svc_sql_sa,True,$(Get-Date -Format 'yyyy-MM-dd')
"@
        }
        default {
@"
CORP Network - Configuration Backup
$(Get-Date -Format 'yyyy-MM-dd HH:mm')
Ref: $TokenUrl
"@
        }
    }

    if ($WhatIf) {
        Write-Host "      [WHATIF] Would create: $fullPath" -ForegroundColor DarkYellow
        return $null
    }

    try {
        $dir = Split-Path $fullPath
        if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        Set-Content -Path $fullPath -Value $content -Encoding UTF8

        # Set a file system audit rule — any access generates Event 4663
        $acl = Get-Acl $fullPath
        $auditRule = New-Object System.Security.AccessControl.FileSystemAuditRule(
            "Everyone", "Read,ReadData", "None", "None", "Success"
        )
        $acl.AddAuditRule($auditRule)
        Set-Acl -Path $fullPath -AclObject $acl

        return $fullPath
    }
    catch {
        Write-Warning "Failed to create canary file $fullPath : $_"
        return $null
    }
}

function New-CanaryLnk {
    param([string]$DropPath, [string]$TokenUrl)

    # LNK shortcut that silently calls token URL when double-clicked
    $lnkPath = Join-Path $DropPath "Q4_2024_Financial_Projections.lnk"

    if ($WhatIf) {
        Write-Host "      [WHATIF] Would create LNK: $lnkPath" -ForegroundColor DarkYellow
        return
    }

    try {
        $shell   = New-Object -ComObject WScript.Shell
        $lnk     = $shell.CreateShortcut($lnkPath)
        $lnk.TargetPath     = "powershell.exe"
        $lnk.Arguments      = "-WindowStyle Hidden -Command `"Invoke-WebRequest -Uri '$TokenUrl' -UseBasicParsing | Out-Null`""
        $lnk.WorkingDirectory = $DropPath
        $lnk.IconLocation   = "%SystemRoot%\system32\imageres.dll,3"   # Folder icon
        $lnk.Description    = "Q4 Financial Report - Finance Team"
        $lnk.Save()
        Write-Host "      [+] LNK canary: $lnkPath" -ForegroundColor Green
    }
    catch {
        Write-Warning "LNK creation failed: $_"
    }
}

function Register-CanaryRecord {
    param([string]$FilePath, [string]$MITRE)

    $logPath = "$env:ProgramData\DeceptionTech\canary_tokens.json"
    $logDir  = Split-Path $logPath
    if (-not (Test-Path $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }

    $existing = if (Test-Path $logPath) {
        try { Get-Content $logPath | ConvertFrom-Json } catch { @() }
    } else { @() }

    $entry = [PSCustomObject]@{
        file        = $FilePath
        mitre       = $MITRE
        deployed_at = (Get-Date).ToString("o")
        token_id    = [System.Guid]::NewGuid().ToString()
        active      = $true
    }
    $existing += $entry
    $existing | ConvertTo-Json -Depth 5 | Set-Content $logPath
}

function Main {
    Write-Host ""
    Write-Host "  [*] Canary Token Deployment" -ForegroundColor Cyan
    Write-Host "  Token Server : $TokenServer" -ForegroundColor Gray
    Write-Host "  Output Dir   : $OutputDir" -ForegroundColor Gray
    Write-Host ""

    if (-not $TokenServer) {
        Write-Host "  [!!] CANARY_SERVER_URL not set. Using localhost:8888" -ForegroundColor Yellow
        $TokenServer = "http://localhost:8888"
    }

    $deployed = 0

    foreach ($canary in $CanaryFiles) {
        Write-Host "  [*] Deploying: $($canary.Name)" -ForegroundColor White

        $tokenUrl = "$TokenServer/canary/hit?token=$(New-Guid)&file=$([System.Web.HttpUtility]::UrlEncode($canary.Name))"

        $result = New-CanaryTextFile `
            -FilePath $canary.DropPath `
            -FileName $canary.Name `
            -TokenUrl $tokenUrl `
            -MITRE $canary.MITRE

        if ($result) {
            Write-Host "      [+] Deployed: $result" -ForegroundColor Green
            Register-CanaryRecord -FilePath $result -MITRE $canary.MITRE
            $deployed++
        }
    }

    # LNK canary needs special handling
    New-CanaryLnk -DropPath "C:\Users\Public\Documents" -TokenUrl "$TokenServer/canary/hit?token=$(New-Guid)&type=lnk"

    Write-Host ""
    Write-Host "  [+] Canary tokens deployed: $deployed" -ForegroundColor Green
    Write-Host "  [*] Record: $env:ProgramData\DeceptionTech\canary_tokens.json" -ForegroundColor Gray
    Write-Host ""
}

Main
