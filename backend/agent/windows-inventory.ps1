<#
    SEER Windows software inventory.

    The SEER agent is a Linux program: it tails files and enforces
    containment through iptables, neither of which exists on Windows.
    Windows machines send their logs through Fluent Bit instead, and this
    script sends the other half -- what is installed, which updates have
    been applied, and which build of Windows this is -- so SEER can tell
    that machine's vulnerabilities as well as its events.

    It reads. It changes nothing on the machine.

    Run it once to check it works, then install it as a scheduled task:

        .\windows-inventory.ps1 -ServerUrl https://seer.example.com -ApiKey sk... -Install

    Without -Install it sends one inventory and exits.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ServerUrl,
    [Parameter(Mandatory = $true)][string]$ApiKey,
    # Register a scheduled task that repeats instead of sending once.
    [switch]$Install,
    [int]$EveryHours = 6,
    # Only for a lab server using SEER's built-in certificate authority.
    [switch]$SkipCertificateCheck
)

$ErrorActionPreference = 'Stop'

function Get-InstalledPrograms {
    # Both registry views: a 32-bit application on 64-bit Windows lives
    # under WOW6432Node and is invisible if you only read one of them.
    $paths = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )

    Get-ItemProperty $paths -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName } |
        ForEach-Object {
            [PSCustomObject]@{
                name      = [string]$_.DisplayName
                version   = [string]$_.DisplayVersion
                publisher = [string]$_.Publisher
            }
        }
}

function Get-AppliedHotfixes {
    Get-HotFix -ErrorAction SilentlyContinue | ForEach-Object {
        [PSCustomObject]@{
            id           = [string]$_.HotFixID
            installed_on = if ($_.InstalledOn) { $_.InstalledOn.ToString('yyyy-MM-dd') } else { '' }
        }
    }
}

function Get-InventoryPayload {
    $os = Get-CimInstance Win32_OperatingSystem

    # The same shape the Linux agent sends, so the server has one format
    # to understand rather than two.
    [PSCustomObject]@{
        manager    = 'windows'
        os_id      = 'windows'
        os_name    = [string]$os.Caption
        os_version = [string]$os.Version
        os_build   = [string]$os.BuildNumber
        packages   = @(Get-InstalledPrograms)
        hotfixes   = @(Get-AppliedHotfixes)
    }
}

function Send-Inventory {
    $payload = Get-InventoryPayload
    $json = $payload | ConvertTo-Json -Depth 4 -Compress

    $arguments = @{
        Uri         = "$($ServerUrl.TrimEnd('/'))/api/v1/agent/inventory"
        Method      = 'Post'
        Body        = [System.Text.Encoding]::UTF8.GetBytes($json)
        ContentType = 'application/json'
        Headers     = @{ 'X-SEER-API-Key' = $ApiKey }
        TimeoutSec  = 60
    }

    if ($SkipCertificateCheck -and $PSVersionTable.PSVersion.Major -ge 6) {
        $arguments['SkipCertificateCheck'] = $true
    }

    Invoke-RestMethod @arguments | Out-Null

    Write-Host ("Sent {0} programs and {1} updates to SEER." -f
        $payload.packages.Count, $payload.hotfixes.Count)
}

function Install-ScheduledTask {
    $script = $MyInvocation.ScriptName

    if (-not $script) {
        $script = $PSCommandPath
    }

    $arguments = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -ServerUrl "{1}" -ApiKey "{2}"' -f
        $script, $ServerUrl, $ApiKey

    if ($SkipCertificateCheck) {
        $arguments += ' -SkipCertificateCheck'
    }

    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arguments

    # Starts shortly after boot and repeats, so a machine that was off
    # overnight reports as soon as it is back rather than at a fixed hour
    # it may have missed.
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $trigger.Delay = 'PT5M'

    $repeat = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(10) `
        -RepetitionInterval (New-TimeSpan -Hours $EveryHours)

    Register-ScheduledTask -TaskName 'SEER software inventory' `
        -Action $action `
        -Trigger @($trigger, $repeat) `
        -User 'SYSTEM' `
        -RunLevel Highest `
        -Description 'Reports installed software and Windows updates to SEER.' `
        -Force | Out-Null

    Write-Host "Installed. SEER will receive this machine's inventory every $EveryHours hours."
}

if ($Install) {
    if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
        ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Installing the scheduled task needs an elevated PowerShell window.'
    }

    Send-Inventory
    Install-ScheduledTask
}
else {
    Send-Inventory
}
