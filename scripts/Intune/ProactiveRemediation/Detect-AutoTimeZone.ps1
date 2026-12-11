#Requires -Version 5.1

<#
.SYNOPSIS
    Intune remediation detection script. Verifies that automatic time zone can actually work.

.DESCRIPTION
    "Set time zone automatically" fails silently when any link in its dependency chain is
    broken. This script checks the whole chain and exits 1 when the device cannot resolve
    its own time zone:

        1. tzautoupdate service enabled          (Start = 3)
        2. Geolocation Service (lfsvc) enabled and running
        3. Location master switch                (lfsvc Configuration Status = 1)
        4. Sensor permission override            (SensorPermissionState = 1)
        5. Consent store                         (CapabilityAccessManager location = Allow)
        6. No GPO or MDM policy denying location
        7. No MDM policy pinning the time zone   (TimeLanguageSettings/ConfigureTimeZone)
        8. LOCAL SERVICE holds SeTimeZonePrivilege, since tzautoupdate runs as LOCAL SERVICE

    The script deliberately checks nothing about which time zone the device is currently in.
    The goal is a device that resolves its own zone anywhere in the world, not a device
    pinned to one site.

.EXAMPLE
    .\Detect-AutoTimeZone.ps1

    Run manually or deploy as the detection half of an Intune remediation.

.NOTES
    Author:     Marcus Mattsson
    Compliance: Level 0; ignore STD-003 (Runs on managed devices; StrictMode is added when the script can next be tested on one)
    Standalone: Yes
    Requires:   Intune remediation, system context, 64-bit PowerShell

    Level 0 on purpose: Intune reads this script's exit code and last stdout line, and the
    shared Write-Log writes every line to the console, which is stdout. The script logs
    nothing, so the portal shows exactly the one result line.

    EXIT CODES:
    0 = Automatic time zone chain is intact, no action needed
    1 = At least one link is broken, or detection failed; triggers Remediate-AutoTimeZone.ps1

    Pairs with: Remediate-AutoTimeZone.ps1
#>

[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingEmptyCatchBlock', '', Justification = 'A failed secedit export is non-fatal: the privilege check is skipped so the other findings are still reported')]
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

function Get-RegistryValue {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name
    )
    try {
        $property = Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop
        return $property.$Name
    }
    catch {
        return $null
    }
}

$fixable = New-Object System.Collections.Generic.List[string]
$blockers = New-Object System.Collections.Generic.List[string]

try {
    # --- Locally fixable links ------------------------------------------------------
    $tzAutoStart = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\tzautoupdate' -Name 'Start'
    if ($tzAutoStart -ne 3) { $fixable.Add("tzautoupdate Start = $tzAutoStart") }

    $lfsvcStart = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\lfsvc' -Name 'Start'
    if ($lfsvcStart -eq 4) { $fixable.Add('lfsvc is disabled') }

    $lfsvcService = Get-Service -Name 'lfsvc' -ErrorAction SilentlyContinue
    if ($lfsvcService -and $lfsvcService.Status -ne 'Running') {
        $fixable.Add("lfsvc is $($lfsvcService.Status)")
    }

    $locationMasterSwitch = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\lfsvc\Service\Configuration' -Name 'Status'
    if ($locationMasterSwitch -ne 1) { $fixable.Add("Location master switch = $locationMasterSwitch") }

    $sensorOverrideKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Sensor\Overrides\{BFA794E4-F964-4FDB-90F6-51056BFE4B44}'
    $sensorPermissionState = Get-RegistryValue -Path $sensorOverrideKey -Name 'SensorPermissionState'
    if ($sensorPermissionState -ne 1) { $fixable.Add("SensorPermissionState = $sensorPermissionState") }

    $locationConsent = Get-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location' -Name 'Value'
    if ($locationConsent -ne 'Allow') { $fixable.Add("Location consent = $locationConsent") }

    # --- Policy blockers, not fixable on the device ------------------------------------
    # Writing over these locally only produces a device that flips back on the next
    # policy refresh, so report them instead and fix the owning policy.
    $locationAndSensorsKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors'
    if ((Get-RegistryValue -Path $locationAndSensorsKey -Name 'DisableLocation') -eq 1) {
        $blockers.Add('GPO: Turn off location = Enabled')
    }
    if ((Get-RegistryValue -Path $locationAndSensorsKey -Name 'DisableWindowsLocationProvider') -eq 1) {
        $blockers.Add('GPO: Turn off Windows Location Provider = Enabled')
    }

    if ((Get-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\System' -Name 'AllowLocation') -eq 0) {
        $blockers.Add('MDM: System/AllowLocation = 0')
    }
    if ((Get-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\Privacy' -Name 'LetAppsAccessLocation') -eq 2) {
        $blockers.Add('MDM: Privacy/LetAppsAccessLocation = Force Deny')
    }

    $timeLanguageKey = 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\TimeLanguageSettings'
    $mdmTimeZone = Get-RegistryValue -Path $timeLanguageKey -Name 'ConfigureTimeZone'
    if ($mdmTimeZone) {
        $blockers.Add("MDM pins the time zone to '$mdmTimeZone'")
    }

    # --- SeTimeZonePrivilege ------------------------------------------------------------
    # tzautoupdate runs as LOCAL SERVICE (S-1-5-19). A hardening baseline that drops that
    # SID from "Change the time zone" lets the service resolve the zone but not apply it.
    $seceditFile = Join-Path -Path $env:TEMP -ChildPath ("SecPolExport-{0}.inf" -f $PID)
    try {
        $null = & "$env:windir\System32\secedit.exe" /export /areas USER_RIGHTS /cfg $seceditFile /quiet
        $rightLine = Get-Content -Path $seceditFile -ErrorAction Stop |
            Where-Object { $_ -match '^SeTimeZonePrivilege\s*=' } |
            Select-Object -First 1
        if ($rightLine -and $rightLine -notmatch 'S-1-5-19') {
            $blockers.Add('LOCAL SERVICE lacks SeTimeZonePrivilege (Change the time zone)')
        }
    }
    catch {
        # Non-fatal. A failed export must not mask the other findings.
    }
    finally {
        if (Test-Path -Path $seceditFile) {
            Remove-Item -Path $seceditFile -Force -ErrorAction SilentlyContinue
        }
    }

    # --- Result --------------------------------------------------------------------------
    $currentZone = (Get-TimeZone).Id

    if ($fixable.Count -eq 0 -and $blockers.Count -eq 0) {
        Write-Output "OK. Automatic time zone chain intact. Current zone: $currentZone"
        Exit 0
    }

    $message = "Current zone: $currentZone."
    if ($fixable.Count -gt 0) {
        $message += " Fixable: $($fixable -join ', ')."
    }
    if ($blockers.Count -gt 0) {
        $message += " POLICY BLOCKERS (fix in GPO/Intune, not on the device): $($blockers -join ', ')."
    }
    Write-Output $message
    Exit 1
}
catch {
    Write-Output "Detection failed: $($_.Exception.Message)"
    Exit 1
}
