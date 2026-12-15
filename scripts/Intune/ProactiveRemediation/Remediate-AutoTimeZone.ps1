#Requires -Version 5.1

<#
.SYNOPSIS
    Intune remediation script. Repairs the dependency chain behind automatic time zone.

.DESCRIPTION
    Restores the locally fixable links that "Set time zone automatically" depends on, so
    the device resolves its own time zone wherever it is:

        HKLM\SYSTEM\CurrentControlSet\Services\tzautoupdate\Start                    = 3
        HKLM\SYSTEM\CurrentControlSet\Services\lfsvc\Start                           = 3
        HKLM\SYSTEM\CurrentControlSet\Services\lfsvc\Service\Configuration\Status    = 1
        HKLM\...\Sensor\Overrides\{BFA794E4-...}\SensorPermissionState               = 1
        HKLM\...\CapabilityAccessManager\ConsentStore\location\Value                 = Allow

    It then starts the Geolocation Service if it is stopped, or restarts it if it is running
    and a setting needed a change, so the change takes effect without a reboot.

    Deliberately NOT done here:

      - No time zone is set. Pinning a zone would defeat the purpose and strand travelling
        users on the site zone. The device is expected to resolve its own zone once the
        chain is intact.
      - Nothing is written under the policy keys. The GPO and MDM location policies are
        read, the ones that block are reported, and the script exits 1: a local write
        there loses to the owning policy and produces a device that flips back and forth.
        Fix them in the policy that sets them.
      - Whether a policy owns one of the five values above is not checked. A service start
        type set by a GPO (Security Settings > System Services) is overwritten here, and
        the policy sets it back when it is next applied.
      - SeTimeZonePrivilege is not modified. Correct it in the GPO or security baseline
        that defines "Change the time zone", it must include LOCAL SERVICE.

.PARAMETER LogRoot
    Root for log files. The log is written to <LogRoot>\Remediate-AutoTimeZone\<yyyyMMdd>\.

.PARAMETER ExportRoot
    Root for exports. Required by the script standard; this script exports nothing.

.PARAMETER ReportRoot
    Root for reports. Required by the script standard; this script writes no reports.

.EXAMPLE
    .\Remediate-AutoTimeZone.ps1

    Run manually or deploy as the remediation half of an Intune remediation.

.EXAMPLE
    .\Remediate-AutoTimeZone.ps1 -WhatIf

    Shows which settings would be changed and which services restarted, without changing them.

.NOTES
    Author:     Marcus Mattsson
    Compliance: Level 2; ignore STD-043 (no guard aborts early: a -WhatIf run walks every check and reports the whole plan); ignore STD-003 (Runs on managed devices; StrictMode is added when the script can next be tested on one)
    Standalone: Yes
    Changes:    Sets the tzautoupdate and lfsvc start types, the location master switch, the
                location sensor override and the location consent store in HKLM, then starts
                the Geolocation Service (lfsvc), or restarts it when a setting was changed
    Requires:   Intune remediation, system context, 64-bit PowerShell

    Output: Intune reads the exit code and stdout, so stdout stays one line, the messages
    joined with ' | '. Every Write-Log call is redirected with 6>$null: the line still goes to
    the log file, but the console copy (Write-Host, which is stdout under powershell.exe
    -File) is dropped.

    EXIT CODES:
    0 = Chain repaired, or already healthy
    1 = A policy blocker remains that cannot be fixed on the device, or the run failed

    PRODUCTION RISK: this enables the Windows location service on the device. Location
    becomes available to the OS, and to apps that separately hold consent. Scope this
    remediation to the device groups where that is acceptable and confirm it against the
    tenant privacy baseline before broad rollout.

    Pairs with: Detect-AutoTimeZone.ps1
#>

[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Console echo of the log line in the generated Write-Log; the caller redirects it with 6>$null so stdout stays one line, and the host display is the intended output')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Generated Infra.Logging block, see the script standard')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'Generated Infra.Logging block, see the script standard')]
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$LogRoot    = 'C:\ProgramData\Scripts\Logs',
    [string]$ExportRoot = 'C:\ProgramData\Scripts\Exports',
    [string]$ReportRoot = 'C:\ProgramData\Scripts\Reports'
)

#region Infra.Logging v1 - GENERATED, DO NOT EDIT - see docs/SCRIPT_STANDARD.md
function Initialize-ScriptPaths {
    <#
    .SYNOPSIS
        Creates the log, export and report directories for the calling script and returns them.

    .DESCRIPTION
        Builds <Root>\<ScriptName>\yyyyMMdd\ under each of the three roots, creates them if
        missing, and returns an object holding every path plus the log file name.

        Also sets $script:LogFile in the calling script's scope, so Write-Log needs no
        -LogFile argument. That is what lets the roughly 6 300 existing Write-Log calls,
        almost none of which pass a log file, keep working unchanged.

    .PARAMETER LogRoot
        Root directory for log files.

    .PARAMETER ExportRoot
        Root directory for data exports.

    .PARAMETER ReportRoot
        Root directory for reports.

    .PARAMETER StateRoot
        Root directory for state kept between runs. The returned StateDir is
        <StateRoot>\<ScriptName>\, with no day folder because state outlives a single run.
        Not created here; a script that keeps state creates it when it first writes.

    .PARAMETER InputRoot
        Root directory for input files. The returned InputDir is <InputRoot>\<ScriptName>\.
        Not created here.

    .EXAMPLE
        $paths = Initialize-ScriptPaths -LogRoot $LogRoot -ExportRoot $ExportRoot -ReportRoot $ReportRoot
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [string]$LogRoot,

        [Parameter(Mandatory)]
        [string]$ExportRoot,

        [Parameter(Mandatory)]
        [string]$ReportRoot,

        [string]$StateRoot = 'C:\ProgramData\Scripts\State',

        [string]$InputRoot = 'C:\ProgramData\Scripts\Input'
    )

    $callerPath = $MyInvocation.PSCommandPath
    if ([string]::IsNullOrWhiteSpace($callerPath)) {
        $scriptName = 'InteractiveSession'
    }
    else {
        # Split-Path rather than [System.IO.Path]: static .NET calls on non-core types fail
        # under Constrained Language Mode (AppLocker/WDAC devices), and this runs before any log exists.
        $scriptName = (Split-Path -Path $callerPath -Leaf) -replace '\.[^.]+$'
    }

    $dayFolder = (Get-Date).ToString('yyyyMMdd')
    $timestamp = (Get-Date).ToString('yyyyMMdd_HHmmss')

    $logDir    = Join-Path -Path $LogRoot    -ChildPath (Join-Path -Path $scriptName -ChildPath $dayFolder)
    $exportDir = Join-Path -Path $ExportRoot -ChildPath (Join-Path -Path $scriptName -ChildPath $dayFolder)
    $reportDir = Join-Path -Path $ReportRoot -ChildPath (Join-Path -Path $scriptName -ChildPath $dayFolder)

    foreach ($directory in @($logDir, $exportDir, $reportDir)) {
        if (-not (Test-Path -LiteralPath $directory)) {
            $null = New-Item -Path $directory -ItemType Directory -Force -WhatIf:$false
        }
    }

    $logFile = Join-Path -Path $logDir -ChildPath ('{0}_{1}.log' -f $scriptName, $timestamp)
    $script:LogFile = $logFile

    # New-Object rather than [pscustomobject]@{}: the cast is refused under Constrained Language Mode.
    New-Object -TypeName PSObject -Property ([ordered]@{
        ScriptName = $scriptName
        DayFolder  = $dayFolder
        Timestamp  = $timestamp
        LogRoot    = $LogRoot
        ExportRoot = $ExportRoot
        ReportRoot = $ReportRoot
        LogDir     = $logDir
        ExportDir  = $exportDir
        ReportDir  = $reportDir
        StateDir   = Join-Path -Path $StateRoot -ChildPath $scriptName
        InputDir   = Join-Path -Path $InputRoot -ChildPath $scriptName
        LogFile    = $logFile
    })
}

function Write-Log {
    <#
    .SYNOPSIS
        Writes a timestamped, colour-coded line to the console and to the script's log file.

    .DESCRIPTION
        The parameter shape is deliberate and must not be changed without a version bump.
        -Message is position 0 and accepts an empty string; -Level is optional and defaults
        to Info; -LogFile is optional and falls back to $script:LogFile. Those three
        decisions are what make roughly 6 300 existing call sites work unchanged.

        Add-Content is called with -WhatIf:$false. In a SupportsShouldProcess script the
        caller's -WhatIf propagates into every downstream cmdlet that supports it, so
        without this a dry run emits one "What if: Performing the operation Add Content"
        line per log entry and buries the actual plan.

    .PARAMETER Message
        The line to write. May be empty: 255 existing call sites pass an empty string to
        produce a blank separator line.

    .PARAMETER Level
        Info, Success, Warning, Warn, Error or Debug. Warn is normalised to Warning, and
        -Severity is accepted as an alias for backward compatibility.

    .PARAMETER LogFile
        Target log file. Defaults to $script:LogFile, set by Initialize-ScriptPaths.
        When neither is set the line goes to the console only.

    .EXAMPLE
        Write-Log 'Connected to Microsoft Graph' -Level Success
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)]
        [AllowEmptyString()]
        [string]$Message,

        [Parameter(Position = 1)]
        [Alias('Severity')]
        [ValidateSet('Info', 'Success', 'Warning', 'Warn', 'Error', 'Debug')]
        [string]$Level = 'Info',

        [string]$LogFile
    )

    # ValidateSet is case-insensitive and passes the caller's casing through, so normalise
    # before formatting: -Level INFO must not produce '[INFO]' where every other line says
    # '[Info]'.
    $normalised = @{
        'info'    = 'Info'
        'success' = 'Success'
        'warning' = 'Warning'
        'warn'    = 'Warning'
        'error'   = 'Error'
        'debug'   = 'Debug'
    }
    $Level = $normalised[$Level.ToLowerInvariant()]

    # A string test rather than $PSBoundParameters.ContainsKey(): the dictionary method is
    # refused under Constrained Language Mode, and an empty -LogFile means the same thing.
    if ([string]::IsNullOrWhiteSpace($LogFile)) {
        # Get-Variable rather than reading $script:LogFile directly: under
        # Set-StrictMode -Version Latest an undefined variable is a terminating error, and
        # every compliant script sets strict mode.
        $scriptScoped = Get-Variable -Name 'LogFile' -Scope Script -ErrorAction SilentlyContinue
        $LogFile = if ($null -ne $scriptScoped) { [string]$scriptScoped.Value } else { '' }
    }

    $line = '[{0}] [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message

    $colour = switch ($Level) {
        'Info'    { 'Cyan' }
        'Success' { 'Green' }
        'Warning' { 'Yellow' }
        'Error'   { 'Red' }
        'Debug'   { 'DarkGray' }
        default   { 'Cyan' }
    }
    Write-Host $line -ForegroundColor $colour

    if (-not [string]::IsNullOrWhiteSpace($LogFile)) {
        try {
            Add-Content -LiteralPath $LogFile -Value $line -Encoding utf8 -ErrorAction Stop -WhatIf:$false
        }
        catch {
            Write-Host ('[{0}] [Warning] Failed to write to log file: {1}' -f
                (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $_.Exception.Message) -ForegroundColor Yellow
        }
    }
}
#endregion Infra.Logging v1 sha256:742ea6dfe9e54c0f74aa2a35a6f15eba28ed6ae8b275258cb7d830729a59e4e4


$ErrorActionPreference = 'Stop'

# Messages are collected and emitted at the end rather than written inside the helper.
# Write-Output inside a function joins the function return value, which would make every
# boolean test on Set-RequiredRegistryValue evaluate truthy.
$script:LogMessages = New-Object System.Collections.Generic.List[string]

function Add-ResultMessage {
    param([Parameter(Mandatory = $true)][string]$Message)
    $script:LogMessages.Add($Message)
    # 6>$null drops the console copy; see Output in .NOTES.
    Write-Log $Message 6>$null
}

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

function Set-RequiredRegistryValue {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)]$Value,
        [Parameter(Mandatory = $true)][ValidateSet('DWord', 'String')][string]$Type,
        [Parameter(Mandatory = $true)][string]$Description
    )

    $current = Get-RegistryValue -Path $Path -Name $Name
    if ($current -eq $Value) {
        Add-ResultMessage "Already correct: $Description"
        return $false
    }

    # Counted before the prompt, so a -WhatIf run still shows the restart it would lead to.
    $script:PendingChanges++

    if ($PSCmdlet.ShouldProcess($Path, "Set $Name to $Value")) {
        if (-not (Test-Path -Path $Path)) {
            New-Item -Path $Path -Force | Out-Null
        }
        New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
        Add-ResultMessage "Changed: $Description (was '$current', now '$Value')"
        return $true
    }

    return $false
}

$changes = 0
$script:PendingChanges = 0
$blockers = New-Object System.Collections.Generic.List[string]

$paths = $null
try {
    $paths = Initialize-ScriptPaths -LogRoot $LogRoot -ExportRoot $ExportRoot -ReportRoot $ReportRoot
    Write-Log "Starting $($MyInvocation.MyCommand.Path) on $env:COMPUTERNAME" 6>$null

    $startingZone = (Get-TimeZone).Id
    Add-ResultMessage "Starting time zone: $startingZone"

    # --- Check for policy blockers before touching anything --------------------------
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
    $mdmTimeZone = Get-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\TimeLanguageSettings' -Name 'ConfigureTimeZone'
    if ($mdmTimeZone) {
        $blockers.Add("MDM pins the time zone to '$mdmTimeZone'")
    }

    # --- Repair the locally fixable links ---------------------------------------------
    if (Set-RequiredRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\lfsvc' `
            -Name 'Start' -Value 3 -Type 'DWord' `
            -Description 'Geolocation Service start type (Manual)') { $changes++ }

    if (Set-RequiredRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\lfsvc\Service\Configuration' `
            -Name 'Status' -Value 1 -Type 'DWord' `
            -Description 'Location master switch') { $changes++ }

    if (Set-RequiredRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Sensor\Overrides\{BFA794E4-F964-4FDB-90F6-51056BFE4B44}' `
            -Name 'SensorPermissionState' -Value 1 -Type 'DWord' `
            -Description 'Location sensor permission override') { $changes++ }

    if (Set-RequiredRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location' `
            -Name 'Value' -Value 'Allow' -Type 'String' `
            -Description 'Location consent store') { $changes++ }

    if (Set-RequiredRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\tzautoupdate' `
            -Name 'Start' -Value 3 -Type 'DWord' `
            -Description 'Set time zone automatically') { $changes++ }

    # --- Start the Geolocation Service so the change applies without a reboot ----------
    # A running service is restarted only when a setting needed a change. A device that a
    # policy keeps failing detection would otherwise have the service restarted on every run.
    $lfsvcService = Get-Service -Name 'lfsvc' -ErrorAction SilentlyContinue
    if ($lfsvcService) {
        if ($lfsvcService.Status -eq 'Running') {
            if ($script:PendingChanges -eq 0) {
                Add-ResultMessage 'Geolocation Service left running: no setting needed a change'
            }
            elseif ($PSCmdlet.ShouldProcess('lfsvc', 'Restart service')) {
                try {
                    Restart-Service -Name 'lfsvc' -Force -ErrorAction Stop
                    Add-ResultMessage 'Restarted the Geolocation Service'
                }
                catch {
                    Add-ResultMessage "Could not restart lfsvc: $($_.Exception.Message)"
                }
            }
        }
        else {
            if ($PSCmdlet.ShouldProcess('lfsvc', 'Start service')) {
                try {
                    Start-Service -Name 'lfsvc' -ErrorAction Stop
                    Add-ResultMessage 'Started the Geolocation Service'
                }
                catch {
                    Add-ResultMessage "Could not start lfsvc: $($_.Exception.Message)"
                }
            }
        }
    }
    else {
        Add-ResultMessage 'Geolocation Service (lfsvc) is not present on this device'
    }

    # --- Result -------------------------------------------------------------------------
    # The zone is not corrected here on purpose. tzautoupdate applies the resolved zone on
    # the next network change, so a device may still report the old zone at this point.
    $endingZone = (Get-TimeZone).Id
    Add-ResultMessage "Repaired $changes setting(s). Time zone is currently $endingZone and will update on the next network change."

    if ($blockers.Count -gt 0) {
        Add-ResultMessage "REMAINING POLICY BLOCKERS, fix in GPO or Intune: $($blockers -join ', ')"
        Write-Output ($script:LogMessages -join ' | ')
        Exit 1
    }

    Write-Output ($script:LogMessages -join ' | ')
    Exit 0
}
catch {
    # No rethrow: Intune reads the exit code and the one stdout line below, as before.
    if ($null -ne $paths -and $null -ne $paths.LogFile) {
        Write-Log "FATAL: Script execution failed - $($_.Exception.Message)" -Level Error 6>$null
        Write-Log ('Error at line: {0}' -f $_.InvocationInfo.ScriptLineNumber) -Level Error 6>$null
        Write-Log ('Stack trace: {0}' -f $_.ScriptStackTrace) -Level Error 6>$null
    }
    $script:LogMessages.Add("Remediation failed: $($_.Exception.Message)")
    Write-Output ($script:LogMessages -join ' | ')
    Exit 1
}
