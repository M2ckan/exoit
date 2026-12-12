#Requires -Version 5.1

<#
.SYNOPSIS
    Read-only diagnostic that explains why a Windows device shows the wrong local time.

.DESCRIPTION
    Collects every input that decides the wall clock a user sees on Windows, and in
    particular the full dependency chain behind "Set time zone automatically":

        tzautoupdate service
            -> Geolocation Service (lfsvc)
                -> location master switch (lfsvc Configuration Status)
                -> sensor permission override
                -> CapabilityAccessManager consent store
                -> GPO and MDM location policy
            -> Wi-Fi BSSID scan, falling back to IP geolocation
                -> https://inference.location.live.net
            -> SeTimeZonePrivilege granted to LOCAL SERVICE

    Any single broken link in that chain leaves the device silently stuck on whatever
    time zone provisioning left behind, with no error surfaced to the user.

    The script also separates two failure modes that look identical to a user: a wrong
    time zone (clock off by a whole hour, UTC correct) and a wrong clock (UTC drifted).

.PARAMETER ComputerName
    One or more remote computers to query over WinRM. Omit to run against the local machine.

.PARAMETER Credential
    Credential used for the remote connection. Ignored when running locally.

.PARAMETER ExpectedTimeZoneId
    The time zone ID the device should have, for example 'W. Europe Standard Time' for
    Central Europe or 'Pacific Standard Time' for the US west coast. When supplied, the output includes
    TimeZoneMatchesExpected and the findings call out any mismatch.

.PARAMETER IncludePublicIpLookup
    Resolve the device public IP and its registered location through ipinfo.io. Note that
    Microsoft maintains its own geolocation database, so this is indicative only.
    Requires outbound HTTPS from the device.

.PARAMETER IncludeUserRightsCheck
    Export the local security policy with secedit and report who holds SeTimeZonePrivilege.
    tzautoupdate runs as LOCAL SERVICE, so a hardening baseline that removes LOCAL SERVICE
    from "Change the time zone" breaks automatic time zone silently.

.PARAMETER IncludeTimeChangeEvents
    Include the three most recent Kernel-General time change events from the System log.
    Useful to tell "the zone was always wrong" apart from "something changed it".

.PARAMETER TestLocationEndpoint
    Test TCP 443 to inference.location.live.net, the endpoint Windows posts Wi-Fi and IP
    fingerprints to. A blocked endpoint at a new site produces exactly this symptom.
    Note that a proxied device can fail this test and still resolve location fine.

.PARAMETER ExportPath
    Optional path to a .csv or .json file to write the results to. Nothing is exported unless
    this is supplied. Use a path under <ExportRoot>\Get-TimeZoneDiagnostic\.

.PARAMETER LogRoot
    Root folder for logs. The log is written to <LogRoot>\Get-TimeZoneDiagnostic\yyyyMMdd\.
    Default C:\ProgramData\Scripts\Logs.

.PARAMETER ExportRoot
    Root folder for exports. Default C:\ProgramData\Scripts\Exports.

.PARAMETER ReportRoot
    Root folder for reports. Nothing is written there today; the parameter exists so the
    script follows the repository standard. Default C:\ProgramData\Scripts\Reports.

.EXAMPLE
    .\Get-TimeZoneDiagnostic.ps1 -ExpectedTimeZoneId 'W. Europe Standard Time'

    Runs locally and flags the device if it is not on Central European time.

.EXAMPLE
    .\Get-TimeZoneDiagnostic.ps1 -ComputerName 'PC-001','PC-002' -ExpectedTimeZoneId 'W. Europe Standard Time' -IncludeUserRightsCheck -TestLocationEndpoint -IncludePublicIpLookup

    Compares a known bad device against a known good device at the same site.

.EXAMPLE
    Get-ADComputer -Filter "Name -like 'PC-*'" | .\Get-TimeZoneDiagnostic.ps1 -ExpectedTimeZoneId 'W. Europe Standard Time' -ExportPath 'C:\ProgramData\Scripts\Exports\Get-TimeZoneDiagnostic\TimeZoneDiagnostic.csv'

    Pipes a whole naming prefix through the diagnostic and exports the result.

.NOTES
    Author:     Marcus Mattsson
    Compliance: Level 1; ignore STD-003 (Runs on managed devices; StrictMode is added when the script can next be tested on one)
    Standalone: Yes

    Read-only with one exception: -IncludeUserRightsCheck writes a temporary secedit
    export to the user TEMP folder and deletes it again. No -WhatIf, no state change.
    PowerShell 5.1 compatible so it can run through Invoke-Command and Intune remediations.
    Requires local administrator rights for the MDM PolicyManager keys, secedit and w32tm.
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingComputerNameHardcoded', '', Justification = 'The only literal passed to -ComputerName is the Microsoft location endpoint name for the optional TCP 443 reachability test, not a device name')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Console echo of the log line and the fatal-error fallback when logging itself failed; the host display is the intended output')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Generated Infra.Logging block, see the script standard')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'Generated Infra.Logging block, see the script standard')]
[CmdletBinding()]
param(
    [Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('CN', 'Name', 'DNSHostName')]
    [string[]]$ComputerName,

    [Parameter()]
    [System.Management.Automation.PSCredential]
    [System.Management.Automation.Credential()]
    $Credential = [System.Management.Automation.PSCredential]::Empty,

    [Parameter()]
    [string]$ExpectedTimeZoneId,

    [Parameter()]
    [switch]$IncludePublicIpLookup,

    [Parameter()]
    [switch]$IncludeUserRightsCheck,

    [Parameter()]
    [switch]$IncludeTimeChangeEvents,

    [Parameter()]
    [switch]$TestLocationEndpoint,

    [Parameter()]
    [string]$ExportPath,

    [string]$LogRoot    = 'C:\ProgramData\Scripts\Logs',
    [string]$ExportRoot = 'C:\ProgramData\Scripts\Exports',
    [string]$ReportRoot = 'C:\ProgramData\Scripts\Reports'
)

begin {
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

    $paths = $null
    try {
        $paths = Initialize-ScriptPaths -LogRoot $LogRoot -ExportRoot $ExportRoot -ReportRoot $ReportRoot
        Write-Log "Starting $($MyInvocation.MyCommand.Path)"
    }
    catch {
        $errorMessage = "FATAL: Script execution failed - $($_.Exception.Message)"
        if ($null -ne $paths -and $null -ne $paths.LogFile) {
            Write-Log $errorMessage -Level Error
            Write-Log ('Error at line: {0}' -f $_.InvocationInfo.ScriptLineNumber) -Level Error
            Write-Log ('Stack trace: {0}' -f $_.ScriptStackTrace) -Level Error
        }
        else {
            Write-Host "$(Get-Date -Format o) [Error] $errorMessage" -ForegroundColor Red
        }
        throw
    }

    $targetList = New-Object System.Collections.Generic.List[string]

    $diagnosticScriptBlock = {
        param(
            [string]$ExpectedTimeZoneId,
            [bool]$IncludePublicIpLookup,
            [bool]$IncludeUserRightsCheck,
            [bool]$IncludeTimeChangeEvents,
            [bool]$TestLocationEndpoint
        )

        # Remote sessions start with Continue. Set it explicitly so a local run, which would
        # otherwise inherit the script's Stop, collects exactly the same way.
        $ErrorActionPreference = 'Continue'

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

        # TimeZoneInfo caches the local zone per process. Clear it so a zone changed
        # earlier in the same session is not reported from cache.
        [System.TimeZoneInfo]::ClearCachedData()
        $timeZone = [System.TimeZoneInfo]::Local
        $localNow = Get-Date
        $utcNow = $localNow.ToUniversalTime()

        # --- Configured time zone --------------------------------------------------
        $timeZoneKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation'
        $timeZoneKeyName = Get-RegistryValue -Path $timeZoneKey -Name 'TimeZoneKeyName'
        $bias = Get-RegistryValue -Path $timeZoneKey -Name 'Bias'
        $activeTimeBias = Get-RegistryValue -Path $timeZoneKey -Name 'ActiveTimeBias'
        $dynamicDstDisabled = Get-RegistryValue -Path $timeZoneKey -Name 'DynamicDaylightTimeDisabled'

        # --- Link 1: the tzautoupdate service --------------------------------------
        # The Settings toggle "Set time zone automatically" writes Start = 3 when On
        # and Start = 4 when Off.
        $tzAutoStart = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\tzautoupdate' -Name 'Start'
        switch ($tzAutoStart) {
            2       { $autoTimeZoneState = 'Enabled (Automatic start)' }
            3       { $autoTimeZoneState = 'Enabled (Manual start, normal value when the toggle is On)' }
            4       { $autoTimeZoneState = 'Disabled' }
            $null   { $autoTimeZoneState = 'Service not present' }
            default { $autoTimeZoneState = "Unknown (Start = $tzAutoStart)" }
        }

        # --- Link 2: the Geolocation Service ----------------------------------------
        # tzautoupdate cannot resolve anything if lfsvc is disabled or stopped. Hardening
        # baselines disable it routinely, which breaks automatic time zone silently.
        $lfsvcStart = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\lfsvc' -Name 'Start'
        switch ($lfsvcStart) {
            2       { $lfsvcStartType = 'Automatic' }
            3       { $lfsvcStartType = 'Manual' }
            4       { $lfsvcStartType = 'Disabled' }
            $null   { $lfsvcStartType = 'Service not present' }
            default { $lfsvcStartType = "Unknown (Start = $lfsvcStart)" }
        }
        $lfsvcService = Get-Service -Name 'lfsvc' -ErrorAction SilentlyContinue
        $lfsvcStatus = 'Not present'
        if ($lfsvcService) { $lfsvcStatus = [string]$lfsvcService.Status }

        # --- Link 3: the location master switches ------------------------------------
        $locationMasterSwitch = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\lfsvc\Service\Configuration' -Name 'Status'
        $sensorPermissionState = Get-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Sensor\Overrides\{BFA794E4-F964-4FDB-90F6-51056BFE4B44}' -Name 'SensorPermissionState'
        $locationConsent = Get-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location' -Name 'Value'

        # --- Link 4: GPO and MDM policy ----------------------------------------------
        $locationAndSensorsKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors'
        $locationGpoDisabled = Get-RegistryValue -Path $locationAndSensorsKey -Name 'DisableLocation'
        $locationProviderGpoDisabled = Get-RegistryValue -Path $locationAndSensorsKey -Name 'DisableWindowsLocationProvider'
        $locationScriptingGpoDisabled = Get-RegistryValue -Path $locationAndSensorsKey -Name 'DisableLocationScripting'

        $mdmAllowLocation = Get-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\System' -Name 'AllowLocation'
        $mdmLetAppsAccessLocation = Get-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\Privacy' -Name 'LetAppsAccessLocation'

        $timeLanguageKey = 'HKLM:\SOFTWARE\Microsoft\PolicyManager\current\device\TimeLanguageSettings'
        $mdmTimeZone = Get-RegistryValue -Path $timeLanguageKey -Name 'ConfigureTimeZone'
        $mdmTimeZoneProvider = Get-RegistryValue -Path $timeLanguageKey -Name 'ConfigureTimeZone_WinningProvider'

        $autoTimeZoneCanRun = ($null -ne $tzAutoStart -and $tzAutoStart -ne 4) -and
                              ($lfsvcStart -ne 4) -and
                              ($locationConsent -eq 'Allow') -and
                              ($locationMasterSwitch -eq 1) -and
                              ($sensorPermissionState -eq 1) -and
                              ($locationGpoDisabled -ne 1) -and
                              ($locationProviderGpoDisabled -ne 1) -and
                              ($mdmAllowLocation -ne 0) -and
                              ($mdmLetAppsAccessLocation -ne 2)

        # --- Link 5: SeTimeZonePrivilege ----------------------------------------------
        # tzautoupdate runs as LOCAL SERVICE (S-1-5-19). Remove that SID from
        # "Change the time zone" and the service resolves the zone but cannot apply it.
        $timeZoneRightHolders = $null
        $localServiceHasTimeZoneRight = $null
        if ($IncludeUserRightsCheck) {
            $seceditFile = Join-Path -Path $env:TEMP -ChildPath ("SecPolExport-{0}.inf" -f $PID)
            try {
                $null = & "$env:windir\System32\secedit.exe" /export /areas USER_RIGHTS /cfg $seceditFile /quiet
                $rightLine = Get-Content -Path $seceditFile -ErrorAction Stop |
                    Where-Object { $_ -match '^SeTimeZonePrivilege\s*=' } |
                    Select-Object -First 1
                if ($rightLine) {
                    $timeZoneRightHolders = ($rightLine -split '=', 2)[1].Trim()
                    $localServiceHasTimeZoneRight = ($timeZoneRightHolders -match 'S-1-5-19')
                }
                else {
                    $timeZoneRightHolders = 'Not defined in local policy (Windows default applies)'
                }
            }
            catch {
                $timeZoneRightHolders = "Export failed: $($_.Exception.Message)"
            }
            finally {
                if (Test-Path -Path $seceditFile) {
                    Remove-Item -Path $seceditFile -Force -ErrorAction SilentlyContinue
                }
            }
        }

        # --- Link 6: Wi-Fi radio and the location endpoint ------------------------------
        # Windows scans Wi-Fi BSSIDs for positioning even on a wired connection, as long as
        # a radio exists and is enabled. No radio means IP geolocation only, which follows
        # the internet egress point rather than the site.
        $wifiAdapters = @()
        try {
            $wifiAdapters = @(Get-NetAdapter -Physical -ErrorAction Stop |
                Where-Object { $_.PhysicalMediaType -match '802\.11' })
        }
        catch {
            $wifiAdapters = @()
        }
        $hasWifiAdapter = $wifiAdapters.Count -gt 0
        $wifiRadioEnabled = @($wifiAdapters | Where-Object { $_.Status -ne 'Disabled' }).Count -gt 0
        $wifiConnected = @($wifiAdapters | Where-Object { $_.Status -eq 'Up' }).Count -gt 0

        $locationEndpointReachable = $null
        if ($TestLocationEndpoint) {
            try {
                $endpointTest = Test-NetConnection -ComputerName 'inference.location.live.net' -Port 443 `
                    -WarningAction SilentlyContinue -ErrorAction Stop
                $locationEndpointReachable = $endpointTest.TcpTestSucceeded
            }
            catch {
                $locationEndpointReachable = "Test failed: $($_.Exception.Message)"
            }
        }

        # --- Windows Time ----------------------------------------------------------------
        # w32tm output is localised, so fall back to /query /source when the English
        # labels do not match.
        $timeSource = $null
        $lastSuccessfulSync = $null
        $phaseOffset = $null
        try {
            $w32tmStatus = & "$env:windir\System32\w32tm.exe" /query /status 2>&1
            foreach ($line in $w32tmStatus) {
                $text = [string]$line
                if ($text -match '^\s*Source\s*:\s*(.+)$') { $timeSource = $matches[1].Trim() }
                elseif ($text -match '^\s*Last Successful Sync Time\s*:\s*(.+)$') { $lastSuccessfulSync = $matches[1].Trim() }
                elseif ($text -match '^\s*Phase Offset\s*:\s*(.+)$') { $phaseOffset = $matches[1].Trim() }
            }
            if (-not $timeSource) {
                $sourceOutput = & "$env:windir\System32\w32tm.exe" /query /source 2>&1
                $timeSource = (($sourceOutput | Select-Object -First 1) -as [string])
                if ($timeSource) { $timeSource = $timeSource.Trim() }
            }
        }
        catch {
            $timeSource = "Query failed: $($_.Exception.Message)"
        }

        $w32TimeParameters = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
        $ntpServer = Get-RegistryValue -Path $w32TimeParameters -Name 'NtpServer'
        $ntpType = Get-RegistryValue -Path $w32TimeParameters -Name 'Type'

        # --- Hardware --------------------------------------------------------------------
        $computerSystem = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
        $enclosure = Get-CimInstance -ClassName Win32_SystemEnclosure -ErrorAction SilentlyContinue
        $chassisTypes = @()
        foreach ($item in @($enclosure)) {
            if ($item -and $item.ChassisTypes) { $chassisTypes += $item.ChassisTypes }
        }
        # Chassis types that mean portable, and therefore normally Wi-Fi attached.
        $portableChassis = @(8, 9, 10, 11, 12, 14, 18, 21, 30, 31, 32)
        $isPortable = @($chassisTypes | Where-Object { $portableChassis -contains $_ }).Count -gt 0

        # --- Optional public IP geolocation -----------------------------------------------
        $publicIp = $null
        $publicIpCountry = $null
        $publicIpCity = $null
        $publicIpOrg = $null
        if ($IncludePublicIpLookup) {
            try {
                [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
                $ipInfo = Invoke-RestMethod -Uri 'https://ipinfo.io/json' -TimeoutSec 15 -ErrorAction Stop
                $publicIp = $ipInfo.ip
                $publicIpCountry = $ipInfo.country
                $publicIpCity = $ipInfo.city
                $publicIpOrg = $ipInfo.org
            }
            catch {
                $publicIp = "Lookup failed: $($_.Exception.Message)"
            }
        }

        # --- Optional time change history ---------------------------------------------------
        $recentTimeChanges = $null
        if ($IncludeTimeChangeEvents) {
            try {
                $events = Get-WinEvent -FilterHashtable @{
                    LogName      = 'System'
                    ProviderName = 'Microsoft-Windows-Kernel-General'
                    Id           = 1
                } -MaxEvents 3 -ErrorAction Stop
                $recentTimeChanges = ($events | ForEach-Object {
                    '{0:yyyy-MM-dd HH:mm:ss}' -f $_.TimeCreated
                }) -join '; '
            }
            catch {
                $recentTimeChanges = 'No time change events found'
            }
        }

        # --- Findings -------------------------------------------------------------------------
        $findings = New-Object System.Collections.Generic.List[string]
        $timeZoneMatchesExpected = $null
        if ($ExpectedTimeZoneId) {
            $timeZoneMatchesExpected = ($timeZone.Id -eq $ExpectedTimeZoneId)
            if (-not $timeZoneMatchesExpected) {
                $findings.Add("Time zone is '$($timeZone.Id)' but '$ExpectedTimeZoneId' was expected")
            }
        }
        if ($mdmTimeZone) {
            $findings.Add("Time zone is pinned by MDM (ConfigureTimeZone = $mdmTimeZone). Automatic time zone cannot win against this. Fix it in Intune, not on the device")
        }
        if ($tzAutoStart -eq 4) {
            $findings.Add('BROKEN LINK: the tzautoupdate service is disabled, so the zone never updates by itself')
        }
        if ($lfsvcStart -eq 4) {
            $findings.Add('BROKEN LINK: the Geolocation Service (lfsvc) is disabled, so no location can ever be resolved')
        }
        elseif ($lfsvcService -and $lfsvcService.Status -ne 'Running' -and $tzAutoStart -ne 4) {
            $findings.Add("Geolocation Service (lfsvc) is not running (state $($lfsvcService.Status))")
        }
        if ($null -eq $locationMasterSwitch) {
            $findings.Add('BROKEN LINK: the location master switch (lfsvc Configuration Status) is missing entirely. Location has never been enabled on this device, which is different from having been turned off')
        }
        elseif ($locationMasterSwitch -ne 1) {
            $findings.Add("BROKEN LINK: the location master switch (lfsvc Configuration Status) is $locationMasterSwitch")
        }
        if ($null -eq $sensorPermissionState) {
            $findings.Add('BROKEN LINK: SensorPermissionState is missing entirely')
        }
        elseif ($sensorPermissionState -ne 1) {
            $findings.Add("BROKEN LINK: SensorPermissionState is $sensorPermissionState, location is blocked at the sensor override")
        }
        if ($locationConsent -eq 'Deny') {
            $findings.Add('BROKEN LINK: the CapabilityAccessManager consent store denies location')
        }
        if ($locationGpoDisabled -eq 1 -or $locationProviderGpoDisabled -eq 1) {
            $findings.Add('BROKEN LINK: Group Policy turns off location or the Windows Location Provider. A local registry fix will be reverted on the next gpupdate')
        }
        if ($mdmAllowLocation -eq 0 -or $mdmLetAppsAccessLocation -eq 2) {
            $findings.Add('BROKEN LINK: MDM policy denies location. Exclude the device group from that Intune profile, do not create a competing one')
        }
        if ($localServiceHasTimeZoneRight -eq $false) {
            $findings.Add('BROKEN LINK: LOCAL SERVICE does not hold SeTimeZonePrivilege, so tzautoupdate can resolve the zone but not apply it')
        }
        if ($autoTimeZoneCanRun -and -not $hasWifiAdapter) {
            $findings.Add('No Wi-Fi radio present, so positioning falls back to IP geolocation and follows the internet egress point')
        }
        elseif ($autoTimeZoneCanRun -and -not $wifiRadioEnabled) {
            $findings.Add('Wi-Fi radio is disabled, so positioning falls back to IP geolocation. Windows can scan BSSIDs on a wired device, but only with the radio on')
        }
        if ($locationEndpointReachable -eq $false) {
            $findings.Add('inference.location.live.net is not reachable on TCP 443. On a proxied device this can be a false alarm, on a direct device it explains the failure')
        }
        if ($autoTimeZoneCanRun) {
            $findings.Add('Automatic time zone chain looks intact')
        }
        else {
            $findings.Add('Automatic time zone is not effective, so the zone stays at whatever provisioning or policy left behind')
        }
        if ($dynamicDstDisabled -eq 1) {
            $findings.Add('Dynamic daylight saving is disabled, DST transitions will not be applied')
        }
        if ($timeSource -and $timeSource -match 'Local CMOS Clock|Free-running') {
            $findings.Add("Windows Time is not synchronising with a real source (Source = $timeSource)")
        }

        [pscustomobject][ordered]@{
            ComputerName                 = $env:COMPUTERNAME
            # Emitted as strings on purpose. PowerShell remoting serialises DateTime with
            # an offset and the receiving session renders it in ITS OWN time zone, so a
            # DateTime here would show every remote machine at the caller's local time and
            # hide the very discrepancy this script exists to find.
            CollectedAtUtc               = $utcNow.ToString('yyyy-MM-dd HH:mm:ss') + 'Z'
            LocalTime                    = $localNow.ToString('yyyy-MM-dd HH:mm:ss')
            TimeZoneId                   = $timeZone.Id
            TimeZoneDisplayName          = $timeZone.DisplayName
            TimeZoneKeyName              = $timeZoneKeyName
            CurrentUtcOffsetHours        = [math]::Round($timeZone.GetUtcOffset($localNow).TotalHours, 2)
            IsDaylightSavingNow          = $timeZone.IsDaylightSavingTime($localNow)
            TimeZoneMatchesExpected      = $timeZoneMatchesExpected
            BiasMinutes                  = $bias
            ActiveTimeBiasMinutes        = $activeTimeBias
            DynamicDstDisabled           = $dynamicDstDisabled
            AutoTimeZoneState            = $autoTimeZoneState
            AutoTimeZoneCanRun           = $autoTimeZoneCanRun
            LfsvcStartType               = $lfsvcStartType
            LfsvcStatus                  = $lfsvcStatus
            LocationMasterSwitch         = $locationMasterSwitch
            SensorPermissionState        = $sensorPermissionState
            LocationConsent              = $locationConsent
            LocationDisabledByGpo        = $locationGpoDisabled
            LocationProviderDisabledByGpo = $locationProviderGpoDisabled
            LocationScriptingDisabledByGpo = $locationScriptingGpoDisabled
            MdmAllowLocation             = $mdmAllowLocation
            MdmLetAppsAccessLocation     = $mdmLetAppsAccessLocation
            MdmConfigureTimeZone         = $mdmTimeZone
            MdmWinningProvider           = $mdmTimeZoneProvider
            TimeZoneRightHolders         = $timeZoneRightHolders
            LocalServiceHasTimeZoneRight = $localServiceHasTimeZoneRight
            HasWifiAdapter               = $hasWifiAdapter
            WifiRadioEnabled             = $wifiRadioEnabled
            WifiConnected                = $wifiConnected
            LocationEndpointReachable    = $locationEndpointReachable
            TimeSource                   = $timeSource
            LastSuccessfulSync           = $lastSuccessfulSync
            PhaseOffset                  = $phaseOffset
            NtpServer                    = $ntpServer
            NtpType                      = $ntpType
            Manufacturer                 = $computerSystem.Manufacturer
            Model                        = $computerSystem.Model
            IsPortable                   = $isPortable
            PublicIp                     = $publicIp
            PublicIpCountry              = $publicIpCountry
            PublicIpCity                 = $publicIpCity
            PublicIpOrg                  = $publicIpOrg
            RecentTimeChanges            = $recentTimeChanges
            Findings                     = ($findings -join ' | ')
        }
    }
}

process {
    if ($ComputerName) {
        foreach ($computer in $ComputerName) {
            if (-not [string]::IsNullOrWhiteSpace($computer)) {
                $targetList.Add($computer.Trim())
            }
        }
    }
}

end {
    try {
        # Build the argument array first. Inline casts in -ArgumentList are parsed in
        # argument mode and would arrive as literal strings.
        $remoteArguments = @(
            $ExpectedTimeZoneId,
            [bool]$IncludePublicIpLookup.IsPresent,
            [bool]$IncludeUserRightsCheck.IsPresent,
            [bool]$IncludeTimeChangeEvents.IsPresent,
            [bool]$TestLocationEndpoint.IsPresent
        )

        $results = @()

        if ($targetList.Count -eq 0) {
            Write-Log "Collecting time zone diagnostics from $env:COMPUTERNAME"
            try {
                $results += & $diagnosticScriptBlock @remoteArguments
            }
            catch {
                Write-Log "Local collection failed: $($_.Exception.Message)" -Level Error
                return
            }
        }
        else {
            $uniqueTargets = $targetList.ToArray() | Select-Object -Unique
            Write-Log "Collecting time zone diagnostics from $($uniqueTargets.Count) computer(s)"

            $invokeParameters = @{
                ComputerName  = $uniqueTargets
                ScriptBlock   = $diagnosticScriptBlock
                ArgumentList  = $remoteArguments
                ErrorAction   = 'SilentlyContinue'
                ErrorVariable = 'remoteErrors'
            }
            if ($Credential -ne [System.Management.Automation.PSCredential]::Empty) {
                $invokeParameters['Credential'] = $Credential
            }

            $results += Invoke-Command @invokeParameters |
                Select-Object -Property * -ExcludeProperty PSComputerName, RunspaceId, PSShowComputerName

            foreach ($remoteError in $remoteErrors) {
                Write-Log "Unreachable or failed: $($remoteError.TargetObject) - $($remoteError.Exception.Message)" -Level Warning
            }
        }

        if ($ExportPath) {
            try {
                $exportDirectory = Split-Path -Path $ExportPath -Parent
                if ($exportDirectory -and -not (Test-Path -Path $exportDirectory)) {
                    New-Item -Path $exportDirectory -ItemType Directory -Force | Out-Null
                }
                $extension = [System.IO.Path]::GetExtension($ExportPath).ToLowerInvariant()
                if ($extension -eq '.json') {
                    $results | ConvertTo-Json -Depth 4 | Set-Content -Path $ExportPath -Encoding UTF8
                }
                else {
                    $results | Export-Csv -Path $ExportPath -NoTypeInformation -Encoding UTF8
                }
                Write-Log "Results written to $ExportPath" -Level Success
            }
            catch {
                Write-Log "Could not write export to '$ExportPath': $($_.Exception.Message)" -Level Warning
            }
        }

        Write-Log 'Completed successfully.' -Level Success
        return $results
    }
    catch {
        $errorMessage = "FATAL: Script execution failed - $($_.Exception.Message)"
        if ($null -ne $paths -and $null -ne $paths.LogFile) {
            Write-Log $errorMessage -Level Error
            Write-Log ('Error at line: {0}' -f $_.InvocationInfo.ScriptLineNumber) -Level Error
            Write-Log ('Stack trace: {0}' -f $_.ScriptStackTrace) -Level Error
        }
        else {
            Write-Host "$(Get-Date -Format o) [Error] $errorMessage" -ForegroundColor Red
        }
        throw
    }
}
