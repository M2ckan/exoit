#Requires -Version 5.1
#Requires -RunAsAdministrator

<#
.SYNOPSIS
    Read-only servicing triage for a host that fails to install a Cumulative Update.

.DESCRIPTION
    Collects everything needed to explain CBS_E_SOURCE_MISSING (0x800F081F) and
    friends. Makes NO changes - no DISM repair, no service edits, no registry writes.
    Safe to run on production during business hours.

    Run it on the failing host AND on a working one, then diff the two reports.
    The difference is the answer; the absolute values rarely are.

    Checks, in rough order of how often they explain 0x800F081F:
      1. Servicing source policy - "Specify settings for optional component
         installation and component repair". On a WSUS-managed host, repair is
         pinned to WSUS, which does NOT carry payload. This is the single most
         common cause on domain-joined servers, and it is a GPO, which is exactly
         the kind of thing prod and test share while a standalone dev box does not.
      2. Features in state DisabledWithPayloadRemoved - the CU must service them,
         cannot find the payload, and aborts.
      3. Packages stuck in a non-Installed state (Install Pending / Superseded /
         Partially Installed) from an earlier interrupted CU.
      4. pending.xml / SessionsPending.xml - a servicing transaction that never
         completed. Blocks every subsequent CU until it is resolved by a reboot.
      5. Servicing stack version vs the CU being offered.
      6. First error in CBS.log, not the last one. The last error is usually the
         rollback; the first one is the cause.

.PARAMETER Deep
    Also run DISM /Online /Cleanup-Image /AnalyzeComponentStore and /ScanHealth.
    Read-only but slow (5-20 minutes) and I/O heavy. Do not use during a backup
    window on a SQL host.

.PARAMETER CbsLines
    How many matching CBS.log lines to keep per pattern. Default 40.

.PARAMETER HistoryDays
    How many days back to look for Windows Update client failures and boot/shutdown
    events. Default 180, which reaches past a full patch quarter so the START of a
    failure series is visible, not just the tail.

.PARAMETER EventLimit
    Maximum number of update failure events to list in the report. The total count and
    the earliest/latest dates are always reported. Default 25.

.PARAMETER ReportPath
    Optional folder for the text report. When passed it wins over the standard report
    folder; otherwise the report goes to
    C:\ProgramData\Scripts\Reports\Get-ServicingHealth\yyyyMMdd\.

.PARAMETER LogRoot
    Root for log files.

.PARAMETER ExportRoot
    Root for exports. Not used by this script, present for the standard folder layout.

.PARAMETER ReportRoot
    Root for reports.

.EXAMPLE
    .\Get-ServicingHealth.ps1
    Fast pass, writes a report and returns an object.

.EXAMPLE
    .\Get-ServicingHealth.ps1 -Deep -ReportPath C:\Temp\triage
    Full pass, report in a folder (a network share also works) so prod/test/dev reports can be collected side by side for diffing.

.NOTES
    Author:     Marcus Mattsson
    Compliance: Level 1
    Standalone: Yes

    Read-only by design. No -WhatIf needed, and none offered.
#>

[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Host output in three places: the console report, echoed to the operator while it is also written to the report file; the console lines of Write-Log, which also writes them to the log file; and the fatal-error message when no log path exists yet. The host display is the intended output in each')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Generated Infra.Logging block, see the script standard')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'Generated Infra.Logging block, see the script standard')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingEmptyCatchBlock', '', Justification = 'Pending file rename operations are optional context; an unreadable value is deliberately skipped so the rest of the triage report still runs')]
[CmdletBinding()]
param(
    [switch] $Deep,

    [ValidateRange(5, 500)]
    [int]    $CbsLines = 40,

    # How far back to look for update failures. The default reaches past a full
    # patch quarter so the START of a failure series is visible, not just the tail.
    [ValidateRange(7, 3650)]
    [int]    $HistoryDays = 180,

    [ValidateRange(5, 500)]
    [int]    $EventLimit = 25,

    [ValidateNotNullOrEmpty()]
    [string] $ReportPath,

    [string] $LogRoot    = 'C:\ProgramData\Scripts\Logs',
    [string] $ExportRoot = 'C:\ProgramData\Scripts\Exports',
    [string] $ReportRoot = 'C:\ProgramData\Scripts\Reports'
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


Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$paths = $null
try {
    $paths = Initialize-ScriptPaths -LogRoot $LogRoot -ExportRoot $ExportRoot -ReportRoot $ReportRoot
    Write-Log "Starting $($MyInvocation.MyCommand.Path)"

    # -ReportPath is an optional override that wins over the standard report folder.
    if (-not $PSBoundParameters.ContainsKey('ReportPath')) {
        $ReportPath = $paths.ReportDir
    }

    $stamp  = Get-Date -Format 'yyyyMMdd-HHmmss'
    if (-not (Test-Path -LiteralPath $ReportPath)) {
        New-Item -Path $ReportPath -ItemType Directory -Force | Out-Null
    }
    $report = Join-Path $ReportPath "ServicingHealth_$($env:COMPUTERNAME)_$stamp.txt"
    $out    = New-Object System.Collections.Generic.List[string]

    function Add-Line {
        param([string] $Text = '')
        $out.Add($Text) | Out-Null
        Write-Host $Text
    }

    function Add-Section {
        param([Parameter(Mandatory)][string] $Title)
        Add-Line ''
        Add-Line ('=' * 78)
        Add-Line "  $Title"
        Add-Line ('=' * 78)
    }

    $findings = New-Object System.Collections.Generic.List[string]
    function Add-Finding {
        param([Parameter(Mandatory)][string] $Text)
        $findings.Add($Text) | Out-Null
    }

    #region 0 - Identity ----------------------------------------------------------

    Add-Section 'HOST'

    $cv  = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $ubr = if ($cv.PSObject.Properties.Name -contains 'UBR') { $cv.UBR } else { '?' }

    Add-Line "Computer        : $env:COMPUTERNAME"
    Add-Line "Collected       : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')"
    Add-Line "Product         : $($cv.ProductName)"
    Add-Line "DisplayVersion  : $(if ($cv.PSObject.Properties.Name -contains 'DisplayVersion') { $cv.DisplayVersion } else { $cv.ReleaseId })"
    Add-Line "Build           : $($cv.CurrentBuildNumber).$ubr"
    Add-Line "InstallDate     : $([DateTimeOffset]::FromUnixTimeSeconds($cv.InstallDate).ToLocalTime().ToString('yyyy-MM-dd'))"

    try {
        $cs = Get-CimInstance Win32_ComputerSystem
        Add-Line "Domain          : $($cs.Domain)  (PartOfDomain: $($cs.PartOfDomain))"
        Add-Line "Model           : $($cs.Manufacturer) $($cs.Model)"
    } catch { Add-Line "Domain          : <query failed: $($_.Exception.Message)>" }

    #endregion

    #region 1 - Servicing source policy -------------------------------------------

    Add-Section '1. SERVICING SOURCE POLICY  (top cause of 0x800F081F on managed hosts)'

    $servicingKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Servicing'
    if (Test-Path -LiteralPath $servicingKey) {
        $sp = Get-ItemProperty -LiteralPath $servicingKey
        foreach ($n in @('LocalSourcePath', 'RepairContentServerSource', 'UseWindowsUpdate')) {
            $v = if ($sp.PSObject.Properties.Name -contains $n) { $sp.$n } else { '<not set>' }
            Add-Line ("  {0,-28}: {1}" -f $n, $v)
        }

        if ($sp.PSObject.Properties.Name -contains 'RepairContentServerSource') {
            switch ([int]$sp.RepairContentServerSource) {
                1 { Add-Finding 'RepairContentServerSource = 1 (WSUS only). WSUS does not host repair payload - DISM /RestoreHealth and any CU needing payload WILL fail with 0x800F081F. If a working host does not have this value, compare this setting first.' }
                2 { Add-Line   '  -> 2 = Windows Update. Repair payload can be fetched from MU.' }
                0 { Add-Finding 'RepairContentServerSource = 0. Repair from Windows Update is disabled; only LocalSourcePath will be used.' }
            }
        }
        if ($sp.PSObject.Properties.Name -contains 'UseWindowsUpdate' -and [int]$sp.UseWindowsUpdate -eq 2) {
            Add-Finding 'UseWindowsUpdate = 2 - "Never attempt to download payload from Windows Update" is enforced by GPO.'
        }
    } else {
        Add-Line '  Policies\Servicing key not present - no optional component policy applied.'
    }

    $auKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    if (Test-Path -LiteralPath $auKey) {
        Add-Line ''
        Add-Line '  WSUS / AU policy:'
        $wu = Get-ItemProperty -LiteralPath $auKey -ErrorAction SilentlyContinue
        foreach ($n in @('WUServer', 'WUStatusServer', 'TargetGroup', 'DoNotConnectToWindowsUpdateInternetLocations')) {
            if ($wu -and $wu.PSObject.Properties.Name -contains $n) {
                Add-Line ("    {0,-45}: {1}" -f $n, $wu.$n)
            }
        }
        $auSub = Join-Path $auKey 'AU'
        if (Test-Path -LiteralPath $auSub) {
            $au = Get-ItemProperty -LiteralPath $auSub
            foreach ($n in @('UseWUServer', 'NoAutoUpdate', 'AUOptions')) {
                if ($au.PSObject.Properties.Name -contains $n) {
                    Add-Line ("    {0,-45}: {1}" -f $n, $au.$n)
                }
            }
        }
        if ($wu -and $wu.PSObject.Properties.Name -contains 'DoNotConnectToWindowsUpdateInternetLocations' -and
            [int]$wu.DoNotConnectToWindowsUpdateInternetLocations -eq 1) {
            Add-Finding 'DoNotConnectToWindowsUpdateInternetLocations = 1 - the host cannot reach MU for repair payload even if RepairContentServerSource allows it.'
        }
    } else {
        Add-Line '  No WSUS policy present (host talks to Microsoft Update directly).'
    }

    #endregion

    #region 2 - Payload-removed features ------------------------------------------

    Add-Section '2. FEATURES WITH PAYLOAD REMOVED'

    try {
        $removed = @(Get-WindowsOptionalFeature -Online |
                     Where-Object { $_.State -eq 'DisabledWithPayloadRemoved' })
        if ($removed.Count -eq 0) {
            Add-Line '  None. Good.'
        } else {
            Add-Line "  $($removed.Count) feature(s) with payload removed:"
            $removed | Sort-Object FeatureName | ForEach-Object { Add-Line "    $($_.FeatureName)" }
            Add-Finding "$($removed.Count) optional feature(s) are DisabledWithPayloadRemoved. If the CU services any of them it aborts with 0x800F081F unless a matching source is supplied."
        }
    } catch {
        Add-Line "  <Get-WindowsOptionalFeature failed: $($_.Exception.Message)>"
    }

    #endregion

    #region 3 - Package state -----------------------------------------------------

    Add-Section '3. PACKAGES NOT IN A CLEAN INSTALLED STATE'

    try {
        $all = @(Get-WindowsPackage -Online)

        # Only these states mean an incomplete transaction. 'Staged' does NOT:
        # a FeaturePack that is present in the store but not enabled sits at Staged
        # on a perfectly healthy host, and flagging it produces a finding that sends
        # you chasing optional components that were never the problem.
        $badStates = @('InstallPending', 'UninstallPending', 'PartiallyInstalled')
        $pkgs      = @($all | Where-Object { $_.PackageState -in $badStates })
        $staged    = @($all | Where-Object { $_.PackageState -eq 'Staged' })

        if ($pkgs.Count -eq 0) {
            Add-Line '  None. Good.'
        } else {
            $pkgs | Sort-Object PackageState, PackageName | ForEach-Object {
                Add-Line ("    {0,-22} {1}" -f $_.PackageState, $_.PackageName)
            }
            Add-Finding "$($pkgs.Count) package(s) are in an incomplete state ($($badStates -join ' / ')). A prior servicing transaction did not finish; it blocks the new one."
        }

        if ($staged.Count -gt 0) {
            Add-Line ''
            Add-Line "  Staged ($($staged.Count)) - informational, NOT a fault. These are components"
            Add-Line '  present in the store but not enabled, which is the normal resting state for'
            Add-Line '  optional features whose role is not installed:'
            $staged | Sort-Object PackageName | Select-Object -First 15 | ForEach-Object {
                Add-Line ("    {0,-14} {1}" -f $_.ReleaseType, $_.PackageName)
            }
            if ($staged.Count -gt 15) { Add-Line "    ... and $($staged.Count - 15) more" }
        }

        $ssu = @($all |
                 Where-Object { $_.PackageName -like '*ServicingStack*' -and $_.PackageState -eq 'Installed' } |
                 Sort-Object PackageName -Descending | Select-Object -First 3)
        if ($ssu.Count -gt 0) {
            Add-Line ''
            Add-Line '  Servicing stack packages installed:'
            $ssu | ForEach-Object { Add-Line "    $($_.PackageName)" }
        }
    } catch {
        Add-Line "  <Get-WindowsPackage failed: $($_.Exception.Message)>"
    }

    #endregion

    #region 4 - Pending transactions ----------------------------------------------

    Add-Section '4. PENDING SERVICING TRANSACTIONS'

    $pendingFiles = @(
        (Join-Path $env:SystemRoot 'WinSxS\pending.xml'),
        (Join-Path $env:SystemRoot 'WinSxS\pending.xml.bad'),
        (Join-Path $env:SystemRoot 'WinSxS\reboot.xml'),
        (Join-Path $env:SystemRoot 'servicing\Sessions\SessionsPending.xml')
    )
    $anyPending = $false
    foreach ($f in $pendingFiles) {
        if (Test-Path -LiteralPath $f) {
            $fi = Get-Item -LiteralPath $f -Force
            Add-Line ("  PRESENT  {0}  ({1:N0} bytes, modified {2:yyyy-MM-dd HH:mm})" -f $f, $fi.Length, $fi.LastWriteTime)
            $anyPending = $true
        }
    }
    if (-not $anyPending) { Add-Line '  No pending.xml / SessionsPending.xml. Good.' }
    else { Add-Finding 'A pending servicing transaction exists. Reboot first; if it survives a reboot the store needs repair before any CU will install.' }

    $rebootKeys = @{
        'CBS RebootPending'      = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
        'WU RebootRequired'      = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
        'CBS PackagesPending'    = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending'
    }
    Add-Line ''
    foreach ($k in $rebootKeys.GetEnumerator()) {
        Add-Line ("  {0,-22}: {1}" -f $k.Key, $(if (Test-Path -LiteralPath $k.Value) { 'PRESENT' } else { '-' }))
    }

    try {
        $sm = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction Stop
        if ($sm.PSObject.Properties.Name -contains 'PendingFileRenameOperations') {
            # REG_MULTI_SZ of source/destination PAIRS - an empty destination means
            # delete-on-reboot. Counting raw elements double-reports every operation,
            # so count sources instead and show them: most are third-party installer
            # cruft (Edge, agents) and have nothing to do with servicing.
            $ops = @($sm.PendingFileRenameOperations | Where-Object { $_ })
            Add-Line "  PendingFileRenameOps  : $($ops.Count) operation(s)"
            foreach ($o in ($ops | Select-Object -First 10)) {
                Add-Line "      $o"
            }
            if ($ops.Count -gt 10) { Add-Line "      ... and $($ops.Count - 10) more" }
            Add-Line '      (these clear on the next reboot; only CBS RebootPending blocks servicing)'
        } else {
            Add-Line '  PendingFileRenameOps  : -'
        }
    } catch {
        # Deliberately ignored: this section is optional context, and a registry read failure must not stop the triage report.
    }

    #endregion

    #region 5 - Update history ----------------------------------------------------

    Add-Section '5. RECENT UPDATE FAILURES'

    try {
        $since = (Get-Date).AddDays(-$HistoryDays)
        Add-Line "  Window: $($since.ToString('yyyy-MM-dd')) -> now ($HistoryDays days)"

        $all = @(Get-WinEvent -FilterHashtable @{
                     LogName      = 'System'
                     Id           = 20, 24, 25, 31, 34, 35
                     ProviderName = 'Microsoft-Windows-WindowsUpdateClient'
                     StartTime    = $since
                 } -ErrorAction Stop |
                 Where-Object { $_.LevelDisplayName -in 'Error', 'Warning' } |
                 Sort-Object TimeCreated)

        if ($all.Count -eq 0) {
            Add-Line "  No WindowsUpdateClient errors in the last $HistoryDays days."
        } else {
            # State the true extent BEFORE truncating. A capped list that does not say
            # it is capped reads as "this is the full history" and produces confident
            # claims about dates that were never in evidence.
            $first = $all[0].TimeCreated
            $last  = $all[-1].TimeCreated
            Add-Line "  $($all.Count) error/warning event(s) found."
            Add-Line ("  EARLIEST: {0:yyyy-MM-dd HH:mm}    LATEST: {1:yyyy-MM-dd HH:mm}" -f $first, $last)

            if ($first -gt $since.AddDays(1)) {
                Add-Line '  NOTE: the earliest event is inside the window, so this is the full'
                Add-Line '        history for the period - nothing older was cut off.'
            } else {
                Add-Line "  NOTE: the earliest event sits at the edge of the window. Older failures"
                Add-Line "        may exist. Re-run with a larger -HistoryDays to establish the start."
            }

            $show = @($all | Sort-Object TimeCreated -Descending | Select-Object -First $EventLimit)
            Add-Line ''
            Add-Line "  Showing the $($show.Count) most recent of $($all.Count):"
            foreach ($e in $show) {
                Add-Line ("    {0:yyyy-MM-dd HH:mm}  id={1}  {2}" -f $e.TimeCreated, $e.Id, ($e.Message -replace '\s+', ' ').Trim())
            }
            if ($all.Count -gt $show.Count) {
                Add-Line "    ... $($all.Count - $show.Count) older event(s) NOT shown - raise -EventLimit to see them"
            }
        }
    } catch [Exception] {
        if ($_.Exception.Message -match 'No events were found') {
            Add-Line "  No WindowsUpdateClient errors in the last $HistoryDays days."
        } else {
            Add-Line "  <event query failed: $($_.Exception.Message)>"
        }
    }

    Add-Line ''
    Add-Line '  Boot / shutdown history (was the host even powered on?):'
    try {
        $boots = @(Get-WinEvent -FilterHashtable @{
                       LogName   = 'System'
                       Id        = 6005, 6006, 6008
                       StartTime = (Get-Date).AddDays(-$HistoryDays)
                   } -ErrorAction Stop | Sort-Object TimeCreated -Descending | Select-Object -First 12)
        if ($boots.Count -eq 0) {
            Add-Line '    No boot/shutdown events in the window.'
        } else {
            foreach ($b in $boots) {
                $what = switch ($b.Id) { 6005 { 'started' } 6006 { 'clean shutdown' } 6008 { 'UNEXPECTED shutdown' } }
                Add-Line ("    {0:yyyy-MM-dd HH:mm}  {1}" -f $b.TimeCreated, $what)
            }
        }
    } catch {
        Add-Line '    No boot/shutdown events in the window.'
    }

    Add-Line ''
    Add-Line '  Last 8 installed hotfixes:'
    try {
        Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 8 | ForEach-Object {
            Add-Line ("    {0,-12} {1:yyyy-MM-dd}  {2}" -f $_.HotFixID, $_.InstalledOn, $_.Description)
        }
    } catch { Add-Line "    <Get-HotFix failed: $($_.Exception.Message)>" }

    #endregion

    #region 6 - CBS log -----------------------------------------------------------

    Add-Section '6. CBS.LOG  (first error is the cause; last error is usually the rollback)'

    $cbsDir = Join-Path $env:SystemRoot 'Logs\CBS'
    $cbs    = Join-Path $cbsDir 'CBS.log'

    if (Test-Path -LiteralPath $cbs) {
        $fi = Get-Item -LiteralPath $cbs
        Add-Line ("  CBS.log: {0:N1} MB, last write {1:yyyy-MM-dd HH:mm}" -f ($fi.Length / 1MB), $fi.LastWriteTime)

        # Search the active log AND the rotated persist logs. On a host that has retried
        # a CU repeatedly, CBS.log holds only the newest fragment and reports "no matches"
        # while a 100 MB+ CbsPersist_*.log holds every relevant line.
        $searchFiles = @($cbs)
        $searchFiles += @(Get-ChildItem -LiteralPath $cbsDir -Filter 'CbsPersist_*.log' -ErrorAction SilentlyContinue |
                          Sort-Object LastWriteTime -Descending | Select-Object -First 3 |
                          Select-Object -ExpandProperty FullName)
        Add-Line "  Searching $($searchFiles.Count) log file(s) including rotated persist logs"

        $patterns = [ordered]@{
            'Store corruption / missing manifest (0x800F0831)' =
                'Store corruption, manifest missing for package|Mark store corruption flag because of package|Failed to resolve package|0x800f0831|CBS_E_STORE_CORRUPTION'
            'Missing source / payload (0x800F081F)' =
                '0x800f081f|CBS_E_SOURCE_MISSING|Failed to find the source|source file could not be found'
            'Missing assembly (0x80073701)' =
                'ERROR_SXS_ASSEMBLY_MISSING|0x80073701|0x80073712'
        }

        foreach ($p in $patterns.GetEnumerator()) {
            Add-Line ''
            Add-Line "  --- $($p.Key) ---"
            try {
                $hits = @(Select-String -LiteralPath $searchFiles -Pattern $p.Value -ErrorAction SilentlyContinue |
                          Select-Object -First $CbsLines)
                if ($hits.Count -eq 0) {
                    Add-Line '    (no matches)'
                } else {
                    foreach ($h in $hits) { Add-Line "    $($h.Line.Trim())" }
                    if ($p.Key -like 'Store corruption*') {
                        Add-Finding "CBS reports store corruption / a missing manifest ($($hits.Count)+ entries). This is the ROOT cause; any 0x800F081F alongside it is the follow-on failure to self-heal. Run Find-CbsStoreCorruption.ps1 to extract the package name."
                    }
                }
            } catch {
                Add-Line "    <search failed: $($_.Exception.Message)>"
            }
        }

        $persist = @(Get-ChildItem -LiteralPath $cbsDir -Filter 'CbsPersist_*.log' -ErrorAction SilentlyContinue |
                     Sort-Object LastWriteTime -Descending | Select-Object -First 5)
        if ($persist.Count -gt 0) {
            Add-Line ''
            Add-Line '  Archived CBS logs (search these for the May attempt):'
            $persist | ForEach-Object { Add-Line ("    {0}  {1:yyyy-MM-dd HH:mm}  {2:N1} MB" -f $_.Name, $_.LastWriteTime, ($_.Length / 1MB)) }
        }
    } else {
        Add-Line '  CBS.log not found.'
    }

    #endregion

    #region 7 - Optional deep scan ------------------------------------------------

    if ($Deep) {
        Add-Section '7. COMPONENT STORE  (DISM, read-only)'

        Add-Line '  Running /AnalyzeComponentStore ...'
        $a = & dism.exe /Online /Cleanup-Image /AnalyzeComponentStore 2>&1
        ($a | Out-String) -split "`r?`n" | Where-Object { $_.Trim() } | ForEach-Object { Add-Line "    $_" }

        Add-Line ''
        Add-Line '  Running /ScanHealth (this does not modify anything) ...'
        $s = & dism.exe /Online /Cleanup-Image /ScanHealth 2>&1
        ($s | Out-String) -split "`r?`n" | Where-Object { $_.Trim() } | ForEach-Object { Add-Line "    $_" }
    } else {
        Add-Section '7. COMPONENT STORE'
        Add-Line '  Skipped. Re-run with -Deep for /AnalyzeComponentStore and /ScanHealth.'
    }

    #endregion

    #region Summary ---------------------------------------------------------------

    Add-Section 'FINDINGS'

    if ($findings.Count -eq 0) {
        Add-Line '  Nothing conclusive from the fast checks. Diff this report against a host'
        Add-Line '  where the CU installs, and re-run with -Deep.'
    } else {
        $i = 1
        foreach ($f in $findings) {
            Add-Line "  [$i] $f"
            $i++
        }
    }

    Add-Line ''
    Add-Line "Report: $report"

    Set-Content -LiteralPath $report -Value $out -Encoding UTF8
    Write-Log "Report written to $report" -Level Success
    Write-Log "$($findings.Count) finding(s)"
    Write-Log 'Completed successfully.' -Level Success

    [pscustomobject]@{
        ComputerName = $env:COMPUTERNAME
        Build        = "$($cv.CurrentBuildNumber).$ubr"
        Findings     = $findings.ToArray()
        ReportPath   = $report
    }

    #endregion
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
