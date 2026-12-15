#Requires -Version 5.1
#Requires -Modules ActiveDirectory

<#
.SYNOPSIS
    Finds stale computer accounts in Active Directory, disables them in capped waves and,
    in a separate later run, removes the ones this script disabled.

.DESCRIPTION
    Two modes, never in the same run.

    Disable mode (default):
      1. Finds enabled computers whose LastLogonDate AND PasswordLastSet are both older
         than -InactiveDays (default 180). Two signals on purpose: a machine that still
         rotates its computer password is alive even when nobody signs in at it.
      2. Excludes domain controllers and read-only DCs (primaryGroupID 516 / 521),
         failover cluster objects, and every computer that registers a service principal
         name beyond the Windows defaults (HOST/, RestrictedKrbHost/, TERMSRV/, WSMAN/).
         Those are Kerberos targets that never sign in themselves; check DC event 4769
         for them by hand before touching them.
      3. Writes a CSV report of every match with the decision and reason per computer,
         and a timestamped before-file (JSON, the full objects) of the ones about to
         change. The log states the rollback command that restores from that file.
      4. Stops without changing anything when more candidates than -MaxObjects remain
         (default 50). There is no silent override: narrow the scope or raise -MaxObjects
         deliberately after reading the report.
      5. Disables each candidate inside ShouldProcess, prepends a dated note to its
         description (the old description is kept after it), and records the computer
         in the state file that the removal mode reads.

    Remove mode (-Remove):
      Reads the state file, takes the computers this script disabled at least -GraceDays
      ago (default 30) that are still disabled, writes a before-file, and removes them
      inside ShouldProcess, capped by -MaxObjects. A computer that somebody re-enabled in
      the meantime is left alone and dropped from the state file: somebody needed it.
      Requires the AD Recycle Bin, because Restore-ADObject is the rollback; pass
      -AllowWithoutRecycleBin to proceed anyway, accepting that rollback then means
      re-joining the machine.

    Report only (-ReportOnly): runs the search and writes the report, changes nothing.

    There are no interactive prompts of its own. ConfirmImpact is High, so every disable
    and every removal prompts through ShouldProcess unless -Confirm:$false is passed,
    and -WhatIf shows the whole plan including the before-file.

    Computers that have never signed in or never set a password are not matched.

.PARAMETER InactiveDays
    Days since both the last logon and the last password set before a computer counts as
    stale. Default: 180.

.PARAMETER SearchBase
    Distinguished name of the OU to search. When omitted, the whole domain is searched.

.PARAMETER ReportOnly
    Write the report and stop. Nothing is disabled. -SkipDisable is accepted as an alias.

.PARAMETER Remove
    Removal mode: delete the computers this script disabled at least -GraceDays ago.

.PARAMETER GraceDays
    Days a computer must have been disabled by this script before -Remove deletes it.
    Default: 30.

.PARAMETER AllowWithoutRecycleBin
    With -Remove, proceed although the AD Recycle Bin is not enabled. Without the Recycle
    Bin a removed computer cannot be restored with Restore-ADObject.

.PARAMETER MaxObjects
    Most computers one run may disable or remove. Default: 50. A run that would exceed it
    stops before any change and says so.

.PARAMETER LogRoot
    Root folder for log files. The log is written to
    <LogRoot>\Remove-StaleADComputers\yyyyMMdd\.

.PARAMETER ExportRoot
    Root folder for exports. The before-files are written to
    <ExportRoot>\Remove-StaleADComputers\yyyyMMdd\StaleComputers_before_<stamp>.json
    (disable mode) and RemovedComputers_before_<stamp>.json (remove mode).

.PARAMETER ReportRoot
    Root folder for reports. The CSV of every match and its decision is written to
    <ReportRoot>\Remove-StaleADComputers\yyyyMMdd\StaleComputers_<stamp>.csv.

.PARAMETER StateRoot
    Root folder for state kept between runs. The list of computers this script disabled,
    read by -Remove, is <StateRoot>\Remove-StaleADComputers\disabled-computers.json.

.EXAMPLE
    .\Remove-StaleADComputers.ps1 -ReportOnly
    Lists stale computers, with the exclusion reason per computer, and changes nothing.

.EXAMPLE
    .\Remove-StaleADComputers.ps1 -SearchBase 'OU=Workstations,DC=contoso,DC=com' -WhatIf
    Shows which workstations would be disabled and writes the before-file.

.EXAMPLE
    .\Remove-StaleADComputers.ps1 -SearchBase 'OU=Workstations,DC=contoso,DC=com' -Confirm:$false
    Disables up to 50 stale workstations without a prompt per computer.

.EXAMPLE
    .\Remove-StaleADComputers.ps1 -Remove -WhatIf
    Shows which of the computers disabled by an earlier run have passed the grace period.

.NOTES
    Author:     Marcus Mattsson
    Compliance: Level 2
    Standalone: Yes
    Changes:    Disables stale AD computer accounts and prepends a dated note to their
                description; with -Remove, deletes the computers this script disabled at
                least GraceDays ago

    Requires the ActiveDirectory module (RSAT) and rights to disable, modify and delete
    the computer objects. Standalone because it runs on a domain controller or management
    server where this repository is absent.

    State file: C:\ProgramData\Scripts\State\Remove-StaleADComputers\disabled-computers.json

    Disable mode writes the state file after each computer it disables. A run that stops
    part-way (Ctrl+C at a confirmation prompt, a closed window) has recorded the computers
    it finished, and a later -Remove run deletes them after the grace period like any other.

    When the disable succeeds but the description write or the state file write fails, the
    log says "Failed to disable" although the computer is disabled, and it is not recorded
    in the state file: a later -Remove run does not delete it. It is in that run's
    before-file.

    The date the log names for the -Remove run is 30 days ahead, the default -GraceDays,
    whatever -GraceDays the later removal run uses.
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Console echo of the log line and the fatal-error fallback when logging itself failed; the host display is the intended output')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Generated Infra.Logging block, see the script standard')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'Generated Infra.Logging block, see the script standard')]
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', DefaultParameterSetName = 'Disable')]
param(
    [Parameter(ParameterSetName = 'Disable')]
    [ValidateRange(1, 3650)]
    [int]$InactiveDays = 180,

    [Parameter(ParameterSetName = 'Disable')]
    [string]$SearchBase,

    [Parameter(ParameterSetName = 'Disable')]
    [Alias('SkipDisable')]
    [switch]$ReportOnly,

    [Parameter(Mandatory, ParameterSetName = 'Remove')]
    [switch]$Remove,

    [Parameter(ParameterSetName = 'Remove')]
    [ValidateRange(1, 3650)]
    [int]$GraceDays = 30,

    [Parameter(ParameterSetName = 'Remove')]
    [switch]$AllowWithoutRecycleBin,

    [ValidateRange(1, 1000)]
    [int]$MaxObjects = 50,

    [string]$LogRoot    = 'C:\ProgramData\Scripts\Logs',
    [string]$ExportRoot = 'C:\ProgramData\Scripts\Exports',
    [string]$ReportRoot = 'C:\ProgramData\Scripts\Reports',
    [string]$StateRoot  = 'C:\ProgramData\Scripts\State'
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

# Service classes every domain-joined Windows computer registers on its own. Anything
# else (MSSQLSvc/, HTTP/, ldap/, cifs/ on a cluster name, ...) marks a Kerberos target
# that other machines authenticate to without the account ever signing in itself.
$script:DefaultSpnClasses = @('HOST', 'RestrictedKrbHost', 'TERMSRV', 'WSMAN')

$script:ComputerProperties = @(
    'Name', 'DNSHostName', 'DistinguishedName', 'ObjectGUID', 'SID', 'Enabled',
    'LastLogonDate', 'PasswordLastSet', 'OperatingSystem', 'OperatingSystemVersion',
    'Description', 'Created', 'whenChanged', 'PrimaryGroupID', 'ServicePrincipalName'
)

function Get-ExclusionReason {
    <#
    .SYNOPSIS
        Returns why a stale computer must not be touched, or $null when it may be.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] $Computer)

    $primaryGroup = [int]$Computer.PrimaryGroupID
    if ($primaryGroup -eq 516) { return 'Domain controller (primaryGroupID 516)' }
    if ($primaryGroup -eq 521) { return 'Read-only domain controller (primaryGroupID 521)' }

    $spns = @($Computer.ServicePrincipalName | ForEach-Object { [string]$_ })
    $description = [string]$Computer.Description

    if (($spns -match 'MSClusterVirtualServer|MSServerCluster').Count -gt 0 -or
        $description -eq 'Failover cluster virtual network name account') {
        return 'Failover cluster object'
    }

    $foreign = @($spns | Where-Object {
        $class = ($_ -split '/', 2)[0]
        $class -notin $script:DefaultSpnClasses
    })
    if ($foreign.Count -gt 0) {
        return 'SPN target, verify event 4769 first: {0}' -f ($foreign -join ', ')
    }

    return $null
}

function ConvertTo-PlainRecord {
    <#
    .SYNOPSIS
        Flattens an ADComputer into plain values so it survives ConvertTo-Json and reads
        back with ConvertFrom-Json for the rollback.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([Parameter(Mandatory)] $Computer)

    $record = [ordered]@{}
    foreach ($name in $script:ComputerProperties) {
        $value = $null
        if ($Computer.PSObject.Properties[$name]) { $value = $Computer.$name }

        if ($null -eq $value) { $record[$name] = $null }
        elseif ($value -is [datetime]) { $record[$name] = $value.ToString('o') }
        elseif ($value -is [bool] -or $value -is [int] -or $value -is [long]) { $record[$name] = $value }
        elseif ($value -is [string]) { $record[$name] = $value }
        elseif ($value -is [System.Collections.IEnumerable]) { $record[$name] = @($value | ForEach-Object { [string]$_ }) }
        else { $record[$name] = [string]$value }
    }
    $dn = [string]$Computer.DistinguishedName
    $record['ParentOU'] = if ($dn -match '^[^,]+,(.+)$') { $Matches[1] } else { $null }
    return $record
}

function Read-StateFile {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string]$Path)

    $entries = [System.Collections.Generic.List[object]]::new()
    if (-not (Test-Path -LiteralPath $Path)) { return , $entries }

    $raw = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
    if ([string]::IsNullOrWhiteSpace($raw)) { return , $entries }
    foreach ($entry in @($raw | ConvertFrom-Json)) { $entries.Add($entry) }
    return , $entries
}

function Write-StateFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string]$Path,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]]$Entries
    )

    $directory = Split-Path -Path $Path -Parent
    if (-not (Test-Path -LiteralPath $directory)) {
        $null = New-Item -Path $directory -ItemType Directory -Force -WhatIf:$false
    }
    # Bookkeeping about changes that already happened, never a change itself, so it is
    # written regardless of -WhatIf. Callers only reach here after a live change.
    ConvertTo-Json -InputObject @($Entries) -Depth 5 |
        Set-Content -LiteralPath $Path -Encoding UTF8 -WhatIf:$false
}

function Write-BeforeFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string]$Path,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]]$Computers
    )

    $records = @($Computers | ForEach-Object { ConvertTo-PlainRecord -Computer $_ })
    # A read of current state, so it is written under -WhatIf as well: the dry run must
    # show exactly what the live run would save, and -WhatIf:$false keeps the dry run
    # from swallowing it.
    ConvertTo-Json -InputObject $records -Depth 5 |
        Set-Content -LiteralPath $Path -Encoding UTF8 -WhatIf:$false
}

function Test-ObjectCap {
    <#
    .SYNOPSIS
        Enforces -MaxObjects. Throws on a live run, warns and continues under -WhatIf so
        the dry run still shows the whole plan.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [int]$Count,
        [Parameter(Mandatory)] [int]$Cap,
        [Parameter(Mandatory)] [string]$Action,
        [Parameter(Mandatory)] [string]$ReportPath
    )

    if ($Count -le $Cap) { return }
    $message = ('STOP: {0} computers would be {1}, more than -MaxObjects {2}. Nothing was changed. ' +
                'Narrow the scope (-SearchBase, a higher -InactiveDays) or rerun with a deliberately ' +
                'higher -MaxObjects after reading the report: {3}') -f $Count, $Action, $Cap, $ReportPath
    if ($WhatIfPreference) {
        Write-Log "WhatIf: $message" -Level Warning
        return
    }
    throw $message
}

$paths = $null
try {
    $paths = Initialize-ScriptPaths -LogRoot $LogRoot -ExportRoot $ExportRoot -ReportRoot $ReportRoot -StateRoot $StateRoot
    $stamp     = $paths.Timestamp
    $stateFile = Join-Path $paths.StateDir 'disabled-computers.json'

    Write-Log '========================================'
    Write-Log 'Stale AD Computer Cleanup'
    Write-Log '========================================'
    Write-Log "Log file:    $($paths.LogFile)"
    Write-Log "Mode:        $(if ($Remove) { 'Remove' } elseif ($ReportOnly) { 'Report only' } else { 'Disable' })"
    Write-Log "Max objects: $MaxObjects"
    if ($WhatIfPreference) {
        Write-Log 'Running with -WhatIf: nothing will be disabled or removed' -Level Warning
    }

    Import-Module ActiveDirectory -ErrorAction Stop

    if ($Remove) {
        #region Remove mode
        Write-Log "Grace period: $GraceDays days"
        Write-Log "State file:  $stateFile"

        $state = Read-StateFile -Path $stateFile
        if ($state.Count -eq 0) {
            Write-Log 'The state file is empty or missing: no computer disabled by this script awaits removal.' -Level Success
            return
        }
        Write-Log "Computers disabled by earlier runs: $($state.Count)"

        $recycleBin = Get-ADOptionalFeature -Filter "Name -eq 'Recycle Bin Feature'" -ErrorAction Stop
        $recycleBinEnabled = ($null -ne $recycleBin) -and (@($recycleBin.EnabledScopes).Count -gt 0)
        if (-not $recycleBinEnabled) {
            $recycleBinMessage = 'The AD Recycle Bin is not enabled, so a removed computer cannot be restored with Restore-ADObject.'
            if ($AllowWithoutRecycleBin) {
                Write-Log "$recycleBinMessage Proceeding because -AllowWithoutRecycleBin was given; rollback means re-joining the machine." -Level Warning
            }
            else {
                throw "$recycleBinMessage Enable it (Enable-ADOptionalFeature 'Recycle Bin Feature' -Scope ForestOrConfigurationSet -Target <forest>) or pass -AllowWithoutRecycleBin."
            }
        }

        $graceCutoff = (Get-Date).AddDays(-$GraceDays)
        $due  = [System.Collections.Generic.List[object]]::new()
        $kept = [System.Collections.Generic.List[object]]::new()
        $stateChanged = $false

        foreach ($entry in $state) {
            $disabledOn = [datetime]::Parse([string]$entry.DisabledOn, $null, [System.Globalization.DateTimeStyles]::RoundtripKind)
            if ($disabledOn -gt $graceCutoff) {
                Write-Log ("  [WAIT] {0}: disabled {1:yyyy-MM-dd}, grace period ends {2:yyyy-MM-dd}" -f $entry.Name, $disabledOn, $disabledOn.AddDays($GraceDays))
                $kept.Add($entry)
                continue
            }

            $current = $null
            try {
                $current = Get-ADComputer -Identity ([string]$entry.ObjectGUID) -Properties $script:ComputerProperties -ErrorAction Stop
            }
            catch {
                Write-Log "  [GONE] $($entry.Name): no longer in the directory ($($_.Exception.Message)). Dropping it from the state file." -Level Warning
                $stateChanged = $true
                continue
            }

            if ($current.Enabled) {
                Write-Log "  [SKIP] $($entry.Name) was re-enabled after this script disabled it: somebody needs it. Dropping it from the state file." -Level Warning
                $stateChanged = $true
                continue
            }

            $due.Add([pscustomobject]@{ Entry = $entry; Computer = $current })
        }

        Write-Log "Due for removal: $($due.Count). Still in grace: $($kept.Count)."

        $reportFile = Join-Path $paths.ReportDir "RemovalCandidates_$stamp.csv"
        $due | ForEach-Object {
            [pscustomobject]@{
                Name              = $_.Computer.Name
                DistinguishedName = $_.Computer.DistinguishedName
                DisabledOn        = $_.Entry.DisabledOn
                LastLogonDate     = $_.Computer.LastLogonDate
                PasswordLastSet   = $_.Computer.PasswordLastSet
                OperatingSystem   = $_.Computer.OperatingSystem
            }
        } | Export-Csv -Path $reportFile -NoTypeInformation -Encoding UTF8 -WhatIf:$false
        Write-Log "Report: $reportFile"

        if ($due.Count -gt 0) {
            Test-ObjectCap -Count $due.Count -Cap $MaxObjects -Action 'removed' -ReportPath $reportFile

            $beforeFile = Join-Path $paths.ExportDir "RemovedComputers_before_$stamp.json"
            Write-BeforeFile -Path $beforeFile -Computers @($due | ForEach-Object { $_.Computer })
            Write-Log "Before-file: $beforeFile"
            # Parenthesised concatenation: -f binds tighter than +, see CLAUDE.md.
            Write-Log (("Rollback (needs the Recycle Bin): (Get-Content -Raw '{0}' | ConvertFrom-Json) | " +
                        "ForEach-Object {{ Restore-ADObject -Identity `$_.ObjectGUID }}") -f $beforeFile)

            $removedCount = 0
            $removeFailCount = 0
            foreach ($item in $due) {
                $computer = $item.Computer
                try {
                    if ($PSCmdlet.ShouldProcess($computer.Name, "Remove computer account (disabled by this script on $($item.Entry.DisabledOn))")) {
                        Remove-ADComputer -Identity $computer.DistinguishedName -Confirm:$false -ErrorAction Stop
                        Write-Log "  [OK] Removed: $($computer.Name)" -Level Success
                        $removedCount++
                        $stateChanged = $true
                    }
                    else {
                        $kept.Add($item.Entry)
                    }
                }
                catch {
                    Write-Log "  [FAILED] $($computer.Name): $($_.Exception.Message). A computer with child objects (BitLocker, TPM) needs Remove-ADObject -Recursive, by hand." -Level Error
                    $removeFailCount++
                    $kept.Add($item.Entry)
                }
            }

            Write-Log ''
            Write-Log 'Removal summary:'
            Write-Log "  Removed: $removedCount" -Level Success
            Write-Log "  Failed:  $removeFailCount" -Level $(if ($removeFailCount -gt 0) { 'Error' } else { 'Info' })
        }

        if ($stateChanged -and -not $WhatIfPreference) {
            Write-StateFile -Path $stateFile -Entries $kept.ToArray()
            Write-Log "State file updated: $($kept.Count) computer(s) remain tracked."
        }
        #endregion
    }
    else {
        #region Disable mode
        $cutoffDate = (Get-Date).AddDays(-$InactiveDays)
        Write-Log "Inactivity threshold: $InactiveDays days (cutoff $($cutoffDate.ToString('yyyy-MM-dd')))"
        Write-Log 'Stale = LastLogonDate AND PasswordLastSet both before the cutoff'

        $searchParams = @{
            Filter     = "Enabled -eq `$true -and LastLogonDate -lt `$cutoffDate -and PasswordLastSet -lt `$cutoffDate"
            Properties = $script:ComputerProperties
        }
        if ($SearchBase) {
            $searchParams['SearchBase'] = $SearchBase
            Write-Log "Search base: $SearchBase"
        }
        else {
            Write-Log 'Search base: entire domain'
        }

        Write-Log 'Searching for stale computer accounts...'
        $staleComputers = @(Get-ADComputer @searchParams -ErrorAction Stop)

        if ($staleComputers.Count -eq 0) {
            Write-Log 'No stale computer accounts found' -Level Success
            return
        }
        Write-Log "Found $($staleComputers.Count) stale computer account(s)" -Level Warning

        $candidates = [System.Collections.Generic.List[object]]::new()
        $rows = foreach ($computer in $staleComputers) {
            $reason = Get-ExclusionReason -Computer $computer
            if ($null -eq $reason) { $candidates.Add($computer) }
            [pscustomobject]@{
                Name                  = $computer.Name
                DistinguishedName     = $computer.DistinguishedName
                OperatingSystem       = $computer.OperatingSystem
                LastLogonDate         = $computer.LastLogonDate
                PasswordLastSet       = $computer.PasswordLastSet
                Description           = $computer.Description
                Created               = $computer.Created
                ServicePrincipalNames = (@($computer.ServicePrincipalName) -join ';')
                Decision              = if ($null -eq $reason) { 'Disable' } else { 'Skip' }
                Reason                = $reason
            }
        }

        $reportFile = Join-Path $paths.ReportDir "StaleComputers_$stamp.csv"
        @($rows) | Export-Csv -Path $reportFile -NoTypeInformation -Encoding UTF8 -WhatIf:$false
        Write-Log "Report: $reportFile"

        $skipped = @($rows | Where-Object { $_.Decision -eq 'Skip' })
        foreach ($row in $skipped) {
            Write-Log "  [SKIP] $($row.Name): $($row.Reason)" -Level Warning
        }
        Write-Log "Candidates to disable: $($candidates.Count). Skipped: $($skipped.Count)."

        $osSummary = $candidates | Group-Object OperatingSystem | Sort-Object Count -Descending
        Write-Log 'Candidates by operating system:'
        foreach ($os in $osSummary) {
            $osName = if ($os.Name) { $os.Name } else { 'Unknown' }
            Write-Log "  $osName : $($os.Count)"
        }

        if ($ReportOnly) {
            Write-Log ''
            Write-Log 'Report-only mode: no changes were made' -Level Success
            return
        }

        if ($candidates.Count -eq 0) {
            Write-Log 'Nothing to disable after the exclusions' -Level Success
            return
        }

        Test-ObjectCap -Count $candidates.Count -Cap $MaxObjects -Action 'disabled' -ReportPath $reportFile

        $beforeFile = Join-Path $paths.ExportDir "StaleComputers_before_$stamp.json"
        Write-BeforeFile -Path $beforeFile -Computers $candidates.ToArray()
        Write-Log "Before-file: $beforeFile"
        # Parenthesised concatenation: -f binds tighter than +, see CLAUDE.md.
        Write-Log (("Rollback: (Get-Content -Raw '{0}' | ConvertFrom-Json) | ForEach-Object {{ " +
                    "Enable-ADAccount -Identity `$_.ObjectGUID; Set-ADComputer -Identity `$_.ObjectGUID -Description `$_.Description }}") -f $beforeFile)

        Write-Log ''
        Write-Log 'Disabling stale computer accounts...' -Level Warning
        $state = Read-StateFile -Path $stateFile
        $disabledCount = 0
        $disableFailCount = 0

        foreach ($computer in $candidates) {
            $lastLogon = if ($computer.LastLogonDate) { $computer.LastLogonDate.ToString('yyyy-MM-dd') } else { 'never' }
            try {
                if ($PSCmdlet.ShouldProcess($computer.Name, "Disable computer account (last logon $lastLogon, password set $($computer.PasswordLastSet.ToString('yyyy-MM-dd')))")) {
                    Disable-ADAccount -Identity $computer.DistinguishedName -ErrorAction Stop

                    $note = 'Disabled {0} by Remove-StaleADComputers (last logon {1})' -f (Get-Date -Format 'yyyy-MM-dd'), $lastLogon
                    if (-not [string]::IsNullOrWhiteSpace([string]$computer.Description)) {
                        $note = '{0} - was: {1}' -f $note, $computer.Description
                    }
                    if ($note.Length -gt 1024) { $note = $note.Substring(0, 1024) }
                    Set-ADComputer -Identity $computer.DistinguishedName -Description $note -ErrorAction Stop

                    $state.Add([pscustomobject]@{
                        Name                = $computer.Name
                        DistinguishedName   = $computer.DistinguishedName
                        ObjectGUID          = [string]$computer.ObjectGUID
                        DisabledOn          = (Get-Date).ToString('o')
                        OriginalDescription = $computer.Description
                        LastLogonDate       = $lastLogon
                        BeforeFile          = $beforeFile
                    })
                    # Written per computer, not once after the loop: a run that is stopped
                    # part-way must not lose the computers it already disabled.
                    Write-StateFile -Path $stateFile -Entries $state.ToArray()
                    Write-Log "  [OK] Disabled: $($computer.Name)" -Level Success
                    $disabledCount++
                }
            }
            catch {
                Write-Log "  [FAILED] Failed to disable $($computer.Name): $($_.Exception.Message)" -Level Error
                $disableFailCount++
            }
        }

        if ($disabledCount -gt 0) {
            Write-Log "State file updated: $stateFile ($($state.Count) tracked). Run -Remove after $((Get-Date).AddDays(30).ToString('yyyy-MM-dd')) to delete them."
        }

        Write-Log ''
        Write-Log 'Disable summary:'
        Write-Log "  Disabled: $disabledCount" -Level Success
        Write-Log "  Failed:   $disableFailCount" -Level $(if ($disableFailCount -gt 0) { 'Error' } else { 'Info' })
        #endregion
    }

    Write-Log ''
    Write-Log '========================================'
    Write-Log 'Completed' -Level Success
    Write-Log '========================================'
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
