#Requires -Version 7.0

<#
.SYNOPSIS
    Writes Compliance, Standalone and Changes declarations into scripts from a reviewed CSV.

.DESCRIPTION
    Takes the CSV produced by Test-ScriptCompliance.ps1 -ProposeDeclarations, after a human
    has reviewed it, and inserts the declaration lines immediately after the .NOTES keyword
    in each script's comment-based help.

    A blank Level or Standalone column means the reviewer accepted the proposal, so the
    Derived value is used.

    A script with no .NOTES block is skipped and reported rather than guessed at: inserting
    a help keyword changes documentation structure and belongs to whoever owns the script.
    A script that is already declared is skipped too, so a rerun cannot produce duplicate
    declaration lines.

    Every modified file is re-parsed. A file that stops parsing is restored from the copy
    held in memory and reported as failed.

.PARAMETER FromCsv
    Path to the reviewed proposal CSV.

.PARAMETER LogRoot
    Root for log files.

.PARAMETER ExportRoot
    Root for exports.

.PARAMETER ReportRoot
    Root for reports.

.EXAMPLE
    .\Set-ScriptDeclaration.ps1 -FromCsv C:\ProgramData\Scripts\Exports\Test-ScriptCompliance\20260824\declaration-proposals.csv -WhatIf

.NOTES
    Author:     Marcus Mattsson
    Compliance: Level 2
    Standalone: Yes
    Changes:    Inserts Compliance, Standalone and Changes lines into the .NOTES block of
                the script files listed in the CSV
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Console echo of the log line and the fatal-error fallback when logging itself failed; the host display is the intended output')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Generated Infra.Logging block, see the script standard')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'Generated Infra.Logging block, see the script standard')]
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [string]$FromCsv,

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


Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$paths = $null
try {
    Import-Module (Join-Path $PSScriptRoot 'Infra.Compliance\Infra.Compliance.psd1') -Force

    $repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path

    $paths = Initialize-ScriptPaths -LogRoot $LogRoot -ExportRoot $ExportRoot -ReportRoot $ReportRoot
    Write-Log "Starting $($MyInvocation.MyCommand.Path)"

    $rows = @(Import-Csv -LiteralPath $FromCsv)
    Write-Log "Read $($rows.Count) row(s) from $FromCsv"

    $outcome = [System.Collections.Generic.List[object]]::new()

    foreach ($row in $rows) {

        $scriptPath = $row.Path
        if (-not [System.IO.Path]::IsPathRooted($scriptPath)) {
            $scriptPath = Join-Path $repoRoot $scriptPath
        }

        if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
            Write-Log "Not found, skipping: $scriptPath" -Level Warning
            $outcome.Add([pscustomobject]@{ Path = $scriptPath; Status = 'Skipped'; Reason = 'File not found' })
            continue
        }

        if ((Get-ScriptDeclaration -Path $scriptPath).IsClassified) {
            Write-Log "Already declared, skipping: $scriptPath" -Level Warning
            $outcome.Add([pscustomobject]@{ Path = $scriptPath; Status = 'Skipped'; Reason = 'Already declared' })
            continue
        }

        $level      = if ([string]::IsNullOrWhiteSpace($row.Level))      { $row.DerivedLevel }      else { $row.Level }
        $standalone = if ([string]::IsNullOrWhiteSpace($row.Standalone)) { $row.DerivedStandalone } else { $row.Standalone }
        $changes    = if ($row.PSObject.Properties.Name -contains 'Changes') { $row.Changes } else { '' }

        $original = Get-Content -LiteralPath $scriptPath -Raw

        $notesMatch = [regex]::Match($original, '(?im)^(?<indent>[ \t]*)\.NOTES[ \t]*\r?$')
        if (-not $notesMatch.Success) {
            Write-Log "No .NOTES block, skipping: $scriptPath" -Level Warning
            $outcome.Add([pscustomobject]@{ Path = $scriptPath; Status = 'Skipped'; Reason = 'No .NOTES block' })
            continue
        }

        $indent = $notesMatch.Groups['indent'].Value + '    '
        $newLines = "`n$indent" + "Compliance: Level $level" +
                    "`n$indent" + "Standalone: $standalone"
        if (-not [string]::IsNullOrWhiteSpace($changes) -and [int]$level -eq 2) {
            $newLines += "`n$indent" + "Changes:    $changes"
        }

        $insertAt = $notesMatch.Index + $notesMatch.Length
        $updated = $original.Substring(0, $insertAt) + $newLines + $original.Substring($insertAt)

        if (-not $PSCmdlet.ShouldProcess($scriptPath, "Declare Level $level, Standalone $standalone")) {
            continue
        }

        Set-Content -LiteralPath $scriptPath -Value $updated -Encoding utf8 -NoNewline -WhatIf:$false

        $parseErrors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile(
            $scriptPath, [ref]$null, [ref]$parseErrors)

        if (@($parseErrors).Count -gt 0) {
            Set-Content -LiteralPath $scriptPath -Value $original -Encoding utf8 -NoNewline -WhatIf:$false
            Write-Log "Parse failed after edit, restored: $scriptPath" -Level Error
            $outcome.Add([pscustomobject]@{ Path = $scriptPath; Status = 'Failed'; Reason = 'Parse error, restored' })
            continue
        }

        Write-Log "Declared Level $level, Standalone $standalone : $scriptPath" -Level Success
        $outcome.Add([pscustomobject]@{ Path = $scriptPath; Status = 'Updated'; Reason = '' })
    }

    Write-Log ('Updated {0}, skipped {1}, failed {2}' -f
        @($outcome | Where-Object { $_.Status -eq 'Updated' }).Count,
        @($outcome | Where-Object { $_.Status -eq 'Skipped' }).Count,
        @($outcome | Where-Object { $_.Status -eq 'Failed'  }).Count) -Level Success

    Write-Log 'Completed successfully.' -Level Success
    $outcome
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
