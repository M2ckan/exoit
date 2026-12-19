#Requires -Version 7.0

<#
.SYNOPSIS
    Grades PowerShell scripts against docs/SCRIPT_STANDARD.md.

.DESCRIPTION
    Enumerates .ps1 files under the given paths, extracts facts from each, applies the rule
    set for the level the script declares, and reports the result to the console, to a CSV
    and against a stored baseline.

    Excludes nested .claude worktrees, third-party PSAppDeployToolkit code, the compliance
    templates, git submodules and module-internal function files, as listed under
    Exemptions in docs/SCRIPT_STANDARD.md. The exemption logic lives in Get-ComplianceTarget.

.PARAMETER Path
    Directories or files to grade. Defaults to those of src, tools and repotools that exist under the repository root
    (two levels above this script), else the current directory.

.PARAMETER Level
    Grade only scripts declaring these levels.

.PARAMETER RuleId
    Grade only these rules.

.PARAMETER Severity
    Lowest severity to report. Defaults to Warning.

.PARAMETER CompareBaseline
    Report the difference against the stored baseline instead of every finding.

.PARAMETER UpdateBaseline
    Rewrite the baseline from this run.

.PARAMETER ProposeDeclarations
    Emit a CSV proposing a level and standalone flag per unclassified script, for review.

.PARAMETER LogRoot
    Root for log files.

.PARAMETER ExportRoot
    Root for exports.

.PARAMETER ReportRoot
    Root for reports.

.EXAMPLE
    .\Test-ScriptCompliance.ps1
    Grades the whole repository and prints a summary.

.EXAMPLE
    .\Test-ScriptCompliance.ps1 -Path src\Entra -ProposeDeclarations
    Writes a declaration proposal CSV for the Entra category.

.EXAMPLE
    .\Test-ScriptCompliance.ps1 -CompareBaseline
    Reports only what changed since the baseline was last updated.

.NOTES
    Author:     Marcus Mattsson
    Compliance: Level 1
    Standalone: Yes
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Console echo of the log line and the fatal-error fallback when logging itself failed; the host display is the intended output')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Generated Infra.Logging block, see the script standard')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'Generated Infra.Logging block, see the script standard')]
[CmdletBinding()]
param(
    [string[]]$Path = @(@('src', 'tools', 'repotools') |
        Where-Object { Test-Path -LiteralPath (Join-Path $PSScriptRoot "..\..\$_") }),

    [ValidateRange(0, 2)]
    [int[]]$Level,

    [string[]]$RuleId,

    [ValidateSet('Error', 'Warning', 'Info')]
    [string]$Severity = 'Warning',

    [switch]$CompareBaseline,
    [switch]$UpdateBaseline,
    [switch]$ProposeDeclarations,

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
    if (@($Path).Count -eq 0) { $Path = @((Get-Location).Path) }

    $paths = Initialize-ScriptPaths -LogRoot $LogRoot -ExportRoot $ExportRoot -ReportRoot $ReportRoot
    Write-Log "Starting $($MyInvocation.MyCommand.Path)"

    # Enumeration and exemptions (path excludes, git submodules, module internals) live in
    # Get-ComplianceTarget so this tool and Update-EmbeddedLogging.ps1 see the same files.
    $target = Get-ComplianceTarget -RepoRoot $repoRoot -Path $Path
    foreach ($missing in $target.NotFound) {
        Write-Log "Path not found, skipping: $missing" -Level Warning
    }
    if ($target.SkippedSubmodule -gt 0) {
        Write-Log "Skipped $($target.SkippedSubmodule) file(s) in git submodules: graded in their own repository"
    }
    if ($target.SkippedModuleFiles -gt 0) {
        Write-Log "Skipped $($target.SkippedModuleFiles) module file(s): a .ps1 inside a module with no param block is not a script"
    }
    $files = @($target.Files)

    $rules = @(Get-ComplianceRule)
    Write-Log "Grading $($files.Count) script(s) against $($rules.Count) rules"

    $results = [System.Collections.Generic.List[object]]::new()
    $facts   = [System.Collections.Generic.List[object]]::new()

    foreach ($file in $files) {
        $fact = Get-ScriptFact -Path $file.FullName
        $facts.Add($fact)

        if ($PSBoundParameters.ContainsKey('Level') -and
            $null -ne $fact.Declaration.Level -and
            $fact.Declaration.Level -notin $Level) {
            continue
        }

        foreach ($result in (Test-ComplianceRule -Fact $fact -Rule $rules)) {
            if ($PSBoundParameters.ContainsKey('RuleId') -and $result.RuleId -notin $RuleId) { continue }
            $results.Add($result)
        }
    }

    if ($ProposeDeclarations) {
        $proposalPath = Join-Path $paths.ExportDir 'declaration-proposals.csv'

        $reportingCommand = @('Export-Csv', 'Out-File', 'Export-Clixml', 'Write-Log', 'Start-Transcript')

        $proposals = foreach ($fact in $facts) {
            if ($fact.Declaration.IsClassified) { continue }

            $derivedLevel = 0
            $evidence = @()

            if (@($fact.StateChangingCmds).Count -gt 0) {
                $derivedLevel = 2
                $evidence = @($fact.StateChangingCmds |
                    Select-Object -First 3 |
                    ForEach-Object { "$($_.Name):$($_.Line)" })
            }
            else {
                $found = @($reportingCommand | Where-Object { $_ -in $fact.CommandsCalled })
                if ($found.Count -gt 0) {
                    $derivedLevel = 1
                    $evidence = $found
                }
            }

            # Weak signal, and known to be weak: a script that carries its own logging
            # function and never dot-sources the shared helper was probably written to
            # travel. Expect to correct this column by hand more often than the level.
            $derivedStandalone =
                if (@($fact.LocalLoggingFunctions).Count -gt 0 -and
                    $fact.Path -notmatch 'Logging\.ps1$') { 'Yes' } else { 'No' }

            [pscustomobject]@{
                Path              = $fact.Path.Replace("$repoRoot\", '')
                DerivedLevel      = $derivedLevel
                DerivedStandalone = $derivedStandalone
                Evidence          = ($evidence -join ', ')
                Level             = ''
                Standalone        = ''
                Changes           = ''
            }
        }

        $proposals = @($proposals)
        $proposals | Export-Csv -LiteralPath $proposalPath -NoTypeInformation -Encoding utf8 -WhatIf:$false
        Write-Log "Wrote $($proposals.Count) declaration proposal(s) to $proposalPath" -Level Success
        Write-Log 'Review the CSV, correct Level and Standalone where the proposal is wrong, then run Set-ScriptDeclaration.ps1 -FromCsv'
    }

    $severityRank = @{ Error = 3; Warning = 2; Info = 1 }
    $reported = @($results | Where-Object {
        $_.Status -ne 'Pass' -and $severityRank[$_.Severity] -ge $severityRank[$Severity]
    })

    $baselinePath = 'C:\ProgramData\Scripts\State\Test-ScriptCompliance\baseline.json'
    $csvPath = Join-Path $paths.ReportDir 'compliance.csv'

    $summary = Format-ComplianceReport -Result $reported -CsvPath $csvPath `
        -BaselinePath $baselinePath -CompareBaseline:$CompareBaseline -UpdateBaseline:$UpdateBaseline

    Write-Log "Report written to $csvPath"
    if ($summary.ErrorCount -gt 0) {
        Write-Log ('Completed with {0} error(s), exit code 1.' -f $summary.ErrorCount) -Level Error
        exit 1
    }

    Write-Log 'Completed successfully.' -Level Success
    exit 0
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
    exit 2
}
