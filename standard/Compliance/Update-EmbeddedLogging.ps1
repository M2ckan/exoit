#Requires -Version 7.0

<#
.SYNOPSIS
    Generates the Infra.Logging block into every script declaring Standalone: Yes.

.DESCRIPTION
    Reads the canonical contract from Templates/Infra.Logging.v1.ps1 in this tool's own folder
    and writes it into each target script between #region and #endregion markers, recording
    a sha256 of the body so a later hand edit is detectable.

    Where the script already carries a block, everything between the markers is replaced.
    Where it does not, the block is inserted after the param block and the script's own
    Write-Log and Initialize-ScriptPaths definitions are removed.

    Removal is the only destructive operation here, and it is refused unless the local
    Write-Log has a signature the contract subsumes: Message, Level, Severity or LogFile
    and nothing else. A divergent copy may carry behaviour its callers depend on, so it is
    reported and left alone for a human to migrate.

    Every modified file is re-parsed. A file that stops parsing is restored from the copy
    held in memory and reported. One broken file does not stop the run.

.PARAMETER Path
    Files or directories to process. Defaults to those of src, tools and repotools that exist under the repository root
    (two levels above this script), else the current directory. -WhatIf shows what would change.
    With no -Path and none of those folders present, the tool works on the current directory.

.PARAMETER LogRoot
    Root for log files.

.PARAMETER ExportRoot
    Root for exports.

.PARAMETER ReportRoot
    Root for reports.

.EXAMPLE
    .\Update-EmbeddedLogging.ps1 -Path src\Entra -WhatIf
    Prints the whole plan without writing. A relative -Path resolves against the repository root,
    two levels above this script.

.NOTES
    Author:     Marcus Mattsson
    Compliance: Level 2
    Standalone: Yes
    Changes:    Rewrites the #region Infra.Logging block, and removes superseded local
                Write-Log and Initialize-ScriptPaths definitions, in the target script files
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Console echo of the log line and the fatal-error fallback when logging itself failed; the host display is the intended output')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Generated Infra.Logging block, see the script standard')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'Generated Infra.Logging block, see the script standard')]
[CmdletBinding(SupportsShouldProcess)]
param(
    [string[]]$Path = @(@('src', 'tools', 'repotools') |
        Where-Object { Test-Path -LiteralPath (Join-Path $PSScriptRoot "..\..\$_") }),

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

    # The template body, its hash and the markers come from the module, which is also what
    # STD-025 grades against. Reading the template here as well is how the two drifted.
    $contract     = Get-LoggingContract
    $templateHash = $contract.Hash
    Write-Log "Contract Infra.Logging $($contract.Version), sha256 $($templateHash.Substring(0, 12))"

    $files = @((Get-ComplianceTarget -RepoRoot $repoRoot -Path $Path).Files)

    $outcome = [System.Collections.Generic.List[object]]::new()

    foreach ($file in $files) {

        $fact = Get-ScriptFact -Path $file.FullName

        if ($fact.Declaration.Standalone -ne $true) { continue }
        if ($null -eq $fact.Declaration.Level -or $fact.Declaration.Level -lt 1) { continue }

        $original = Get-Content -LiteralPath $file.FullName -Raw
        $updated = $null

        # Write the block in the file's own line ending. The template is read with whatever
        # ending the checkout gave it; a CRLF file must not end up with LF inside the block.
        $nl = if ($original -match "`r`n") { "`r`n" } else { "`n" }
        $templateBody = $contract.Body -replace "`r?`n", $nl
        $newBlock = $contract.StartMarker + $nl + $templateBody + $nl + $contract.EndMarker
        $action = $null

        if ($fact.EmbeddedBlock.Present) {

            if ($fact.EmbeddedBlock.RecordedHash -eq $templateHash -and
                $fact.EmbeddedBlock.ActualHash   -eq $templateHash) {
                continue   # already current
            }

            $updated = $original.Substring(0, $fact.EmbeddedBlock.StartOffset) +
                       $newBlock +
                       $original.Substring($fact.EmbeddedBlock.EndOffset)
            $action = 'Replace block'
        }
        else {

            # Refuse to remove a local Write-Log whose signature the contract does not
            # subsume. A divergent copy may carry behaviour its callers depend on.
            $writeLogDefinitions = @($fact.LocalLoggingFunctions | Where-Object { $_.Name -eq 'Write-Log' })
            $divergent = $false
            $extraNames = @()

            foreach ($definition in $writeLogDefinitions) {
                $definitionText = $original.Substring(
                    $definition.StartOffset, $definition.EndOffset - $definition.StartOffset)

                $definitionAst = [System.Management.Automation.Language.Parser]::ParseInput(
                    $definitionText, [ref]$null, [ref]$null)
                $functionAst = $definitionAst.FindAll(
                    { param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] },
                    $true) | Select-Object -First 1

                if ($null -eq $functionAst -or $null -eq $functionAst.Body.ParamBlock) { continue }

                $parameterNames = @($functionAst.Body.ParamBlock.Parameters |
                    ForEach-Object { $_.Name.VariablePath.UserPath })
                $extra = @($parameterNames |
                    Where-Object { $_ -notin @('Message', 'Level', 'Severity', 'LogFile') })

                if ($extra.Count -gt 0) {
                    $divergent = $true
                    $extraNames += $extra
                }
            }

            if ($divergent) {
                $reason = "Local Write-Log takes $(($extraNames | Select-Object -Unique) -join ', '); migrate by hand"
                Write-Log "Divergent local Write-Log, skipping: $($file.FullName)" -Level Warning
                $outcome.Add([pscustomobject]@{ Path = $file.FullName; Status = 'Skipped'; Reason = $reason })
                continue
            }

            # Remove the superseded definitions, highest offset first so the earlier
            # offsets stay valid as the string shrinks.
            $working = $original
            foreach ($definition in ($fact.LocalLoggingFunctions | Sort-Object StartOffset -Descending)) {
                $working = $working.Substring(0, $definition.StartOffset) +
                           $working.Substring($definition.EndOffset)
            }

            # The insertion point comes from the AST, not a regex. A param block must be
            # the first statement in a script, so inserting function definitions before it
            # makes the file stop parsing - and a regex looking for a closing paren on its
            # own line misses the very common single-line 'param()'.
            $workingTokens = $null
            $workingAst = [System.Management.Automation.Language.Parser]::ParseInput(
                $working, [ref]$workingTokens, [ref]$null)

            $insertAt = 0
            if ($null -ne $workingAst.ParamBlock) {
                $insertAt = $workingAst.ParamBlock.Extent.EndOffset
            }
            else {
                # No param block: sit after any leading comment-based help, so the file
                # keeps its help at the top.
                $firstRealToken = $workingTokens |
                    Where-Object { $_.Kind -notin @('Comment', 'NewLine') } |
                    Select-Object -First 1
                if ($null -ne $firstRealToken) { $insertAt = $firstRealToken.Extent.StartOffset }
            }

            # A script with begin/process/end blocks cannot hold statements between param and
            # the first block, so the functions go inside begin. begin runs first and its
            # functions stay visible to process and end. Without a begin block, add one.
            $hasNamedBlocks = $null -ne $workingAst.BeginBlock -or
                              $null -ne $workingAst.ProcessBlock -or
                              ($null -ne $workingAst.EndBlock -and -not $workingAst.EndBlock.Unnamed)

            if ($hasNamedBlocks -and $null -ne $workingAst.BeginBlock) {
                $braceAt = $workingAst.BeginBlock.Extent.StartOffset +
                           $workingAst.BeginBlock.Extent.Text.IndexOf('{') + 1
                $updated = $working.Substring(0, $braceAt) + $nl + $newBlock + $nl + $working.Substring($braceAt)
            }
            elseif ($hasNamedBlocks) {
                $firstBlock = @($workingAst.ProcessBlock, $workingAst.EndBlock) |
                    Where-Object { $null -ne $_ } |
                    Sort-Object { $_.Extent.StartOffset } |
                    Select-Object -First 1
                $blockAt = $firstBlock.Extent.StartOffset
                $updated = $working.Substring(0, $blockAt) + 'begin {' + $nl + $newBlock + $nl + '}' + $nl + $nl + $working.Substring($blockAt)
            }
            else {
                $updated = $working.Substring(0, $insertAt) + $nl + $nl + $newBlock + $nl + $working.Substring($insertAt)
            }
            $action = 'Insert block'
        }

        if (-not $PSCmdlet.ShouldProcess($file.FullName, $action)) { continue }

        Set-Content -LiteralPath $file.FullName -Value $updated -Encoding utf8 -NoNewline -WhatIf:$false

        $parseErrors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile(
            $file.FullName, [ref]$null, [ref]$parseErrors)

        if (@($parseErrors).Count -gt 0) {
            Set-Content -LiteralPath $file.FullName -Value $original -Encoding utf8 -NoNewline -WhatIf:$false
            Write-Log "Parse failed after edit, restored: $($file.FullName)" -Level Error
            $outcome.Add([pscustomobject]@{
                Path = $file.FullName; Status = 'Failed'
                Reason = "$(@($parseErrors).Count) parse error(s), file restored"
            })
            continue
        }

        Write-Log "$action : $($file.FullName)" -Level Success
        $outcome.Add([pscustomobject]@{ Path = $file.FullName; Status = 'Updated'; Reason = $action })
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
