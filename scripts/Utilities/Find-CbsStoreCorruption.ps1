#Requires -Version 5.1
#Requires -RunAsAdministrator

<#
.SYNOPSIS
    Find the package that CBS cannot resolve - the actual cause behind 0x800F0831
    and the 0x800F081F that usually follows it.

.DESCRIPTION
    Read-only. Makes no changes.

    Why this exists as a separate script: CBS.log is only the current fragment.
    CBS rotates into CbsPersist_*.log once the active log grows past its cap, and on
    a host that has retried a CU a dozen times the interesting entries are almost
    always in the persist file, not in CBS.log. Searching CBS.log alone reports
    "no matches" on a host that is full of matches.

    Reads, in this order:
      C:\Windows\Logs\CBS\CBS.log
      C:\Windows\Logs\CBS\CbsPersist_*.log      (newest first)
      C:\Windows\Logs\CBS\CbsPersist_*.cab      (listed only - see -ExpandCabs)

    Patterns are Microsoft's documented ones for CBS_E_STORE_CORRUPTION:
      Store corruption, manifest missing for package: <pkg>
      Failed to resolve package '<pkg>' [HRESULT = 0x800f0831 - CBS_E_STORE_CORRUPTION]
      Mark store corruption flag because of package: <pkg>
    plus the missing-source family (0x800F081F / CBS_E_SOURCE_MISSING) so the two
    can be told apart in one pass.

    Output is the distinct set of package names, the KB each maps to, and a Microsoft
    Update Catalog URL per KB. That package name is the answer to "what is broken";
    everything downstream follows from it.

.PARAMETER LogDirectory
    CBS log folder. Default C:\Windows\Logs\CBS.

.PARAMETER ContextLines
    Lines of surrounding context to keep for the first hit of each pattern. Default 6.

.PARAMETER MaxHitsPerFile
    Stop reading a file after this many hits. Default 200. Prevents a 100 MB+ persist
    log full of identical retries from producing a useless wall of output.

.PARAMETER ExpandCabs
    Also expand CbsPersist_*.cab archives into the export folder and search them.
    Off by default: expansion is I/O heavy and writes the expanded logs to disk.

.PARAMETER ReportPath
    Optional folder for the text report. When passed it wins over the standard report
    folder; otherwise the report goes to
    C:\ProgramData\Scripts\Reports\Find-CbsStoreCorruption\yyyyMMdd\.

.PARAMETER LogRoot
    Root for log files.

.PARAMETER ExportRoot
    Root for exports. With -ExpandCabs the archives are expanded under
    <ExportRoot>\Find-CbsStoreCorruption\yyyyMMdd\.

.PARAMETER ReportRoot
    Root for reports.

.EXAMPLE
    .\Find-CbsStoreCorruption.ps1
    Searches CBS.log and the rotated persist logs, writes the report to the standard
    report folder and returns one object per package found.

.EXAMPLE
    .\Find-CbsStoreCorruption.ps1 -ExpandCabs -ReportPath C:\Temp\triage
    Also searches the archived .cab logs and writes the report to the given folder, which may also be a network share.

.NOTES
    Author:     Marcus Mattsson
    Compliance: Level 1
    Standalone: Yes

    Safe on production. Reads log files and changes nothing; the only writes are the
    report, the log and, with -ExpandCabs, the expanded archives.
#>

[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Host output in three places: the console report, echoed to the operator while it is also written to the report file; the console lines of Write-Log, which also writes them to the log file; and the fatal-error message when no log path exists yet. The host display is the intended output in each')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Generated Infra.Logging block, see the script standard')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'Generated Infra.Logging block, see the script standard')]
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string] $LogDirectory = (Join-Path $env:SystemRoot 'Logs\CBS'),

    [ValidateRange(0, 40)]
    [int]    $ContextLines = 6,

    [ValidateRange(10, 5000)]
    [int]    $MaxHitsPerFile = 200,

    [switch] $ExpandCabs,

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

    if (-not (Test-Path -LiteralPath $LogDirectory)) {
        throw "CBS log directory not found: $LogDirectory"
    }

    # -ReportPath is an optional override that wins over the standard report folder.
    if (-not $PSBoundParameters.ContainsKey('ReportPath')) {
        $ReportPath = $paths.ReportDir
    }
    if (-not (Test-Path -LiteralPath $ReportPath)) {
        New-Item -Path $ReportPath -ItemType Directory -Force | Out-Null
    }

    $stamp  = Get-Date -Format 'yyyyMMdd-HHmmss'
    $report = Join-Path $ReportPath "CbsStoreCorruption_$($env:COMPUTERNAME)_$stamp.txt"
    $out    = New-Object System.Collections.Generic.List[string]

    function Add-Line {
        param([string] $Text = '')
        $out.Add($Text) | Out-Null
        Write-Host $Text
    }

    # Ordered: the first two are the ones that name the culprit.
    $patterns = [ordered]@{
        'ManifestMissing' = @{
            Regex   = 'Store corruption,\s*manifest missing for package:\s*(?<pkg>\S+)'
            Meaning = '0x800F0831 - the store is missing the manifest for this package'
            Names   = $true
        }
        'ResolveFailed'   = @{
            Regex   = "Failed to resolve package\s*'?(?<pkg>[^'\s\]]+)'?"
            Meaning = '0x800F0831 - CBS could not resolve a package it depends on'
            Names   = $true
        }
        'MarkCorruption'  = @{
            Regex   = 'Mark store corruption flag because of package:\s*(?<pkg>\S+)'
            Meaning = '0x800F0831 - CBS flagged the store as corrupt over this package'
            Names   = $true
        }
        'ManifestFileNotFound' = @{
            # CSI reports the real gap as a file it could not move out of the update cab:
            #   oname = [l:179]'\??\C:\Windows\CbsTemp\<session>\<KB>.cab\<assembly>.manifest'
            # This is the pattern that actually fires on a resolve/closure failure.
            # Everything else in this list is the summary written afterwards.
            Regex   = "oname\s*=\s*\[l:\d+\]'[^']*\\(?<pkg>[^\\']+\.manifest)'"
            Meaning = 'manifest CSI could not find - THE actual missing item'
            Names   = $true
        }
        'ComponentMissing' = @{
            # The resolve phase names the component it cannot satisfy. On a closure
            # failure this - not the RollupFix package - is what is actually broken.
            Regex   = '(?:Failed to find a matching version for component|missing component|Could not find component|Failed to pin deployment|Failed to get the component)[:\s]+(?<pkg>[A-Za-z0-9][^\s,\]]{6,})'
            Meaning = 'the specific component CBS could not satisfy during resolve'
            Names   = $true
        }
        'ClosureFailed'   = @{
            Regex   = 'Failed to add one or more component|Failed to complete component closure|Failed to resolve execution chain'
            Meaning = 'resolve-phase closure failure - the component set could not be completed'
            Names   = $false
        }
        'SourceMissing'   = @{
            Regex   = '0x800f081f|CBS_E_SOURCE_MISSING|source file could not be found'
            Meaning = '0x800F081F - repair payload unavailable (usually a CONSEQUENCE of the above)'
            Names   = $false
        }
        'AssemblyMissing' = @{
            Regex   = 'ERROR_SXS_ASSEMBLY_MISSING|0x80073701'
            Meaning = '0x80073701 - a component assembly is absent from WinSxS'
            Names   = $false
        }
    }

    $packages = @{}          # package name -> hit count
    $counts   = @{}          # pattern key  -> hit count
    $context  = @{}          # pattern key  -> first-hit context lines
    foreach ($k in $patterns.Keys) { $counts[$k] = 0 }

    function Search-CbsFile {
        param(
            [Parameter(Mandatory)][string] $Path,
            [Parameter(Mandatory)][string] $Label
        )

        $fi = Get-Item -LiteralPath $Path
        Add-Line ("  Scanning {0,-38} {1,8:N1} MB  {2:yyyy-MM-dd HH:mm}" -f $Label, ($fi.Length / 1MB), $fi.LastWriteTime)

        $ring     = New-Object System.Collections.Generic.Queue[string]
        $fileHits = 0
        $lineNo   = 0
        $reader   = $null
        $stream   = $null

        try {
            # CBS.log is held open by TrustedInstaller whenever servicing is active.
            # StreamReader's path constructor requests exclusive-ish sharing and throws
            # "being used by another process". Open the FileStream explicitly with
            # FileShare.ReadWrite|Delete so we can read a live log.
            $share  = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
            $stream = New-Object System.IO.FileStream(
                          $Path,
                          [System.IO.FileMode]::Open,
                          [System.IO.FileAccess]::Read,
                          $share)
            $reader = New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::UTF8, $true, 65536)

            while (-not $reader.EndOfStream) {
                $line = $reader.ReadLine()
                $lineNo++

                if ($ContextLines -gt 0) {
                    $ring.Enqueue($line)
                    while ($ring.Count -gt ($ContextLines + 1)) { $ring.Dequeue() | Out-Null }
                }

                foreach ($k in $patterns.Keys) {
                    $p = $patterns[$k]
                    $m = [regex]::Match($line, $p.Regex, 'IgnoreCase')
                    if (-not $m.Success) { continue }

                    $counts[$k]++
                    $fileHits++

                    if ($p.Names -and $m.Groups['pkg'].Success) {
                        $name = $m.Groups['pkg'].Value.Trim("'`"[](),.")
                        if ($name) {
                            if ($packages.ContainsKey($name)) { $packages[$name]++ } else { $packages[$name] = 1 }
                        }
                    }

                    if (-not $context.ContainsKey($k)) {
                        $context[$k] = [pscustomobject]@{
                            File  = $Label
                            Line  = $lineNo
                            Lines = @($ring.ToArray())
                        }
                    }
                }

                # The cap exists to stop a 100 MB+ persist log full of identical retries
                # from flooding the output. But it must not stop us BEFORE we have found
                # a naming pattern - those are the whole point. So the cap only applies
                # once every name-producing pattern has been seen at least once.
                if ($fileHits -ge $MaxHitsPerFile) {
                    $namingSeen = $true
                    foreach ($k in $patterns.Keys) {
                        if ($patterns[$k].Names -and $counts[$k] -eq 0) { $namingSeen = $false; break }
                    }
                    if ($namingSeen) {
                        Add-Line "    (stopped at $MaxHitsPerFile hits - all naming patterns already matched)"
                        break
                    }
                }
            }
        } finally {
            if ($reader) { $reader.Dispose() }
            if ($stream) { $stream.Dispose() }
        }

        Add-Line "    $fileHits hit(s), $lineNo line(s) read"
    }

    Add-Line ('=' * 78)
    Add-Line "  CBS STORE CORRUPTION ANALYSIS - $env:COMPUTERNAME"
    Add-Line "  $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')"
    Add-Line ('=' * 78)
    Add-Line ''

    $targets = @()
    $active  = Join-Path $LogDirectory 'CBS.log'
    if (Test-Path -LiteralPath $active) { $targets += Get-Item -LiteralPath $active }
    $targets += @(Get-ChildItem -LiteralPath $LogDirectory -Filter 'CbsPersist_*.log' -ErrorAction SilentlyContinue |
                  Sort-Object LastWriteTime -Descending)

    if ($ExpandCabs) {
        $cabs = @(Get-ChildItem -LiteralPath $LogDirectory -Filter 'CbsPersist_*.cab' -ErrorAction SilentlyContinue |
                  Sort-Object LastWriteTime -Descending)
        if ($cabs.Count -gt 0) {
            $tmp = Join-Path $paths.ExportDir "cbsexpand_$stamp"
            New-Item -Path $tmp -ItemType Directory -Force | Out-Null
            Add-Line "  Expanding $($cabs.Count) cab archive(s) to $tmp ..."

            foreach ($c in $cabs) {
                # One subfolder per cab: two archives can hold same-named logs, and a
                # flat destination silently overwrites one with the other.
                $dest = Join-Path $tmp ([System.IO.Path]::GetFileNameWithoutExtension($c.Name))
                New-Item -Path $dest -ItemType Directory -Force | Out-Null

                # Quote every argument. Unquoted -F:* has been seen to reach the exe
                # mangled, which produces exit 0 and an empty destination - the worst
                # possible outcome because it looks like "the archive was empty".
                $out2 = & expand.exe "-F:*" "$($c.FullName)" "$dest" 2>&1
                $got  = @(Get-ChildItem -LiteralPath $dest -File -Recurse -ErrorAction SilentlyContinue)

                if ($got.Count -eq 0) {
                    # Fallback: extrac32 is the other in-box cab extractor and parses
                    # its arguments differently.
                    $null = & extrac32.exe /Y /E "$($c.FullName)" /L "$dest" 2>&1
                    $got  = @(Get-ChildItem -LiteralPath $dest -File -Recurse -ErrorAction SilentlyContinue)
                }

                if ($got.Count -eq 0) {
                    Add-Line "    EMPTY   $($c.Name) - expand said exit $LASTEXITCODE but produced nothing"
                    Add-Line "            expand output: $(($out2 | Out-String).Trim() -replace '\s+', ' ')"
                } else {
                    $names = ($got | Select-Object -First 3 | ForEach-Object { $_.Name }) -join ', '
                    Add-Line "    ok      $($c.Name) -> $($got.Count) file(s): $names"
                }
            }

            # Match any extension: cabs do not always hold a file named *.log.
            $extracted = @(Get-ChildItem -LiteralPath $tmp -File -Recurse -ErrorAction SilentlyContinue |
                           Where-Object { $_.Length -gt 0 })
            Add-Line "    -> $($extracted.Count) file(s) extracted in total"
            if ($extracted.Count -eq 0) {
                Add-Line '    Cab extraction produced nothing. Skip it: reproduce the failure'
                Add-Line '    (attempt the update, let it fail) and re-run against the live CBS.log.'
            }
            $targets += $extracted
            Add-Line ''
        }
    } else {
        $cabCount = @(Get-ChildItem -LiteralPath $LogDirectory -Filter 'CbsPersist_*.cab' -ErrorAction SilentlyContinue).Count
        if ($cabCount -gt 0) {
            Add-Line "  Note: $cabCount archived .cab log(s) not searched. Use -ExpandCabs to include them."
            Add-Line ''
        }
    }

    if ($targets.Count -eq 0) { throw "No CBS logs found in $LogDirectory" }

    Add-Line "FILES ($($targets.Count)):"
    foreach ($t in $targets) {
        # One unreadable file must not abort the run - the answer is usually in a
        # different file than the one that is locked.
        try {
            Search-CbsFile -Path $t.FullName -Label $t.Name
        } catch {
            Add-Line "  SKIPPED $($t.Name): $($_.Exception.Message)"
        }
    }

    Add-Line ''
    Add-Line ('=' * 78)
    Add-Line '  PATTERN COUNTS'
    Add-Line ('=' * 78)
    foreach ($k in $patterns.Keys) {
        Add-Line ("  {0,-16} {1,6}   {2}" -f $k, $counts[$k], $patterns[$k].Meaning)
    }

    Add-Line ''
    Add-Line ('=' * 78)
    Add-Line '  MISSING / UNRESOLVABLE PACKAGES        <-- this is the answer'
    Add-Line ('=' * 78)

    $result = @()

    if ($packages.Count -eq 0) {
        Add-Line '  None found.'
        Add-Line ''
        Add-Line '  If 0x800F0831 is in the event log but nothing here matched, the relevant'
        Add-Line '  CBS log has already rotated into a .cab. Re-run with -ExpandCabs.'
    } else {
        foreach ($entry in ($packages.GetEnumerator() | Sort-Object Value -Descending)) {
            $name = $entry.Key
            $kb   = $null
            $m    = [regex]::Match($name, 'KB(?<n>\d{6,7})', 'IgnoreCase')
            if ($m.Success) { $kb = 'KB' + $m.Groups['n'].Value }

            $ver = $null
            $mv  = [regex]::Match($name, '~(?<v>\d+\.\d+\.\d+\.\d+)$')
            if ($mv.Success) { $ver = $mv.Groups['v'].Value }

            Add-Line ''
            Add-Line "  Package : $name"
            Add-Line "  Hits    : $($entry.Value)"
            if ($ver) { Add-Line "  Version : $ver" }
            # Classify. This drives the whole repair decision, so be explicit about it.
            $kind = 'BaseComponent'
            $lang = $null
            if ($name -match '\.manifest$') {
                $kind = 'ComponentManifest'
                $ml = [regex]::Match($name, '_(?<l>[a-z]{2}-[a-z]{2})_')
                if ($ml.Success) { $lang = $ml.Groups['l'].Value } else { $lang = 'neutral' }
            }
            elseif ($name -match 'RollupFix')      { $kind = 'LCU' }
            elseif ($name -match 'ServicingStack') { $kind = 'SSU' }
            elseif ($kb)                           { $kind = 'UpdatePackage' }

            $buildRev = $null
            if ($ver -and $ver -match '^(?<b>\d+)\.(?<r>\d+)\.') {
                $buildRev = "$($Matches['b']).$($Matches['r'])"
            }

            Add-Line "  Type    : $kind"

            switch ($kind) {
                'ComponentManifest' {
                    Add-Line "  Language: $lang"
                    if ($lang -and $lang -ne 'neutral') {
                        Add-Line "  Meaning : a LANGUAGE-SPECIFIC resource manifest ($lang) is absent from"
                        Add-Line '            the component store. CBS needs it to complete the update.'
                        Add-Line "            An en-US install.wim does NOT contain $lang resources."
                        Add-Line '            Either supply a source that carries that language, or remove'
                        Add-Line '            the language pack so CBS stops requiring it.'
                    } else {
                        Add-Line '  Meaning : a neutral component manifest is absent from the store.'
                        Add-Line '            A matching install.wim should carry it.'
                    }
                }
                'LCU' {
                    Add-Line '  Meaning : a cumulative update package.'
                    if ($buildRev) { Add-Line "            Version maps to OS build $buildRev." }
                    Add-Line ''
                    Add-Line '  !! CHECK THIS FIRST: if this build matches the CU you are trying to'
                    Add-Line '     install, this is the TARGET of the operation, not the missing item.'
                    Add-Line '     CBS names the target package in its failure report even when the'
                    Add-Line '     actual gap is a component inside the closure. In that case ignore'
                    Add-Line '     this entry and use the ComponentMissing entries plus the context'
                    Add-Line '     dump below (re-run with -ContextLines 60 for the resolve trace).'
                    Add-Line ''
                    Add-Line '     If it is an OLDER build than the CU being installed, then the store'
                    Add-Line '     really is missing that LCU - fetch it from the catalog:'
                    Add-Line '     https://learn.microsoft.com/windows/release-health/windows-server-release-info'
                }
                'SSU' {
                    Add-Line '  Meaning : servicing stack package. Install the matching SSU before the LCU.'
                }
                'UpdatePackage' {
                    Add-Line "  KB      : $kb"
                    Add-Line "  Catalog : https://www.catalog.update.microsoft.com/Search.aspx?q=$kb"
                }
                default {
                    Add-Line '  Meaning : base OS component. This is the one case where'
                    Add-Line '            DISM /RestoreHealth /Source:wim:...\install.wim is the right repair.'
                }
            }

            $result += [pscustomobject]@{
                PackageName = $name
                Hits        = $entry.Value
                Kind        = $kind
                Language    = $lang
                KB          = $kb
                Version     = $ver
                BuildRev    = $buildRev
            }
        }
    }

    if ($ContextLines -gt 0 -and $context.Count -gt 0) {
        Add-Line ''
        Add-Line ('=' * 78)
        Add-Line '  FIRST OCCURRENCE CONTEXT'
        Add-Line ('=' * 78)
        foreach ($k in $patterns.Keys) {
            if (-not $context.ContainsKey($k)) { continue }
            $c = $context[$k]
            Add-Line ''
            Add-Line "  --- $k  ($($c.File), line $($c.Line)) ---"
            foreach ($l in $c.Lines) { Add-Line "    $l" }
        }
    }

    Add-Line ''
    Add-Line ('=' * 78)
    Add-Line '  NEXT STEP'
    Add-Line ('=' * 78)

    if ($result.Count -gt 0) {
        $updateish = @($result | Where-Object { $_.Kind -in 'LCU', 'SSU', 'UpdatePackage' })
        $baseish   = @($result | Where-Object { $_.Kind -eq 'BaseComponent' })
        $manifests = @($result | Where-Object { $_.Kind -eq 'ComponentManifest' })

        if ($manifests.Count -gt 0) {
            # Scope decides the strategy: one missing manifest is a repair job,
            # a hundred across a language is a rebuild/in-place job.
            $byLang = $manifests | Group-Object Language | Sort-Object Count -Descending

            Add-Line '  MISSING MANIFESTS BY LANGUAGE:'
            foreach ($g in $byLang) {
                Add-Line ("    {0,-10} {1,5} distinct manifest(s)" -f $g.Name, $g.Count)
            }
            Add-Line ''

            $localised = @($byLang | Where-Object { $_.Name -ne 'neutral' })
            if ($localised.Count -gt 0) {
                $langs = ($localised | ForEach-Object { $_.Name }) -join ', '
                Add-Line "  The gap is LANGUAGE-SPECIFIC: $langs"
                Add-Line ''
                Add-Line '  An en-US install.wim will NOT repair this. Two viable routes:'
                Add-Line ''
                Add-Line '    A) Remove the language pack(s) so CBS stops requiring those resources.'
                Add-Line '       Cheapest and needs no media. Only valid if the language is not the'
                Add-Line '       system UI language and nobody depends on it:'
                Add-Line '         Get-WindowsPackage -Online | Where-Object PackageName -like "*LanguagePack*"'
                Add-Line '         DISM /Online /Get-Intl'
                Add-Line ''
                Add-Line '    B) Supply a source that carries the language. That means the Server'
                Add-Line '       Language Pack ISO for the matching build, not the OS ISO.'
                Add-Line ''
                Add-Line '  Scope decides which: a handful of manifests is a repair job, dozens'
                Add-Line '  across a whole language means the resource set was stripped from the'
                Add-Line '  image - rebuild or in-place upgrade is then the honest answer.'
            }
        }

        if ($updateish.Count -gt 0) {
            Add-Line '  At least one missing package is an UPDATE package (LCU/SSU/KB), not a base'
            Add-Line '  component. install.wim from RTM media does not contain it, so'
            Add-Line '  DISM /RestoreHealth /Source:wim will NOT fix this on its own.'
            Add-Line ''
            foreach ($r in $updateish) {
                if ($r.KB) {
                    Add-Line "    $($r.Kind.PadRight(14)) $($r.KB)  https://www.catalog.update.microsoft.com/Search.aspx?q=$($r.KB)"
                } else {
                    Add-Line "    $($r.Kind.PadRight(14)) build $($r.BuildRev)  - identify the KB for this build, then fetch it"
                }
            }
            Add-Line ''
            Add-Line '  Repair sequence:'
            Add-Line '    expand -F:* <name>.msu C:\temp'
            Add-Line '    DISM /Online /Add-Package /PackagePath:C:\temp\<name>.cab'
            Add-Line ''
            Add-Line '  PRODUCTION RISK: /Remove-Package against a partially installed CU can leave'
            Add-Line '  the host unbootable if interrupted. Snapshot the VM first, work in a'
            Add-Line '  maintenance window, and have console access - not RDP alone.'
            Add-Line '  If this is a template-derived host, an in-place upgrade is often faster and'
            Add-Line '  lower risk than chasing individual packages.'
        }

        if ($baseish.Count -gt 0) {
            Add-Line ''
            Add-Line '  Base components are also missing. Those DO repair from media:'
            Add-Line '    DISM /Online /Cleanup-Image /RestoreHealth /Source:wim:<path>\install.wim:<idx> /LimitAccess'
        }
    } else {
        Add-Line '  Nothing conclusive. Re-run with -ExpandCabs, or reproduce the failure first'
        Add-Line '  (install the CU, let it fail) and run this immediately afterwards.'
    }

    Add-Line ''
    Add-Line "Report: $report"

    Set-Content -LiteralPath $report -Value $out -Encoding UTF8
    Write-Log "Report written to $report" -Level Success
    Write-Log "$($result.Count) package(s) identified"
    Write-Log 'Completed successfully.' -Level Success

    $result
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
