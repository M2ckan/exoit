#Requires -Version 7.0

<#
.SYNOPSIS
    Points every machine's PowerShell profile at a single profile file kept in git.

.DESCRIPTION
    The per-user profile path is not portable. With Documents redirected to OneDrive it
    resolves to a tenant-specific path, so a workstation signed into one tenant and a
    workstation signed into another end up with two separate synced profiles that drift
    apart. Anything that appends to $PROFILE then does so once per tenant, and any tool
    run on a machine whose copy is stale appends a duplicate.

    This script breaks that by making $PROFILE a stub. The stub does nothing except
    dot-source one file from the git repo, which is the same file on every machine and
    is versioned. All real profile content lives there.

        $PROFILE.CurrentUserAllHosts   ->  #region RepoProfile  (nine lines, disposable)
        <your repo>\<profile file>          ->  the actual profile, in git

    First run on the first machine uses -Adopt: the current profile content is moved
    into the repo file, and the local profile is replaced by the stub. Every later
    machine runs without -Adopt, which only writes the stub.

    SAFETY
      * Every profile file is backed up with a timestamp before it is written. Backups
        go to the state folder, C:\ProgramData\Scripts\State\Install-ProfileStub\, so a
        backup of the repo profile never lands inside the repository.
      * -Adopt refuses to overwrite an existing repo profile unless -Force is given,
        so the second machine cannot clobber the first machine's content.
      * Without -Adopt, a local profile that still holds content outside the stub
        region is reported and left alone rather than being discarded.
      * -WhatIf is a full dry run.

    To undo, delete the #region RepoProfile block from your profile, or restore the newest
    backup (a file ending in .bak) from the state folder.

    Requires PowerShell 7: the profile files are written with -Encoding utf8BOM, which
    Windows PowerShell 5.1 does not accept.

.PARAMETER RepoProfile
    Path to the shared profile file, which is whatever profile you keep in your own repository.
    Default: PSProfile\profile.ps1 beside this script. The generated stub also checks the
    environment variable MM_PROFILE_PATH first, so a machine that keeps the file elsewhere only
    needs that variable set to the file's path.

.PARAMETER ProfilePath
    Local profile to convert into a stub. Default: $PROFILE.CurrentUserAllHosts.

.PARAMETER Adopt
    Move the current local profile content into the repo profile before writing the
    stub. Use this once, on the machine whose profile you want to keep.

.PARAMETER Force
    Allow -Adopt to overwrite a repo profile that already exists.

.PARAMETER LogRoot
    Root directory for log files. Default: C:\ProgramData\Scripts\Logs

.PARAMETER ExportRoot
    Root directory for exports. Default: C:\ProgramData\Scripts\Exports

.PARAMETER ReportRoot
    Root directory for reports. Default: C:\ProgramData\Scripts\Reports

.EXAMPLE
    .\Install-ProfileStub.ps1 -Adopt -WhatIf

    Dry run of the first-machine migration. Shows what would move into the repo.

.EXAMPLE
    .\Install-ProfileStub.ps1 -Adopt

    First machine. Moves the local profile into the repo and leaves a stub behind.

.EXAMPLE
    .\Install-ProfileStub.ps1

    Every other machine. Writes the stub only, repo profile untouched.

.NOTES
    Author:     Marcus Mattsson
    Compliance: Level 2
    Standalone: Yes
    Changes:    Replaces the local PowerShell profile with a stub that dot-sources the repo
                profile; with -Adopt also writes the local profile content into the repo
                profile. Backs up each file to the state folder first
#>

[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Console echo of the log line and the fatal-error fallback when logging itself failed; the host display is the intended output')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Generated Infra.Logging block, see the script standard')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'Generated Infra.Logging block, see the script standard')]
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [string]$RepoProfile = (Join-Path $PSScriptRoot 'PSProfile\profile.ps1'),

    [string]$ProfilePath = $PROFILE.CurrentUserAllHosts,

    [switch]$Adopt,

    [switch]$Force,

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


Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

function Backup-File {
    <#
    .SYNOPSIS
        Copies a file into the backup folder with a timestamped .bak suffix.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$BackupDir
    )

    if (-not (Test-Path -LiteralPath $Path)) { return }

    $backupName = '{0}.{1:yyyyMMdd-HHmmss}.bak' -f (Split-Path -Path $Path -Leaf), (Get-Date)
    $backup = Join-Path -Path $BackupDir -ChildPath $backupName
    if ($PSCmdlet.ShouldProcess($backup, "Create backup of $Path")) {
        if (-not (Test-Path -LiteralPath $BackupDir)) {
            $null = New-Item -Path $BackupDir -ItemType Directory -Force
        }
        Copy-Item -LiteralPath $Path -Destination $backup -Force
        Write-Log "Backup of $Path written to $backup"
    }
}

$paths = $null
try {
    $paths = Initialize-ScriptPaths -LogRoot $LogRoot -ExportRoot $ExportRoot -ReportRoot $ReportRoot
    Write-Log "Starting $($MyInvocation.MyCommand.Path)"

    $marker = 'RepoProfile'
    $pattern = "(?s)#region\s+$marker.*?#endregion\s+$marker"

    # The stub resolves the repo path at run time rather than trusting one hard-coded
    # value, so a machine that keeps the repo elsewhere only needs MM_PROFILE_PATH set.
    $repoProfileQuoted = $RepoProfile.Replace("'", "''")
    $stub = @"
#region $marker
# Thin stub. The real profile lives in git so every machine runs the same file.
# Managed by Install-ProfileStub.ps1 - edits inside this region are overwritten.
`$mmCandidates = @(`$env:MM_PROFILE_PATH, '$repoProfileQuoted')
`$mmProfile = `$mmCandidates | Where-Object { `$_ -and (Test-Path -LiteralPath `$_) } | Select-Object -First 1
if (`$mmProfile) { . `$mmProfile }
else { Write-Warning "Repo profile not found. Checked: `$(`$mmCandidates -join ', ')" }
Remove-Variable -Name mmCandidates, mmProfile -ErrorAction SilentlyContinue
#endregion $marker
"@

    # -- read current local profile ---------------------------------------------

    $localContent = ''
    if (Test-Path -LiteralPath $ProfilePath) {
        $localContent = Get-Content -LiteralPath $ProfilePath -Raw -ErrorAction SilentlyContinue
        if ($null -eq $localContent) { $localContent = '' }
    }

    # Everything that is not the stub region. This is the content that must not be lost.
    $localPayload = ([regex]::Replace($localContent, $pattern, '')).Trim()

    Write-Verbose "Local profile: $ProfilePath ($($localContent.Length) chars, payload $($localPayload.Length) chars)"
    Write-Verbose "Repo profile : $RepoProfile (exists: $(Test-Path -LiteralPath $RepoProfile))"

    # -- move content into the repo, if asked ------------------------------------

    if ($Adopt) {
        if ((Test-Path -LiteralPath $RepoProfile) -and -not $Force) {
            throw @"
'$RepoProfile' already exists. -Adopt would overwrite it with this machine's profile.
Run without -Adopt to just write the stub, or pass -Force if this machine really is
the one that should win.
"@
        }

        if (-not $localPayload) {
            Write-Log 'Local profile has no content outside the stub region. Nothing to adopt.' -Level Warning
        }
        else {
            $repoDir = Split-Path -Path $RepoProfile -Parent
            if (-not (Test-Path -LiteralPath $repoDir)) {
                if ($PSCmdlet.ShouldProcess($repoDir, 'Create directory')) {
                    $null = New-Item -Path $repoDir -ItemType Directory -Force
                }
            }

            Backup-File -Path $RepoProfile -BackupDir $paths.StateDir

            if ($PSCmdlet.ShouldProcess($RepoProfile, 'Write shared profile from local content')) {
                Set-Content -LiteralPath $RepoProfile -Value ($localPayload + [Environment]::NewLine) -Encoding utf8BOM -NoNewline
                Write-Log "Adopted $($localPayload.Length) characters into $RepoProfile" -Level Success
            }
        }
    }
    elseif ($localPayload) {
        # Not adopting, but the local file still holds content. Do not throw it away.
        Write-Log ("'$ProfilePath' still contains content outside the stub region. It is left in place and " +
            'will run in addition to the repo profile, which is probably not what you want. ' +
            "Move what you need into '$RepoProfile', then delete it locally. Re-run with -Adopt only " +
            "if this machine's copy should replace the repo version.") -Level Warning
    }

    if (-not (Test-Path -LiteralPath $RepoProfile) -and -not $WhatIfPreference) {
        Write-Log "Repo profile '$RepoProfile' does not exist yet. The stub will warn at startup until it does." -Level Warning
    }

    # -- write the stub ----------------------------------------------------------

    if ($localContent -match $pattern) {
        # '$' is a substitution token in the replacement string, so double it up.
        $newContent = [regex]::Replace($localContent, $pattern, $stub.Replace('$', '$$'))
        $action = 'Update RepoProfile stub'
    }
    else {
        $keep = if ($Adopt) { '' } else { $localPayload }
        $separator = if ($keep) { [Environment]::NewLine * 2 } else { '' }
        $newContent = $keep + $separator + $stub + [Environment]::NewLine
        $action = 'Write RepoProfile stub'
    }

    if ($newContent -eq $localContent) {
        Write-Log 'Stub already up to date.' -Level Success
    }
    else {
        $profileDir = Split-Path -Path $ProfilePath -Parent
        if (-not (Test-Path -LiteralPath $profileDir)) {
            if ($PSCmdlet.ShouldProcess($profileDir, 'Create directory')) {
                $null = New-Item -Path $profileDir -ItemType Directory -Force
            }
        }

        Backup-File -Path $ProfilePath -BackupDir $paths.StateDir

        if ($PSCmdlet.ShouldProcess($ProfilePath, $action)) {
            Set-Content -LiteralPath $ProfilePath -Value $newContent -Encoding utf8BOM -NoNewline
            Write-Log "$action in $ProfilePath" -Level Success
        }
    }

    # -- the other profile file is a common surprise -----------------------------

    $currentHost = $PROFILE.CurrentUserCurrentHost
    if ((Test-Path -LiteralPath $currentHost) -and $currentHost -ne $ProfilePath) {
        $hostContent = (Get-Content -LiteralPath $currentHost -Raw -ErrorAction SilentlyContinue)
        if ($hostContent -and $hostContent.Trim()) {
            Write-Log "'$currentHost' also exists and has content. PowerShell runs it too, after this one." -Level Warning
        }
    }

    Write-Log 'Open a new tab to verify, then commit the repo profile.'
    Write-Log 'Completed successfully.' -Level Success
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
