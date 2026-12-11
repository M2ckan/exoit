#Requires -Version 7.2

<#
.SYNOPSIS
    Fuzzy search and jump commands for the git tree. Dot-sourced from the session profile.

.DESCRIPTION
    Windows only. Three commands, each answering a question that otherwise means opening a file manager
    and guessing:

      g   where is that folder            fuzzy jump to any directory under the git root
      fs  where is that script            search every ps1 by path and .SYNOPSIS
      s   where is that line of code      ripgrep content search, opens at the line

    All three degrade rather than fail. Without fzf they return objects instead of
    presenting a picker, which is still useful and still pipeable. Without ripgrep or fd
    they fall back to PowerShell's own enumeration, slower but correct.

    The script index behind fs is cached, because parsing the comment based help out of
    several hundred files on every keystroke is not a search experience. It refreshes
    itself when stale and can be forced with Update-ScriptIndex.

    The file is dot-sourced into every interactive session by the profile that sits beside it
    (PSProfile\profile.ps1).
    The aliases g, fs and s are set in the global scope with -Force on purpose, so they replace
    any alias of the same name the session already has. The function Find-Script (alias fs)
    shadows the PowerShellGet cmdlet of the same name in sessions that load this file.

    When PSReadLine and fzf are both present, Ctrl+T and Ctrl+R are rebound to PSFzf (loaded on
    first press); Ctrl+R then replaces the reverse history search. The environment variable
    MF_GIT_ROOT sets the search root; the default is C:\Git.

    It only defines functions and aliases and binds the PSFzf chords to a loader that
    imports the module on first press (startup cost is a function definition, not a
    module import); it deliberately does not
    set $ErrorActionPreference or Set-StrictMode and writes no log files, because those
    would change the behaviour of the whole session. The only file it writes is its own
    per-user cache, %LOCALAPPDATA%\DevSearch\scripts.tsv.

.EXAMPLE
    . (Join-Path $PSScriptRoot 'Search.ps1')

    Loads g, fs and s into the current session. The profile does this at start.

.EXAMPLE
    fs pim

    Lists every script whose path or synopsis mentions pim and opens the chosen one.

.NOTES
    Author:     Marcus Mattsson
    Compliance: Level 0; ignore STD-002 (dot-sourced by the session profile: a CmdletBinding param block would turn it into an advanced script); ignore STD-003 (Set-StrictMode here would apply to every interactive session); ignore STD-004 ($ErrorActionPreference = 'Stop' here would apply to every interactive session)
    Standalone: No

    Root is $env:MF_GIT_ROOT, defaulting to C:\Git.
#>

$script:MFSearchRoot  = if ($env:MF_GIT_ROOT) { $env:MF_GIT_ROOT } else { 'C:\Git' }
$script:MFIndexPath   = Join-Path -Path $env:LOCALAPPDATA -ChildPath 'DevSearch\scripts.tsv'
$script:MFIndexMaxAge = [timespan]::FromHours(12)

# Directories that are never worth searching. Kept here so every command shares one list.
$script:MFExclude = @('.git', 'node_modules', '_backup', '_to_delete', '_Archive', '.vs', 'bin', 'obj')

# ---------------------------------------------------------------------------
# Private helpers
# ---------------------------------------------------------------------------

function Test-MFTool {
    <#
    .SYNOPSIS
        True when an external command is available.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][string]$Name)

    return [bool](Get-Command -Name $Name -CommandType Application -ErrorAction SilentlyContinue)
}

function Invoke-MFFzf {
    <#
    .SYNOPSIS
        Runs fzf over a list of lines and returns what was chosen, or $null.

    .DESCRIPTION
        Centralises the fzf invocation so the three commands stay readable and so the
        no-fzf case is handled in exactly one place. fzf writes the selection to stdout
        and exits non-zero when the user cancels, which is not an error worth surfacing.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$InputLine,
        [string]$Prompt = 'select> ',
        [string]$Query,
        [string]$Preview,
        [string]$Delimiter,
        [string]$WithNth,
        [switch]$Multi
    )

    if (-not $InputLine -or $InputLine.Count -eq 0) { return @() }

    $arguments = [System.Collections.Generic.List[string]]::new()
    $arguments.AddRange([string[]]@(
            '--ansi'
            '--reverse'
            '--height', '80%'
            '--border'
            '--info', 'inline'
            '--prompt', $Prompt
        ))

    if ($Multi)     { $arguments.Add('--multi') }
    if ($Query)     { $arguments.AddRange([string[]]@('--query', $Query)) }
    if ($Delimiter) { $arguments.AddRange([string[]]@('--delimiter', $Delimiter)) }
    if ($WithNth)   { $arguments.AddRange([string[]]@('--with-nth', $WithNth)) }
    if ($Preview) {
        $arguments.AddRange([string[]]@(
                '--preview', $Preview
                '--preview-window', 'right,60%,border-left'
            ))
    }

    $selection = $InputLine | & fzf @arguments

    # Cancelling fzf is a normal outcome, not a failure.
    if ($LASTEXITCODE -ne 0) { return @() }

    return @($selection)
}

function Open-MFEditor {
    <#
    .SYNOPSIS
        Opens a file in VS Code, optionally at a line, falling back to the default handler.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [int]$Line
    )

    if (Test-MFTool -Name 'code') {
        if ($Line -gt 0) { & code --goto ("{0}:{1}" -f $Path, $Line) }
        else             { & code $Path }
        return
    }

    Write-Warning "VS Code not on PATH. Opening with the default handler."
    Invoke-Item -LiteralPath $Path
}

function Get-MFSynopsis {
    <#
    .SYNOPSIS
        Reads the .SYNOPSIS line out of a script's comment based help.

    .DESCRIPTION
        Deliberately not the AST parser. Parsing several hundred files properly costs
        seconds; reading the first eighty lines and looking for the tag costs
        milliseconds and is right often enough for a search index.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Path)

    try {
        $head = Get-Content -LiteralPath $Path -TotalCount 80 -ErrorAction Stop
    }
    catch {
        return ''
    }

    for ($i = 0; $i -lt $head.Count; $i++) {
        if ($head[$i] -notmatch '^\s*\.SYNOPSIS\s*$') { continue }

        for ($j = $i + 1; $j -lt $head.Count; $j++) {
            $line = $head[$j].Trim()
            if ($line) { return $line }
        }
    }

    return ''
}

function Get-MFFileList {
    <#
    .SYNOPSIS
        Lists files or directories under the root, using fd when it is available.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [ValidateSet('File', 'Directory')]
        [string]$Type = 'File',

        [string[]]$Extension
    )

    if (-not (Test-Path -LiteralPath $script:MFSearchRoot)) {
        Write-Warning "Search root '$script:MFSearchRoot' does not exist."
        return @()
    }

    if (Test-MFTool -Name 'fd') {
        $fdArgs = [System.Collections.Generic.List[string]]::new()
        $fdArgs.AddRange([string[]]@('--type', $(if ($Type -eq 'Directory') { 'd' } else { 'f' })))
        $fdArgs.Add('--hidden')

        foreach ($dir in $script:MFExclude) {
            $fdArgs.AddRange([string[]]@('--exclude', $dir))
        }
        foreach ($ext in $Extension) {
            $fdArgs.AddRange([string[]]@('--extension', $ext.TrimStart('.')))
        }

        $fdArgs.AddRange([string[]]@('.', $script:MFSearchRoot))

        return @(& fd @fdArgs)
    }

    # Fallback. Correct but noticeably slower on a tree this size.
    $items = Get-ChildItem -LiteralPath $script:MFSearchRoot -Recurse -Force -ErrorAction SilentlyContinue |
        Where-Object {
            $isRightType = if ($Type -eq 'Directory') { $_.PSIsContainer } else { -not $_.PSIsContainer }
            if (-not $isRightType) { return $false }

            foreach ($dir in $script:MFExclude) {
                if ($_.FullName -like "*\$dir\*") { return $false }
            }

            if ($Extension -and -not $_.PSIsContainer) {
                return $Extension -contains $_.Extension.TrimStart('.')
            }

            return $true
        }

    return @($items.FullName)
}

# ---------------------------------------------------------------------------
# Script index
# ---------------------------------------------------------------------------

function Update-ScriptIndex {
    <#
    .SYNOPSIS
        Rebuilds the cached index of PowerShell scripts under the git root.

    .DESCRIPTION
        One tab separated line per script: path, then its .SYNOPSIS. Written to
        %LOCALAPPDATA%\DevSearch\scripts.tsv. Find-Script refreshes it automatically when
        it is older than twelve hours, so calling this by hand is only needed right after
        adding scripts you want to find immediately.

    .EXAMPLE
        Update-ScriptIndex
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Interactive status line; the host display is the intended output')]
    [CmdletBinding(SupportsShouldProcess)]
    param()

    if (-not $PSCmdlet.ShouldProcess($script:MFIndexPath, 'Rebuild script index')) { return }

    $files = Get-MFFileList -Type File -Extension 'ps1', 'psm1'
    if (-not $files) {
        Write-Warning "No scripts found under '$script:MFSearchRoot'."
        return
    }

    $lines = [System.Collections.Generic.List[string]]::new()
    foreach ($file in $files) {
        $lines.Add(("{0}`t{1}" -f $file, (Get-MFSynopsis -Path $file)))
    }

    $dir = Split-Path -Path $script:MFIndexPath -Parent
    if (-not (Test-Path -LiteralPath $dir)) { $null = New-Item -Path $dir -ItemType Directory -Force }

    Set-Content -LiteralPath $script:MFIndexPath -Value $lines -Encoding utf8
    Write-Host ("Indexed {0} script(s)." -f $lines.Count) -ForegroundColor DarkGray
}

function Get-MFScriptIndex {
    <#
    .SYNOPSIS
        Returns the cached index, rebuilding it when missing or stale.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([switch]$Refresh)

    $stale = $true
    if (-not $Refresh -and (Test-Path -LiteralPath $script:MFIndexPath)) {
        $age = (Get-Date) - (Get-Item -LiteralPath $script:MFIndexPath).LastWriteTime
        $stale = $age -gt $script:MFIndexMaxAge
    }

    if ($stale) { Update-ScriptIndex -Confirm:$false }

    if (-not (Test-Path -LiteralPath $script:MFIndexPath)) { return @() }
    return @(Get-Content -LiteralPath $script:MFIndexPath)
}

# ---------------------------------------------------------------------------
# Public commands
# ---------------------------------------------------------------------------

function Set-GitLocation {
    <#
    .SYNOPSIS
        Jumps to any directory under the git root, chosen with a fuzzy picker.

    .PARAMETER Query
        Initial filter text. Optional, the picker starts filtered on it.

    .PARAMETER Passthru
        Return the chosen path instead of changing directory.

    .EXAMPLE
        g

        Pick from every directory under C:\Git.

    .EXAMPLE
        g entra

        Same, pre-filtered on 'entra'.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changing the location of the session is the whole purpose of the command and is undone by changing back')]
    [CmdletBinding()]
    [Alias('g')]
    param(
        [Parameter(Position = 0)][string]$Query,
        [switch]$Passthru
    )

    $directories = Get-MFFileList -Type Directory
    if (-not $directories) { return }

    if (-not (Test-MFTool -Name 'fzf')) {
        Write-Warning 'fzf not installed, returning matches instead. Install fzf (and ripgrep, fd, bat, eza for the full experience).'
        return $directories | Where-Object { -not $Query -or $_ -like "*$Query*" }
    }

    $preview = if (Test-MFTool -Name 'eza') { 'eza --color=always --long {}' } else { 'cmd /c dir /b "{}"' }
    $choice = Invoke-MFFzf -InputLine $directories -Prompt 'cd> ' -Query $Query -Preview $preview |
        Select-Object -First 1

    if (-not $choice) { return }
    if ($Passthru) { return $choice }

    Set-Location -LiteralPath $choice
}

function Find-Script {
    <#
    .SYNOPSIS
        Finds a PowerShell script by path or by what its help says it does.

    .DESCRIPTION
        Searches the cached index, so the synopsis of every script is searchable and not
        just the file name. Selecting opens the script in VS Code; -Passthru returns the
        path instead, which is what you want when piping it somewhere.

    .PARAMETER Query
        Initial filter text.

    .PARAMETER Refresh
        Rebuild the index before searching.

    .PARAMETER Passthru
        Return the path instead of opening an editor.

    .EXAMPLE
        fs pim

        Every script whose path or synopsis mentions pim.

    .EXAMPLE
        $p = fs radius -Passthru

        Pick one and keep the path.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'Find-Script is the name of the command; it replaces the PowerShellGet command of the same name on purpose')]
    [CmdletBinding()]
    [Alias('fs')]
    param(
        [Parameter(Position = 0)][string]$Query,
        [switch]$Refresh,
        [switch]$Passthru
    )

    $index = Get-MFScriptIndex -Refresh:$Refresh
    if (-not $index) { return }

    if (-not (Test-MFTool -Name 'fzf')) {
        Write-Warning 'fzf not installed, returning matches instead. Install fzf (and ripgrep, fd, bat, eza for the full experience).'
        return $index |
            Where-Object { -not $Query -or $_ -like "*$Query*" } |
            ForEach-Object {
                $parts = $_ -split "`t", 2
                [pscustomobject]@{ Path = $parts[0]; Synopsis = if ($parts.Count -gt 1) { $parts[1] } else { '' } }
            }
    }

    $preview = if (Test-MFTool -Name 'bat') {
        'bat --style=numbers --color=always --line-range :120 {1}'
    }
    else {
        'powershell -NoProfile -Command "Get-Content -LiteralPath ''{1}'' -TotalCount 120"'
    }

    $choice = Invoke-MFFzf -InputLine $index -Prompt 'script> ' -Query $Query `
        -Delimiter "`t" -Preview $preview | Select-Object -First 1

    if (-not $choice) { return }

    $path = ($choice -split "`t", 2)[0]
    if ($Passthru) { return $path }

    Open-MFEditor -Path $path
}

function Search-GitText {
    <#
    .SYNOPSIS
        Searches file contents under the git root and opens the hit at its line.

    .DESCRIPTION
        ripgrep does the searching, fzf the choosing, bat the previewing. The selected
        match opens in VS Code positioned on the line, which is the whole point: finding
        the file is only half of finding the code.

    .PARAMETER Pattern
        What to search for. Regular expression, as ripgrep understands it.

    .PARAMETER Glob
        Restrict to matching files, for example '*.ps1'. Repeatable.

    .PARAMETER Passthru
        Return the match instead of opening an editor.

    .EXAMPLE
        s Enable-PIMRoles

        Every occurrence, pick one, land on the line.

    .EXAMPLE
        s 'Set-ADUser' -Glob '*.ps1'

        Restricted to PowerShell files.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Interactive status line; the host display is the intended output')]
    [CmdletBinding()]
    [Alias('s')]
    param(
        [Parameter(Mandatory, Position = 0)][string]$Pattern,
        [string[]]$Glob,
        [switch]$Passthru
    )

    if (-not (Test-MFTool -Name 'rg')) {
        Write-Warning 'ripgrep (rg) not installed, falling back to Select-String. Install ripgrep for fast search.'
        return Get-ChildItem -LiteralPath $script:MFSearchRoot -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -notmatch '\\\.git\\' } |
            Select-String -Pattern $Pattern
    }

    $rgArgs = [System.Collections.Generic.List[string]]::new()
    $rgArgs.AddRange([string[]]@('--line-number', '--no-heading', '--color', 'never', '--smart-case'))
    foreach ($dir in $script:MFExclude) {
        $rgArgs.AddRange([string[]]@('--glob', ("!**/{0}/**" -f $dir)))
    }
    foreach ($globPattern in $Glob) {
        $rgArgs.AddRange([string[]]@('--glob', $globPattern))
    }
    $rgArgs.AddRange([string[]]@($Pattern, '.'))

    # Searching from inside the root keeps ripgrep's output relative. An absolute
    # Windows path carries a drive colon, which collides with rg's own path:line:text
    # separator: fzf would see the drive letter as field one and the preview would
    # point at nothing.
    Push-Location -LiteralPath $script:MFSearchRoot
    try {
        $hits = @(& rg @rgArgs)

        if (-not $hits) {
            Write-Host "No match for '$Pattern' under $script:MFSearchRoot." -ForegroundColor DarkGray
            return
        }

        if (-not (Test-MFTool -Name 'fzf')) {
            Write-Warning 'fzf not installed, returning matches instead.'
            return $hits
        }

        $preview = if (Test-MFTool -Name 'bat') {
            'bat --style=numbers --color=always --highlight-line {2} --line-range {2}: {1}'
        }
        else { '' }

        $choice = Invoke-MFFzf -InputLine $hits -Prompt 'match> ' -Delimiter ':' -Preview $preview |
            Select-Object -First 1
    }
    finally {
        Pop-Location
    }

    if (-not $choice) { return }
    if ($Passthru) { return $choice }

    if ($choice -match '^(?<file>.+?):(?<line>\d+):') {
        $full = Join-Path -Path $script:MFSearchRoot -ChildPath $Matches.file
        Open-MFEditor -Path $full -Line ([int]$Matches.line)
    }
    else {
        Write-Warning 'Could not parse the selected match. Returning it instead.'
        return $choice
    }
}

# ---------------------------------------------------------------------------
# PSReadLine bindings
# ---------------------------------------------------------------------------

# PSFzf is loaded on first use, not at startup. Importing it costs about 270 ms warm
# (measured 2026-10-03, PSFzf 2.7.12) and a DLL load that Defender scans on a cold
# start, for two key chords that most sessions never press. The chords are bound to a
# loader instead: it imports the module, lets Set-PsFzfOption install the real
# handlers over these bindings, then runs the handler that was asked for. From the
# second press on, PSFzf's own handlers answer directly.
#
# Ctrl+T inserts a path, Ctrl+R searches history. These replace PSReadLine's own
# Ctrl+R, which is the point: fuzzy history is strictly better than incremental
# reverse search once you have it.
function Initialize-MFFzfBindings {
    <#
    .SYNOPSIS
        Imports PSFzf and binds its PSReadLine chords. Called by the lazy key handlers.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'The noun names the set of key bindings that are initialised')]
    [CmdletBinding()]
    param()

    Import-Module -Name PSFzf -ErrorAction Stop
    Set-PsFzfOption -PSReadlineChordProvider 'Ctrl+t' `
        -PSReadlineChordReverseHistory 'Ctrl+r' `
        -ErrorAction Stop
}

if ((Get-Module -Name PSReadLine) -and (Test-MFTool -Name 'fzf')) {
    $mfFzfChords = @(
        @{ Chord = 'Ctrl+t'; Brief = 'PSFzf provider'; Handler = 'Invoke-FzfPsReadlineHandlerProvider'; Fallback = $null }
        @{ Chord = 'Ctrl+r'; Brief = 'PSFzf history';  Handler = 'Invoke-FzfPsReadlineHandlerHistory';  Fallback = 'ReverseSearchHistory' }
    )

    foreach ($binding in $mfFzfChords) {
        $chord    = $binding.Chord
        $handler  = $binding.Handler
        $fallback = $binding.Fallback

        # GetNewClosure pins $chord, $handler and $fallback to this iteration's values.
        $lazy = {
            try {
                Initialize-MFFzfBindings
            }
            catch {
                # Module missing or broken: give the chord back to PSReadLine so the
                # key keeps doing something sensible, and say why once.
                Write-Warning "PSFzf not available ($($_.Exception.Message)). Install it with: Install-Module PSFzf -Scope CurrentUser."
                if ($fallback) {
                    Set-PSReadLineKeyHandler -Chord $chord -Function $fallback
                    [Microsoft.PowerShell.PSConsoleReadLine]::$fallback()
                }
                else {
                    Remove-PSReadLineKeyHandler -Chord $chord
                }
                return
            }

            & $handler
        }.GetNewClosure()

        Set-PSReadLineKeyHandler -Chord $chord -BriefDescription $binding.Brief `
            -Description "Loads PSFzf on first use, then runs $handler" -ScriptBlock $lazy
    }

    Remove-Variable -Name mfFzfChords, binding, chord, handler, fallback, lazy -ErrorAction SilentlyContinue
}

Set-Alias -Name g  -Value Set-GitLocation  -Scope Global -Force
Set-Alias -Name fs -Value Find-Script      -Scope Global -Force
Set-Alias -Name s  -Value Search-GitText   -Scope Global -Force
