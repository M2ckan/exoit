function Get-ComplianceTarget {
    <#
    .SYNOPSIS
        Enumerates the .ps1 files the standard applies to under the given paths.

    .DESCRIPTION
        Shared by Test-ScriptCompliance.ps1 and Update-EmbeddedLogging.ps1 so both tools
        see the same set of files. Applies the exemptions in docs/SCRIPT_STANDARD.md:

        - nested .claude worktrees, _to_delete, third-party PSAppDeployToolkit code and the
          compliance templates are excluded by path
        - git submodules, read from .gitmodules at the repository root, are excluded
          entirely: their content is another repository's and is graded there
        - module internals are excluded: a .ps1 under a directory that holds a .psm1 AND
          has no script-level param block is a dot-sourced function file, not a script.
          A .ps1 under such a directory that does carry its own param block is a script
          that happens to live next to a module and is graded like any other

    .PARAMETER RepoRoot
        The repository root. .gitmodules is read from here and relative paths resolve
        against it.

    .PARAMETER Path
        Directories or files to enumerate, absolute or relative to RepoRoot.

    .EXAMPLE
        Get-ComplianceTarget -RepoRoot C:\Git\Code -Path src, tools

    .NOTES
        Author:     Marcus Mattsson
        Compliance: Level 0
        Standalone: No
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [string]$RepoRoot,

        [Parameter(Mandatory)]
        [string[]]$Path
    )

    $RepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path.TrimEnd('\')

    $excludePattern = @(
        '\\\.claude\\'
        '\\_to_delete\\'
        '\\PSAppDeployToolkit\\'
        '\\AppDeployToolkit\\'
        '\\Compliance\\Templates\\'
    )

    $submoduleRoots = @(Get-GitSubmodulePath -RepoRoot $RepoRoot |
        ForEach-Object { (Join-Path $RepoRoot $_).TrimEnd('\') + '\' })

    $moduleRoots = @(
        Get-ChildItem -LiteralPath $RepoRoot -Filter '*.psm1' -Recurse -File -ErrorAction SilentlyContinue |
            ForEach-Object { $_.DirectoryName.TrimEnd('\') + '\' }
    )

    $notFound = [System.Collections.Generic.List[string]]::new()
    $files = foreach ($searchPath in $Path) {
        $full = if ([System.IO.Path]::IsPathRooted($searchPath)) { $searchPath }
                else { Join-Path $RepoRoot $searchPath }

        if (-not (Test-Path -LiteralPath $full)) {
            $notFound.Add($full)
            continue
        }
        if (Test-Path -LiteralPath $full -PathType Leaf) {
            Get-Item -LiteralPath $full
        }
        else {
            Get-ChildItem -LiteralPath $full -Filter '*.ps1' -Recurse -File
        }
    }

    $kept        = [System.Collections.Generic.List[object]]::new()
    $moduleFiles = 0
    $submodule   = 0

    foreach ($file in @($files)) {
        $candidate = $file.FullName

        if (@($excludePattern | Where-Object { $candidate -match $_ }).Count -gt 0) { continue }

        if (@($submoduleRoots | Where-Object { $candidate.StartsWith($_, 'OrdinalIgnoreCase') }).Count -gt 0) {
            $submodule++
            continue
        }

        $underModule = @($moduleRoots | Where-Object { $candidate.StartsWith($_, 'OrdinalIgnoreCase') }).Count -gt 0
        if ($underModule) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($candidate, [ref]$null, [ref]$null)
            if ($null -eq $ast.ParamBlock) {
                $moduleFiles++
                continue
            }
        }

        $kept.Add($file)
    }

    [pscustomobject]@{
        Files              = $kept.ToArray()
        SkippedModuleFiles = $moduleFiles
        SkippedSubmodule   = $submodule
        NotFound           = $notFound.ToArray()
    }
}

function Get-GitSubmodulePath {
    <#
    .SYNOPSIS
        Reads the submodule paths from .gitmodules at the repository root.

    .PARAMETER RepoRoot
        The repository root.

    .EXAMPLE
        Get-GitSubmodulePath -RepoRoot C:\Git\Code

    .NOTES
        Author:     Marcus Mattsson
        Compliance: Level 0
        Standalone: No
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)]
        [string]$RepoRoot
    )

    $gitmodules = Join-Path $RepoRoot '.gitmodules'
    if (-not (Test-Path -LiteralPath $gitmodules)) { return @() }

    $paths = foreach ($line in (Get-Content -LiteralPath $gitmodules)) {
        $match = [regex]::Match($line, '^\s*path\s*=\s*(?<path>\S.*?)\s*$')
        if ($match.Success) { $match.Groups['path'].Value -replace '/', '\' }
    }
    @($paths)
}
