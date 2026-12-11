function Get-ScriptDeclaration {
    <#
    .SYNOPSIS
        Reads the Compliance and Standalone declarations from a script's .NOTES block.

    .DESCRIPTION
        Parses the comment-based help of a PowerShell script and extracts the declared
        compliance level, the standalone flag, any per-rule waivers and the level 2
        Changes line. Returns an object with null Level and Standalone when the
        declarations are absent; the caller decides what an unclassified script means.

    .PARAMETER Path
        Path to the .ps1 file to inspect.

    .EXAMPLE
        Get-ScriptDeclaration -Path .\src\Entra\Get-Foo.ps1

    .NOTES
        Author:     Marcus Mattsson
        Compliance: Level 0
        Standalone: No
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    $tokens = $null
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile(
        $Path, [ref]$tokens, [ref]$parseErrors)

    $notes = ''
    $help = Get-EffectiveHelpContent -Ast $ast
    if ($null -ne $help -and -not [string]::IsNullOrWhiteSpace($help.Notes)) {
        $notes = $help.Notes
    }

    $level = $null
    $standalone = $null
    $changes = $null
    $waivers = [System.Collections.Generic.List[string]]::new()

    # [0-2] rather than \d: an out-of-range level is a malformed declaration, not a valid
    # one, and reporting it as unclassified surfaces the typo instead of hiding it.
    $levelMatch = [regex]::Match(
        $notes, '(?im)^\s*Compliance\s*:\s*Level\s*(?<level>[0-2])\b(?<rest>[^\r\n]*)')
    if ($levelMatch.Success) {
        $level = [int]$levelMatch.Groups['level'].Value
        foreach ($waiverMatch in [regex]::Matches(
                $levelMatch.Groups['rest'].Value, '(?i)\bignore\s+(?<id>STD-\d{3})')) {
            $waivers.Add($waiverMatch.Groups['id'].Value.ToUpperInvariant())
        }
    }

    $standaloneMatch = [regex]::Match(
        $notes, '(?im)^\s*Standalone\s*:\s*(?<value>Yes|No)\b')
    if ($standaloneMatch.Success) {
        $standalone = ($standaloneMatch.Groups['value'].Value -ieq 'Yes')
    }

    $changesMatch = [regex]::Match($notes, '(?im)^\s*Changes\s*:\s*(?<value>[^\r\n]+)')
    if ($changesMatch.Success) {
        $changes = $changesMatch.Groups['value'].Value.Trim()
    }

    [pscustomobject]@{
        Path         = $Path
        Level        = $level
        Standalone   = $standalone
        Waivers      = $waivers.ToArray()
        Changes      = $changes
        IsClassified = ($null -ne $level -and $null -ne $standalone)
    }
}
