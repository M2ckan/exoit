function Get-EffectiveHelpContent {
    <#
    .SYNOPSIS
        Returns the comment-based help that describes a .ps1 file.

    .DESCRIPTION
        Normally that is the file's own help block. A module function file - one whose
        entire content is a single function definition - has no file-level help; its help
        lives inside the function. PowerShell's own module layout produces exactly that
        shape, so reading only the file level would report every function file in
        Infra.Compliance as undocumented and unclassified.

        Falls back to the function's help only when the file defines exactly one top-level
        function and has no file-level help. Anything more ambiguous returns the file level,
        even when that is null.

    .PARAMETER Ast
        The parsed script.

    .EXAMPLE
        Get-EffectiveHelpContent -Ast $ast

    .NOTES
        Author:     Marcus Mattsson
        Compliance: Level 0
        Standalone: No
    #>
    [CmdletBinding()]
    [OutputType([System.Management.Automation.Language.CommentHelpInfo])]
    param(
        [Parameter(Mandatory)]
        [System.Management.Automation.Language.Ast]$Ast
    )

    $fileHelp = $Ast.GetHelpContent()
    if ($null -ne $fileHelp) { return $fileHelp }

    $topLevelFunctions = @($Ast.FindAll(
        {
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Parent -is [System.Management.Automation.Language.NamedBlockAst]
        }, $false))

    if ($topLevelFunctions.Count -eq 1) {
        return $topLevelFunctions[0].GetHelpContent()
    }

    $null
}
