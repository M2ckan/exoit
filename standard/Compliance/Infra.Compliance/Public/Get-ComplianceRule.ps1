function Get-ComplianceRule {
    <#
    .SYNOPSIS
        Returns the rule definitions for the requested levels.

    .DESCRIPTION
        Levels are cumulative: a level 2 script is graded against levels 0, 1 and 2.
        Callers normally take the default and let Test-ComplianceRule filter by the
        script's declared level.

        Public rather than private because Test-ScriptCompliance.ps1 lives outside the
        module and fetches the rule set once rather than per file.

    .PARAMETER Level
        Which rule sets to include. Defaults to all three.

    .EXAMPLE
        Get-ComplianceRule -Level 0, 1

    .NOTES
        Author:     Marcus Mattsson
        Compliance: Level 0
        Standalone: No
    #>
    [CmdletBinding()]
    [OutputType([hashtable[]])]
    param(
        [ValidateRange(0, 2)]
        [int[]]$Level = @(0, 1, 2)
    )

    $rules = @()
    if (0 -in $Level) { $rules += Get-Level0Rule }
    if (1 -in $Level) { $rules += Get-Level1Rule }
    if (2 -in $Level) { $rules += Get-Level2Rule }
    $rules
}
