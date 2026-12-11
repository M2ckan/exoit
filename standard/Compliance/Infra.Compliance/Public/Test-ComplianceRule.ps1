function Test-ComplianceRule {
    <#
    .SYNOPSIS
        Grades one fact object against the compliance rules.

    .DESCRIPTION
        Takes the object produced by Get-ScriptFact and returns one result per applicable
        rule. Touches neither disk nor AST, which is why the rule tests need no fixture
        files: they construct a fact object literally.

        An unclassified script is graded against every level 0 rule, STD-007 among them,
        because level 0 applies to every .ps1 regardless of declaration. Level 1 and 2
        rules need the declaration to know whether and how they apply, so they are
        reported as Skipped until the script is classified.

    .PARAMETER Fact
        A fact object from Get-ScriptFact.

    .PARAMETER Rule
        Rule definitions. Defaults to every rule for every level.

    .EXAMPLE
        Get-ScriptFact -Path .\src\Entra\Get-Foo.ps1 | Test-ComplianceRule

    .NOTES
        Author:     Marcus Mattsson
        Compliance: Level 0
        Standalone: No
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]
        [psobject]$Fact,

        [object[]]$Rule
    )

    begin {
        if (-not $PSBoundParameters.ContainsKey('Rule')) {
            $Rule = Get-ComplianceRule
        }
    }

    process {
        $declaredLevel  = $Fact.Declaration.Level
        $isClassified   = $Fact.Declaration.IsClassified
        $effectiveLevel = if ($null -eq $declaredLevel) { 0 } else { $declaredLevel }

        foreach ($currentRule in $Rule) {

            if ($currentRule.Level -gt $effectiveLevel) { continue }

            # Level 1 and 2 rules depend on the declaration: Standalone selects the STD-022
            # shape and Changes feeds STD-044. Without a complete declaration they are
            # reported as skipped rather than guessed at. Level 0 is graded regardless.
            if (-not $isClassified -and $currentRule.Level -gt 0) {
                [pscustomobject]@{
                    Path     = $Fact.Path
                    RuleId   = $currentRule.Id
                    Name     = $currentRule.Name
                    Severity = $currentRule.Severity
                    Status   = 'Skipped'
                    Detail   = 'Script is unclassified; fix STD-007 first'
                }
                continue
            }

            if ($currentRule.Id -in $Fact.Declaration.Waivers) {
                [pscustomobject]@{
                    Path     = $Fact.Path
                    RuleId   = $currentRule.Id
                    Name     = $currentRule.Name
                    Severity = $currentRule.Severity
                    Status   = 'Waived'
                    Detail   = 'Waived in .NOTES'
                }
                continue
            }

            $detail = & $currentRule.Test $Fact
            $status = if ([string]::IsNullOrWhiteSpace([string]$detail)) { 'Pass' } else { 'Fail' }

            [pscustomobject]@{
                Path     = $Fact.Path
                RuleId   = $currentRule.Id
                Name     = $currentRule.Name
                Severity = $currentRule.Severity
                Status   = $status
                Detail   = [string]$detail
            }
        }
    }
}
