function Get-Level2Rule {
    <#
    .SYNOPSIS
        Returns the level 2 rule definitions: scripts that change state.

    .DESCRIPTION
        Each rule is a hashtable with Id, Level, Severity, Name and a Test scriptblock.
        Test takes one fact object and returns $null to pass, or a detail string to fail.

        STD-041 is a warning rather than an error because it is the only rule needing
        control-flow analysis and it will misjudge unusual code - a change inside a remote
        scriptblock, for instance. Waive it in .NOTES with a reason when it is wrong.

    .EXAMPLE
        Get-Level2Rule

    .NOTES
        Author:     Marcus Mattsson
        Compliance: Level 0
        Standalone: No
    #>
    [CmdletBinding()]
    [OutputType([hashtable[]])]
    param()

    @(
        @{
            Id = 'STD-040'; Level = 2; Severity = 'Error'
            Name = 'CmdletBinding declares SupportsShouldProcess'
            Test = {
                param($Fact)
                if (-not $Fact.CmdletBindingArgs.ContainsKey('SupportsShouldProcess')) {
                    return 'CmdletBinding does not declare SupportsShouldProcess'
                }
                if (-not $Fact.CmdletBindingArgs['SupportsShouldProcess']) {
                    return 'SupportsShouldProcess is declared but set to $false'
                }
            }
        }
        @{
            Id = 'STD-041'; Level = 2; Severity = 'Warning'
            Name = 'State changes sit inside ShouldProcess'
            Test = {
                param($Fact)
                $unguarded = @($Fact.StateChangingCmds | Where-Object { -not $_.InsideShouldProcess })
                if ($unguarded.Count -gt 0) {
                    $shown = $unguarded |
                        Select-Object -First 5 |
                        ForEach-Object { "$($_.Name) (line $($_.Line))" }
                    "$($unguarded.Count) state change(s) outside ShouldProcess: $($shown -join '; ')"
                }
            }
        }
        @{
            Id = 'STD-042'; Level = 2; Severity = 'Error'
            Name = 'Log writes use -WhatIf:$false'
            Test = {
                param($Fact)
                $bare = @($Fact.LogWritesWithoutWhatIfFalse)
                if ($bare.Count -gt 0) {
                    $shown = $bare |
                        Select-Object -First 5 |
                        ForEach-Object { "$($_.Command) (line $($_.Line))" }
                    'Write(s) without -WhatIf:$false, which will flood a dry run: ' + ($shown -join '; ')
                }
            }
        }
        @{
            Id = 'STD-043'; Level = 2; Severity = 'Info'
            Name = 'Early-exit guards continue under -WhatIf'
            Test = {
                param($Fact)
                if (-not $Fact.ReferencesWhatIfPreference) {
                    'Never references $WhatIfPreference. Check that no guard aborts a dry run ' +
                    'early: a -WhatIf run should show the whole plan.'
                }
            }
        }
        @{
            Id = 'STD-044'; Level = 2; Severity = 'Error'
            Name = 'NOTES declares what the script changes'
            Test = {
                param($Fact)
                if ([string]::IsNullOrWhiteSpace($Fact.Declaration.Changes)) {
                    'No "Changes:" line in .NOTES stating what this script modifies'
                }
            }
        }
    )
}
