#Requires -Version 5.1

<#
.SYNOPSIS
    Pitfall 6: a null result reads as zero findings.

.DESCRIPTION
    Without strict mode, $null.Count and $null.Findings.Count are both 0. A check that tests
    $result.Findings.Count -eq 0 therefore reports healthy when the block that should have produced
    $result returned nothing at all. The right form tests the result for null first, keeps
    "checks failed" apart from "no findings", and counts the findings through
    @($Result.Findings | Where-Object { $null -ne $_ }).Count, which gives the right verdict for a
    null Findings, an empty one, and one or several findings that are an object, a string or a
    number, in every strict mode.

    Strict mode is left off in the repro on purpose: this is the default behaviour. What .Count
    returns was measured with Get-CountTable.ps1, in both engines, for strict mode off, 1.0, 2.0,
    3.0 and Latest (2.0, 3.0 and Latest gave the same result in every cell; so did off and 1.0):

      $null.Count, $null.Findings.Count   0 with strict off or 1.0; throws PropertyNotFoundStrict
                                          from 2.0; the same in both engines
      @($null).Count                      1 in every mode, in both engines
      (5).Count, 'a'.Count                1 with strict off or 1.0; throws from 2.0; both engines
      single [pscustomobject] .Count      PowerShell 7.6: 1 in every mode
                                          Windows PowerShell 5.1: $null with strict off or 1.0,
                                          throws from 2.0
      @().Count, @(1, 2).Count            0 and 2 in every mode, in both engines

    So the wrong form reports healthy for a null result when strict mode is off or 1.0, and from
    2.0 it throws for a null result and for a Findings value that is a single string or number in
    both engines, and for a single object only in Windows PowerShell 5.1. The measured table is in
    README.md, and Pitfalls.Tests.ps1 asserts every cell and runs the two verdict functions of this
    script under every mode in both engines.

    This repro does not run a remote block; $result is set to $null to stand for one that
    returned nothing, and no remote call is made.

    Writes two objects with the properties Form (wrong, then right) and Value (string).
    Everything runs in a child scope, so nothing is left behind in the calling session, also
    when the script is dot-sourced.
.EXAMPLE
    pwsh -NoProfile -File .\06-null-count.ps1

    Form  Value
    ----  -----
    wrong healthy
    right checks failed

.LINK
    https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/set-strictmode

.NOTES
    Author:   Marcus Mattsson
    Verified: 2026-12-11, PowerShell 7.6.11, Windows 10.0.26300
    Verified: 2026-12-11, Windows PowerShell 5.1.26100.9711, Windows 10.0.26300
    Output in both engines: wrong = 'healthy', right = 'checks failed'
#>

& {
    function Get-WrongVerdict($Result) {
        if ($Result.Findings.Count -eq 0) { 'healthy' } else { 'findings' }
    }

    function Get-RightVerdict($Result) {
        if ($null -eq $Result) { return 'checks failed' }
        $findings = @($Result.Findings | Where-Object { $null -ne $_ })
        if ($findings.Count -eq 0) { 'healthy' } else { 'findings' }
    }

    $result = $null   # the block returned nothing at all

    # The pitfall: $null.Findings.Count is 0, so nothing looks wrong.
    [pscustomobject]@{ Form = 'wrong'; Value = Get-WrongVerdict $result }
    [pscustomobject]@{ Form = 'right'; Value = Get-RightVerdict $result }
}
