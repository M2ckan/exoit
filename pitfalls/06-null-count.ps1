#Requires -Version 5.1

<#
.SYNOPSIS
    Pitfall 6: a null result reads as zero findings.

.DESCRIPTION
    Without strict mode, $null.Count and the Count of a property of $null are both 0. A check
    that tests $result.Findings.Count -eq 0 therefore reports healthy when the block that should
    have produced $result returned nothing at all. The right form tests the result for null first,
    keeps "checks failed" apart from "no findings", and counts the findings through
    @(... | Where-Object { $null -ne $_ }) so that it also works when Findings holds a single
    object or nothing. Wrapping a null variable in @() alone is not enough: @($null).Count is 1.

    Strict mode is left off in the repro on purpose: this is the default behaviour. Observed in
    both engines (see Pitfalls.Tests.ps1, which runs the two verdict functions under strict mode):

      Set-StrictMode -Version 1.0   $null.Count is still 0, no error
      Set-StrictMode -Version 2.0   $null.Count and $null.Findings.Count throw
                                    PropertyNotFoundStrict (the same under 3.0 and Latest)
      .Count of a single object     Windows PowerShell 5.1: $null without strict mode, a
                                    PropertyNotFoundStrict error from version 2.0;
                                    PowerShell 7.6: 1 in every mode

    So the wrong form is dangerous without strict mode (it reports healthy) and fragile with it
    (it throws, and on Windows PowerShell 5.1 it also throws for one finding).

    This repro does not run a remote block; $result is set to $null to stand for one that
    returned nothing.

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
