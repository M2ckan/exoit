#Requires -Version 5.1

<#
.SYNOPSIS
    Pitfall 6: a null result reads as zero findings.

.DESCRIPTION
    Without strict mode, $null.Count and the Count of a property of $null are both 0. A check
    that tests $result.Findings.Count -eq 0 therefore reports healthy when the block that should
    have produced $result returned nothing at all. The right form tests the result for null first
    and keeps "checks failed" apart from "no findings".

    Strict mode is left off on purpose: this is the default behaviour. With Set-StrictMode
    -Version Latest the same property access on $null throws "The property 'Findings' cannot be
    found on this object", which is a reason to use it.

    This repro does not run a remote block; $result is set to $null to stand for one that
    returned nothing.

    Writes two objects with the properties Form (wrong, then right) and Value (string). Changes
    nothing.

.EXAMPLE
    pwsh -NoProfile -File .\06-null-count.ps1

    Form  Value
    ----  -----
    wrong healthy
    right checks failed

.NOTES
    Author:   Marcus Mattsson
    Verified: 2026-12-11, PowerShell 7.6.11, Windows 10.0.26300
    Verified: 2026-12-11, Windows PowerShell 5.1.26100.9711, Windows 10.0.26300
    Output in both engines: wrong = 'healthy', right = 'checks failed'
#>

$result = $null   # the block returned nothing at all

# The pitfall: $null.Findings.Count is 0, so nothing looks wrong.
$wrong = if ($result.Findings.Count -eq 0) { 'healthy' } else { 'findings' }
$right = if ($null -eq $result) { 'checks failed' } elseif ($result.Findings.Count -eq 0) { 'healthy' } else { 'findings' }

[pscustomobject]@{ Form = 'wrong'; Value = $wrong }
[pscustomobject]@{ Form = 'right'; Value = $right }
