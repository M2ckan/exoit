#Requires -Version 5.1

<#
.SYNOPSIS
    Measures what .Count returns for eight expressions under each strict mode, in the engine that runs it.

.DESCRIPTION
    Support for pitfall 06. For every expression and every mode (strict mode off, 1.0, 2.0, 3.0,
    Latest) it writes one object with the properties Expression, Mode and Result. Result is the value
    as a string (<null> for $null), or THROWS followed by the FullyQualifiedErrorId when the expression throws. Run it in
    PowerShell 7 and in Windows PowerShell 5.1 and compare. Pitfalls.Tests.ps1 asserts every cell
    for both engines. Strict mode is set in a child scope, so the calling session is not changed.

.EXAMPLE
    pwsh -NoProfile -ExecutionPolicy Bypass -File .\Get-CountTable.ps1

.NOTES
    Author:   Marcus Mattsson
    Verified: 2026-12-11, PowerShell 7.6.11, Windows 10.0.26300
    Verified: 2026-12-11, Windows PowerShell 5.1.26100.9711, Windows 10.0.26300
    The measured table is in README.md, section 06.
#>

& {
    $single = [pscustomobject]@{ A = 1 }
    $expressions = [ordered]@{
        '$null.Count'                = { $null.Count }
        '$null.Findings.Count'       = { $null.Findings.Count }
        '@($null).Count'             = { @($null).Count }
        '(5).Count'                  = { (5).Count }
        "'a'.Count"                  = { 'a'.Count }
        'single [pscustomobject]'    = { $single.Count }
        '@().Count'                  = { @().Count }
        '@(1, 2).Count'              = { @(1, 2).Count }
    }
    foreach ($mode in 'Off', '1.0', '2.0', '3.0', 'Latest') {
        if ($mode -eq 'Off') { Set-StrictMode -Off } else { Set-StrictMode -Version $mode }
        foreach ($name in $expressions.Keys) {
            $result = try { $value = & $expressions[$name]; if ($null -eq $value) { '<null>' } else { [string]$value } } catch { 'THROWS ' + $_.FullyQualifiedErrorId }
            [pscustomobject]@{ Expression = $name; Mode = $mode; Result = $result }
        }
    }
}
