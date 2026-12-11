#Requires -Version 5.1

<#
.SYNOPSIS
    Pitfall 5: an alias wins over a function of the same name.

.DESCRIPTION
    Command resolution picks an alias before a function. A script that defines function G
    works in a clean session, but in a session whose profile already defines an alias g the
    alias is called and the function never runs. Nothing errors; the result is only different.
    A Verb-Noun function name cannot collide with a short alias.

    The profile is simulated: the script defines the alias g itself, in its own scope, and
    removes it in a finally block. No profile is read or changed. The right form calls
    Get-Thing, which no alias shadows.

    This repro does not look at any real profile; it only shows the resolution order.

    Writes two objects with the properties Form (wrong, then right) and Value (string).

.EXAMPLE
    pwsh -NoProfile -File .\05-alias-beats-function.ps1

    Form  Value
    ----  -----
    wrong alias: x
    right function: x

.NOTES
    Author:   Marcus Mattsson
    Verified: 2026-12-11, PowerShell 7.6.11, Windows 10.0.26300
    Verified: 2026-12-11, Windows PowerShell 5.1.26100.9711, Windows 10.0.26300
    Output in both engines: wrong = 'alias: x', right = 'function: x'
#>

function Write-AliasMarker($u) { "alias: $u" }

# The short name is the pitfall here, so it stays a short name.
function G($u) { "function: $u" }
function Get-Thing($u) { "function: $u" }

try {
    # Stands in for an alias that a profile would define.
    Set-Alias -Name g -Value Write-AliasMarker -Scope Script
    $wrong = g 'x'
    $right = Get-Thing 'x'
}
finally {
    Remove-Item -Path Alias:\g -ErrorAction SilentlyContinue
}

[pscustomobject]@{ Form = 'wrong'; Value = $wrong }
[pscustomobject]@{ Form = 'right'; Value = $right }
