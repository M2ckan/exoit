#Requires -Version 5.1

<#
.SYNOPSIS
    Pitfall 5: an alias wins over a function of the same name.

.DESCRIPTION
    Command resolution picks an alias before a function. A script that defines function QQ works
    in a clean session, but in a session whose profile already defines an alias qq the alias is
    called and the function never runs. Nothing errors; the result is only different. A Verb-Noun
    function name cannot collide with a short alias. Three rows:

      wrong    qq 'x' while an alias qq exists: the alias runs, the function QQ is bypassed
      right    Get-Thing 'x' while the same alias exists: a Verb-Noun function is not shadowed
      control  the function QQ fetched by command type and called, so alias lookup is skipped:
               the short function itself works

    The profile is simulated: the script defines the alias inside a child scope, so the alias and
    the three helper functions vanish when the scope ends and nothing has to be removed. A
    pre-existing alias or function of the same name in the calling session is shadowed inside the
    child scope and left unchanged. No profile is read or changed.

    This repro does not look at any real profile; it only shows the resolution order.

    Writes three objects with the properties Form (wrong, right, control) and Value (string).

.EXAMPLE
    pwsh -NoProfile -File .\05-alias-beats-function.ps1

    Form    Value
    ----    -----
    wrong   alias: x
    right   function: x
    control function: x

.LINK
    https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_command_precedence

.NOTES
    Author:   Marcus Mattsson
    Verified: 2026-12-11, PowerShell 7.6.11, Windows 10.0.26300
    Verified: 2026-12-11, Windows PowerShell 5.1.26100.9711, Windows 10.0.26300
    Output in both engines: wrong = 'alias: x', right = 'function: x', control = 'function: x'
#>

& {
    function Write-AliasMarker($u) { "alias: $u" }

    # The short name is the pitfall here, so it stays a short name.
    function QQ($u) { "function: $u" }
    function Get-Thing($u) { "function: $u" }

    # Fetching the function by command type skips alias lookup, so this works whatever aliases exist.
    $control = & (Get-Command -Name QQ -CommandType Function) 'x'

    # Stands in for an alias that a profile would define. It lives in this child scope only.
    Set-Alias -Name qq -Value Write-AliasMarker
    $wrong = qq 'x'
    $right = Get-Thing 'x'

    [pscustomobject]@{ Form = 'wrong'; Value = $wrong }
    [pscustomobject]@{ Form = 'right'; Value = $right }
    [pscustomobject]@{ Form = 'control'; Value = $control }
}
