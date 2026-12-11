#Requires -Version 5.1

<#
.SYNOPSIS
    Pitfall 1: an inline cast in -ArgumentList is read as a literal string.

.DESCRIPTION
    -ArgumentList is parsed in argument mode, where [bool]$value is not a cast. The text [bool]
    and the value of $value are glued into one string argument. The wrong form passes the cast
    inline and the probe reports the argument as a String. The right form builds the argument
    array first, in expression mode, where the cast is a cast, and the probe reports a Boolean.
    A third row shows that putting the cast in parentheses inside the list also works, because
    the parentheses start expression mode for that one argument.

    The probe runs through Invoke-Command -ScriptBlock without a target, so it runs in this
    process and needs no session, no WinRM and no second computer. The parsing of -ArgumentList
    happens before the call and is the same whether the script block then runs here or in a
    remote session.

    This repro does not prove how any particular remoting endpoint treats the value after the
    parse; it only shows what arrives when the cast is written inline.

    Writes three objects with the properties Form (wrong, right, alternative) and Value (string).
    Everything runs in a child scope, so nothing is left behind in the calling session, also
    when the script is dot-sourced.

.EXAMPLE
    pwsh -NoProfile -File .\01-argumentlist-cast.ps1

    Form        Value
    ----        -----
    wrong       String: [bool]False
    right       Boolean: False
    alternative Boolean: False

.LINK
    https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_parsing

.NOTES
    Author:   Marcus Mattsson
    Verified: 2026-12-11, PowerShell 7.6.11, Windows 10.0.26300
    Verified: 2026-12-11, Windows PowerShell 5.1.26100.9711, Windows 10.0.26300
    Output in both engines: wrong = 'String: [bool]False', right = 'Boolean: False',
    alternative = 'Boolean: False'.
#>

[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'The probe only reports the type of its third parameter; the first two exist to show the position of the cast argument.')]
param()

& {
    $probe = { param($Name, $Days, $Skip) '{0}: {1}' -f $Skip.GetType().Name, $Skip }
    $skipLogs = [switch]$false

    # The pitfall: argument mode reads [bool]$skipLogs as the literal text '[bool]' plus the value.
    $wrong = Invoke-Command -ScriptBlock $probe -ArgumentList 'PC-001', 7, [bool]$skipLogs

    $fixed = @('PC-001', 7, [bool]$skipLogs.IsPresent)
    $right = Invoke-Command -ScriptBlock $probe -ArgumentList $fixed

    $alternative = Invoke-Command -ScriptBlock $probe -ArgumentList 'PC-001', 7, ([bool]$skipLogs)

    [pscustomobject]@{ Form = 'wrong'; Value = $wrong }
    [pscustomobject]@{ Form = 'right'; Value = $right }
    [pscustomobject]@{ Form = 'alternative'; Value = $alternative }
}
