#Requires -Version 5.1

<#
.SYNOPSIS
    Pitfall 2: the format operator binds tighter than string concatenation.

.DESCRIPTION
    -f has higher precedence than +. In "a {0}" + "b {1}" -f 'X', 'Y' the operator applies to the
    last string only, so the placeholders in every earlier segment are emitted raw. Nothing
    errors. The wrong form shows {0} and {1} in the output; the right form puts the
    concatenation in parentheses so -f applies to the whole message.

    This repro does not show a log or message pipeline; it shows the precedence on a plain
    string.

    Writes two objects with the properties Form (wrong, then right) and Value (string).
    Everything runs in a child scope, so nothing is left behind in the calling session, also
    when the script is dot-sourced.

.EXAMPLE
    pwsh -NoProfile -File .\02-format-operator.ps1

    Form  Value
    ----  -----
    wrong {0}: Office is running ({1}). Skipping PC-001.
    right PC-001: Office is running (WINWORD). Skipping PC-001.

.LINK
    https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_operator_precedence

.NOTES
    Author:   Marcus Mattsson
    Verified: 2026-12-11, PowerShell 7.6.11, Windows 10.0.26300
    Verified: 2026-12-11, Windows PowerShell 5.1.26100.9711, Windows 10.0.26300
    Output in both engines: wrong = '{0}: Office is running ({1}). Skipping PC-001.',
    right = 'PC-001: Office is running (WINWORD). Skipping PC-001.'
#>

& {
    # The pitfall: -f is applied to ' Skipping {0}.' only; the first segment keeps its raw placeholders.
    $wrong = '{0}: Office is running ({1}).' + ' Skipping {0}.' -f 'PC-001', 'WINWORD'
    $right = ('{0}: Office is running ({1}).' + ' Skipping {0}.') -f 'PC-001', 'WINWORD'

    [pscustomobject]@{ Form = 'wrong'; Value = $wrong }
    [pscustomobject]@{ Form = 'right'; Value = $right }
}
