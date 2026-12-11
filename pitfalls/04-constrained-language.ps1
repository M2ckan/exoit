#Requires -Version 5.1

<#
.SYNOPSIS
    Pitfall 4: in Constrained Language Mode, methods of types outside the allowed list fail.

.DESCRIPTION
    Constrained Language Mode allows the .NET methods of a fixed list of core types ([string],
    [int], [datetime], [guid] and others) and refuses method calls on every other type. A call
    such as [Math]::Max(1, 2) throws MethodInvocationNotSupportedInConstrainedLanguage ("Method
    invocation is supported only on core types in this language mode"). So the rule is not
    "static methods fail": [string]::Join works, [Math]::Max does not. Three rows show the
    boundary:

      wrong    a static method of a type that is not on the list: [Math]::Max
      right    the cmdlet equivalent, Measure-Object, which works
      boundary a static method of a type that is on the list: [string]::Join

    Each probe runs in its own child process of the same engine as this script (pwsh or
    powershell.exe), because the language mode of a session can be lowered but not raised again.
    The child sets $ExecutionContext.SessionState.LanguageMode itself.

    Documented (about_Language_Modes): the mode permits all cmdlets, limits the types that can be
    used, and permits the .NET methods of allowed types and ToString(). Setting the mode through
    $ExecutionContext is described there as useful for experimenting. Observed only in runs, not
    stated on that page: the exact error id above, and that [string]::Join, [int]::Parse,
    [datetime]::Now.AddDays(1) and [guid]::NewGuid() work while [Math]::Max and
    [System.IO.Path]::GetFileName throw.

    This shows the symptom only. It does not enforce a policy: no AppLocker or App Control rule
    is involved, so it says nothing about which scripts a managed device runs in full language
    mode and which in constrained mode.

    Writes three objects with the properties Form (wrong, right, boundary) and Value (string).
    The language mode of the calling session is not touched, and everything runs in a child
    scope, so nothing is left behind in the calling session, also when the script is dot-sourced.

.EXAMPLE
    pwsh -NoProfile -ExecutionPolicy Bypass -File .\04-constrained-language.ps1

    Form     Value
    ----     -----
    wrong    error: MethodInvocationNotSupportedInConstrainedLanguage
    right    ok: 2
    boundary ok: 1,2

    The value of the wrong row is the error id, not the message, because the message is localized
    and long.

.LINK
    https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_language_modes

.NOTES
    Author:   Marcus Mattsson
    Verified: 2026-12-11, PowerShell 7.6.11, Windows 10.0.26300
    Verified: 2026-12-11, Windows PowerShell 5.1.26100.9711, Windows 10.0.26300
    Output in both engines: wrong = 'error: MethodInvocationNotSupportedInConstrainedLanguage',
    right = 'ok: 2', boundary = 'ok: 1,2'
#>

& {
    $engine = (Get-Process -Id $PID).Path
    $constrain = '$ExecutionContext.SessionState.LanguageMode = ''ConstrainedLanguage'';'
    $catch = 'catch { "error: $($_.FullyQualifiedErrorId)" }'
    $wrongProbe = [scriptblock]::Create("$constrain try { `"ok: `$([Math]::Max(1, 2))`" } $catch")
    $rightProbe = [scriptblock]::Create("$constrain try { `"ok: `$((1, 2 | Measure-Object -Maximum).Maximum)`" } $catch")
    $boundaryProbe = [scriptblock]::Create("$constrain try { `"ok: `$([string]::Join(',', 1, 2))`" } $catch")

    # The rows are collected and written together: each probe takes a moment, and the default table view sizes its columns from the first rows that arrive in a short window.
    $rows = @(
        [pscustomobject]@{ Form = 'wrong'; Value = [string](& $engine -NoProfile -Command $wrongProbe) }
        [pscustomobject]@{ Form = 'right'; Value = [string](& $engine -NoProfile -Command $rightProbe) }
        [pscustomobject]@{ Form = 'boundary'; Value = [string](& $engine -NoProfile -Command $boundaryProbe) }
    )
    $rows
}
