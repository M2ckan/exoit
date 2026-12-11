#Requires -Version 5.1

<#
.SYNOPSIS
    Pitfall 4: static .NET calls fail in Constrained Language Mode, cmdlets do not.

.DESCRIPTION
    In Constrained Language Mode a call to a static .NET method such as [Math]::Max throws
    "Cannot invoke method. Method invocation is supported only on core types in this language
    mode." The cmdlet equivalent, here Measure-Object, works. The wrong form uses the static
    call, the right form the cmdlet.

    Each probe runs in its own child process of the same engine as this script (pwsh or
    powershell.exe), because the language mode of a session can be lowered but not raised again.
    The child sets $ExecutionContext.SessionState.LanguageMode itself.

    This shows the symptom only. It does not enforce a policy: no AppLocker or App Control rule
    is involved, so it says nothing about which scripts a managed device runs in full language
    mode and which in constrained mode.

    Writes two objects with the properties Form (wrong, then right) and Value (string). Changes
    nothing; the language mode of the calling session is not touched.

.EXAMPLE
    pwsh -NoProfile -File .\04-constrained-language.ps1

    Form  Value
    ----  -----
    wrong error: Cannot invoke method. Method invocation is supported only on core types in this language mode.
    right ok: 2

.NOTES
    Author:   Marcus Mattsson
    Verified: 2026-12-11, PowerShell 7.6.11, Windows 10.0.26300
    Verified: 2026-12-11, Windows PowerShell 5.1.26100.9711, Windows 10.0.26300
    Output in both engines: wrong = 'error: Cannot invoke method. Method invocation is supported
    only on core types in this language mode.', right = 'ok: 2'
#>

$engine = (Get-Process -Id $PID).Path
$wrongProbe = { $ExecutionContext.SessionState.LanguageMode = 'ConstrainedLanguage'; try { "ok: $([Math]::Max(1, 2))" } catch { "error: $($_.Exception.Message)" } }
$rightProbe = { $ExecutionContext.SessionState.LanguageMode = 'ConstrainedLanguage'; try { "ok: $((1, 2 | Measure-Object -Maximum).Maximum)" } catch { "error: $($_.Exception.Message)" } }

[pscustomobject]@{ Form = 'wrong'; Value = [string](& $engine -NoProfile -Command $wrongProbe) }
[pscustomobject]@{ Form = 'right'; Value = [string](& $engine -NoProfile -Command $rightProbe) }
