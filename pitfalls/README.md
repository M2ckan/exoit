# PowerShell pitfalls: six runnable reproductions

Each script shows one pitfall in two forms (wrong, then right) and prints objects with the properties
`Form` and `Value`. Three scripts print one extra row that shows a boundary or a control: 01
(`alternative`), 04 (`boundary`) and 05 (`control`). Each runs without parameters, needs no network, no
elevation and no other computer, and undoes what it touches. Each runs in a child scope, so nothing is left
in the calling session, also when the script is dot-sourced. Each was run in PowerShell 7.6 and in Windows
PowerShell 5.1 on Windows 11 on 2026-12-11; the result was the same in both engines.

## Run one

Open a console in the `pitfalls` folder first (`Set-Location pitfalls` from the repository root), then:

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\01-argumentlist-cast.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\01-argumentlist-cast.ps1
```

`-ExecutionPolicy Bypass` applies to that one process only and changes nothing on the machine. It is
there because a default Windows client has an effective execution policy of `Restricted`, which refuses
to run any `.ps1` file. If the files came from a downloaded zip they carry a mark of the web and may also
need `Get-ChildItem -Path . -Filter *.ps1 | Unblock-File` once.

## Run the tests

```powershell
Invoke-Pester -Path .
```

The test file needs PowerShell 7 (`pwsh`) and Pester 5 or later; the engine label `pwsh` in the test
names depends on that. It starts every script in a clean child process, with `-ExecutionPolicy Bypass`
for that child only, in pwsh and, where it exists, in `powershell.exe`. Tests that need an engine or an
operating system that is not present are reported as skipped with the reason, not as passed. Run
`Invoke-Pester` itself from a session that is allowed to run scripts, for example
`pwsh -NoProfile -ExecutionPolicy Bypass -Command Invoke-Pester`.

## The six

**01 Inline cast in `-ArgumentList`** (`01-argumentlist-cast.ps1`, both engines). `-ArgumentList` is
parsed in argument mode, where `[bool]$x` is not a cast: the text `[bool]` and the value are glued
into one string, so the receiving script block gets a `String`. Build the argument array first
(`$remoteArgs = @(..., [bool]$x)`) and pass the variable, or put the cast in parentheses inside the list
(`([bool]$x)`), which starts expression mode for that argument; the third row shows that both give a
`Boolean`. The repro uses `Invoke-Command -ScriptBlock` without a target; it shows what arrives, not how
a remote endpoint treats it afterwards.

**02 `-f` binds tighter than `+`** (`02-format-operator.ps1`, both engines). In
`'{0} a' + ' b {1}' -f 'X', 'Y'` the format operator applies to the last string only, so the earlier
placeholders are printed raw and nothing errors. Put the concatenation in parentheses before `-f`.

**03 `REG_EXPAND_SZ` is expanded by the caller** (`03-reg-expand-sz.ps1`, both engines, Windows only).
`Get-ItemProperty` returns the value with environment variables expanded in the calling process, so a
caller that is not the user being inspected sees its own profile path. Read the raw value with
`GetValue(name, $null, DoNotExpandEnvironmentNames)`. This is a simulation: the script sets
`USERPROFILE` in its own process to play the other caller and uses a temporary key under `HKCU:\Software`
that it removes.
A real remoting session reading another user's hive is not reproduced here.

**04 Constrained Language Mode** (`04-constrained-language.ps1`, both engines). Constrained Language Mode
allows the .NET methods of a fixed list of core types and refuses method calls on other types. Static
methods as such are not the problem: `[string]::Join` works, `[Math]::Max` throws
`MethodInvocationNotSupportedInConstrainedLanguage` ("Method invocation is supported only on core types in
this language mode"). The three rows show the failing call, the cmdlet equivalent (`Measure-Object`), and
the working call on a listed type. The list of allowed types, and that their methods can be invoked, are
documented in Microsoft Learn, about_Language_Modes; the exact error id, and the individual results for
`[int]::Parse`, `[datetime]::Now.AddDays(1)`, `[guid]::NewGuid()` and `[System.IO.Path]::GetFileName`, come
from runs in both engines (the tests repeat them). Each probe runs in its own child process, because the
mode is lowered inside the child and cannot be raised again. It shows the symptom only: it does not
involve AppLocker or App Control, so it does not show which scripts a managed device runs in full language
mode and which in constrained mode.

**05 An alias beats a function** (`05-alias-beats-function.ps1`, both engines). Command resolution
prefers an alias over a function of the same name, so a helper named `QQ` is silently bypassed in a
session whose profile defines the alias `qq`. A Verb-Noun function is not shadowed, and the control row
shows that the short function itself works when it is called by command type. Give helpers Verb-Noun
names. The profile is simulated by defining the alias in a child scope of the script; no real profile is
read.

**06 A null result reads as zero** (`06-null-count.ps1`, both engines). Without strict mode
`$null.Findings.Count` is `0`, so `-eq 0` reports healthy when the check returned nothing. Observed in
both engines: under `Set-StrictMode -Version 1.0` `$null.Count` is still `0`; from `2.0` (also `3.0` and
`Latest`) it throws `PropertyNotFoundStrict`. `.Count` of a single object is `$null` in Windows PowerShell
5.1 without strict mode and throws from `2.0`, but is `1` in PowerShell 7.6 in every mode. The right form
tests the result for `$null` first and counts the findings with
`@($Result.Findings | Where-Object { $null -ne $_ })`; `@($null).Count` alone is `1`, so wrapping a null
variable in `@()` is not enough. The tests run the verdict functions of the script under every strict mode
in both engines.

## Limits

- 03 simulates the second user by changing the process environment; a real remoting session reads
  another user's hive.
- 04 shows the symptom and does not prove which scripts a device management agent runs in full
  language mode.
- 01 and 05 reproduce the parsing and resolution rules in one local process, not in a remote session or
  an actual profile.
- These are demonstrations that show wrong code on purpose, so they are outside the script standard's
  grading. The analyzer rules they trip on purpose are suppressed with a stated reason in the file.
