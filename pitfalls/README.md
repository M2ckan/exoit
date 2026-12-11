# PowerShell pitfalls: six runnable reproductions

Each script shows one pitfall in two forms and prints exactly two objects with the properties
`Form` (`wrong`, then `right`) and `Value`. Each runs without parameters, needs no network, no
elevation and no other computer, and undoes what it touches. Each was run in PowerShell 7.6 and in
Windows PowerShell 5.1 on Windows 11 on 2026-12-11; the result was the same in both engines.

Run one:

```powershell
pwsh -NoProfile -File .\01-argumentlist-cast.ps1
powershell.exe -NoProfile -File .\01-argumentlist-cast.ps1
```

Run the tests (Pester 5 or later; needs `pwsh`, and `powershell.exe` for the 5.1 half):

```powershell
Invoke-Pester -Path .
```

Every script is tested in each engine. Tests that need an engine or an operating system that is not
present are reported as skipped with the reason, not as passed.

## The six

**01 Inline cast in `-ArgumentList`** (`01-argumentlist-cast.ps1`, both engines). `-ArgumentList` is
parsed in argument mode, where `[bool]$x` is not a cast: the text `[bool]` and the value are glued
into one string, so the receiving script block gets a `String`. Build the argument array first
(`$remoteArgs = @(..., [bool]$x)`) and pass the variable. The repro uses `Invoke-Command -ScriptBlock`
without a target; it shows what arrives, not how a remote endpoint treats it afterwards.

**02 `-f` binds tighter than `+`** (`02-format-operator.ps1`, both engines). In
`'{0} a' + ' b {1}' -f 'X', 'Y'` the format operator applies to the last string only, so the earlier
placeholders are printed raw and nothing errors. Put the concatenation in parentheses before `-f`.

**03 `REG_EXPAND_SZ` is expanded by the caller** (`03-reg-expand-sz.ps1`, both engines, Windows only).
`Get-ItemProperty` returns the value with environment variables expanded in the calling process, so a
caller that is not the user being inspected sees its own profile path. Read the raw value with
`GetValue(name, $null, DoNotExpandEnvironmentNames)`. This is a simulation: the script sets
`USERPROFILE` in its own process to play the other caller and uses a temporary key under `HKCU:\Software`
that it removes. A real remoting session reading another user's hive is not reproduced here.

**04 Constrained Language Mode** (`04-constrained-language.ps1`, both engines). In Constrained Language
Mode a static .NET call such as `[Math]::Max` throws "Method invocation is supported only on core
types in this language mode"; the cmdlet equivalent works. Each probe runs in its own child process,
because the mode is lowered inside the child and cannot be raised again. It shows the symptom only.
It does not involve AppLocker or App Control, so it does not show which scripts a managed device
runs in full language mode and which in constrained mode.

**05 An alias beats a function** (`05-alias-beats-function.ps1`, both engines). Command resolution
prefers an alias over a function of the same name, so a helper named `G` is silently bypassed in a
session whose profile defines the alias `g`. Give helpers Verb-Noun names. The profile is simulated by
defining the alias inside the script and removing it afterwards; no real profile is read.

**06 A null result reads as zero** (`06-null-count.ps1`, both engines). Without strict mode
`$null.Findings.Count` is `0`, so `-eq 0` reports healthy when the check returned nothing. Test the
result for `$null` first and keep "checks failed" apart from "no findings". With
`Set-StrictMode -Version Latest` the same access throws, which the tests also check.

## Limits

- 03 simulates the second user by changing the process environment; a real remoting session reads
  another user's hive.
- 04 shows the symptom and does not prove which scripts a device management agent runs in full
  language mode.
- 01 and 05 reproduce the parsing and resolution rules in one local process, not in a remote session or
  an actual profile.
- These are demonstrations that show wrong code on purpose, so they are outside the script standard's
  grading. The two analyzer rules they trip on purpose are suppressed with a stated reason in the file.
