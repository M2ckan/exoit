# exoit

PowerShell for Windows, Active Directory, Intune and Exchange Online administration, the script
standard I grade it against, six PowerShell pitfalls as runnable reproductions, and a screensaver.
This is the code behind [exoit.se](https://exoit.se), by Marcus Mattsson.

For every script I say how far it has been tested. Read a script before you run it.

## What is here

| Folder | Contents |
|---|---|
| `scripts/` | Eleven scripts, grouped by area. The tests for the Active Directory scripts sit beside them |
| `pitfalls/` | Six PowerShell pitfalls, each a wrong and a right form you can run, with tests. See `pitfalls/README.md` |
| `standard/` | The script standard, its grader, the generator for the embedded logging block, and their tests |
| `tools/` | The scanner and the guard that keep private data out of this repository |
| `screensaver/AcidFlow/` | A flow field screensaver: one HTML file and a Windows `.scr` host. `AcidFlow.scr` is a compiled executable, built with `src/build.ps1`; see its README |

## Scripts

Every script has comment-based help: `Get-Help .\scripts\Utilities\Get-ServicingHealth.ps1 -Full`.
Scripts that take `-LogRoot`, `-ExportRoot` and `-ReportRoot` write their logs and reports under
`C:\ProgramData\Scripts` unless you pass other folders.

**Utilities** (`scripts/Utilities/`, Windows PowerShell 5.1 or later)

- `Find-CbsStoreCorruption.ps1` finds the package that CBS cannot resolve behind 0x800F0831 and
  0x800F081F, in `CBS.log` and the rotated `CbsPersist_*.log` files. Read-only. Needs elevation.
- `Get-ServicingHealth.ps1` collects servicing state for a host that fails to install a cumulative
  update. Run it on a failing and a working host and compare. Read-only. Needs elevation.
- `Get-TimeZoneDiagnostic.ps1` explains why a device shows the wrong local time, including the chain
  of services, settings and policies behind "Set time zone automatically". Read-only.
  `-ComputerName` collects from other computers through `Invoke-Command`.

Tested: the two servicing scripts were checked statically only (parser in both engines,
PSScriptAnalyzer, the grader). They have not been run in their published form. The time zone
diagnostic was run locally without parameters in Windows PowerShell 5.1; none of its options was
run.

**Active Directory** (`scripts/ActiveDirectory/`, needs the ActiveDirectory module)

- `Remove-StaleADComputers.ps1` disables computers whose `LastLogonDate` and `PasswordLastSet` are
  both older than `-InactiveDays` (default 180). When more than `-MaxObjects` (default 50)
  qualify, it stops without changing anything. It leaves out domain controllers, cluster objects and computers with service principal names beyond
  the Windows defaults. In a separate later run, `-Remove` deletes the ones it disabled at least
  `-GraceDays` (default 30) ago. `-ReportOnly` changes nothing. Every changing run writes a
  before-file first. The list `-Remove` reads is written after each computer, so an interrupted
  disable run keeps the ones it finished.
- `Remove-ADUserBulk.ps1` deletes the user accounts you list. It skips accounts with a service
  principal name and accounts with `adminCount = 1` (members and former members of the protected
  groups), stops above `-MaxObjects` (default 50), requires the AD Recycle Bin unless you
  pass `-AllowWithoutRecycleBin`, and writes a before-file first. The `adminCount` skip does not
  see other powerful groups such as DnsAdmins; the help lists its limits.

Tested: neither script has been run against a directory, only by the tests in `tests/` (see below).
`TestHelpers.ps1` is a helper for those tests, not a script.

**Intune remediation** (`scripts/Intune/ProactiveRemediation/`, Windows PowerShell 5.1 or later)

- `Detect-AutoTimeZone.ps1` exits 1 when a link in the automatic time zone chain is broken.
  Read-only.
- `Remediate-AutoTimeZone.ps1` sets service start types and location values under HKLM, which
  turns on Windows location services for the device. It starts the Geolocation Service (`lfsvc`)
  if it is stopped, and restarts it only when a setting needed a change. It sets no time zone and writes nothing
  under the policy keys: it reads the GPO and MDM location policies, reports the ones that block
  and exits 1. It does not check whether a policy owns the values it does write, so a service
  start type set by a GPO is overwritten until that policy is next applied.

Tested: the detection script was run locally and exited 1 on a machine with automatic time zone
off. The remediation was run only with `-WhatIf`. Run interactively in Constrained Language Mode,
both stop with an error, because they create a generic `List`.

**Exchange Online** (`scripts/Exchange/Policies/`, PowerShell 7, ExchangeOnlineManagement and
Microsoft.Graph.Authentication)

- `Get-SmtpClientAuthInventory.ps1` lists what depends on SMTP AUTH before you disable it: the
  organization and per-mailbox settings, Entra sign-ins with client app "Authenticated SMTP" over
  `-Days` (default 30), and apps that hold `SMTP.SendAsApp` or `SMTP.Send`. Read-only.
  The sign-ins come from Graph v1.0, which by its documentation omits non-interactive sign-ins
  such as OAuth token renewals (not confirmed by a run). Commercial cloud only.

Tested: checked statically only. It has not been run against a tenant.

**Profile** (`scripts/Profile/`, PowerShell 7, Windows)

- `Install-ProfileStub.ps1` adds a short stub to your profile (`$PROFILE.CurrentUserAllHosts`, or
  `-ProfilePath`) that dot-sources one profile file kept in git. What the profile already holds
  stays and still runs; `-Adopt` moves it into that file and leaves only the stub. The default
  file (`-RepoProfile`) is `PSProfile/profile.ps1` in this clone, so your shell changes with
  every `git pull`. That file already exists in a clone, so `-Adopt` stops there rather than
  overwrite it: to move your own profile into git, point `-RepoProfile` at a file in a repository
  of your own. It backs up every profile file it writes under
  `C:\ProgramData\Scripts\State\Install-ProfileStub\`.
- `PSProfile/Search.ps1` defines `g`, `fs` and `s`: jump to a folder, find a script, search code.
  It sets them globally with `-Force`, replacing aliases of the same name.
  When PSReadLine and fzf are present, it rebinds Ctrl+T and Ctrl+R (replacing the reverse
  history search) to PSFzf. It writes a cache under `%LOCALAPPDATA%\DevSearch\`.
- `PSProfile/profile.ps1` is an example profile that loads `Search.ps1`.

Tested: the installer was run only with `-WhatIf` against a scratch profile file. `Search.ps1` was
loaded in a `pwsh -NoProfile` session.

## Before you run anything

Five scripts change things: `Remove-StaleADComputers.ps1` disables and deletes computer accounts,
`Remove-ADUserBulk.ps1` deletes user accounts, `Remediate-AutoTimeZone.ps1` turns on location
services in HKLM and starts or restarts a service, `Install-ProfileStub.ps1` rewrites your profile,
and `screensaver/AcidFlow/Install-AcidFlow.ps1` copies the screensaver to `%LOCALAPPDATA%\AcidFlow`
and sets it, with its idle timeout (default 600 seconds), under `HKCU\Control Panel\Desktop`.
So do three tools:
`standard/Compliance/Update-EmbeddedLogging.ps1` rewrites scripts in place (with no `-Path` here it
inserts the logging block into `tools/Install-Guard.ps1`), `standard/Compliance/Set-ScriptDeclaration.ps1`
edits the scripts its CSV lists, and `tools/Install-Guard.ps1` changes git configuration and hooks.
All eight support `-WhatIf`. The two AD scripts have `ConfirmImpact = 'High'`, so each change
prompts unless you pass `-Confirm:$false`. `Search.ps1` changes the session that loads it; of its
commands only `Update-ScriptIndex`, which rebuilds the cache, takes `-WhatIf`. The read-only
scripts have no `-WhatIf`; they still write logs and reports.

## Run the checks yourself

From the repository root, in PowerShell 7 with Pester 5 or later. The Pester 3.4 that ships with
Windows does not run these tests. It is signed by Microsoft, newer versions are not, hence
`-SkipPublisherCheck`:

```powershell
Install-Module Pester -Scope CurrentUser -MinimumVersion 5.0.0 -Force -SkipPublisherCheck
```

```powershell
# The six pitfalls, in pwsh and, where it exists, in Windows PowerShell 5.1
pwsh -NoProfile -ExecutionPolicy Bypass -Command "Invoke-Pester -Path pitfalls"

# The two AD scripts, against a fake ActiveDirectory module
pwsh -NoProfile -ExecutionPolicy Bypass -Command "Invoke-Pester -Path scripts/ActiveDirectory/tests"

# The standard's own tooling
pwsh -NoProfile -ExecutionPolicy Bypass -Command "Invoke-Pester -Path standard/tests"

# Grade one script against the standard
pwsh -NoProfile -File standard/Compliance/Test-ScriptCompliance.ps1 -Path scripts/ActiveDirectory/Remove-StaleADComputers.ps1 -LogRoot $env:TEMP\exoit-grade\Logs -ExportRoot $env:TEMP\exoit-grade\Exports -ReportRoot $env:TEMP\exoit-grade\Reports
```

`-ExecutionPolicy Bypass` applies only to that process and the processes it starts. Files from a downloaded zip may also need
`Unblock-File`; `pitfalls/README.md` says more.

The AD tests need no RSAT and no domain: each test file imports a fake ActiveDirectory module from
`scripts/ActiveDirectory/tests/Fakes/` before it calls a script, and stops before any test runs
unless every module named ActiveDirectory in the session was loaded from there. Error text in
their output comes from tests of how the scripts stop.

Four of the standard's tests skip here; they need files from my private repository.
They write log files under `C:\ProgramData\Scripts\Logs`.

The grader writes a log and a CSV report (`compliance.csv`) under `C:\ProgramData\Scripts` unless
you pass `-LogRoot`, `-ExportRoot` and `-ReportRoot`. Exit code 1 means errors, even
when the last log line says "Completed successfully." Without `-Path` it grades only `tools/` in
this repository; for `-Path scripts`, see "Grading a script" in the standard.

`-Path scripts` also grades the three test files under `scripts/ActiveDirectory` (the two
`.Tests.ps1` files and `TestHelpers.ps1`). They are not written to the standard, so that run ends
with 15 errors and 3 warnings, all in those three files. The scripts themselves pass; to see that, grade them one at a time.

## The standard

`standard/SCRIPT_STANDARD.md` defines three cumulative levels (0, 1, 2), the declarations every
script carries in `.NOTES`, and rules with ids such as `STD-003`. In `standard/Compliance/`,
`Test-ScriptCompliance.ps1` grades scripts, `Update-EmbeddedLogging.ps1` generates the logging block,
and `Set-ScriptDeclaration.ps1` writes declarations from a
reviewed CSV. Logging block markers name `docs/SCRIPT_STANDARD.md`; here that is
`standard/SCRIPT_STANDARD.md`, which defines the rule ids in `Compliance:` lines.

## The guard

`tools/Test-PublicSafety.ps1` scans files, staged changes, a commit range or a text. It looks for
secrets through [gitleaks](https://github.com/gitleaks/gitleaks), for generic patterns (GUIDs,
addresses, SIDs, tokens and more), and for the names
on a private denylist that is not in this repository. It fails closed: a missing or malformed
denylist, a missing gitleaks or an internal error is exit code 2 and blocks like a hit. There is no
bypass switch.

The hooks in `.githooks/` run it on every commit, commit message and push, through `pwsh` and the
path stored in `git config exoit.scanner`: PowerShell 7 must be on PATH, and the scanner's
clone must not move. `.github/workflows/scan.yml` runs gitleaks over the full history on every push
and pull request.

`tools/Install-Guard.ps1` was built for this repository and my site repository; read it and run it
with `-WhatIf` before you use it elsewhere. It sets two git config values and installs gitleaks
with winget if missing. In another repository it copies its three hooks to `.git/hooks`. It stops
before changing anything if one of `pre-commit`, `commit-msg` or `pre-push` is already there and
is not a guard hook, or if `core.hooksPath` is set (husky and similar), because git would then
never run the copies: add the scanner call to your own hooks by hand. `-Uninstall` removes only
the guard's hooks and config.

It is a net for my mistakes, not a guarantee. Among other things it misses a listed name directly
next to a letter or a digit, other written forms of a listed value (decomposed Unicode,
percent-encoding, escapes, punycode and more), and anything not on the denylist. All its limits,
and how it reads file content, are in `Get-Help .\tools\Test-PublicSafety.ps1 -Full`.

You need your own denylist, a `.psd1` file outside the repository ("Denylist shape" in the
scanner's help).

```powershell
.\tools\Install-Guard.ps1 -Repository C:\path\to\your\repo -DenylistPath C:\path\to\Denylist.psd1 -WhatIf
.\tools\Test-PublicSafety.ps1 -Path C:\path\to\your\repo -DenylistPath C:\path\to\Denylist.psd1
```

## Licence

MIT for the code in this repository. See `LICENSE`.

Three files are not mine and not under MIT: `Microsoft.Web.WebView2.Core.dll`,
`Microsoft.Web.WebView2.WinForms.dll` and `WebView2Loader.dll` in `screensaver/AcidFlow/src/lib`.
They are Microsoft's, unchanged from the NuGet package `Microsoft.Web.WebView2` 1.0.3856.49, and
are embedded in `AcidFlow.scr`. Microsoft's licence for them is
`LICENSE-WebView2.txt` in the same folder, the package's `LICENSE.txt` unchanged.
Its third-party notices are `NOTICE-WebView2.txt` beside it, the package's `NOTICE.txt` unchanged.
