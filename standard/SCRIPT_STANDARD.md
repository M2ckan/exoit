# PowerShell Script Standard

This is the only normative document for script structure. Any other guide, assistant
instruction file or README that touches script structure points here and must not restate
rules. Where one of them appears to contradict this file, this file wins.

Compliance is measured by `Test-ScriptCompliance.ps1`, which sits in the `Compliance`
folder of the tooling (`standard/Compliance/` in the public repository). Paths written
`Compliance/...` in this document are relative to the folder that holds that tooling.
Every rule below has an ID, and the tool reports against IDs. Add a rule by adding an ID
here and a matching entry in `Compliance/Infra.Compliance/Private/Rules/`.

Scripts that carry a generated logging block (see "The logging contract") name this file in
the block's start marker as `docs/SCRIPT_STANDARD.md`. That is this document, wherever a
given repository keeps it: `standard/SCRIPT_STANDARD.md` in the public repository.

## Why this file exists

Script structure used to be described in several documents that did not agree. One said
every script carries its own `Write-Log`. Another said every script dot-sources a shared
`Logging.ps1`. A third defined log levels that matched neither of the two implementations
actually in use, and a fourth was silent on both.

Most scripts followed the first, a few followed the second, and every one of them was
compliant with a documented standard. That is the failure this file is meant to end.

---

## Declarations

Every script declares two things in its `.NOTES` block:

```powershell
.NOTES
    Author:     Marcus Mattsson
    Compliance: Level 2
    Standalone: No
```

`Compliance` selects the rule set: Level 0, 1 or 2, cumulative.

`Standalone` selects how logging code reaches the script:

- **`Standalone: No`** — the script dot-sources a shared `Logging.ps1` helper generated
  from the logging template (see "The logging contract"). Use when the script only ever
  runs from a checkout that contains the helper.
- **`Standalone: Yes`** — the script carries a generated `#region Infra.Logging` block.
  Use when the script is copied to a customer server, deployed through Intune or RMM, or
  otherwise runs where the repository is absent.

A script missing either declaration is reported as **unclassified**, which is a failure in
its own right (`STD-007`). It is never treated as a pass. An unclassified script is still
graded against every level 0 rule, because level 0 applies to every `.ps1` whatever it
declares. Level 1 and 2 rules need the declaration to know whether and how they apply, so
they are reported as skipped until the script is classified.

Level 2 scripts declare a third line stating what they modify:

```powershell
.NOTES
    Compliance: Level 2
    Standalone: No
    Changes:    Sets the department attribute on Entra ID users matching the CSV
```

`Changes` is required at level 2 only (`STD-044`). It exists so a reader can tell what a
script will do to a tenant without reading its body.

## Waivers

A single rule may be waived, with a reason, on the `Compliance` line:

```
    Compliance: Level 2; ignore STD-041 (change is inside a remote scriptblock)
```

Waived rules appear in their own section of the report. Undocumented exemptions are how
contradictory standards appear; do not create new ones.

---

## Level 0 — every `.ps1`

| ID | Rule | Severity |
|---|---|---|
| `STD-001` | Comment-based help with at least `.SYNOPSIS`, `.DESCRIPTION`, `.NOTES` | Error |
| `STD-002` | `[CmdletBinding()]` on the script `param` block | Error |
| `STD-003` | `Set-StrictMode -Version Latest` | Warning |
| `STD-004` | `$ErrorActionPreference = 'Stop'` | Error |
| `STD-005` | `#Requires` stating the PowerShell version, and modules where applicable | Error |
| `STD-006` | All content in English — comments, strings, identifiers | Warning |
| `STD-007` | `Compliance:` and `Standalone:` declared in `.NOTES` | Error |
| `STD-008` | File parses cleanly with `Parser::ParseFile` | Error |

`STD-003` is a warning rather than an error on purpose. `Set-StrictMode -Version Latest`
turns uninitialised variables and access to non-existent properties into terminating
errors — patterns that exist in older scripts and today return `$null` silently. Static
analysis cannot find them. New scripts get it from the start; existing scripts get it when
the file is next worked on and can be tested.

## Level 1 — logs, exports or reports (level 0 plus)

| ID | Rule | Severity |
|---|---|---|
| `STD-020` | Parameters `-LogRoot`, `-ExportRoot`, `-ReportRoot` defaulting under `C:\ProgramData\Scripts\` | Error |
| `STD-021` | Calls `Initialize-ScriptPaths` and logs through `Write-Log` | Error |
| `STD-022` | Logging code delivered per the `Standalone` declaration | Error |
| `STD-023` | `try`/`catch` frame emitting a `FATAL:` line with line number and stack trace | Error |
| `STD-024` | No output written inside the repository | Warning |
| `STD-025` | Generated block matches the current template: version, recorded hash and content hash | Warning |

## Level 2 — changes state (levels 0 and 1 plus)

| ID | Rule | Severity |
|---|---|---|
| `STD-040` | `[CmdletBinding(SupportsShouldProcess)]` | Error |
| `STD-041` | Every state change inside `$PSCmdlet.ShouldProcess(...)`, or after an early exit on `-not ShouldProcess` in the same block | Warning |
| `STD-042` | Log writes use `-WhatIf:$false` | Error |
| `STD-043` | Guards that abort early warn and continue when `$WhatIfPreference` is true | Info |
| `STD-044` | `.NOTES` declares what the script changes | Error |

`STD-041` is a warning because it is the only rule needing control-flow analysis, and it
will misjudge unusual code — a change inside a remote scriptblock, for instance. Waive it
with a reason when it is wrong. State changes are recognised by verb (`Set-`, `New-`,
`Remove-`, `Enable-`, `Disable-`, `Add-`, `Update-`, `Rename-`, `Move-`, `Reset-`,
`Grant-`, `Revoke-`, `Restore-`, `Install-`, `Uninstall-`, `Restart-`), by name for the
service and task cmdlets (`Start-Service`, `Stop-Service`, `Start-ScheduledTask`,
`Stop-ScheduledTask`, `Stop-Process`, `Stop-Computer`), and for `Invoke-MgGraphRequest`,
`Invoke-RestMethod` and `Invoke-WebRequest` when a literal `-Method` is anything other
than `GET`, `HEAD` or `OPTIONS`. A negated guard does not count:
`if (-not $PSCmdlet.ShouldProcess(...)) { Remove-X }` is a change that runs when the
operator declined it.

`STD-042` exists because in a `SupportsShouldProcess` script the caller's `-WhatIf`
propagates into every downstream cmdlet that supports it, the logging write included.
Without `-WhatIf:$false` a dry run emits one `What if: Performing the operation "Add
Content"` line per log entry and buries the actual plan.

---

## Severity

| Severity | Meaning |
|---|---|
| **Error** | Unambiguous breach, machine-certain |
| **Warning** | Probable breach, may have a legitimate explanation |
| **Info** | Deviation you may knowingly accept |

The tool reports at `Warning` and above by default.

## Exemptions

- `support/` and `projects/` are outside the grader's default paths (`src`, `tools`, `repotools`).
  They have no exemption of their own: a script there that is passed with `-Path` is graded
  against the level it declares, like any other
- `apps/**/PSAppDeployToolkit/` and `apps/**/AppDeployToolkit/` are third-party code and
  excluded entirely
- `**/.claude/**`, `_to_delete/**` and `Compliance/Templates/**` are excluded
  entirely
- **Git submodules are excluded entirely.** The paths come from `.gitmodules` at the
  repository root. Their content belongs to another repository and is graded there
- **Module internals are excluded**: a `.ps1` sitting under a directory that holds a
  `.psm1` *and has no script-level `param` block* is a dot-sourced function file, part of
  a module rather than a script. It has no `#Requires` of its own and inherits
  `Set-StrictMode` and `$ErrorActionPreference` from the module loader, so `STD-002`,
  `STD-004` and `STD-005` would fail on every one of them. This is a *script* standard;
  module code is a different artifact. A `.ps1` that does carry its own `param` block is
  a script that happens to live next to a module (a module's own entry scripts are the
  case in point) and is graded like any other

The exemption logic is implemented once, in `Get-ComplianceTarget`, and shared by the
grader and `Update-EmbeddedLogging.ps1`.

---

## The logging contract

`Infra.Logging v1`. One template — `Compliance/Templates/Infra.Logging.v1.ps1` —
generates both delivery paths, so they cannot drift:

```
Templates/Infra.Logging.v1.ps1          the only source, hand-edited
        |
        +--> Logging.ps1                          shared helper, dot-sourced by Standalone: No
        +--> #region Infra.Logging block          carried by Standalone: Yes
```

Neither output is edited by hand. The shared `Logging.ps1` is a generated file; a
repository that uses `Standalone: No` keeps it wherever its scripts dot-source it from, and
the grader does not require a particular location. The `Update-EmbeddedLogging.ps1` tool
writes the `#region` blocks into scripts declaring `Standalone: Yes`.

### Write-Log

```powershell
Write-Log <Message> [-Level <Info|Success|Warning|Warn|Error|Debug>] [-LogFile <path>]
```

- `-Message` is position 0 and accepts an empty string
- `-Level` is optional and defaults to `Info`; `-Severity` is accepted as an alias, and
  `Warn` is normalised to `Warning`
- `-LogFile` is optional and falls back to `$script:LogFile`, which
  `Initialize-ScriptPaths` sets. With neither, the line goes to the console only

Log line format: `[yyyy-MM-dd HH:mm:ss] [Level] Message`, colour-coded on the console.

This shape is not arbitrary. It matches what the existing scripts already did: nearly every
call passes only a message and relies on the log file being set once. An earlier shared
helper put `-Level` at position 0 and made `-LogFile` mandatory, so adopting it meant
editing every call, and few scripts did.

### Migrating a local Write-Log

Some scripts carry a local `Write-Log` whose `ValidateSet` extends beyond the six levels
above, using the extra values as progress or outcome markers rather than as severities.
`-Level` in the contract is a severity, so these translate when the script is brought to
the standard:

| Local value | Becomes |
|---|---|
| `OK` | `Success` |
| `STEP` | `Info` |
| `SKIP` | `Info` |
| `WHATIF` | `Info` |
| `NOTE` | `Info` |
| `ALERT` | `Warning` |
| `ACCESS` | `Info` |
| `ACTION` | `Info` |

They were not added to the contract as aliases: `WHATIF` and `SKIP` describe what happened,
not how bad it was, and accepting them as severities would invite more of the same in new
code.

Find them with:

```powershell
rg '(?i)Write-Log[^\n]*?-(?:Level|Severity)\s+(ok|step|skip|whatif|note|alert|access|action)\b' -g '*.ps1'
```

### Output locations

Everything a script reads or writes at run time lives outside the repository, in a
folder named after the script. Nothing is written to the root of any of these folders:

```
C:\ProgramData\Scripts\Logs\<ScriptName>\yyyyMMdd\<ScriptName>_yyyyMMdd_HHmmss.log
C:\ProgramData\Scripts\Exports\<ScriptName>\yyyyMMdd\
C:\ProgramData\Scripts\Reports\<ScriptName>\yyyyMMdd\
C:\ProgramData\Scripts\State\<ScriptName>\
C:\ProgramData\Scripts\Input\<ScriptName>\
C:\ProgramData\Scripts\Bin\
```

| Folder | Holds |
|---|---|
| `Logs` | One log file per run |
| `Exports` | Data the script produces for another tool or person: CSV, JSON, backups |
| `Reports` | Human-readable results: HTML, summaries |
| `State` | Files the script reads back on its next run: baselines, deltas, backups taken before a change. No day folder, because state outlives a run |
| `Input` | Files the script consumes, such as a CSV of users to change. `Input\_Archive\` holds input no longer tied to a script |
| `Bin` | Installers and vendor binaries that must not be committed to a repository |

Work done outside a script, such as a one-off snapshot taken during a tenant change, goes
under a folder named after the project or case instead: `State\TenantMigration\`, not
`State\`.

`Initialize-ScriptPaths` builds and creates the log, export and report folders and returns
them. It also returns `StateDir` and `InputDir`, which it does not create: a script that
keeps state creates the folder when it first writes.

---

## Grading a script

Run the grader with PowerShell 7, from the repository root. Relative `-Path` values resolve
against the repository root, the folder two levels above the grader. With no `-Path`, the
grader takes those of `src`, `tools` and `repotools` that exist under the repository root,
else the current directory.

```powershell
# the author's repository (grader in repotools/Compliance): one script, from its root
pwsh -NoProfile -File repotools/Compliance/Test-ScriptCompliance.ps1 -Path src/Entra/Get-Foo.ps1

# the public repository (grader in standard/Compliance): one script folder, from its root
pwsh -NoProfile -File standard/Compliance/Test-ScriptCompliance.ps1 -Path scripts/Utilities

# add -Severity Info to include Info findings, or -CompareBaseline for what changed
# since the last baseline
pwsh -NoProfile -File <grader folder>/Test-ScriptCompliance.ps1 -Path <script or folder> -Severity Info
```

Grading the whole `scripts` folder also grades the test and helper files under
`scripts/ActiveDirectory`, which are not scripts and are reported with errors.

Exit codes: `0` no errors, `1` errors found, `2` the tool itself failed.
