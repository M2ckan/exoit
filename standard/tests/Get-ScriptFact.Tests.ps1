BeforeAll {
    $script:ComplianceRoot = @('..\..\repotools\Compliance', '..\Compliance') |
        ForEach-Object { Join-Path $PSScriptRoot $_ } |
        Where-Object { Test-Path -LiteralPath (Join-Path $_ 'Infra.Compliance') } |
        Select-Object -First 1
    Import-Module (Join-Path $script:ComplianceRoot 'Infra.Compliance\Infra.Compliance.psd1') -Force

    $script:FactCounter = 0
    function New-FactScript {
        param([string]$Content, [string]$Name)
        if (-not $Name) {
            $script:FactCounter++
            $Name = "fact$($script:FactCounter).ps1"
        }
        $path = Join-Path $TestDrive $Name
        Set-Content -LiteralPath $path -Value $Content -Encoding utf8
        $path
    }
}

Describe 'Get-ScriptFact - help and declaration' {

    It 'records all three required help keywords when present' {
        $path = New-FactScript @'
<#
.SYNOPSIS
    Does a thing.
.DESCRIPTION
    Does the thing in detail.
.NOTES
    Compliance: Level 0
    Standalone: No
#>
[CmdletBinding()]
param()
'@
        $fact = Get-ScriptFact -Path $path
        $fact.HelpKeywords | Should -Contain 'SYNOPSIS'
        $fact.HelpKeywords | Should -Contain 'DESCRIPTION'
        $fact.HelpKeywords | Should -Contain 'NOTES'
    }

    It 'omits a help keyword that is missing' {
        $path = New-FactScript @'
<#
.SYNOPSIS
    Does a thing.
#>
param()
'@
        $fact = Get-ScriptFact -Path $path
        $fact.HelpKeywords | Should -Contain 'SYNOPSIS'
        $fact.HelpKeywords | Should -Not -Contain 'DESCRIPTION'
    }

    It 'carries the declaration through' {
        $path = New-FactScript @'
<#
.SYNOPSIS
    S.
.NOTES
    Compliance: Level 2
    Standalone: Yes
#>
param()
'@
        $fact = Get-ScriptFact -Path $path
        $fact.Declaration.Level      | Should -Be 2
        $fact.Declaration.Standalone | Should -BeTrue
    }

    It 'reports parse errors and does not throw' {
        $path = New-FactScript 'function Broken { '
        { Get-ScriptFact -Path $path } | Should -Not -Throw
        (Get-ScriptFact -Path $path).ParseErrors.Count | Should -BeGreaterThan 0
    }

    It 'reports no parse errors for valid code' {
        $path = New-FactScript 'Get-Date'
        (Get-ScriptFact -Path $path).ParseErrors.Count | Should -Be 0
    }
}

Describe 'Get-ScriptFact - CmdletBinding and parameters' {

    It 'detects a plain CmdletBinding' {
        $path = New-FactScript "[CmdletBinding()]`nparam()"
        (Get-ScriptFact -Path $path).HasCmdletBinding | Should -BeTrue
    }

    It 'detects the absence of CmdletBinding' {
        $path = New-FactScript 'param($Name)'
        (Get-ScriptFact -Path $path).HasCmdletBinding | Should -BeFalse
    }

    It 'detects SupportsShouldProcess given without a value' {
        $path = New-FactScript "[CmdletBinding(SupportsShouldProcess)]`nparam()"
        (Get-ScriptFact -Path $path).CmdletBindingArgs['SupportsShouldProcess'] | Should -BeTrue
    }

    It 'detects SupportsShouldProcess given as true' {
        $path = New-FactScript "[CmdletBinding(SupportsShouldProcess = `$true)]`nparam()"
        (Get-ScriptFact -Path $path).CmdletBindingArgs['SupportsShouldProcess'] | Should -BeTrue
    }

    It 'detects SupportsShouldProcess given as false' {
        $path = New-FactScript "[CmdletBinding(SupportsShouldProcess = `$false)]`nparam()"
        (Get-ScriptFact -Path $path).CmdletBindingArgs['SupportsShouldProcess'] | Should -BeFalse
    }

    It 'lists parameter names' {
        $path = New-FactScript "[CmdletBinding()]`nparam([string]`$LogRoot, [string]`$ExportRoot, [switch]`$Force)"
        $fact = Get-ScriptFact -Path $path
        $fact.Parameters | Should -Contain 'LogRoot'
        $fact.Parameters | Should -Contain 'ExportRoot'
        $fact.Parameters | Should -Contain 'Force'
    }

    It 'returns an empty parameter list when there is no param block' {
        $path = New-FactScript 'Get-Date'
        (Get-ScriptFact -Path $path).Parameters.Count | Should -Be 0
    }
}

Describe 'Get-ScriptFact - commands and state changes' {

    It 'lists the commands called' {
        $path = New-FactScript "Connect-MgGraph`nGet-MgUser`nWrite-Log 'x'"
        $fact = Get-ScriptFact -Path $path
        $fact.CommandsCalled | Should -Contain 'Connect-MgGraph'
        $fact.CommandsCalled | Should -Contain 'Write-Log'
    }

    It 'flags a state-changing cmdlet' {
        $path = New-FactScript "Set-MgUser -UserId 'a' -Department 'IT'"
        $fact = Get-ScriptFact -Path $path
        $fact.StateChangingCmds.Count   | Should -Be 1
        $fact.StateChangingCmds[0].Name | Should -Be 'Set-MgUser'
    }

    It 'does not flag benign cmdlets that merely start with a change verb' {
        $path = New-FactScript "New-Object psobject`nSet-StrictMode -Version Latest`nAdd-Member -MemberType NoteProperty"
        $fact = Get-ScriptFact -Path $path
        # Assert the property exists before asserting on its count: $null.Count is 0 in
        # PowerShell, so a missing property would make this pass for the wrong reason.
        $fact.PSObject.Properties.Name | Should -Contain 'StateChangingCmds'
        ($null -eq $fact.StateChangingCmds) | Should -BeFalse -Because 'an empty array, not null'
        @($fact.StateChangingCmds).Count    | Should -Be 0
    }

    It 'marks a state change inside ShouldProcess as guarded' {
        $path = New-FactScript @'
[CmdletBinding(SupportsShouldProcess)]
param()
if ($PSCmdlet.ShouldProcess('user@contoso.com', 'Set department')) {
    Set-MgUser -UserId 'a' -Department 'IT'
}
'@
        (Get-ScriptFact -Path $path).StateChangingCmds[0].InsideShouldProcess | Should -BeTrue
    }

    It 'marks a state change outside ShouldProcess as unguarded' {
        $path = New-FactScript @'
[CmdletBinding(SupportsShouldProcess)]
param()
if ($PSCmdlet.ShouldProcess('a', 'b')) {
    Write-Verbose 'guarded'
}
Set-MgUser -UserId 'a' -Department 'IT'
'@
        (Get-ScriptFact -Path $path).StateChangingCmds[0].InsideShouldProcess | Should -BeFalse
    }

    It 'handles a state change nested two levels inside the guard' {
        $path = New-FactScript @'
[CmdletBinding(SupportsShouldProcess)]
param()
if ($PSCmdlet.ShouldProcess('a', 'b')) {
    foreach ($i in 1..3) {
        Set-MgUser -UserId $i -Department 'IT'
    }
}
'@
        (Get-ScriptFact -Path $path).StateChangingCmds[0].InsideShouldProcess | Should -BeTrue
    }

    It 'does not treat the ShouldProcess condition itself as guarded body' {
        $path = New-FactScript @'
[CmdletBinding(SupportsShouldProcess)]
param()
if ($PSCmdlet.ShouldProcess((Remove-Item -Path 'x' -WhatIf), 'b')) {
    Write-Verbose 'ok'
}
'@
        (Get-ScriptFact -Path $path).StateChangingCmds[0].InsideShouldProcess | Should -BeFalse
    }

    It 'records ShouldProcess call sites' {
        $path = New-FactScript @'
[CmdletBinding(SupportsShouldProcess)]
param()
if ($PSCmdlet.ShouldProcess('a', 'b')) { Write-Verbose 'x' }
'@
        (Get-ScriptFact -Path $path).ShouldProcessUse.Count | Should -Be 1
    }
}

Describe 'Get-ScriptFact - ShouldProcess guard shapes' {

    It 'does not treat the body of a negated ShouldProcess as guarded' {
        # This runs the change exactly when the operator said no.
        $path = New-FactScript @'
[CmdletBinding(SupportsShouldProcess)]
param()
if (-not $PSCmdlet.ShouldProcess('a', 'b')) {
    Remove-MgUser -UserId 'a'
}
'@
        (Get-ScriptFact -Path $path).StateChangingCmds[0].InsideShouldProcess | Should -BeFalse
    }

    It 'does not treat the body of a bang-negated ShouldProcess as guarded' {
        $path = New-FactScript @'
[CmdletBinding(SupportsShouldProcess)]
param()
if (!$PSCmdlet.ShouldProcess('a', 'b')) {
    Remove-MgUser -UserId 'a'
}
'@
        (Get-ScriptFact -Path $path).StateChangingCmds[0].InsideShouldProcess | Should -BeFalse
    }

    It 'treats a change after an early continue on -not ShouldProcess as guarded' {
        $path = New-FactScript @'
[CmdletBinding(SupportsShouldProcess)]
param()
foreach ($user in $users) {
    if (-not $PSCmdlet.ShouldProcess($user, 'Remove')) { continue }
    Remove-MgUser -UserId $user
}
'@
        (Get-ScriptFact -Path $path).StateChangingCmds[0].InsideShouldProcess | Should -BeTrue
    }

    It 'treats a change after an early return on -not ShouldProcess as guarded, even nested deeper' {
        $path = New-FactScript @'
[CmdletBinding(SupportsShouldProcess)]
param()
if (-not $PSCmdlet.ShouldProcess('tenant', 'Apply baseline')) {
    Write-Warning 'declined'
    return
}
foreach ($policy in $policies) {
    Set-MgPolicy -Id $policy
}
'@
        (Get-ScriptFact -Path $path).StateChangingCmds[0].InsideShouldProcess | Should -BeTrue
    }

    It 'does not treat a change BEFORE an early exit as guarded' {
        $path = New-FactScript @'
[CmdletBinding(SupportsShouldProcess)]
param()
Set-MgPolicy -Id 'x'
if (-not $PSCmdlet.ShouldProcess('tenant', 'Apply')) { return }
'@
        (Get-ScriptFact -Path $path).StateChangingCmds[0].InsideShouldProcess | Should -BeFalse
    }

    It 'does not treat an early exit in a sibling block as guarding another block' {
        $path = New-FactScript @'
[CmdletBinding(SupportsShouldProcess)]
param()
foreach ($a in $as) {
    if (-not $PSCmdlet.ShouldProcess($a, 'x')) { continue }
}
foreach ($b in $bs) {
    Set-MgPolicy -Id $b
}
'@
        (Get-ScriptFact -Path $path).StateChangingCmds[0].InsideShouldProcess | Should -BeFalse
    }

    It 'does not treat a negated ShouldProcess that merely logs as an early exit' {
        $path = New-FactScript @'
[CmdletBinding(SupportsShouldProcess)]
param()
if (-not $PSCmdlet.ShouldProcess('a', 'b')) { Write-Warning 'declined' }
Remove-MgUser -UserId 'a'
'@
        (Get-ScriptFact -Path $path).StateChangingCmds[0].InsideShouldProcess | Should -BeFalse
    }

    It 'keeps a positive ShouldProcess inside an -and chain as a guard' {
        $path = New-FactScript @'
[CmdletBinding(SupportsShouldProcess)]
param()
if ($Force -and $PSCmdlet.ShouldProcess('a', 'b')) {
    Remove-MgUser -UserId 'a'
}
'@
        (Get-ScriptFact -Path $path).StateChangingCmds[0].InsideShouldProcess | Should -BeTrue
    }

    It 'treats the else branch of a negated ShouldProcess as guarded' {
        $path = New-FactScript @'
[CmdletBinding(SupportsShouldProcess)]
param()
if (-not $PSCmdlet.ShouldProcess('a', 'b')) { Write-Verbose 'skip' } else { Remove-MgUser -UserId 'a' }
'@
        (Get-ScriptFact -Path $path).StateChangingCmds[0].InsideShouldProcess | Should -BeTrue
    }
}

Describe 'Get-ScriptFact - state-changing command coverage' {

    It 'flags Install-, Uninstall- and Restart- cmdlets' {
        $path = New-FactScript "Install-WindowsFeature -Name X`nUninstall-Package -Name Y`nRestart-Service -Name Z"
        @((Get-ScriptFact -Path $path).StateChangingCmds).Count | Should -Be 3
    }

    It 'does not flag module bootstrap installs' {
        $path = New-FactScript "Install-Module Microsoft.Graph -Scope CurrentUser`nInstall-PSResource Pester`nInstall-PackageProvider NuGet"
        @((Get-ScriptFact -Path $path).StateChangingCmds).Count | Should -Be 0
    }

    It 'flags Start-Service and Stop-Service but not Start-Sleep, Start-Transcript or Start-Process' {
        $path = New-FactScript "Start-Sleep 1`nStart-Transcript`nStart-Process notepad`nStart-Job { 1 }`nStart-Service Spooler`nStop-Service Spooler"
        $names = @((Get-ScriptFact -Path $path).StateChangingCmds | ForEach-Object Name)
        $names | Should -Be @('Start-Service', 'Stop-Service')
    }

    It 'flags a Graph request with a literal non-GET method' {
        $path = New-FactScript "Invoke-MgGraphRequest -Method PATCH -Uri 'x' -Body @{}`nInvoke-RestMethod -Uri 'y' -Method Post`nInvoke-WebRequest -Uri 'z' -Method:DELETE"
        @((Get-ScriptFact -Path $path).StateChangingCmds).Count | Should -Be 3
    }

    It 'does not flag a Graph request with GET, no method, or a method held in a variable' {
        $path = New-FactScript "Invoke-MgGraphRequest -Method GET -Uri 'x'`nInvoke-MgGraphRequest -Uri 'x'`nInvoke-RestMethod -Uri 'y' -Method `$method`nInvoke-WebRequest -Uri 'z' -Method Head"
        @((Get-ScriptFact -Path $path).StateChangingCmds).Count | Should -Be 0
    }
}

Describe 'Get-ScriptFact - preferences, requires and content' {

    It 'detects Set-StrictMode' {
        $path = New-FactScript "Set-StrictMode -Version Latest`nGet-Date"
        (Get-ScriptFact -Path $path).HasStrictMode | Should -BeTrue
    }

    It 'detects the absence of Set-StrictMode' {
        (Get-ScriptFact -Path (New-FactScript 'Get-Date')).HasStrictMode | Should -BeFalse
    }

    It 'detects ErrorActionPreference set to Stop' {
        $path = New-FactScript "`$ErrorActionPreference = 'Stop'"
        (Get-ScriptFact -Path $path).ErrorActionPreferenceIsStop | Should -BeTrue
    }

    It 'does not accept ErrorActionPreference set to something else' {
        $path = New-FactScript "`$ErrorActionPreference = 'SilentlyContinue'"
        (Get-ScriptFact -Path $path).ErrorActionPreferenceIsStop | Should -BeFalse
    }

    It 'reads a Requires version statement' {
        $path = New-FactScript "#Requires -Version 7.0`nGet-Date"
        (Get-ScriptFact -Path $path).RequiresVersion | Should -Not -BeNullOrEmpty
    }

    It 'reads Requires modules' {
        $path = New-FactScript "#Requires -Modules Microsoft.Graph.Users`nGet-Date"
        (Get-ScriptFact -Path $path).RequiresModules | Should -Not -BeNullOrEmpty
    }

    It 'flags a non-ASCII string literal' {
        $path = New-FactScript ("Write-Host 'Anvandaren " + [char]0x00E4 + "r borta'")
        (Get-ScriptFact -Path $path).NonAsciiStrings.Count | Should -BeGreaterThan 0
    }

    It 'does not flag pure ASCII content' {
        $path = New-FactScript "Write-Host 'The user is gone'"
        $fact = Get-ScriptFact -Path $path
        ($null -eq $fact.NonAsciiStrings) | Should -BeFalse
        @($fact.NonAsciiStrings).Count    | Should -Be 0
    }

    It 'flags a non-ASCII comment' {
        $path = New-FactScript ("# Detta " + [char]0x00E4 + "r en kommentar`nGet-Date")
        (Get-ScriptFact -Path $path).NonAsciiStrings.Count | Should -BeGreaterThan 0
    }

    It 'records a local Write-Log definition with its extent' {
        $path = New-FactScript @'
function Write-Log {
    param([string]$Message)
    Write-Host $Message
}
Write-Log 'x'
'@
        $fact = Get-ScriptFact -Path $path
        $fact.LocalLoggingFunctions.Count        | Should -Be 1
        $fact.LocalLoggingFunctions[0].Name      | Should -Be 'Write-Log'
        $fact.LocalLoggingFunctions[0].EndOffset | Should -BeGreaterThan $fact.LocalLoggingFunctions[0].StartOffset
    }

    It 'reports no embedded block when there is none' {
        (Get-ScriptFact -Path (New-FactScript 'Get-Date')).EmbeddedBlock.Present | Should -BeFalse
    }

    It 'reads an embedded block version and hash' {
        $path = New-FactScript @'
#region Infra.Logging v1 - GENERATED, DO NOT EDIT - see docs/SCRIPT_STANDARD.md
function Write-Log { param($Message) Write-Host $Message }
#endregion Infra.Logging v1 sha256:0000000000000000000000000000000000000000000000000000000000000000
'@
        $fact = Get-ScriptFact -Path $path
        $fact.EmbeddedBlock.Present      | Should -BeTrue
        $fact.EmbeddedBlock.Version      | Should -Be 'v1'
        $fact.EmbeddedBlock.RecordedHash | Should -Be ('0' * 64)
        $fact.EmbeddedBlock.ActualHash   | Should -Not -Be $fact.EmbeddedBlock.RecordedHash
    }
}

Describe 'Get-ScriptFact - locally defined functions are not state changes' {

    It 'does not flag a call to a function the script defines itself' {
        $path = New-FactScript @'
function New-CommitMessage { param($Files) "chore: $($Files.Count) file(s)" }
function Update-AheadBehind { param($Repo) $script:ahead = 0 }
New-CommitMessage -Files @()
Update-AheadBehind -Repo 'x'
'@
        $fact = Get-ScriptFact -Path $path
        @($fact.StateChangingCmds).Count | Should -Be 0
    }

    It 'still flags a real cmdlet alongside local helpers' {
        $path = New-FactScript @'
function New-CommitMessage { param($Files) 'msg' }
New-CommitMessage -Files @()
Set-MgUser -UserId 'a' -Department 'IT'
'@
        $fact = Get-ScriptFact -Path $path
        @($fact.StateChangingCmds).Count | Should -Be 1
        $fact.StateChangingCmds[0].Name  | Should -Be 'Set-MgUser'
    }

    It 'lists every function the script defines' {
        $path = New-FactScript @'
function New-Thing { }
function Get-Other { }
'@
        $fact = Get-ScriptFact -Path $path
        $fact.LocalFunctionNames | Should -Contain 'New-Thing'
        $fact.LocalFunctionNames | Should -Contain 'Get-Other'
    }
}

Describe 'Get-ScriptFact - error frame and output paths' {

    It 'detects a catch block that emits FATAL' {
        $path = New-FactScript @'
try {
    Get-Date
}
catch {
    Write-Log ("FATAL: Script execution failed - {0}" -f $_.Exception.Message) -Level Error
    throw
}
'@
        (Get-ScriptFact -Path $path).HasFatalCatch | Should -BeTrue
    }

    It 'does not accept a catch block without FATAL' {
        $path = New-FactScript "try { Get-Date } catch { Write-Host 'oops' }"
        (Get-ScriptFact -Path $path).HasFatalCatch | Should -BeFalse
    }

    It 'does not accept a script with no try at all' {
        (Get-ScriptFact -Path (New-FactScript 'Get-Date')).HasFatalCatch | Should -BeFalse
    }

    It 'flags a relative export path' {
        $path = New-FactScript "`$data | Export-Csv -Path 'results.csv' -NoTypeInformation"
        $fact = Get-ScriptFact -Path $path
        @($fact.RelativeOutputPaths).Count | Should -Be 1
        $fact.RelativeOutputPaths[0].Path  | Should -Be 'results.csv'
    }

    It 'does not flag a rooted export path' {
        $path = New-FactScript "`$data | Export-Csv -Path 'C:\ProgramData\Scripts\Exports\r.csv' -NoTypeInformation"
        @((Get-ScriptFact -Path $path).RelativeOutputPaths).Count | Should -Be 0
    }

    It 'does not flag a path built from a variable' {
        $path = New-FactScript "`$data | Export-Csv -Path `$paths.ExportDir -NoTypeInformation"
        @((Get-ScriptFact -Path $path).RelativeOutputPaths).Count | Should -Be 0
    }
}

Describe 'Get-ScriptFact - WhatIf handling' {

    It 'flags a log write without -WhatIf:$false' {
        $path = New-FactScript "Add-Content -Path `$LogFile -Value 'x'"
        @((Get-ScriptFact -Path $path).LogWritesWithoutWhatIfFalse).Count | Should -Be 1
    }

    It 'accepts a log write with -WhatIf:$false' {
        $path = New-FactScript "Add-Content -Path `$LogFile -Value 'x' -WhatIf:`$false"
        @((Get-ScriptFact -Path $path).LogWritesWithoutWhatIfFalse).Count | Should -Be 0
    }

    It 'records whether the script references WhatIfPreference' {
        $path = New-FactScript "if (`$WhatIfPreference) { Write-Warning 'dry run' }"
        (Get-ScriptFact -Path $path).ReferencesWhatIfPreference | Should -BeTrue
    }

    It 'records the absence of a WhatIfPreference reference' {
        (Get-ScriptFact -Path (New-FactScript 'Get-Date')).ReferencesWhatIfPreference | Should -BeFalse
    }
}

Describe 'Get-ScriptFact - STD-042 targets logging writes only' {

    It 'does not flag a Set-Content that is the script''s actual work' {
        # Init-RepoStructure.ps1 writes a README with Set-Content. That write SHOULD honour
        # -WhatIf, so flagging it would be backwards.
        $path = New-FactScript "Set-Content -LiteralPath `$readme -Value `$content -Encoding UTF8"
        @((Get-ScriptFact -Path $path).LogWritesWithoutWhatIfFalse).Count | Should -Be 0
    }

    It 'flags an Add-Content that writes to a log file' {
        $path = New-FactScript "Add-Content -LiteralPath `$LogFile -Value `$line"
        @((Get-ScriptFact -Path $path).LogWritesWithoutWhatIfFalse).Count | Should -Be 1
    }

    It 'flags a write to script-scoped LogFile' {
        $path = New-FactScript "Add-Content -Path `$script:LogFile -Value `$line"
        @((Get-ScriptFact -Path $path).LogWritesWithoutWhatIfFalse).Count | Should -Be 1
    }

    It 'flags a write to a paths object log file' {
        $path = New-FactScript "Add-Content -Path `$paths.LogFile -Value `$line"
        @((Get-ScriptFact -Path $path).LogWritesWithoutWhatIfFalse).Count | Should -Be 1
    }
}
