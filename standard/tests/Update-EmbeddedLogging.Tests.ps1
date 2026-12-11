BeforeAll {
    $script:ComplianceRoot = @('..\..\repotools\Compliance', '..\Compliance') |
        ForEach-Object { Join-Path $PSScriptRoot $_ } |
        Where-Object { Test-Path -LiteralPath (Join-Path $_ 'Infra.Compliance') } |
        Select-Object -First 1
    $script:Tool = Join-Path $script:ComplianceRoot 'Update-EmbeddedLogging.ps1'
    Import-Module (Join-Path $script:ComplianceRoot 'Infra.Compliance\Infra.Compliance.psd1') -Force

    function New-StandaloneScript {
        param([string]$Name, [string]$Body, [string]$Standalone = 'Yes', [int]$Level = 1)
        $path = Join-Path $TestDrive $Name
        Set-Content -LiteralPath $path -Encoding utf8 -Value @"
<#
.SYNOPSIS
    Sample.
.DESCRIPTION
    Sample.
.NOTES
    Compliance: Level $Level
    Standalone: $Standalone
#>
[CmdletBinding()]
param()
$Body
"@
        $path
    }
}

Describe 'Update-EmbeddedLogging' {

    It 'inserts a block into a script that has none' {
        $path = New-StandaloneScript -Name 'insert.ps1' -Body 'Get-Date'
        & $script:Tool -Path $path -Confirm:$false | Out-Null
        (Get-ScriptFact -Path $path).EmbeddedBlock.Present | Should -BeTrue
    }

    It 'records a hash that matches the inserted body' {
        $path = New-StandaloneScript -Name 'hash.ps1' -Body 'Get-Date'
        & $script:Tool -Path $path -Confirm:$false | Out-Null
        $block = (Get-ScriptFact -Path $path).EmbeddedBlock
        $block.RecordedHash | Should -Be $block.ActualHash
    }

    It 'leaves the file parseable' {
        $path = New-StandaloneScript -Name 'parse.ps1' -Body 'Get-Date'
        & $script:Tool -Path $path -Confirm:$false | Out-Null
        @((Get-ScriptFact -Path $path).ParseErrors).Count | Should -Be 0
    }

    It 'removes a local Write-Log with the standard signature' {
        $path = New-StandaloneScript -Name 'replace.ps1' -Body @'
function Write-Log {
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('Info','Success','Warning','Error')][string]$Level = 'Info'
    )
    Write-Host $Message
}
Write-Log 'x'
'@
        & $script:Tool -Path $path -Confirm:$false | Out-Null
        $fact = Get-ScriptFact -Path $path
        $fact.EmbeddedBlock.Present | Should -BeTrue
        @($fact.LocalLoggingFunctions | Where-Object { $_.Name -eq 'Write-Log' }).Count | Should -Be 1
    }

    It 'refuses a local Write-Log with a divergent signature and reports it' {
        $path = New-StandaloneScript -Name 'divergent.ps1' -Body @'
function Write-Log {
    param(
        [string]$Message,
        [string]$Category,
        [string]$Target
    )
    Write-Host $Message
}
Write-Log 'x'
'@
        $result = & $script:Tool -Path $path -Confirm:$false
        @($result | Where-Object { $_.Status -eq 'Skipped' }).Count | Should -Be 1
        (Get-ScriptFact -Path $path).EmbeddedBlock.Present | Should -BeFalse
    }

    It 'replaces an existing stale block' {
        $path = New-StandaloneScript -Name 'upgrade.ps1' -Body @'
#region Infra.Logging v1 - GENERATED, DO NOT EDIT - see docs/SCRIPT_STANDARD.md
function Write-Log { param($Message) Write-Host $Message }
#endregion Infra.Logging v1 sha256:0000000000000000000000000000000000000000000000000000000000000000
Get-Date
'@
        & $script:Tool -Path $path -Confirm:$false | Out-Null
        $block = (Get-ScriptFact -Path $path).EmbeddedBlock
        $block.RecordedHash | Should -Be $block.ActualHash
        $block.RecordedHash | Should -Not -Be ('0' * 64)
    }

    It 'is idempotent' {
        $path = New-StandaloneScript -Name 'idempotent.ps1' -Body 'Get-Date'
        & $script:Tool -Path $path -Confirm:$false | Out-Null
        $first = Get-Content -LiteralPath $path -Raw
        & $script:Tool -Path $path -Confirm:$false | Out-Null
        (Get-Content -LiteralPath $path -Raw) | Should -Be $first
    }

    It 'skips a script declaring Standalone No' {
        $path = New-StandaloneScript -Name 'notstandalone.ps1' -Body 'Get-Date' -Standalone 'No'
        & $script:Tool -Path $path -Confirm:$false | Out-Null
        (Get-ScriptFact -Path $path).EmbeddedBlock.Present | Should -BeFalse
    }

    It 'skips a level 0 script even when it declares Standalone Yes' {
        $path = New-StandaloneScript -Name 'levelzero.ps1' -Body 'Get-Date' -Level 0
        & $script:Tool -Path $path -Confirm:$false | Out-Null
        (Get-ScriptFact -Path $path).EmbeddedBlock.Present | Should -BeFalse
    }

    It 'writes nothing under -WhatIf' {
        $path = New-StandaloneScript -Name 'dryrun.ps1' -Body 'Get-Date'
        $before = Get-Content -LiteralPath $path -Raw
        & $script:Tool -Path $path -WhatIf | Out-Null
        (Get-Content -LiteralPath $path -Raw) | Should -Be $before
    }

    It 'restores a file that stops parsing after the edit' {
        # An unterminated here-string makes any insertion produce invalid code.
        $path = New-StandaloneScript -Name 'fragile.ps1' -Body "`$x = @'`nunterminated"
        $before = Get-Content -LiteralPath $path -Raw
        $result = & $script:Tool -Path $path -Confirm:$false
        (Get-Content -LiteralPath $path -Raw) | Should -Be $before
        @($result | Where-Object { $_.Status -in @('Failed', 'Skipped') }).Count | Should -Be 1
    }

    It 'inserts inside the begin block of a script with named blocks' {
        # Inserting after param puts code outside begin/process/end, which does not parse.
        $path = New-StandaloneScript -Name 'named.ps1' -Body @'
begin { $items = @() }
process { $items += 1; Write-Log 'from process' }
end { Write-Log 'from end'; 'DONE' }
'@
        & $script:Tool -Path $path -Confirm:$false | Out-Null
        $fact = Get-ScriptFact -Path $path
        @($fact.ParseErrors).Count | Should -Be 0
        $fact.EmbeddedBlock.Present | Should -BeTrue
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$null)
        $ast.BeginBlock.Extent.Text | Should -Match 'function Write-Log'
        (& pwsh -NoProfile -File $path) | Should -Contain 'DONE'
    }

    It 'adds a begin block when a script has process and end but no begin' {
        $path = New-StandaloneScript -Name 'nobegin.ps1' -Body @'
process { Write-Log 'from process' }
end { 'DONE' }
'@
        & $script:Tool -Path $path -Confirm:$false | Out-Null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$null)
        $ast.BeginBlock | Should -Not -BeNullOrEmpty
        $ast.BeginBlock.Extent.Text | Should -Match 'function Write-Log'
        (& pwsh -NoProfile -File $path) | Should -Contain 'DONE'
    }

    It 'the inserted block defines a working Write-Log' {
        $path = New-StandaloneScript -Name 'working.ps1' -Body "Write-Log 'from the embedded block' -Level Success`n'DONE'"
        & $script:Tool -Path $path -Confirm:$false | Out-Null
        (& pwsh -NoProfile -File $path) | Should -Contain 'DONE'
    }

    It 'writes CRLF inside the block when the file uses CRLF' {
        $path = Join-Path $TestDrive 'crlf.ps1'
        $content = "<#`r`n.SYNOPSIS`r`n    S.`r`n.DESCRIPTION`r`n    D.`r`n.NOTES`r`n    Compliance: Level 1`r`n    Standalone: Yes`r`n#>`r`n[CmdletBinding()]`r`nparam()`r`nGet-Date`r`n"
        [System.IO.File]::WriteAllText($path, $content, [System.Text.UTF8Encoding]::new($false))
        & $script:Tool -Path $path -Confirm:$false | Out-Null
        $after = [System.IO.File]::ReadAllText($path)
        ($after -replace "`r`n", '') | Should -Not -Match "`n" -Because 'no bare LF may remain'
        (Get-ScriptFact -Path $path).EmbeddedBlock.Present | Should -BeTrue
    }

    It 'writes LF inside the block when the file uses LF' {
        $path = Join-Path $TestDrive 'lf.ps1'
        $content = "<#`n.SYNOPSIS`n    S.`n.DESCRIPTION`n    D.`n.NOTES`n    Compliance: Level 1`n    Standalone: Yes`n#>`n[CmdletBinding()]`nparam()`nGet-Date`n"
        [System.IO.File]::WriteAllText($path, $content, [System.Text.UTF8Encoding]::new($false))
        & $script:Tool -Path $path -Confirm:$false | Out-Null
        [System.IO.File]::ReadAllText($path) | Should -Not -Match "`r"
        (Get-ScriptFact -Path $path).EmbeddedBlock.Present | Should -BeTrue
    }

    It 'records the hash that Get-LoggingContract reports' {
        $path = New-StandaloneScript -Name 'contract.ps1' -Body 'Get-Date'
        & $script:Tool -Path $path -Confirm:$false | Out-Null
        (Get-ScriptFact -Path $path).EmbeddedBlock.RecordedHash | Should -Be (Get-LoggingContract).Hash
    }
}
