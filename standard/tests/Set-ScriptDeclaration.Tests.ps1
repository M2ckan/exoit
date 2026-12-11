BeforeAll {
    $script:ComplianceRoot = @('..\..\repotools\Compliance', '..\Compliance') |
        ForEach-Object { Join-Path $PSScriptRoot $_ } |
        Where-Object { Test-Path -LiteralPath (Join-Path $_ 'Infra.Compliance') } |
        Select-Object -First 1
    $script:Tool = Join-Path $script:ComplianceRoot 'Set-ScriptDeclaration.ps1'
    Import-Module (Join-Path $script:ComplianceRoot 'Infra.Compliance\Infra.Compliance.psd1') -Force

    function New-UndeclaredScript {
        param([string]$Name = 'undeclared.ps1')
        $path = Join-Path $TestDrive $Name
        Set-Content -LiteralPath $path -Encoding utf8 -Value @'
<#
.SYNOPSIS
    Does a thing.
.DESCRIPTION
    Does the thing.
.NOTES
    Author:     Marcus Mattsson
#>
[CmdletBinding()]
param()
Get-Date
'@
        $path
    }

    function New-ProposalCsv {
        param(
            [string]$ScriptPath, [int]$Level, [string]$Standalone,
            [string]$Changes = '', [string]$Name = 'proposals.csv',
            [string]$LevelColumn = $null, [string]$StandaloneColumn = $null
        )
        $csv = Join-Path $TestDrive $Name
        if ($null -eq $LevelColumn)      { $LevelColumn = [string]$Level }
        if ($null -eq $StandaloneColumn) { $StandaloneColumn = $Standalone }
        [pscustomobject]@{
            Path = $ScriptPath; DerivedLevel = $Level; DerivedStandalone = $Standalone
            Evidence = ''; Level = $LevelColumn; Standalone = $StandaloneColumn; Changes = $Changes
        } | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding utf8
        $csv
    }
}

Describe 'Set-ScriptDeclaration' {

    It 'writes both declarations into the NOTES block' {
        $script = New-UndeclaredScript
        $csv = New-ProposalCsv -ScriptPath $script -Level 1 -Standalone 'No'
        & $script:Tool -FromCsv $csv -Confirm:$false | Out-Null

        $declaration = Get-ScriptDeclaration -Path $script
        $declaration.Level        | Should -Be 1
        $declaration.Standalone   | Should -BeFalse
        $declaration.IsClassified | Should -BeTrue
    }

    It 'writes a Changes line for a level 2 script' {
        $script = New-UndeclaredScript -Name 'withchanges.ps1'
        $csv = New-ProposalCsv -ScriptPath $script -Level 2 -Standalone 'No' -Changes 'Sets user department' -Name 'c2.csv'
        & $script:Tool -FromCsv $csv -Confirm:$false | Out-Null
        (Get-ScriptDeclaration -Path $script).Changes | Should -Match 'department'
    }

    It 'does not write a Changes line below level 2' {
        $script = New-UndeclaredScript -Name 'nochanges.ps1'
        $csv = New-ProposalCsv -ScriptPath $script -Level 1 -Standalone 'No' -Changes 'irrelevant' -Name 'c1.csv'
        & $script:Tool -FromCsv $csv -Confirm:$false | Out-Null
        (Get-ScriptDeclaration -Path $script).Changes | Should -BeNullOrEmpty
    }

    It 'leaves the file parseable' {
        $script = New-UndeclaredScript -Name 'parseable.ps1'
        $csv = New-ProposalCsv -ScriptPath $script -Level 0 -Standalone 'No' -Name 'c3.csv'
        & $script:Tool -FromCsv $csv -Confirm:$false | Out-Null
        @((Get-ScriptFact -Path $script).ParseErrors).Count | Should -Be 0
    }

    It 'preserves the rest of the file' {
        $script = New-UndeclaredScript -Name 'preserve.ps1'
        $csv = New-ProposalCsv -ScriptPath $script -Level 0 -Standalone 'No' -Name 'c4.csv'
        & $script:Tool -FromCsv $csv -Confirm:$false | Out-Null
        $content = Get-Content -LiteralPath $script -Raw
        $content | Should -Match 'Get-Date'
        $content | Should -Match 'Author:\s+Marcus Mattsson'
    }

    It 'does not write anything under -WhatIf' {
        $script = New-UndeclaredScript -Name 'whatif.ps1'
        $before = Get-Content -LiteralPath $script -Raw
        $csv = New-ProposalCsv -ScriptPath $script -Level 1 -Standalone 'No' -Name 'c5.csv'
        & $script:Tool -FromCsv $csv -WhatIf | Out-Null
        (Get-Content -LiteralPath $script -Raw) | Should -Be $before
    }

    It 'falls back to the derived values when Level and Standalone are blank' {
        $script = New-UndeclaredScript -Name 'derived.ps1'
        $csv = New-ProposalCsv -ScriptPath $script -Level 2 -Standalone 'Yes' -Changes 'x' `
            -Name 'c6.csv' -LevelColumn '' -StandaloneColumn ''
        & $script:Tool -FromCsv $csv -Confirm:$false | Out-Null
        $declaration = Get-ScriptDeclaration -Path $script
        $declaration.Level      | Should -Be 2
        $declaration.Standalone | Should -BeTrue
    }

    It 'skips a script that has no NOTES block and reports it' {
        $path = Join-Path $TestDrive 'nonotes.ps1'
        Set-Content -LiteralPath $path -Encoding utf8 -Value "<#`n.SYNOPSIS`n    S.`n#>`nparam()"
        $csv = New-ProposalCsv -ScriptPath $path -Level 0 -Standalone 'No' -Name 'c7.csv'
        $result = & $script:Tool -FromCsv $csv -Confirm:$false
        @($result | Where-Object { $_.Status -eq 'Skipped' }).Count | Should -Be 1
    }

    It 'skips a path that does not exist and reports it' {
        $csv = New-ProposalCsv -ScriptPath (Join-Path $TestDrive 'absent.ps1') -Level 0 -Standalone 'No' -Name 'c8.csv'
        $result = & $script:Tool -FromCsv $csv -Confirm:$false
        @($result | Where-Object { $_.Status -eq 'Skipped' }).Count | Should -Be 1
    }

    It 'is idempotent enough to not duplicate an existing declaration' {
        $script = New-UndeclaredScript -Name 'twice.ps1'
        $csv = New-ProposalCsv -ScriptPath $script -Level 1 -Standalone 'No' -Name 'c9.csv'
        & $script:Tool -FromCsv $csv -Confirm:$false | Out-Null
        $result = & $script:Tool -FromCsv $csv -Confirm:$false
        @($result | Where-Object { $_.Status -eq 'Skipped' }).Count | Should -Be 1
        @([regex]::Matches((Get-Content -LiteralPath $script -Raw), 'Compliance:')).Count | Should -Be 1
    }
}
