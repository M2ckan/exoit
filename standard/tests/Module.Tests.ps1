BeforeAll {
    $script:ComplianceRoot = @('..\..\repotools\Compliance', '..\Compliance') |
        ForEach-Object { Join-Path $PSScriptRoot $_ } |
        Where-Object { Test-Path -LiteralPath (Join-Path $_ 'Infra.Compliance') } |
        Select-Object -First 1
    $script:ModulePath = Join-Path $script:ComplianceRoot 'Infra.Compliance\Infra.Compliance.psd1'
}

Describe 'Infra.Compliance module' {

    It 'imports without error' {
        { Import-Module $script:ModulePath -Force -ErrorAction Stop } | Should -Not -Throw
    }

    It 'exports exactly the public functions' {
        Import-Module $script:ModulePath -Force
        $exported = (Get-Command -Module Infra.Compliance).Name | Sort-Object
        $exported | Should -Be @(
            'Format-ComplianceReport'
            'Get-ComplianceRule'
            'Get-ComplianceTarget'
            'Get-LoggingBodyHash'
            'Get-LoggingContract'
            'Get-ScriptDeclaration'
            'Get-ScriptFact'
            'Test-ComplianceRule'
        )
    }

    It 'does not export private helpers' {
        Import-Module $script:ModulePath -Force
        Get-Command -Module Infra.Compliance -Name 'Test-AstInsideShouldProcess' -ErrorAction SilentlyContinue |
            Should -BeNullOrEmpty
    }
}
