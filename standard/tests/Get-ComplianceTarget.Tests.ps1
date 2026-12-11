BeforeAll {
    $script:PublicLayout = -not (Test-Path -LiteralPath (Join-Path $PSScriptRoot '..\..\repotools\Compliance\Infra.Compliance'))
    $script:ComplianceRoot = @('..\..\repotools\Compliance', '..\Compliance') |
        ForEach-Object { Join-Path $PSScriptRoot $_ } |
        Where-Object { Test-Path -LiteralPath (Join-Path $_ 'Infra.Compliance') } |
        Select-Object -First 1
    Import-Module (Join-Path $script:ComplianceRoot 'Infra.Compliance\Infra.Compliance.psd1') -Force

    # A fake repository root under TestDrive with every exemption shape the standard lists.
    function New-FakeRepo {
        $root = Join-Path $TestDrive ('repo' + [guid]::NewGuid().ToString('N').Substring(0, 6))
        $null = New-Item -ItemType Directory -Path $root -Force

        $write = {
            param([string]$Relative, [string]$Content = 'Get-Date')
            $full = Join-Path $root $Relative
            $null = New-Item -ItemType Directory -Path (Split-Path $full -Parent) -Force
            Set-Content -LiteralPath $full -Value $Content -Encoding utf8
        }

        & $write 'src\Entra\Get-Thing.ps1'
        & $write 'src\Entra\Set-Thing.ps1'
        & $write 'apps\Sub\Deploy.ps1'
        & $write 'apps\Other\PSAppDeployToolkit\Main.ps1'
        & $write 'tools\Mod\Mod.psm1' 'function X {}'
        & $write 'tools\Mod\Private\Helper.ps1' 'function Helper { param($a) $a }'
        & $write 'tools\Mod\Scripts\Run-Thing.ps1' "[CmdletBinding()]`nparam([string]`$Name)`nGet-Date"
        Set-Content -LiteralPath (Join-Path $root '.gitmodules') -Encoding utf8 -Value @'
[submodule "apps/Sub"]
	path = apps/Sub
	url = https://example.invalid/sub.git
'@
        $root
    }
}

Describe 'Get-ComplianceTarget' {

    BeforeAll { $script:Root = New-FakeRepo }

    It 'returns plain scripts under the requested paths' {
        $target = Get-ComplianceTarget -RepoRoot $script:Root -Path 'src'
        $target.Files.Name | Should -Contain 'Get-Thing.ps1'
        $target.Files.Name | Should -Contain 'Set-Thing.ps1'
    }

    It 'excludes git submodule paths listed in .gitmodules' {
        $target = Get-ComplianceTarget -RepoRoot $script:Root -Path 'apps'
        $target.Files.Name | Should -Not -Contain 'Deploy.ps1'
        $target.SkippedSubmodule | Should -Be 1
    }

    It 'excludes third-party PSAppDeployToolkit code by path' {
        $target = Get-ComplianceTarget -RepoRoot $script:Root -Path 'apps'
        $target.Files.Name | Should -Not -Contain 'Main.ps1'
    }

    It 'excludes a module-internal function file with no param block' {
        $target = Get-ComplianceTarget -RepoRoot $script:Root -Path 'tools'
        $target.Files.Name | Should -Not -Contain 'Helper.ps1'
        $target.SkippedModuleFiles | Should -Be 1
    }

    It 'keeps a script with its own param block even when it sits under a module directory' {
        # A module with entry scripts is this shape: real scripts next to a Common.psm1.
        $target = Get-ComplianceTarget -RepoRoot $script:Root -Path 'tools'
        $target.Files.Name | Should -Contain 'Run-Thing.ps1'
    }

    It 'reports a path that does not exist instead of throwing' {
        $target = Get-ComplianceTarget -RepoRoot $script:Root -Path 'nowhere'
        @($target.Files).Count | Should -Be 0
        @($target.NotFound).Count | Should -Be 1
    }

    It 'accepts a single file as a path' {
        $file = Join-Path $script:Root 'src\Entra\Get-Thing.ps1'
        $target = Get-ComplianceTarget -RepoRoot $script:Root -Path $file
        @($target.Files).Count | Should -Be 1
    }

    It 'works without a .gitmodules file' {
        Remove-Item -LiteralPath (Join-Path $script:Root '.gitmodules')
        $target = Get-ComplianceTarget -RepoRoot $script:Root -Path 'apps'
        $target.Files.Name | Should -Contain 'Deploy.ps1'
        $target.SkippedSubmodule | Should -Be 0
    }
}

Describe 'Get-ComplianceTarget against this repository' {

    BeforeAll { $script:RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path }

    It 'excludes every submodule declared in .gitmodules' {
        if ($script:PublicLayout) { Set-ItResult -Skipped -Because 'needs the private repository''s .gitmodules'; return }
        $declared = Get-Content -LiteralPath (Join-Path $script:RepoRoot '.gitmodules') |
            Where-Object { $_ -match '^\s*path\s*=\s*(\S+)' } |
            ForEach-Object { $Matches[1] -replace '/', '\' }
        $declared | Should -Not -BeNullOrEmpty

        $target = Get-ComplianceTarget -RepoRoot $script:RepoRoot -Path 'apps'
        foreach ($sub in $declared) {
            $prefix = (Join-Path $script:RepoRoot $sub) + '\'
            @($target.Files | Where-Object { $_.FullName.StartsWith($prefix, 'OrdinalIgnoreCase') }).Count |
                Should -Be 0 -Because "$sub is a submodule"
        }
    }

    It 'grades the Onboarding module scripts' {
        if ($script:PublicLayout) { Set-ItResult -Skipped -Because 'needs the private repository''s onboarding module folder'; return }
        $target = Get-ComplianceTarget -RepoRoot $script:RepoRoot -Path 'src\M365\Onboarding'
        $target.Files.Name | Should -Contain 'Set-ConditionalAccessBaseline.ps1'
    }

    It 'still excludes the Infra.Compliance function files' {
        $target = Get-ComplianceTarget -RepoRoot $script:RepoRoot -Path $script:ComplianceRoot
        $target.Files.Name | Should -Not -Contain 'Get-ScriptFact.ps1'
        $target.Files.Name | Should -Contain 'Test-ScriptCompliance.ps1'
    }
}
