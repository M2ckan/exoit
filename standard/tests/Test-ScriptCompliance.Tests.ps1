BeforeAll {
    $script:ComplianceRoot = @('..\..\repotools\Compliance', '..\Compliance') |
        ForEach-Object { Join-Path $PSScriptRoot $_ } |
        Where-Object { Test-Path -LiteralPath (Join-Path $_ 'Infra.Compliance') } |
        Select-Object -First 1
    $script:Grader = Join-Path $script:ComplianceRoot 'Test-ScriptCompliance.ps1'
    $script:CleanScript = Join-Path $script:ComplianceRoot 'Update-EmbeddedLogging.ps1'

    function Invoke-Grader {
        param([string]$Path, [string]$Root)
        $null = & pwsh -NoProfile -File $script:Grader -Path $Path `
            -LogRoot "$Root\Logs" -ExportRoot "$Root\Exports" -ReportRoot "$Root\Reports" 2>&1
        $log = Get-ChildItem -Path "$Root\Logs" -Recurse -File | Select-Object -First 1
        [pscustomobject]@{
            ExitCode = $LASTEXITCODE
            LastLine = @(Get-Content -LiteralPath $log.FullName)[-1]
        }
    }
}

Describe 'Test-ScriptCompliance.ps1 final log line' {
    It 'does not say it completed successfully when it exits 1' {
        $bad = Join-Path $TestDrive 'Bad.ps1'
        Set-Content -LiteralPath $bad -Value 'Get-Date'
        $run = Invoke-Grader -Path $bad -Root (Join-Path $TestDrive 'bad')
        $run.ExitCode | Should -Be 1
        $run.LastLine | Should -Not -Match 'successfully'
        $run.LastLine | Should -Match '\[Error\].*Completed with \d+ error'
    }

    It 'says it completed successfully when it exits 0' {
        $run = Invoke-Grader -Path $script:CleanScript -Root (Join-Path $TestDrive 'clean')
        $run.ExitCode | Should -Be 0
        $run.LastLine | Should -Match '\[Success\].*Completed successfully\.'
    }
}
