BeforeAll {
    $script:ComplianceRoot = @('..\..\repotools\Compliance', '..\Compliance') |
        ForEach-Object { Join-Path $PSScriptRoot $_ } |
        Where-Object { Test-Path -LiteralPath (Join-Path $_ 'Infra.Compliance') } |
        Select-Object -First 1
    Import-Module (Join-Path $script:ComplianceRoot 'Infra.Compliance\Infra.Compliance.psd1') -Force

    function New-Result {
        param([string]$Path, [string]$RuleId, [string]$Severity, [string]$Status)
        [pscustomobject]@{
            Path = $Path; RuleId = $RuleId; Name = "rule $RuleId"
            Severity = $Severity; Status = $Status; Detail = "detail for $RuleId"
        }
    }
}

Describe 'Format-ComplianceReport' {

    It 'writes a CSV containing one row per result' {
        $csv = Join-Path $TestDrive 'out.csv'
        $results = @(
            New-Result -Path 'a.ps1' -RuleId 'STD-001' -Severity 'Error'   -Status 'Fail'
            New-Result -Path 'a.ps1' -RuleId 'STD-003' -Severity 'Warning' -Status 'Pass'
        )
        Format-ComplianceReport -Result $results -CsvPath $csv -Quiet | Out-Null
        @(Import-Csv -LiteralPath $csv).Count | Should -Be 2
    }

    It 'writes a baseline holding only failures' {
        $baseline = Join-Path $TestDrive 'baseline.json'
        $results = @(
            New-Result -Path 'a.ps1' -RuleId 'STD-001' -Severity 'Error'   -Status 'Fail'
            New-Result -Path 'a.ps1' -RuleId 'STD-003' -Severity 'Warning' -Status 'Pass'
        )
        Format-ComplianceReport -Result $results -BaselinePath $baseline -UpdateBaseline -Quiet | Out-Null
        $saved = Get-Content -LiteralPath $baseline -Raw | ConvertFrom-Json
        @($saved.Findings).Count     | Should -Be 1
        @($saved.Findings)[0].RuleId | Should -Be 'STD-001'
    }

    It 'reports a new failure as added when comparing against a baseline' {
        $baseline = Join-Path $TestDrive 'delta-added.json'
        Format-ComplianceReport -Quiet -BaselinePath $baseline -UpdateBaseline -Result @(
            New-Result -Path 'a.ps1' -RuleId 'STD-001' -Severity 'Error' -Status 'Fail'
        ) | Out-Null

        $delta = Format-ComplianceReport -Quiet -BaselinePath $baseline -CompareBaseline -Result @(
            New-Result -Path 'a.ps1' -RuleId 'STD-001' -Severity 'Error' -Status 'Fail'
            New-Result -Path 'b.ps1' -RuleId 'STD-002' -Severity 'Error' -Status 'Fail'
        )

        @($delta.Added).Count   | Should -Be 1
        @($delta.Added)[0].Path | Should -Be 'b.ps1'
        @($delta.Removed).Count | Should -Be 0
    }

    It 'reports a fixed failure as removed' {
        $baseline = Join-Path $TestDrive 'delta-removed.json'
        Format-ComplianceReport -Quiet -BaselinePath $baseline -UpdateBaseline -Result @(
            New-Result -Path 'a.ps1' -RuleId 'STD-001' -Severity 'Error' -Status 'Fail'
            New-Result -Path 'b.ps1' -RuleId 'STD-002' -Severity 'Error' -Status 'Fail'
        ) | Out-Null

        $delta = Format-ComplianceReport -Quiet -BaselinePath $baseline -CompareBaseline -Result @(
            New-Result -Path 'a.ps1' -RuleId 'STD-001' -Severity 'Error' -Status 'Fail'
        )

        @($delta.Removed).Count   | Should -Be 1
        @($delta.Removed)[0].Path | Should -Be 'b.ps1'
    }

    It 'treats a missing baseline as empty rather than throwing' {
        $delta = Format-ComplianceReport -Quiet -BaselinePath (Join-Path $TestDrive 'absent.json') -CompareBaseline -Result @(
            New-Result -Path 'a.ps1' -RuleId 'STD-001' -Severity 'Error' -Status 'Fail'
        )
        @($delta.Added).Count | Should -Be 1
    }

    It 'returns a summary counting failures by severity' {
        $summary = Format-ComplianceReport -Quiet -Result @(
            New-Result -Path 'a.ps1' -RuleId 'STD-001' -Severity 'Error'   -Status 'Fail'
            New-Result -Path 'a.ps1' -RuleId 'STD-003' -Severity 'Warning' -Status 'Fail'
            New-Result -Path 'a.ps1' -RuleId 'STD-002' -Severity 'Error'   -Status 'Pass'
            New-Result -Path 'b.ps1' -RuleId 'STD-041' -Severity 'Warning' -Status 'Waived'
        )
        $summary.ErrorCount   | Should -Be 1
        $summary.WarningCount | Should -Be 1
        $summary.WaivedCount  | Should -Be 1
        $summary.FileCount    | Should -Be 2
    }

    It 'accepts an empty result set' {
        { Format-ComplianceReport -Result @() -Quiet } | Should -Not -Throw
        (Format-ComplianceReport -Result @() -Quiet).ErrorCount | Should -Be 0
    }

    It 'creates the CSV directory when it does not exist' {
        $csv = Join-Path $TestDrive 'nested\deeper\out.csv'
        Format-ComplianceReport -Quiet -CsvPath $csv -Result @(
            New-Result -Path 'a.ps1' -RuleId 'STD-001' -Severity 'Error' -Status 'Fail'
        ) | Out-Null
        Test-Path -LiteralPath $csv | Should -BeTrue
    }
}

Describe 'Format-ComplianceReport - console output' {

    # Every other test in this file passes -Quiet, so the console path went unexercised
    # until the tool was run for real and died on it.

    It 'renders the summary without throwing when there are failures' {
        { Format-ComplianceReport -Result @(
            New-Result -Path 'a.ps1' -RuleId 'STD-001' -Severity 'Error'   -Status 'Fail'
            New-Result -Path 'b.ps1' -RuleId 'STD-003' -Severity 'Warning' -Status 'Fail'
        ) } | Should -Not -Throw
    }

    It 'renders the summary without throwing when everything passes' {
        { Format-ComplianceReport -Result @(
            New-Result -Path 'a.ps1' -RuleId 'STD-001' -Severity 'Error' -Status 'Pass'
        ) } | Should -Not -Throw
    }

    It 'renders the baseline delta line without throwing' {
        $baseline = Join-Path $TestDrive 'console-delta.json'
        { Format-ComplianceReport -BaselinePath $baseline -CompareBaseline -Result @(
            New-Result -Path 'a.ps1' -RuleId 'STD-001' -Severity 'Error' -Status 'Fail'
        ) } | Should -Not -Throw
    }

    It 'renders an empty result set without throwing' {
        { Format-ComplianceReport -Result @() } | Should -Not -Throw
    }
}
