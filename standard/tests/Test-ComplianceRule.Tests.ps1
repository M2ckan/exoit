BeforeAll {
    $script:ComplianceRoot = @('..\..\repotools\Compliance', '..\Compliance') |
        ForEach-Object { Join-Path $PSScriptRoot $_ } |
        Where-Object { Test-Path -LiteralPath (Join-Path $_ 'Infra.Compliance') } |
        Select-Object -First 1
    Import-Module (Join-Path $script:ComplianceRoot 'Infra.Compliance\Infra.Compliance.psd1') -Force

    # A fact object that passes every level 0 rule. Tests copy it and break one thing.
    # It carries every property the real Get-ScriptFact returns, so level 1 and 2 tests
    # only have to override what they care about.
    function New-PassingFact {
        param([hashtable]$Override = @{})

        $fact = [ordered]@{
            Path                        = 'C:\fake\Good.ps1'
            ParseErrors                 = @()
            HelpKeywords                = @('SYNOPSIS', 'DESCRIPTION', 'NOTES')
            Declaration                 = [pscustomobject]@{
                Path = 'C:\fake\Good.ps1'; Level = 0; Standalone = $false
                Waivers = @(); Changes = $null; IsClassified = $true
            }
            HasCmdletBinding            = $true
            CmdletBindingArgs           = @{}
            Parameters                  = @()
            CommandsCalled              = @('Set-StrictMode')
            ShouldProcessUse            = @()
            StateChangingCmds           = @()
            LocalFunctionNames          = @()
            HasStrictMode               = $true
            ErrorActionPreferenceIsStop = $true
            RequiresVersion             = [version]'7.0'
            RequiresModules             = @()
            NonAsciiStrings             = @()
            LocalLoggingFunctions       = @()
            EmbeddedBlock               = [pscustomobject]@{
                Present = $false; Version = $null; RecordedHash = $null
                ActualHash = $null; StartOffset = -1; EndOffset = -1
            }
            HasFatalCatch               = $true
            RelativeOutputPaths         = @()
            LogWritesWithoutWhatIfFalse = @()
            ReferencesWhatIfPreference  = $true
        }
        foreach ($key in $Override.Keys) { $fact[$key] = $Override[$key] }
        [pscustomobject]$fact
    }

    function Get-RuleStatus {
        param($Fact, [string]$RuleId)
        $result = Test-ComplianceRule -Fact $Fact | Where-Object { $_.RuleId -eq $RuleId }
        $result.Status
    }
}

Describe 'Test-ComplianceRule - engine' {

    It 'passes every level 0 rule for a compliant fact' {
        $results = Test-ComplianceRule -Fact (New-PassingFact)
        @($results | Where-Object { $_.Status -eq 'Fail' }).Count | Should -Be 0
    }

    It 'evaluates only level 0 rules for a level 0 script' {
        $results = Test-ComplianceRule -Fact (New-PassingFact)
        @($results | Where-Object { $_.RuleId -like 'STD-02*' }).Count | Should -Be 0
        @($results | Where-Object { $_.RuleId -like 'STD-04*' }).Count | Should -Be 0
    }

    It 'reports a waived rule as Waived rather than Fail' {
        $declaration = [pscustomobject]@{
            Path = 'x'; Level = 0; Standalone = $false
            Waivers = @('STD-003'); Changes = $null; IsClassified = $true
        }
        $fact = New-PassingFact -Override @{ HasStrictMode = $false; Declaration = $declaration }
        Get-RuleStatus -Fact $fact -RuleId 'STD-003' | Should -Be 'Waived'
    }

    It 'grades every level 0 rule for an unclassified script, STD-007 included' {
        $declaration = [pscustomobject]@{
            Path = 'x'; Level = $null; Standalone = $null
            Waivers = @(); Changes = $null; IsClassified = $false
        }
        $fact = New-PassingFact -Override @{ Declaration = $declaration; HasStrictMode = $false }
        Get-RuleStatus -Fact $fact -RuleId 'STD-007' | Should -Be 'Fail'
        Get-RuleStatus -Fact $fact -RuleId 'STD-001' | Should -Be 'Pass'
        Get-RuleStatus -Fact $fact -RuleId 'STD-003' | Should -Be 'Fail'
    }

    It 'skips level 1 and 2 rules for a script that declares a level but no Standalone' {
        $declaration = [pscustomobject]@{
            Path = 'x'; Level = 2; Standalone = $null
            Waivers = @(); Changes = $null; IsClassified = $false
        }
        $fact = New-PassingFact -Override @{ Declaration = $declaration }
        Get-RuleStatus -Fact $fact -RuleId 'STD-007' | Should -Be 'Fail'
        Get-RuleStatus -Fact $fact -RuleId 'STD-022' | Should -Be 'Skipped'
        Get-RuleStatus -Fact $fact -RuleId 'STD-044' | Should -Be 'Skipped'
    }

    It 'attaches the declared severity to each result' {
        $results = Test-ComplianceRule -Fact (New-PassingFact)
        ($results | Where-Object { $_.RuleId -eq 'STD-003' }).Severity | Should -Be 'Warning'
        ($results | Where-Object { $_.RuleId -eq 'STD-001' }).Severity | Should -Be 'Error'
    }

    It 'carries the script path onto every result' {
        $results = Test-ComplianceRule -Fact (New-PassingFact)
        @($results | Where-Object { $_.Path -ne 'C:\fake\Good.ps1' }).Count | Should -Be 0
    }
}

Describe 'Test-ComplianceRule - level 0 rules' {

    It 'STD-001 fails when a help keyword is missing and names it' {
        $fact = New-PassingFact -Override @{ HelpKeywords = @('SYNOPSIS', 'NOTES') }
        $result = Test-ComplianceRule -Fact $fact | Where-Object { $_.RuleId -eq 'STD-001' }
        $result.Status | Should -Be 'Fail'
        $result.Detail | Should -Match 'DESCRIPTION'
    }

    It 'STD-002 fails without CmdletBinding' {
        Get-RuleStatus -Fact (New-PassingFact -Override @{ HasCmdletBinding = $false }) -RuleId 'STD-002' |
            Should -Be 'Fail'
    }

    It 'STD-003 fails without Set-StrictMode' {
        Get-RuleStatus -Fact (New-PassingFact -Override @{ HasStrictMode = $false }) -RuleId 'STD-003' |
            Should -Be 'Fail'
    }

    It 'STD-004 fails when ErrorActionPreference is not Stop' {
        Get-RuleStatus -Fact (New-PassingFact -Override @{ ErrorActionPreferenceIsStop = $false }) -RuleId 'STD-004' |
            Should -Be 'Fail'
    }

    It 'STD-005 fails without a Requires version' {
        Get-RuleStatus -Fact (New-PassingFact -Override @{ RequiresVersion = $null }) -RuleId 'STD-005' |
            Should -Be 'Fail'
    }

    It 'STD-006 fails on non-ASCII content and reports the line' {
        $fact = New-PassingFact -Override @{
            NonAsciiStrings = @([pscustomobject]@{ Line = 140; Text = 'x' })
        }
        $result = Test-ComplianceRule -Fact $fact | Where-Object { $_.RuleId -eq 'STD-006' }
        $result.Status | Should -Be 'Fail'
        $result.Detail | Should -Match '140'
    }

    It 'STD-008 fails on a parse error' {
        Get-RuleStatus -Fact (New-PassingFact -Override @{ ParseErrors = @('boom') }) -RuleId 'STD-008' |
            Should -Be 'Fail'
    }
}

Describe 'Test-ComplianceRule - level 1 rules' {

    BeforeAll {
        function New-Level1Fact {
            param([hashtable]$Override = @{})
            $base = @{
                Declaration = [pscustomobject]@{
                    Path = 'x'; Level = 1; Standalone = $false
                    Waivers = @(); Changes = $null; IsClassified = $true
                }
                Parameters     = @('LogRoot', 'ExportRoot', 'ReportRoot')
                CommandsCalled = @('Set-StrictMode', 'Initialize-ScriptPaths', 'Write-Log')
            }
            foreach ($key in $Override.Keys) { $base[$key] = $Override[$key] }
            New-PassingFact -Override $base
        }

        function New-Block {
            param([string]$Version = 'v1', [string]$Recorded = ('a' * 64), [string]$Actual = ('a' * 64))
            [pscustomobject]@{
                Present = $true; Version = $Version
                RecordedHash = $Recorded; ActualHash = $Actual
                StartOffset = 0; EndOffset = 10
            }
        }

        function New-StandaloneDeclaration {
            [pscustomobject]@{
                Path = 'x'; Level = 1; Standalone = $true
                Waivers = @(); Changes = $null; IsClassified = $true
            }
        }
    }

    It 'passes every level 1 rule for a compliant fact' {
        $results = Test-ComplianceRule -Fact (New-Level1Fact)
        @($results | Where-Object { $_.Status -eq 'Fail' }).Count | Should -Be 0
    }

    It 'STD-020 fails when a root parameter is missing and names it' {
        $fact = New-Level1Fact -Override @{ Parameters = @('LogRoot', 'ExportRoot') }
        $result = Test-ComplianceRule -Fact $fact | Where-Object { $_.RuleId -eq 'STD-020' }
        $result.Status | Should -Be 'Fail'
        $result.Detail | Should -Match 'ReportRoot'
    }

    It 'STD-021 fails without Initialize-ScriptPaths' {
        $fact = New-Level1Fact -Override @{ CommandsCalled = @('Set-StrictMode', 'Write-Log') }
        Get-RuleStatus -Fact $fact -RuleId 'STD-021' | Should -Be 'Fail'
    }

    It 'STD-021 fails without Write-Log' {
        $fact = New-Level1Fact -Override @{ CommandsCalled = @('Set-StrictMode', 'Initialize-ScriptPaths') }
        Get-RuleStatus -Fact $fact -RuleId 'STD-021' | Should -Be 'Fail'
    }

    It 'STD-022 fails when a standalone script carries no generated block' {
        $fact = New-Level1Fact -Override @{ Declaration = (New-StandaloneDeclaration) }
        Get-RuleStatus -Fact $fact -RuleId 'STD-022' | Should -Be 'Fail'
    }

    It 'STD-022 fails when a non-standalone script carries a generated block' {
        $fact = New-Level1Fact -Override @{ EmbeddedBlock = (New-Block) }
        Get-RuleStatus -Fact $fact -RuleId 'STD-022' | Should -Be 'Fail'
    }

    It 'STD-022 fails when a generated block was hand-edited' {
        $fact = New-Level1Fact -Override @{
            Declaration   = (New-StandaloneDeclaration)
            EmbeddedBlock = (New-Block -Actual ('b' * 64))
        }
        $result = Test-ComplianceRule -Fact $fact | Where-Object { $_.RuleId -eq 'STD-022' }
        $result.Status | Should -Be 'Fail'
        $result.Detail | Should -Match 'hand-edited'
    }

    It 'STD-022 passes when a standalone script carries an intact block' {
        $fact = New-Level1Fact -Override @{
            Declaration   = (New-StandaloneDeclaration)
            EmbeddedBlock = (New-Block)
        }
        Get-RuleStatus -Fact $fact -RuleId 'STD-022' | Should -Be 'Pass'
    }

    It 'STD-025 warns when the block is behind the current contract version' {
        $fact = New-Level1Fact -Override @{
            Declaration   = (New-StandaloneDeclaration)
            EmbeddedBlock = (New-Block -Version 'v0')
        }
        $result = Test-ComplianceRule -Fact $fact | Where-Object { $_.RuleId -eq 'STD-025' }
        $result.Status   | Should -Be 'Fail'
        $result.Severity | Should -Be 'Warning'
    }

    It 'STD-025 passes when recorded and content hash both match the current template' {
        $hash = (Get-LoggingContract).Hash
        $fact = New-Level1Fact -Override @{
            Declaration   = (New-StandaloneDeclaration)
            EmbeddedBlock = (New-Block -Recorded $hash -Actual $hash)
        }
        Get-RuleStatus -Fact $fact -RuleId 'STD-025' | Should -Be 'Pass'
    }

    It 'STD-025 warns when a v1 block records a hash other than the current template' {
        # The three AppGovernance scripts carried an older v1 body with a self-consistent
        # hash. STD-022 passed them because recorded matched actual. Only a comparison
        # against the template catches that.
        $fact = New-Level1Fact -Override @{
            Declaration   = (New-StandaloneDeclaration)
            EmbeddedBlock = (New-Block -Recorded ('a' * 64) -Actual ('a' * 64))
        }
        $result = Test-ComplianceRule -Fact $fact | Where-Object { $_.RuleId -eq 'STD-025' }
        $result.Status   | Should -Be 'Fail'
        $result.Severity | Should -Be 'Warning'
        $result.Detail   | Should -Match 'Update-EmbeddedLogging'
    }

    It 'STD-025 warns on a zero hash' {
        $fact = New-Level1Fact -Override @{
            Declaration   = (New-StandaloneDeclaration)
            EmbeddedBlock = (New-Block -Recorded ('0' * 64) -Actual ('0' * 64))
        }
        Get-RuleStatus -Fact $fact -RuleId 'STD-025' | Should -Be 'Fail'
    }

    It 'STD-025 warns when the content differs from the template although the recorded hash is current' {
        $hash = (Get-LoggingContract).Hash
        $fact = New-Level1Fact -Override @{
            Declaration   = (New-StandaloneDeclaration)
            EmbeddedBlock = (New-Block -Recorded $hash -Actual ('b' * 64))
        }
        Get-RuleStatus -Fact $fact -RuleId 'STD-025' | Should -Be 'Fail'
    }

    It 'STD-025 passes when there is no block at all' {
        Get-RuleStatus -Fact (New-Level1Fact) -RuleId 'STD-025' | Should -Be 'Pass'
    }

    It 'STD-023 fails without a FATAL catch' {
        Get-RuleStatus -Fact (New-Level1Fact -Override @{ HasFatalCatch = $false }) -RuleId 'STD-023' |
            Should -Be 'Fail'
    }

    It 'STD-024 fails on a relative output path and names it' {
        $fact = New-Level1Fact -Override @{
            RelativeOutputPaths = @([pscustomobject]@{ Command = 'Export-Csv'; Path = 'out.csv'; Line = 12 })
        }
        $result = Test-ComplianceRule -Fact $fact | Where-Object { $_.RuleId -eq 'STD-024' }
        $result.Status | Should -Be 'Fail'
        $result.Detail | Should -Match 'out.csv'
    }
}

Describe 'Test-ComplianceRule - level 2 rules' {

    BeforeAll {
        function New-Level2Fact {
            param([hashtable]$Override = @{})
            $base = @{
                Declaration = [pscustomobject]@{
                    Path = 'x'; Level = 2; Standalone = $false; Waivers = @()
                    Changes = 'Sets the department attribute'; IsClassified = $true
                }
                Parameters        = @('LogRoot', 'ExportRoot', 'ReportRoot')
                CommandsCalled    = @('Set-StrictMode', 'Initialize-ScriptPaths', 'Write-Log')
                CmdletBindingArgs = @{ SupportsShouldProcess = $true }
                StateChangingCmds = @(
                    [pscustomobject]@{ Name = 'Set-MgUser'; Line = 91; InsideShouldProcess = $true }
                )
            }
            foreach ($key in $Override.Keys) { $base[$key] = $Override[$key] }
            New-PassingFact -Override $base
        }
    }

    It 'passes every level 2 rule for a compliant fact' {
        $results = Test-ComplianceRule -Fact (New-Level2Fact)
        @($results | Where-Object { $_.Status -eq 'Fail' }).Count | Should -Be 0
    }

    It 'STD-040 fails without SupportsShouldProcess' {
        Get-RuleStatus -Fact (New-Level2Fact -Override @{ CmdletBindingArgs = @{} }) -RuleId 'STD-040' |
            Should -Be 'Fail'
    }

    It 'STD-040 fails when SupportsShouldProcess is explicitly false' {
        $fact = New-Level2Fact -Override @{ CmdletBindingArgs = @{ SupportsShouldProcess = $false } }
        Get-RuleStatus -Fact $fact -RuleId 'STD-040' | Should -Be 'Fail'
    }

    It 'STD-041 fails on an unguarded change and names the cmdlet and line' {
        $fact = New-Level2Fact -Override @{
            StateChangingCmds = @(
                [pscustomobject]@{ Name = 'Remove-MgUser'; Line = 204; InsideShouldProcess = $false }
            )
        }
        $result = Test-ComplianceRule -Fact $fact | Where-Object { $_.RuleId -eq 'STD-041' }
        $result.Status   | Should -Be 'Fail'
        $result.Severity | Should -Be 'Warning'
        $result.Detail   | Should -Match 'Remove-MgUser'
        $result.Detail   | Should -Match '204'
    }

    It 'STD-042 fails on a log write without -WhatIf:$false' {
        $fact = New-Level2Fact -Override @{
            LogWritesWithoutWhatIfFalse = @([pscustomobject]@{ Command = 'Add-Content'; Line = 55 })
        }
        Get-RuleStatus -Fact $fact -RuleId 'STD-042' | Should -Be 'Fail'
    }

    It 'STD-043 is informational and fails when WhatIfPreference is never referenced' {
        $fact = New-Level2Fact -Override @{ ReferencesWhatIfPreference = $false }
        $result = Test-ComplianceRule -Fact $fact | Where-Object { $_.RuleId -eq 'STD-043' }
        $result.Status   | Should -Be 'Fail'
        $result.Severity | Should -Be 'Info'
    }

    It 'STD-044 fails without a Changes declaration' {
        $declaration = [pscustomobject]@{
            Path = 'x'; Level = 2; Standalone = $false; Waivers = @()
            Changes = $null; IsClassified = $true
        }
        Get-RuleStatus -Fact (New-Level2Fact -Override @{ Declaration = $declaration }) -RuleId 'STD-044' |
            Should -Be 'Fail'
    }
}
