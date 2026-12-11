BeforeAll {
    $script:ComplianceRoot = @('..\..\repotools\Compliance', '..\Compliance') |
        ForEach-Object { Join-Path $PSScriptRoot $_ } |
        Where-Object { Test-Path -LiteralPath (Join-Path $_ 'Infra.Compliance') } |
        Select-Object -First 1
    $script:Template = Join-Path $script:ComplianceRoot 'Templates\Infra.Logging.v1.ps1'
    $script:PublicLayout = -not (Test-Path -LiteralPath (Join-Path $PSScriptRoot '..\..\repotools\Compliance\Infra.Compliance'))
    $script:SharedHelper = Join-Path $PSScriptRoot '..\..\src\Utilities\Common\Logging.ps1'
    Import-Module (Join-Path $script:ComplianceRoot 'Infra.Compliance\Infra.Compliance.psd1') -Force
}

Describe 'Infra.Logging generated outputs' {

    It 'src/Utilities/Common/Logging.ps1 carries the template body unchanged' {
        if ($script:PublicLayout) { Set-ItResult -Skipped -Because 'needs the private repository''s shared logging helper'; return }
        # The standard says the shared helper is generated from the template so the two
        # delivery paths cannot drift. Nothing enforces that at build time, so this does.
        $helper = Get-Content -LiteralPath $script:SharedHelper -Raw
        $start  = $helper.IndexOf('function Initialize-ScriptPaths')
        $start | Should -BeGreaterThan 0
        $body   = $helper.Substring($start)
        Get-LoggingBodyHash -Body $body | Should -Be (Get-LoggingContract).Hash
    }

    It 'the shared helper declares the contract version the module reports' {
        if ($script:PublicLayout) { Set-ItResult -Skipped -Because 'needs the private repository''s shared logging helper'; return }
        (Get-Content -LiteralPath $script:SharedHelper -Raw) |
            Should -Match ('Contract:\s+Infra\.Logging ' + [regex]::Escape((Get-LoggingContract).Version))
    }
}

Describe 'Infra.Logging contract' {

    BeforeEach {
        . $script:Template
    }

    It 'accepts a message positionally' {
        { Write-Log 'hello' } | Should -Not -Throw
    }

    It 'accepts an empty message' {
        # 255 existing call sites are Write-Log "" or Write-Log "" -Level Info.
        # Without AllowEmptyString a mandatory [string] rejects an empty string outright.
        { Write-Log '' } | Should -Not -Throw
    }

    It 'accepts a message positionally with a named level' {
        { Write-Log 'hello' -Level Error } | Should -Not -Throw
    }

    It 'accepts a message and level both positionally' {
        { Write-Log 'hello' Warning } | Should -Not -Throw
    }

    It 'accepts the Success level the old shared helper lacked' {
        { Write-Log 'done' -Level Success } | Should -Not -Throw
    }

    It 'accepts Warn as an alias value for Warning' {
        { Write-Log 'careful' -Level Warn } | Should -Not -Throw
    }

    It 'accepts -Severity as an alias for -Level' {
        { Write-Log -Message 'x' -Severity Warning } | Should -Not -Throw
    }

    It 'accepts fully named parameters in either order' {
        { Write-Log -Level Info -Message 'x' } | Should -Not -Throw
    }

    It 'does not throw when no log file has been initialised' {
        { Write-Log 'console only' } | Should -Not -Throw
    }

    It 'writes to an explicit log file' {
        $logFile = Join-Path $TestDrive 'explicit.log'
        Write-Log 'written' -LogFile $logFile
        (Get-Content -LiteralPath $logFile -Raw) | Should -Match 'written'
    }

    It 'normalises Warn to Warning in the log line' {
        $logFile = Join-Path $TestDrive 'warn.log'
        Write-Log 'careful' -Level Warn -LogFile $logFile
        (Get-Content -LiteralPath $logFile -Raw) | Should -Match '\[Warning\]'
    }

    It 'normalises upper case level names' {
        $logFile = Join-Path $TestDrive 'upper.log'
        Write-Log 'x' -Level INFO -LogFile $logFile
        (Get-Content -LiteralPath $logFile -Raw) | Should -Match '\[Info\]'
    }

    It 'rejects a level outside the set' {
        { Write-Log 'x' -Level Critical } | Should -Throw
    }

    It 'Initialize-ScriptPaths creates the three directories and returns them' {
        $root = Join-Path $TestDrive 'roots'
        $result = Initialize-ScriptPaths -LogRoot "$root\Logs" -ExportRoot "$root\Exports" -ReportRoot "$root\Reports"
        Test-Path -LiteralPath $result.LogDir    | Should -BeTrue
        Test-Path -LiteralPath $result.ExportDir | Should -BeTrue
        Test-Path -LiteralPath $result.ReportDir | Should -BeTrue
        $result.LogFile | Should -Match '\.log$'
    }

    It 'Initialize-ScriptPaths returns every root it was given' {
        $root = Join-Path $TestDrive 'roots2'
        $result = Initialize-ScriptPaths -LogRoot "$root\Logs" -ExportRoot "$root\Exports" -ReportRoot "$root\Reports"
        $result.LogRoot    | Should -Be "$root\Logs"
        $result.ExportRoot | Should -Be "$root\Exports"
        $result.ReportRoot | Should -Be "$root\Reports"
    }

    It 'survives Set-StrictMode when Write-Log is called before Initialize-ScriptPaths' {
        # Reading an undefined $script:LogFile directly is a terminating error under
        # StrictMode Latest, which every compliant script sets.
        $probe = Join-Path $TestDrive 'strict.ps1'
        Set-Content -LiteralPath $probe -Encoding utf8 -Value @"
Set-StrictMode -Version Latest
. '$script:Template'
Write-Log 'before init'
'OK'
"@
        (& pwsh -NoProfile -File $probe) | Should -Contain 'OK'
    }
}
