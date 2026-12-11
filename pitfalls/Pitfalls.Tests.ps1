#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '', Justification = 'Variables set in BeforeDiscovery are read by -ForEach, which the analyzer does not follow.')]
param()

BeforeDiscovery {
    $windowsPowerShell = $null
    if ($env:OS -eq 'Windows_NT') {
        $found = Get-Command -Name powershell.exe -CommandType Application -ErrorAction SilentlyContinue
        if ($found) { $windowsPowerShell = $found.Source }
    }
    $pwsh = (Get-Process -Id $PID).Path
    $onWindows = $env:OS -eq 'Windows_NT'

    $pitfalls = @(
        @{ File = '01-argumentlist-cast.ps1';    WindowsOnly = $false; Wrong = '^String: \[bool\]False$';                                                   Right = '^Boolean: False$' }
        @{ File = '02-format-operator.ps1';      WindowsOnly = $false; Wrong = '^\{0\}: Office is running \(\{1\}\)\. Skipping PC-001\.$';                  Right = '^PC-001: Office is running \(WINWORD\)\. Skipping PC-001\.$' }
        @{ File = '03-reg-expand-sz.ps1';        WindowsOnly = $true;  Wrong = '^C:\\Users\\someone-else\\AppData\\Local$';                                 Right = '^%USERPROFILE%\\AppData\\Local$' }
        @{ File = '04-constrained-language.ps1'; WindowsOnly = $false; Wrong = '^error: Cannot invoke method\. Method invocation is supported only on core types in this language mode\.$'; Right = '^ok: 2$' }
        @{ File = '05-alias-beats-function.ps1'; WindowsOnly = $false; Wrong = '^alias: x$';                                                                Right = '^function: x$' }
        @{ File = '06-null-count.ps1';           WindowsOnly = $false; Wrong = '^healthy$';                                                                  Right = '^checks failed$' }
    )
    $engines = @(
        @{ Engine = 'pwsh';               Exe = $pwsh;              Reason = '' }
        @{ Engine = 'powershell.exe 5.1'; Exe = $windowsPowerShell; Reason = 'Windows PowerShell 5.1 (powershell.exe) is not available on this machine' }
    )
    $cases = foreach ($pitfall in $pitfalls) {
        foreach ($engine in $engines) {
            $pitfall + $engine + @{ OnWindows = $onWindows }
        }
    }
}

BeforeAll {
    # Runs a script in a clean child process and returns its objects as seen after a JSON round trip.
    function Invoke-PitfallScript {
        param([string]$Exe, [string]$Path)
        $quoted = $Path.Replace("'", "''")
        $command = "& { param(`$p) ConvertTo-Json -InputObject @(& `$p) -Compress } '$quoted'"
        $output = & $Exe -NoProfile -Command $command 2>&1
        [pscustomobject]@{
            ExitCode = $LASTEXITCODE
            Text     = ($output | ForEach-Object { "$_" }) -join "`n"
        }
    }
}

Describe 'pitfall <File> in <Engine>' -ForEach $cases {
    BeforeAll {
        $script:skipReason = $null
        if (-not $Exe) { $script:skipReason = $Reason }
        elseif ($WindowsOnly -and -not $OnWindows) { $script:skipReason = 'this repro reads the Windows registry and runs on Windows only' }
        else {
            $script:run = Invoke-PitfallScript -Exe $Exe -Path (Join-Path $PSScriptRoot $File)
            $script:rows = @(ConvertFrom-Json -InputObject $script:run.Text -ErrorAction SilentlyContinue)
        }
    }
    It 'runs in a clean process and writes only the two objects' {
        if ($script:skipReason) { Set-ItResult -Skipped -Because $script:skipReason; return }
        $script:run.ExitCode | Should -Be 0
        $script:rows.Count | Should -Be 2
    }
    It 'writes the wrong form first and the right form second' {
        if ($script:skipReason) { Set-ItResult -Skipped -Because $script:skipReason; return }
        $script:rows[0].Form | Should -Be 'wrong'
        $script:rows[1].Form | Should -Be 'right'
    }
    It 'the wrong form gives the wrong result' {
        if ($script:skipReason) { Set-ItResult -Skipped -Because $script:skipReason; return }
        $script:rows[0].Value | Should -Match $Wrong
    }
    It 'the right form gives the right result' {
        if ($script:skipReason) { Set-ItResult -Skipped -Because $script:skipReason; return }
        $script:rows[1].Value | Should -Match $Right
    }
}

Describe 'help of <File>' -ForEach ($pitfalls | ForEach-Object { @{ File = $_.File } }) {
    BeforeAll { $script:text = Get-Content -Path (Join-Path $PSScriptRoot $File) -Raw }
    It 'has .SYNOPSIS, .DESCRIPTION and .NOTES with author and Verified line' {
        $script:text | Should -Match '(?m)^\.SYNOPSIS'
        $script:text | Should -Match '(?m)^\.DESCRIPTION'
        $script:text | Should -Match '(?m)^\.NOTES'
        $script:text | Should -Match '(?m)^\s+Author:'
        $script:text | Should -Match '(?m)^\s+Verified: \d{4}-\d{2}-\d{2}, PowerShell [\d.]+, Windows [\d.]+'
    }
    It 'is parsed without errors' {
        $errors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot $File), [ref]$null, [ref]$errors)
        $errors | Should -BeNullOrEmpty
    }
}

Describe 'clean-up' {
    BeforeAll { $script:isWin = $env:OS -eq 'Windows_NT'; $script:exe = (Get-Process -Id $PID).Path }
    It '03 leaves no registry key and restores USERPROFILE' {
        if (-not $script:isWin) { Set-ItResult -Skipped -Because 'registry repro, Windows only'; return }
        $before = $env:USERPROFILE
        $null = & (Join-Path $PSScriptRoot '03-reg-expand-sz.ps1')
        $env:USERPROFILE | Should -Be $before
        @(Get-ChildItem -Path 'HKCU:\Software' | Where-Object { $_.PSChildName -like 'exoit-pitfall-*' }) | Should -HaveCount 0
    }
    It '05 leaves no alias g behind, also when dot-sourced' {
        $result = & $script:exe -NoProfile -Command ". '$((Join-Path $PSScriptRoot '05-alias-beats-function.ps1').Replace("'", "''"))' | Out-Null; Test-Path -Path Alias:\g"
        "$result" | Should -Be 'False'
    }
    It '06 under strict mode throws on the null result (the defence the README names)' {
        $command = '$result = $null; Set-StrictMode -Version Latest; try { $result.Findings.Count } catch { "error: $($_.Exception.Message)" }'
        $out = & $script:exe -NoProfile -Command $command
        "$out" | Should -Match "^error: The property 'Findings' cannot be found on this object"
    }
}
