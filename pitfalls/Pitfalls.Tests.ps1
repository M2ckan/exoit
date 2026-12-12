#Requires -Version 7.0
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '', Justification = 'Variables set in BeforeDiscovery are read by -ForEach, which the analyzer does not follow.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'The leak probe sets a global variable on purpose, in a child process, to prove that the scripts leave existing globals alone.')]
param()

BeforeDiscovery {
    $onWindows = $env:OS -eq 'Windows_NT'
    $windowsPowerShell = $null
    if ($onWindows) {
        $found = Get-Command -Name powershell.exe -CommandType Application -ErrorAction SilentlyContinue
        if ($found) { $windowsPowerShell = $found.Source }
    }
    $pwsh = (Get-Process -Id $PID).Path

    $pitfalls = @(
        @{ File = '01-argumentlist-cast.ps1'; WindowsOnly = $false; Rows = @(
                @{ Form = 'wrong'; Pattern = '^String: \[bool\]False$' }
                @{ Form = 'right'; Pattern = '^Boolean: False$' }
                @{ Form = 'alternative'; Pattern = '^Boolean: False$' }) }
        @{ File = '02-format-operator.ps1'; WindowsOnly = $false; Rows = @(
                @{ Form = 'wrong'; Pattern = '^\{0\}: Office is running \(\{1\}\)\. Skipping PC-001\.$' }
                @{ Form = 'right'; Pattern = '^PC-001: Office is running \(WINWORD\)\. Skipping PC-001\.$' }) }
        @{ File = '03-reg-expand-sz.ps1'; WindowsOnly = $true; Rows = @(
                @{ Form = 'wrong'; Pattern = '^C:\\Users\\someone-else\\AppData\\Local$' }
                @{ Form = 'right'; Pattern = '^%USERPROFILE%\\AppData\\Local$' }) }
        @{ File = '04-constrained-language.ps1'; WindowsOnly = $false; Rows = @(
                @{ Form = 'wrong'; Pattern = '^error: MethodInvocationNotSupportedInConstrainedLanguage$' }
                @{ Form = 'right'; Pattern = '^ok: 2$' }
                @{ Form = 'boundary'; Pattern = '^ok: 1,2$' }) }
        @{ File = '05-alias-beats-function.ps1'; WindowsOnly = $false; Rows = @(
                @{ Form = 'wrong'; Pattern = '^alias: x$' }
                @{ Form = 'right'; Pattern = '^function: x$' }
                @{ Form = 'control'; Pattern = '^function: x$' }) }
        @{ File = '06-null-count.ps1'; WindowsOnly = $false; Rows = @(
                @{ Form = 'wrong'; Pattern = '^healthy$' }
                @{ Form = 'right'; Pattern = '^checks failed$' }) }
    )
    $engines = @(
        @{ Engine = 'pwsh'; Exe = $pwsh; Reason = '' }
        @{ Engine = 'powershell.exe 5.1'; Exe = $windowsPowerShell; Reason = 'Windows PowerShell 5.1 (powershell.exe) is not available on this machine' }
    )
    $cases = foreach ($pitfall in $pitfalls) {
        foreach ($engine in $engines) {
            $pitfall + $engine + @{ OnWindows = $onWindows }
        }
    }
    $leakCases = @($cases) + @(foreach ($engine in $engines) {
            @{ File = 'Get-CountTable.ps1'; WindowsOnly = $false; Rows = @() } + $engine + @{ OnWindows = $onWindows }
        })
}

BeforeAll {
    # Starts a clean child process. -ExecutionPolicy Bypass applies to that process and the processes it starts, so the
    # tests also run on a machine whose effective policy is Restricted; nothing is changed on the machine.
    function Invoke-ChildEngine {
        param([string]$Exe, [scriptblock]$Script, [object[]]$Arguments = @())
        $output = & $Exe -NoProfile -ExecutionPolicy Bypass -Command $Script -args $Arguments 2>&1
        [pscustomobject]@{
            ExitCode = $LASTEXITCODE
            Text     = ($output | ForEach-Object { "$_" }) -join "`n"
        }
    }

    function Invoke-PitfallScript {
        param([string]$Exe, [string]$Path)
        Invoke-ChildEngine -Exe $Exe -Arguments @($Path) -Script { param($p) ConvertTo-Json -InputObject @(& $p) -Compress }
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
    It 'runs in a clean process and writes only the expected objects' {
        if ($script:skipReason) { Set-ItResult -Skipped -Because $script:skipReason; return }
        $script:run.ExitCode | Should -Be 0
        $script:rows.Count | Should -Be $Rows.Count
    }
    It 'writes the forms in the documented order' {
        if ($script:skipReason) { Set-ItResult -Skipped -Because $script:skipReason; return }
        ($script:rows.Form -join ',') | Should -Be (($Rows | ForEach-Object { $_.Form }) -join ',')
    }
    It 'every form gives the documented result' {
        if ($script:skipReason) { Set-ItResult -Skipped -Because $script:skipReason; return }
        for ($i = 0; $i -lt $Rows.Count; $i++) {
            $script:rows[$i].Value | Should -Match $Rows[$i].Pattern -Because "the $($Rows[$i].Form) form"
        }
    }
}

Describe 'nothing is left in the calling session by <File> in <Engine>' -ForEach $leakCases {
    BeforeAll {
        $script:skipReason = $null
        if (-not $Exe) { $script:skipReason = $Reason }
        elseif ($WindowsOnly -and -not $OnWindows) { $script:skipReason = 'this repro reads the Windows registry and runs on Windows only' }
        else {
            # Pre-existing global alias, function and variable must survive, and nothing new may stay,
            # after dot-sourcing and after a normal call. $LASTEXITCODE is set by any native command
            # (04 starts a child engine), is not defined by the script, and is left out of the comparison.
            $probe = {
                param($s)
                Set-Alias -Name qq -Value Get-Date -Scope Global
                Set-Alias -Name g -Value Get-Date -Scope Global
                function global:Get-ExistingThing { 'original' }
                $global:ExistingValue = 'original'
                $fb = @((Get-ChildItem -Path Function:).Name)
                $ab = @((Get-Alias).Name)
                $up = $env:USERPROFILE
                $vb = @((Get-Variable).Name) + 'vb'
                $rounds = foreach ($mode in 'dot-sourced', 'called') {
                    if ($mode -eq 'dot-sourced') { . $s | Out-Null } else { & $s | Out-Null }
                    # Strict mode is off in this child process and must still be off afterwards.
                    $nullCount = $null
                    try { $nullCount = $null.Count } catch { $nullCount = 'throws' }
                    $undefinedRead = 'ok'
                    try { $null = $noSuchVariableQq } catch { $undefinedRead = 'throws' }
                    [pscustomobject]@{
                        Mode        = $mode
                        Functions   = @((Get-ChildItem -Path Function:).Name | Where-Object { $_ -notin $fb })
                        Aliases     = @((Get-Alias).Name | Where-Object { $_ -notin $ab })
                        Variables   = @((Get-Variable).Name | Where-Object { $_ -notin $vb -and $_ -notin 'mode', 'rounds', 'foreach', 'nullCount', 'undefinedRead', 'LASTEXITCODE', '_', '?', 'PSItem' })
                        AliasQq     = (Get-Alias -Name qq).Definition
                        AliasG      = (Get-Alias -Name g).Definition
                        Existing    = (Get-ExistingThing)
                        ExistingVar = $global:ExistingValue
                        UserProfile = ($env:USERPROFILE -eq $up)
                        NullCount   = $nullCount
                        Undefined   = $undefinedRead
                    }
                }
                ConvertTo-Json -InputObject @($rounds) -Depth 4 -Compress
            }
            $script:leak = Invoke-ChildEngine -Exe $Exe -Script $probe -Arguments @(Join-Path $PSScriptRoot $File)
            $script:rounds = @(ConvertFrom-Json -InputObject $script:leak.Text -ErrorAction SilentlyContinue)
        }
    }
    It 'runs the probe' {
        if ($script:skipReason) { Set-ItResult -Skipped -Because $script:skipReason; return }
        $script:leak.ExitCode | Should -Be 0
        $script:rounds.Count | Should -Be 2
    }
    It 'adds no function, alias or variable and keeps existing ones unchanged' {
        if ($script:skipReason) { Set-ItResult -Skipped -Because $script:skipReason; return }
        foreach ($round in $script:rounds) {
            $round.Functions | Should -BeNullOrEmpty -Because "$($round.Mode): functions added"
            $round.Aliases | Should -BeNullOrEmpty -Because "$($round.Mode): aliases added"
            $round.Variables | Should -BeNullOrEmpty -Because "$($round.Mode): variables added"
            $round.AliasQq | Should -Be 'Get-Date' -Because "$($round.Mode): existing alias qq"
            $round.AliasG | Should -Be 'Get-Date' -Because "$($round.Mode): existing alias g"
            $round.Existing | Should -Be 'original' -Because "$($round.Mode): existing function"
            $round.ExistingVar | Should -Be 'original' -Because "$($round.Mode): existing variable"
            $round.UserProfile | Should -BeTrue -Because "$($round.Mode): USERPROFILE restored"
        }
    }
    It 'leaves the caller''s strict mode off' {
        if ($script:skipReason) { Set-ItResult -Skipped -Because $script:skipReason; return }
        foreach ($round in $script:rounds) {
            $round.NullCount | Should -Be 0 -Because "$($round.Mode): `$null.Count is 0 with strict mode off"
            $round.Undefined | Should -Be 'ok' -Because "$($round.Mode): reading an undefined variable does not throw with strict mode off"
        }
    }
}

Describe 'help of <File>' -ForEach (@($pitfalls | ForEach-Object { @{ File = $_.File } }) + @(@{ File = 'Get-CountTable.ps1' })) {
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

Describe 'registry clean-up of 03' {
    It 'leaves no registry key and restores USERPROFILE' {
        if ($env:OS -ne 'Windows_NT') { Set-ItResult -Skipped -Because 'registry repro, Windows only'; return }
        $run = Invoke-ChildEngine -Exe (Get-Process -Id $PID).Path -Arguments @(Join-Path $PSScriptRoot '03-reg-expand-sz.ps1') -Script {
            param($s)
            $before = $env:USERPROFILE
            $null = & $s
            ConvertTo-Json -Compress -InputObject ([pscustomobject]@{
                    UserProfileRestored = ($env:USERPROFILE -eq $before)
                    LeftoverKeys        = @(Get-ChildItem -Path 'HKCU:\Software' | Where-Object { $_.PSChildName -like 'exoit-pitfall-*' }).Count
                })
        }
        $run.ExitCode | Should -Be 0
        $result = ConvertFrom-Json -InputObject $run.Text
        $result.UserProfileRestored | Should -BeTrue
        $result.LeftoverKeys | Should -Be 0
    }
}

Describe 'Constrained Language Mode boundary in <Engine>' -ForEach @(
    @{ Engine = 'pwsh'; Exe = (Get-Process -Id $PID).Path; Reason = '' }
    @{ Engine = 'powershell.exe 5.1'; Exe = $windowsPowerShell; Reason = 'Windows PowerShell 5.1 (powershell.exe) is not available on this machine' }
) {
    BeforeAll {
        # The probe text is passed encoded: it cannot be built inside Constrained Language Mode.
        function Invoke-ConstrainedProbe {
            param([string]$Exe, [string]$Expression)
            $text = '$ExecutionContext.SessionState.LanguageMode = ''ConstrainedLanguage''; try { $null = ' + $Expression + '; ''ok'' } catch { $_.FullyQualifiedErrorId }'
            $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($text))
            "$(& $Exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand $encoded 2>&1)"
        }
    }
    It 'allows methods of listed types: <Expression>' -ForEach @(
        @{ Expression = "[string]::Join(',', 1, 2)" }
        @{ Expression = "[int]::Parse('5')" }
        @{ Expression = '[datetime]::Now.AddDays(1)' }
        @{ Expression = '[guid]::NewGuid()' }
    ) {
        if (-not $Exe) { Set-ItResult -Skipped -Because $Reason; return }
        Invoke-ConstrainedProbe -Exe $Exe -Expression $Expression | Should -Be 'ok'
    }
    It 'refuses methods of other types: <Expression>' -ForEach @(
        @{ Expression = '[Math]::Max(1, 2)' }
        @{ Expression = "[System.IO.Path]::GetFileName('a.txt')" }
    ) {
        if (-not $Exe) { Set-ItResult -Skipped -Because $Reason; return }
        Invoke-ConstrainedProbe -Exe $Exe -Expression $Expression | Should -Be 'MethodInvocationNotSupportedInConstrainedLanguage'
    }
}

Describe 'what .Count returns under each strict mode in <Engine>' -ForEach @(
    @{ Engine = 'pwsh'; Exe = (Get-Process -Id $PID).Path; Reason = '' }
    @{ Engine = 'powershell.exe 5.1'; Exe = $windowsPowerShell; Reason = 'Windows PowerShell 5.1 (powershell.exe) is not available on this machine' }
) {
    BeforeAll {
        $script:skipReason = $null
        if (-not $Exe) { $script:skipReason = $Reason }
        else {
            $script:run = Invoke-PitfallScript -Exe $Exe -Path (Join-Path $PSScriptRoot 'Get-CountTable.ps1')
            $script:cells = @(ConvertFrom-Json -InputObject $script:run.Text -ErrorAction SilentlyContinue)
        }
    }
    It 'measures every expression in every mode' {
        if ($script:skipReason) { Set-ItResult -Skipped -Because $script:skipReason; return }
        $script:run.ExitCode | Should -Be 0
        $script:cells.Count | Should -Be 40
    }
    # Each row: the expected result for strict mode off or 1.0, then for 2.0, 3.0 and Latest (the measured table in README.md).
    It '<Expression> gives the measured result in every mode' -ForEach @(
        @{ Expression = '$null.Count'; Pwsh = @('0', 'THROWS PropertyNotFoundStrict'); Ps51 = @('0', 'THROWS PropertyNotFoundStrict') }
        @{ Expression = '$null.Findings.Count'; Pwsh = @('0', 'THROWS PropertyNotFoundStrict'); Ps51 = @('0', 'THROWS PropertyNotFoundStrict') }
        @{ Expression = '@($null).Count'; Pwsh = @('1', '1'); Ps51 = @('1', '1') }
        @{ Expression = '(5).Count'; Pwsh = @('1', 'THROWS PropertyNotFoundStrict'); Ps51 = @('1', 'THROWS PropertyNotFoundStrict') }
        @{ Expression = "'a'.Count"; Pwsh = @('1', 'THROWS PropertyNotFoundStrict'); Ps51 = @('1', 'THROWS PropertyNotFoundStrict') }
        @{ Expression = 'single [pscustomobject]'; Pwsh = @('1', '1'); Ps51 = @('<null>', 'THROWS PropertyNotFoundStrict') }
        @{ Expression = '@().Count'; Pwsh = @('0', '0'); Ps51 = @('0', '0') }
        @{ Expression = '@(1, 2).Count'; Pwsh = @('2', '2'); Ps51 = @('2', '2') }
    ) {
        if ($script:skipReason) { Set-ItResult -Skipped -Because $script:skipReason; return }
        $expected = if ($Engine -eq 'pwsh') { $Pwsh } else { $Ps51 }
        foreach ($mode in 'Off', '1.0', '2.0', '3.0', 'Latest') {
            $cell = @($script:cells | Where-Object { $_.Expression -eq $Expression -and $_.Mode -eq $mode })
            $cell.Count | Should -Be 1
            $want = if ($mode -in 'Off', '1.0') { $expected[0] } else { $expected[1] }
            $cell[0].Result | Should -Be $want -Because "$Expression under strict mode $mode"
        }
    }
}

Describe 'the verdict functions of 06 under each strict mode in <Engine>' -ForEach @(
    @{ Engine = 'pwsh'; Exe = (Get-Process -Id $PID).Path; Reason = ''; SingleObjectCountThrows = $false }
    @{ Engine = 'powershell.exe 5.1'; Exe = $windowsPowerShell; Reason = 'Windows PowerShell 5.1 (powershell.exe) is not available on this machine'; SingleObjectCountThrows = $true }
) {
    BeforeAll {
        $script:skipReason = $null
        if (-not $Exe) { $script:skipReason = $Reason }
        else {
            # The two functions are taken from the script itself (by AST), so the test runs the real code.
            $probe = {
                param($s)
                $ast = [System.Management.Automation.Language.Parser]::ParseFile($s, [ref]$null, [ref]$null)
                $functions = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)
                foreach ($function in $functions) { . ([scriptblock]::Create($function.Extent.Text)) }
                $inputs = [ordered]@{
                    null         = $null
                    findingsnull = [pscustomobject]@{ Findings = $null }
                    empty        = [pscustomobject]@{ Findings = @() }
                    single       = [pscustomobject]@{ Findings = [pscustomobject]@{ A = 1 } }
                    string       = [pscustomobject]@{ Findings = 'x' }
                    int          = [pscustomobject]@{ Findings = 5 }
                    two          = [pscustomobject]@{ Findings = @(1, 2) }
                }
                $rows = foreach ($version in 'Off', '1.0', '2.0', '3.0', 'Latest') {
                    if ($version -eq 'Off') { Set-StrictMode -Off } else { Set-StrictMode -Version $version }
                    foreach ($name in $inputs.Keys) {
                        foreach ($function in 'Get-WrongVerdict', 'Get-RightVerdict') {
                            $value = try { & $function $inputs[$name] } catch { 'THROWS ' + $_.FullyQualifiedErrorId }
                            [pscustomobject]@{ Version = $version; Input = $name; Function = $function; Result = [string]$value }
                        }
                    }
                }
                Set-StrictMode -Off
                ConvertTo-Json -InputObject @($rows) -Compress
            }
            $script:run = Invoke-ChildEngine -Exe $Exe -Script $probe -Arguments @(Join-Path $PSScriptRoot '06-null-count.ps1')
            $script:table = @(ConvertFrom-Json -InputObject $script:run.Text -ErrorAction SilentlyContinue)
        }
        function Get-Result($Version, $Case, $Function) {
            ($script:table | Where-Object { $_.Version -eq $Version -and $_.Input -eq $Case -and $_.Function -eq $Function }).Result
        }
    }
    It 'runs the probe' {
        if ($script:skipReason) { Set-ItResult -Skipped -Because $script:skipReason; return }
        $script:run.ExitCode | Should -Be 0
        $script:table.Count | Should -Be 70
    }
    It 'the wrong form says healthy for a null result with strict mode off or 1.0 and throws from 2.0' {
        if ($script:skipReason) { Set-ItResult -Skipped -Because $script:skipReason; return }
        foreach ($case in 'null', 'findingsnull') {
            foreach ($version in 'Off', '1.0') { Get-Result -Version $version -Case $case -Function 'Get-WrongVerdict' | Should -Be 'healthy' -Because "$case, strict $version" }
            foreach ($version in '2.0', '3.0', 'Latest') { Get-Result -Version $version -Case $case -Function 'Get-WrongVerdict' | Should -Be 'THROWS PropertyNotFoundStrict' -Because "$case, strict $version" }
        }
    }
    It 'the wrong form throws from 2.0 for a single string or number in both engines, for a single object only in Windows PowerShell 5.1' {
        if ($script:skipReason) { Set-ItResult -Skipped -Because $script:skipReason; return }
        foreach ($case in 'string', 'int', 'single') {
            $throws = if ($case -eq 'single') { $SingleObjectCountThrows } else { $true }
            foreach ($version in 'Off', '1.0', '2.0', '3.0', 'Latest') {
                $expected = if ($throws -and $version -notin 'Off', '1.0') { 'THROWS PropertyNotFoundStrict' } else { 'findings' }
                Get-Result -Version $version -Case $case -Function 'Get-WrongVerdict' | Should -Be $expected -Because "$case, strict $version"
            }
        }
    }
    It 'the right form gives the right verdict in every mode for every input' {
        if ($script:skipReason) { Set-ItResult -Skipped -Because $script:skipReason; return }
        $expected = [ordered]@{ null = 'checks failed'; findingsnull = 'healthy'; empty = 'healthy'; single = 'findings'; string = 'findings'; int = 'findings'; two = 'findings' }
        foreach ($version in 'Off', '1.0', '2.0', '3.0', 'Latest') {
            foreach ($case in $expected.Keys) {
                Get-Result -Version $version -Case $case -Function 'Get-RightVerdict' | Should -Be $expected[$case] -Because "$case, strict $version"
            }
        }
    }
}
