#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    # Private layout: tests/ActiveDirectory beside src/. Public layout: a tests folder inside the script folder.
    $scriptCandidates = @(
        (Join-Path $PSScriptRoot '..\..\src\ActiveDirectory\Remove-ADUserBulk.ps1'),
        (Join-Path $PSScriptRoot '..\Remove-ADUserBulk.ps1')
    )
    $script:scriptPath = $scriptCandidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    if (-not $script:scriptPath) {
        throw ('Remove-ADUserBulk.ps1 not found. Looked in: ' + ($scriptCandidates -join '; '))
    }

    # See Remove-StaleADComputers.Tests.ps1 for why the fake module is imported first.
    Remove-Module ActiveDirectory -ErrorAction SilentlyContinue
    $script:savedModulePath = $env:PSModulePath
    $env:PSModulePath = (Join-Path $PSScriptRoot 'Fakes') + [System.IO.Path]::PathSeparator + $env:PSModulePath
    Import-Module (Join-Path $PSScriptRoot 'Fakes\ActiveDirectory\ActiveDirectory.psd1') -Force

    # The script deletes directory objects. Stop before any test runs unless the only module
    # named ActiveDirectory in the session is the fake under Fakes\, never the real RSAT module.
    $fakeRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'Fakes')).TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
    $adModules = @(Get-Module -Name ActiveDirectory -All)
    $notFake = @($adModules | Where-Object { -not [System.IO.Path]::GetFullPath($_.Path).StartsWith($fakeRoot, [System.StringComparison]::OrdinalIgnoreCase) })
    if ($adModules.Count -eq 0 -or $notFake.Count -gt 0) {
        throw ('Stopped before any test: the ActiveDirectory module in this session is not only the fake under {0}. Loaded: {1}' -f $fakeRoot, ((@($adModules | ForEach-Object { $_.Path }) -join '; ')))
    }

    function New-FakeUser {
        param([hashtable]$Values)
        $defaults = @{
            SamAccountName       = 'jdoe'
            UserPrincipalName    = 'jdoe@contoso.com'
            DisplayName          = 'Jane Doe'
            DistinguishedName    = 'CN=Jane Doe,OU=Users,DC=contoso,DC=com'
            ObjectGUID           = [guid]::NewGuid().ToString()
            SID                  = 'S-1-5-21-1-2-3-2001'
            Enabled              = $true
            Department           = 'Finance'
            LastLogonDate        = (Get-Date).AddDays(-100)
            PasswordLastSet      = (Get-Date).AddDays(-200)
            MemberOf             = @('CN=Finance,OU=Groups,DC=contoso,DC=com')
            ServicePrincipalName = @()
            whenCreated          = (Get-Date).AddDays(-900)
        }
        foreach ($key in $Values.Keys) { $defaults[$key] = $Values[$key] }
        [pscustomobject]$defaults
    }

    . (Join-Path $PSScriptRoot '..\TestHelpers.ps1')

    function Invoke-Script {
        param([string]$Root, [string[]]$Arguments)
        $splat = ConvertTo-Splat -Arguments $Arguments
        $common = @{ LogRoot = $Root; ExportRoot = $Root; ReportRoot = $Root }
        & $script:scriptPath @splat @common
    }

    function Get-LogContent {
        param([string]$Root)
        $file = Get-ChildItem -Path $Root -Recurse -Filter '*.log' -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -eq $file) { return '' }
        return (Get-Content -Path $file.FullName -Raw)
    }
}

Describe 'Remove-ADUserBulk' {

    BeforeEach {
        $global:adCalls      = @()
        $global:adUsers      = @(
            New-FakeUser @{}
            New-FakeUser @{ SamAccountName = 'svc-sql'; DisplayName = 'SQL service'; DistinguishedName = 'CN=svc-sql,OU=Service,DC=contoso,DC=com'; Department = ''; ServicePrincipalName = @('MSSQLSvc/sql01.contoso.com:1433') }
        )
        $global:adRecycleBin = [pscustomobject]@{ Name = 'Recycle Bin Feature'; EnabledScopes = @('CN=Partitions,CN=Configuration,DC=contoso,DC=com') }
    }

    AfterAll {
        Remove-Item -Path Variable:\global:adCalls, Variable:\global:adUsers, Variable:\global:adRecycleBin -ErrorAction SilentlyContinue
        Remove-Module ActiveDirectory -ErrorAction SilentlyContinue
        $env:PSModulePath = $script:savedModulePath
    }

    Describe 'Script shape' {
        It 'parses cleanly' {
            $errors = $null
            $null = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $script:scriptPath), [ref]$null, [ref]$errors)
            @($errors).Count | Should -Be 0
        }

        It 'exposes the cap and the Recycle Bin override' {
            $parameters = (Get-Command $script:scriptPath).Parameters
            $parameters.Keys | Should -Contain 'MaxObjects'
            $parameters.Keys | Should -Contain 'AllowWithoutRecycleBin'
            $parameters.Keys | Should -Contain 'Force'
        }
    }

    Describe 'Dry run' {
        It 'removes nothing, skips the SPN target and writes the before-file with the full objects' {
            $root = Join-Path $TestDrive 'whatif'
            { Invoke-Script -Root $root -Arguments @('-UserName', 'jdoe', 'svc-sql', 'ghost', '-WhatIf') } | Should -Not -Throw

            $global:adCalls.Count | Should -Be 0

            $log = Get-LogContent -Root $root
            $log | Should -Match '\[SPN TARGET\] svc-sql .*MSSQLSvc.*Verify DC event 4769'
            $log | Should -Match '\[NOT FOUND\] Not found: ghost'
            $log | Should -Match 'Restore-ADObject'

            $before = Get-ChildItem -Path $root -Recurse -Filter 'Users_before_*.json' | Select-Object -First 1
            $before | Should -Not -BeNullOrEmpty
            $saved = @(Get-Content -Path $before.FullName -Raw | ConvertFrom-Json)
            $saved.Count | Should -Be 1
            $saved[0].SamAccountName | Should -Be 'jdoe'
            $saved[0].DistinguishedName | Should -Be 'CN=Jane Doe,OU=Users,DC=contoso,DC=com'
            @($saved[0].MemberOf) | Should -Be @('CN=Finance,OU=Groups,DC=contoso,DC=com')
            $saved[0].ObjectGUID | Should -Not -BeNullOrEmpty
        }

        It 'skips an account with adminCount 1 and keeps it out of the before-file' {
            $root = Join-Path $TestDrive 'whatif-protected'
            $global:adUsers += New-FakeUser @{ SamAccountName = 'adm-jane'; DisplayName = 'Jane Doe (admin)'; DistinguishedName = 'CN=adm-jane,OU=Admins,DC=contoso,DC=com'; adminCount = 1 }
            { Invoke-Script -Root $root -Arguments @('-UserName', 'jdoe', 'adm-jane', '-WhatIf') } | Should -Not -Throw

            $global:adCalls.Count | Should -Be 0
            $log = Get-LogContent -Root $root
            $log | Should -Match '\[PROTECTED\] adm-jane has adminCount = 1.*Skipped'
            $log | Should -Match '1 account\(s\) skipped as protected'

            $before = Get-ChildItem -Path $root -Recurse -Filter 'Users_before_*.json' | Select-Object -First 1
            $saved = @(Get-Content -Path $before.FullName -Raw | ConvertFrom-Json)
            @($saved.SamAccountName) | Should -Be @('jdoe')
        }

        It 'does not treat adminCount 0 as protected' {
            $root = Join-Path $TestDrive 'whatif-admincount0'
            $global:adUsers += New-FakeUser @{ SamAccountName = 'former'; DistinguishedName = 'CN=former,OU=Users,DC=contoso,DC=com'; adminCount = 0 }
            { Invoke-Script -Root $root -Arguments @('-UserName', 'former', '-WhatIf') } | Should -Not -Throw
            (Get-LogContent -Root $root) | Should -Not -Match '\[PROTECTED\]'
        }

        It 'reads the user list from a CSV' {
            $root = Join-Path $TestDrive 'csv'
            $csv = Join-Path $TestDrive 'users.csv'
            "UserName`njdoe`n" | Set-Content -Path $csv
            { Invoke-Script -Root $root -Arguments @('-CsvPath', $csv, '-WhatIf') } | Should -Not -Throw
            (Get-LogContent -Root $root) | Should -Match 'Loaded 1 users from CSV'
        }
    }

    Describe 'Guards' {
        It 'stops when the Recycle Bin is off, and proceeds only with -AllowWithoutRecycleBin' {
            $global:adRecycleBin = [pscustomobject]@{ Name = 'Recycle Bin Feature'; EnabledScopes = @() }
            $root = Join-Path $TestDrive 'rb'
            { Invoke-Script -Root $root -Arguments @('-UserName', 'jdoe', '-Confirm:$false') } | Should -Throw '*Recycle Bin is not enabled*'
            $global:adCalls.Count | Should -Be 0

            { Invoke-Script -Root (Join-Path $TestDrive 'rb2') -Arguments @('-UserName', 'jdoe', '-AllowWithoutRecycleBin', '-Confirm:$false') } | Should -Not -Throw
            @($global:adCalls) | Should -Be @('Remove-ADUser:CN=Jane Doe,OU=Users,DC=contoso,DC=com')
        }

        It 'stops on the cap before any removal, and -Force does not bypass it' {
            $global:adUsers = @(1..3 | ForEach-Object { New-FakeUser @{ SamAccountName = "u$_"; DistinguishedName = "CN=u$_,OU=Users,DC=contoso,DC=com" } })
            $root = Join-Path $TestDrive 'cap'
            { Invoke-Script -Root $root -Arguments @('-UserName', 'u1', 'u2', 'u3', '-MaxObjects', '2', '-Force', '-Confirm:$false') } | Should -Throw '*STOP: 3 accounts would be removed, more than -MaxObjects 2*'
            $global:adCalls.Count | Should -Be 0
        }

        It 'only warns about the cap under -WhatIf' {
            $global:adUsers = @(1..3 | ForEach-Object { New-FakeUser @{ SamAccountName = "u$_"; DistinguishedName = "CN=u$_,OU=Users,DC=contoso,DC=com" } })
            $root = Join-Path $TestDrive 'cap-whatif'
            { Invoke-Script -Root $root -Arguments @('-UserName', 'u1', 'u2', 'u3', '-MaxObjects', '2', '-WhatIf') } | Should -Not -Throw
            (Get-LogContent -Root $root) | Should -Match 'WhatIf: STOP'
        }
    }

    Describe 'Live run' {
        It 'removes the plain user, never the SPN target, and logs the rollback per account' {
            $root = Join-Path $TestDrive 'live'
            { Invoke-Script -Root $root -Arguments @('-UserName', 'jdoe', 'svc-sql', '-Confirm:$false') } | Should -Not -Throw
            @($global:adCalls) | Should -Be @('Remove-ADUser:CN=Jane Doe,OU=Users,DC=contoso,DC=com')
            $log = Get-LogContent -Root $root
            $log | Should -Match "Rollback: Restore-ADObject -Identity '[0-9a-f-]{36}'"
            $log | Should -Match 'Skipped \(SPN target\): 1'
        }

        It 'never removes an account with adminCount 1 and counts it in the summary' {
            $root = Join-Path $TestDrive 'live-protected'
            $global:adUsers += New-FakeUser @{ SamAccountName = 'adm-jane'; DisplayName = 'Jane Doe (admin)'; DistinguishedName = 'CN=adm-jane,OU=Admins,DC=contoso,DC=com'; adminCount = 1 }
            { Invoke-Script -Root $root -Arguments @('-UserName', 'adm-jane', 'jdoe', '-Confirm:$false') } | Should -Not -Throw
            @($global:adCalls) | Should -Be @('Remove-ADUser:CN=Jane Doe,OU=Users,DC=contoso,DC=com')
            $log = Get-LogContent -Root $root
            $log | Should -Match 'Skipped \(protected, adminCount = 1\): 1'
            $log | Should -Not -Match 'All operations completed successfully'
        }
    }
}
