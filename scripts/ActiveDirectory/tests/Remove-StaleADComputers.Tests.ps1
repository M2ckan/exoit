#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    # Private layout: tests/ActiveDirectory beside src/. Public layout: a tests folder inside the script folder.
    $scriptCandidates = @(
        (Join-Path $PSScriptRoot '..\..\src\ActiveDirectory\Remove-StaleADComputers.ps1'),
        (Join-Path $PSScriptRoot '..\Remove-StaleADComputers.ps1')
    )
    $script:scriptPath = $scriptCandidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    if (-not $script:scriptPath) {
        throw ('Remove-StaleADComputers.ps1 not found. Looked in: ' + ($scriptCandidates -join '; '))
    }

    # The script declares '#Requires -Modules ActiveDirectory'. RSAT is not on a dev
    # machine, so the fake module under Fakes\ is imported first: the requirement is then
    # satisfied by the loaded module, and the script's own Import-Module ActiveDirectory is
    # a no-op because a module of that name is already in the session.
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

    function New-FakeComputer {
        param([hashtable]$Values)
        $defaults = @{
            Name                   = 'PC-001'
            DNSHostName            = 'pc-001.contoso.com'
            DistinguishedName      = 'CN=PC-001,OU=Workstations,DC=contoso,DC=com'
            ObjectGUID             = [guid]::NewGuid().ToString()
            SID                    = 'S-1-5-21-1-2-3-1001'
            Enabled                = $true
            LastLogonDate          = (Get-Date).AddDays(-400)
            PasswordLastSet        = (Get-Date).AddDays(-400)
            OperatingSystem        = 'Windows 11 Enterprise'
            OperatingSystemVersion = '10.0 (26100)'
            Description            = 'old desc'
            Created                = (Get-Date).AddDays(-900)
            whenChanged            = (Get-Date).AddDays(-400)
            PrimaryGroupID         = 515
            ServicePrincipalName   = @('HOST/PC-001', 'HOST/pc-001.contoso.com', 'RestrictedKrbHost/PC-001', 'TERMSRV/PC-001', 'WSMAN/pc-001.contoso.com')
        }
        foreach ($key in $Values.Keys) { $defaults[$key] = $Values[$key] }
        [pscustomobject]$defaults
    }

    . (Join-Path $PSScriptRoot '..\TestHelpers.ps1')

    function Invoke-Script {
        param([string]$Root, [string[]]$Arguments)
        $splat = ConvertTo-Splat -Arguments $Arguments
        $common = @{ LogRoot = $Root; ExportRoot = $Root; ReportRoot = $Root; StateRoot = $Root }
        & $script:scriptPath @splat @common
    }

    function Get-LogContent {
        param([string]$Root)
        $file = Get-ChildItem -Path $Root -Recurse -Filter '*.log' -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -eq $file) { return '' }
        return (Get-Content -Path $file.FullName -Raw)
    }
}

Describe 'Remove-StaleADComputers' {

    BeforeEach {
        $global:adCalls        = @()
        $global:adFilter       = $null
        $global:adDescriptions = @{}
        $global:adComputers    = @()
        $global:adRecycleBin   = [pscustomobject]@{ Name = 'Recycle Bin Feature'; EnabledScopes = @('CN=Partitions,CN=Configuration,DC=contoso,DC=com') }
    }

    AfterAll {
        Remove-Item -Path Variable:\global:adCalls, Variable:\global:adFilter, Variable:\global:adDescriptions,
            Variable:\global:adComputers, Variable:\global:adRecycleBin -ErrorAction SilentlyContinue
        Remove-Module ActiveDirectory -ErrorAction SilentlyContinue
        $env:PSModulePath = $script:savedModulePath
    }

    Describe 'Script shape' {
        It 'parses cleanly' {
            $errors = $null
            $null = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $script:scriptPath), [ref]$null, [ref]$errors)
            @($errors).Count | Should -Be 0
        }

        It 'has the cap, the removal mode and the grace period as parameters' {
            $parameters = (Get-Command $script:scriptPath).Parameters
            $parameters.Keys | Should -Contain 'MaxObjects'
            $parameters.Keys | Should -Contain 'Remove'
            $parameters.Keys | Should -Contain 'GraceDays'
            $parameters.Keys | Should -Contain 'AllowWithoutRecycleBin'
            $parameters.Keys | Should -Contain 'StateRoot'
            $parameters['ReportOnly'].Aliases | Should -Contain 'SkipDisable'
            $parameters['MaxObjects'].Attributes.Where({ $_ -is [System.Management.Automation.ParameterAttribute] }).Count | Should -BeGreaterThan 0
        }

        It 'refuses to combine -Remove with the disable-mode parameters' {
            { Invoke-Script -Root (Join-Path $TestDrive 'sets') -Arguments @('-Remove', '-InactiveDays', '10', '-WhatIf') } | Should -Throw
        }

        It 'declares ConfirmImpact High so every change prompts unless -Confirm:$false' {
            (Get-Content -Path $script:scriptPath -Raw) | Should -Match "ConfirmImpact = 'High'"
        }
    }

    Describe 'Disable mode under -WhatIf' {
        BeforeEach {
            $global:adComputers = @(
                New-FakeComputer @{}
                New-FakeComputer @{ Name = 'DC01'; DistinguishedName = 'CN=DC01,OU=Domain Controllers,DC=contoso,DC=com'; PrimaryGroupID = 516 }
                New-FakeComputer @{ Name = 'SQL01'; DistinguishedName = 'CN=SQL01,OU=Servers,DC=contoso,DC=com'; ServicePrincipalName = @('HOST/SQL01', 'MSSQLSvc/sql01.contoso.com:1433') }
                New-FakeComputer @{ Name = 'CLU01'; DistinguishedName = 'CN=CLU01,OU=Servers,DC=contoso,DC=com'; Description = 'Failover cluster virtual network name account' }
            )
        }

        It 'changes nothing, excludes the DC, the SPN target and the cluster object, and writes report and before-file' {
            $root = Join-Path $TestDrive 'whatif'
            { Invoke-Script -Root $root -Arguments @('-WhatIf') } | Should -Not -Throw

            $global:adCalls.Count | Should -Be 0

            $report = Get-ChildItem -Path $root -Recurse -Filter 'StaleComputers_*.csv' | Select-Object -First 1
            $report | Should -Not -BeNullOrEmpty
            $rows = Import-Csv -Path $report.FullName
            @($rows).Count | Should -Be 4
            ($rows | Where-Object Name -eq 'PC-001').Decision | Should -Be 'Disable'
            ($rows | Where-Object Name -eq 'DC01').Reason    | Should -Match 'Domain controller'
            ($rows | Where-Object Name -eq 'SQL01').Reason   | Should -Match 'SPN target, verify event 4769 first: MSSQLSvc'
            ($rows | Where-Object Name -eq 'CLU01').Reason   | Should -Match 'cluster'

            $before = Get-ChildItem -Path $root -Recurse -Filter 'StaleComputers_before_*.json' | Select-Object -First 1
            $before | Should -Not -BeNullOrEmpty
            $saved = @(Get-Content -Path $before.FullName -Raw | ConvertFrom-Json)
            $saved.Count | Should -Be 1
            $saved[0].Name | Should -Be 'PC-001'
            $saved[0].DistinguishedName | Should -Be 'CN=PC-001,OU=Workstations,DC=contoso,DC=com'
            $saved[0].Enabled | Should -BeTrue
            $saved[0].Description | Should -Be 'old desc'
            $saved[0].ParentOU | Should -Be 'OU=Workstations,DC=contoso,DC=com'
            @($saved[0].ServicePrincipalName).Count | Should -Be 5

            $log = Get-LogContent -Root $root
            $log | Should -Match 'Running with -WhatIf'
            $log | Should -Match 'Rollback: '
            $log | Should -Match 'Enable-ADAccount'
        }

        It 'queries on both signals, LastLogonDate and PasswordLastSet' {
            $root = Join-Path $TestDrive 'filter'
            Invoke-Script -Root $root -Arguments @('-WhatIf')
            $global:adFilter | Should -Match 'LastLogonDate -lt'
            $global:adFilter | Should -Match 'PasswordLastSet -lt'
            $global:adFilter | Should -Match 'Enabled -eq'
        }

        It 'writes no state file during a dry run' {
            $root = Join-Path $TestDrive 'nostate'
            Invoke-Script -Root $root -Arguments @('-WhatIf')
            Test-Path (Join-Path $root 'Remove-StaleADComputers\disabled-computers.json') | Should -BeFalse
        }
    }

    Describe 'Disable mode live' {
        It 'disables only the candidate, keeps the old description and records it in the state file' {
            $root = Join-Path $TestDrive 'live'
            $global:adComputers = @(
                New-FakeComputer @{}
                New-FakeComputer @{ Name = 'SQL01'; DistinguishedName = 'CN=SQL01,OU=Servers,DC=contoso,DC=com'; ServicePrincipalName = @('MSSQLSvc/sql01.contoso.com:1433') }
            )

            { Invoke-Script -Root $root -Arguments @('-Confirm:$false') } | Should -Not -Throw

            @($global:adCalls) | Should -Be @(
                'Disable-ADAccount:CN=PC-001,OU=Workstations,DC=contoso,DC=com',
                'Set-ADComputer:CN=PC-001,OU=Workstations,DC=contoso,DC=com'
            )
            $global:adDescriptions['CN=PC-001,OU=Workstations,DC=contoso,DC=com'] | Should -Match '^Disabled \d{4}-\d{2}-\d{2} by Remove-StaleADComputers .* - was: old desc$'

            $stateFile = Join-Path $root 'Remove-StaleADComputers\disabled-computers.json'
            Test-Path $stateFile | Should -BeTrue
            $state = @(Get-Content -Path $stateFile -Raw | ConvertFrom-Json)
            $state.Count | Should -Be 1
            $state[0].Name | Should -Be 'PC-001'
            $state[0].OriginalDescription | Should -Be 'old desc'
            { [datetime]::Parse($state[0].DisabledOn) } | Should -Not -Throw
        }

        It 'has every disabled computer in the state file before it starts on the next' {
            # A run that is stopped part-way must not lose the computers it already disabled.
            # The mock reads the state file each time a disable begins.
            $root = Join-Path $TestDrive 'live-each'
            $global:adComputers = @(1..3 | ForEach-Object { New-FakeComputer @{ Name = "PC-00$_"; DistinguishedName = "CN=PC-00$_,OU=Workstations,DC=contoso,DC=com" } })
            $global:adStateFile = Join-Path $root 'Remove-StaleADComputers\disabled-computers.json'
            $global:adTrackedAtDisable = @()
            Mock Disable-ADAccount {
                $tracked = if (Test-Path -LiteralPath $global:adStateFile) {
                    @(Get-Content -LiteralPath $global:adStateFile -Raw | ConvertFrom-Json).Count
                } else { 0 }
                $global:adTrackedAtDisable += $tracked
            }

            try {
                { Invoke-Script -Root $root -Arguments @('-Confirm:$false') } | Should -Not -Throw
                @($global:adTrackedAtDisable) | Should -Be @(0, 1, 2)
                @(Get-Content -LiteralPath $global:adStateFile -Raw | ConvertFrom-Json).Count | Should -Be 3
            }
            finally {
                Remove-Item -Path Variable:\global:adStateFile, Variable:\global:adTrackedAtDisable -ErrorAction SilentlyContinue
            }
        }

        It 'stops before any change when the candidates exceed -MaxObjects' {
            $root = Join-Path $TestDrive 'cap'
            $global:adComputers = @(1..3 | ForEach-Object { New-FakeComputer @{ Name = "PC-00$_"; DistinguishedName = "CN=PC-00$_,OU=Workstations,DC=contoso,DC=com" } })

            { Invoke-Script -Root $root -Arguments @('-MaxObjects', '2', '-Confirm:$false') } | Should -Throw '*STOP: 3 computers would be disabled, more than -MaxObjects 2*'
            $global:adCalls.Count | Should -Be 0
            (Get-LogContent -Root $root) | Should -Match 'FATAL:'
        }

        It 'warns instead of stopping on the cap under -WhatIf so the plan is still shown' {
            $root = Join-Path $TestDrive 'cap-whatif'
            $global:adComputers = @(1..3 | ForEach-Object { New-FakeComputer @{ Name = "PC-00$_"; DistinguishedName = "CN=PC-00$_,OU=Workstations,DC=contoso,DC=com" } })

            { Invoke-Script -Root $root -Arguments @('-MaxObjects', '2', '-WhatIf') } | Should -Not -Throw
            $global:adCalls.Count | Should -Be 0
            (Get-LogContent -Root $root) | Should -Match 'WhatIf: STOP'
        }

        It 'with -ReportOnly writes the report and neither before-file nor changes' {
            $root = Join-Path $TestDrive 'reportonly'
            $global:adComputers = @(New-FakeComputer @{})

            Invoke-Script -Root $root -Arguments @('-ReportOnly', '-Confirm:$false')

            $global:adCalls.Count | Should -Be 0
            @(Get-ChildItem -Path $root -Recurse -Filter 'StaleComputers_*.csv').Count | Should -Be 1
            @(Get-ChildItem -Path $root -Recurse -Filter '*_before_*.json').Count | Should -Be 0
        }
    }

    Describe 'Remove mode' {
        BeforeEach {
            $script:dueGuid  = [guid]::NewGuid().ToString()
            $script:waitGuid = [guid]::NewGuid().ToString()
            $script:root     = Join-Path $TestDrive ('remove-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
            $stateDir = Join-Path $script:root 'Remove-StaleADComputers'
            $null = New-Item -ItemType Directory -Path $stateDir -Force
            $state = @(
                [pscustomobject]@{ Name = 'PC-DUE';  DistinguishedName = 'CN=PC-DUE,OU=Workstations,DC=contoso,DC=com';  ObjectGUID = $script:dueGuid;  DisabledOn = (Get-Date).AddDays(-40).ToString('o'); OriginalDescription = ''; LastLogonDate = '2025-01-01'; BeforeFile = 'x' }
                [pscustomobject]@{ Name = 'PC-WAIT'; DistinguishedName = 'CN=PC-WAIT,OU=Workstations,DC=contoso,DC=com'; ObjectGUID = $script:waitGuid; DisabledOn = (Get-Date).AddDays(-5).ToString('o');  OriginalDescription = ''; LastLogonDate = '2025-01-01'; BeforeFile = 'x' }
            )
            ConvertTo-Json -InputObject $state -Depth 5 | Set-Content -Path (Join-Path $stateDir 'disabled-computers.json')

            $global:adComputers = @(
                New-FakeComputer @{ Name = 'PC-DUE';  DistinguishedName = 'CN=PC-DUE,OU=Workstations,DC=contoso,DC=com';  ObjectGUID = $script:dueGuid;  Enabled = $false }
                New-FakeComputer @{ Name = 'PC-WAIT'; DistinguishedName = 'CN=PC-WAIT,OU=Workstations,DC=contoso,DC=com'; ObjectGUID = $script:waitGuid; Enabled = $false }
            )
        }

        It 'removes nothing under -WhatIf and reports the one still in grace' {
            { Invoke-Script -Root $script:root -Arguments @('-Remove', '-WhatIf') } | Should -Not -Throw
            $global:adCalls.Count | Should -Be 0
            $log = Get-LogContent -Root $script:root
            $log | Should -Match '\[WAIT\] PC-WAIT'
            $log | Should -Match 'Due for removal: 1'
            $log | Should -Match 'Restore-ADObject'
            @(Get-ChildItem -Path $script:root -Recurse -Filter 'RemovedComputers_before_*.json').Count | Should -Be 1
        }

        It 'removes only the computer past the grace period and keeps the other tracked' {
            { Invoke-Script -Root $script:root -Arguments @('-Remove', '-Confirm:$false') } | Should -Not -Throw
            @($global:adCalls) | Should -Be @('Remove-ADComputer:CN=PC-DUE,OU=Workstations,DC=contoso,DC=com')

            $state = @(Get-Content -Path (Join-Path $script:root 'Remove-StaleADComputers\disabled-computers.json') -Raw | ConvertFrom-Json)
            $state.Count | Should -Be 1
            $state[0].Name | Should -Be 'PC-WAIT'
        }

        It 'leaves a computer alone that somebody re-enabled, and drops it from the state file' {
            $global:adComputers[0].Enabled = $true
            { Invoke-Script -Root $script:root -Arguments @('-Remove', '-Confirm:$false') } | Should -Not -Throw
            $global:adCalls.Count | Should -Be 0
            (Get-LogContent -Root $script:root) | Should -Match 're-enabled'
            $state = @(Get-Content -Path (Join-Path $script:root 'Remove-StaleADComputers\disabled-computers.json') -Raw | ConvertFrom-Json)
            $state.Name | Should -Be @('PC-WAIT')
        }

        It 'refuses to remove without the Recycle Bin unless told to' {
            $global:adRecycleBin = [pscustomobject]@{ Name = 'Recycle Bin Feature'; EnabledScopes = @() }
            { Invoke-Script -Root $script:root -Arguments @('-Remove', '-Confirm:$false') } | Should -Throw '*Recycle Bin is not enabled*'
            $global:adCalls.Count | Should -Be 0

            { Invoke-Script -Root $script:root -Arguments @('-Remove', '-AllowWithoutRecycleBin', '-Confirm:$false') } | Should -Not -Throw
            @($global:adCalls) | Should -Be @('Remove-ADComputer:CN=PC-DUE,OU=Workstations,DC=contoso,DC=com')
        }

        It 'stops on the cap in remove mode too' {
            $global:adComputers[1].Enabled = $false
            # Make both due
            $stateFile = Join-Path $script:root 'Remove-StaleADComputers\disabled-computers.json'
            $state = @(Get-Content -Path $stateFile -Raw | ConvertFrom-Json)
            foreach ($entry in $state) { $entry.DisabledOn = (Get-Date).AddDays(-40).ToString('o') }
            ConvertTo-Json -InputObject $state -Depth 5 | Set-Content -Path $stateFile

            { Invoke-Script -Root $script:root -Arguments @('-Remove', '-MaxObjects', '1', '-Confirm:$false') } | Should -Throw '*STOP: 2 computers would be removed*'
            $global:adCalls.Count | Should -Be 0
        }
    }
}
