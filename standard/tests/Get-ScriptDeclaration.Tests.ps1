BeforeAll {
    $script:ComplianceRoot = @('..\..\repotools\Compliance', '..\Compliance') |
        ForEach-Object { Join-Path $PSScriptRoot $_ } |
        Where-Object { Test-Path -LiteralPath (Join-Path $_ 'Infra.Compliance') } |
        Select-Object -First 1
    Import-Module (Join-Path $script:ComplianceRoot 'Infra.Compliance\Infra.Compliance.psd1') -Force

    function New-TestScript {
        param([string]$Notes, [string]$Name = 'sample.ps1')
        $path = Join-Path $TestDrive $Name
        $content = @"
<#
.SYNOPSIS
    Sample.
.DESCRIPTION
    Sample description.
.NOTES
$Notes
#>
[CmdletBinding()]
param()
"@
        Set-Content -LiteralPath $path -Value $content -Encoding utf8
        $path
    }
}

Describe 'Get-ScriptDeclaration' {

    It 'reads a full declaration' {
        $path = New-TestScript -Notes "    Author:     Marcus Mattsson`n    Compliance: Level 2`n    Standalone: No"
        $result = Get-ScriptDeclaration -Path $path
        $result.Level        | Should -Be 2
        $result.Standalone   | Should -BeFalse
        $result.IsClassified | Should -BeTrue
    }

    It 'reads Standalone Yes as true' {
        $path = New-TestScript -Notes "    Compliance: Level 1`n    Standalone: Yes"
        (Get-ScriptDeclaration -Path $path).Standalone | Should -BeTrue
    }

    It 'reads level 0' {
        $path = New-TestScript -Notes "    Compliance: Level 0`n    Standalone: No"
        (Get-ScriptDeclaration -Path $path).Level | Should -Be 0
    }

    It 'returns nulls and IsClassified false when the declarations are absent' {
        $path = New-TestScript -Notes '    Author: Marcus Mattsson'
        $result = Get-ScriptDeclaration -Path $path
        $result.Level        | Should -BeNullOrEmpty
        $result.Standalone   | Should -BeNullOrEmpty
        $result.IsClassified | Should -BeFalse
    }

    It 'is unclassified when only Compliance is declared' {
        $path = New-TestScript -Notes '    Compliance: Level 2'
        (Get-ScriptDeclaration -Path $path).IsClassified | Should -BeFalse
    }

    It 'is unclassified when only Standalone is declared' {
        $path = New-TestScript -Notes '    Standalone: Yes'
        (Get-ScriptDeclaration -Path $path).IsClassified | Should -BeFalse
    }

    It 'extracts a single waiver' {
        $path = New-TestScript -Notes "    Compliance: Level 2; ignore STD-041 (remote scriptblock)`n    Standalone: No"
        $result = Get-ScriptDeclaration -Path $path
        $result.Level   | Should -Be 2
        $result.Waivers | Should -Be @('STD-041')
    }

    It 'extracts multiple waivers' {
        $path = New-TestScript -Notes "    Compliance: Level 2; ignore STD-041 (reason); ignore STD-006 (vendor strings)`n    Standalone: No"
        (Get-ScriptDeclaration -Path $path).Waivers | Should -Be @('STD-041', 'STD-006')
    }

    It 'returns an empty waiver list when none are declared' {
        $path = New-TestScript -Notes "    Compliance: Level 1`n    Standalone: No"
        (Get-ScriptDeclaration -Path $path).Waivers.Count | Should -Be 0
    }

    It 'ignores a level outside 0 to 2' {
        $path = New-TestScript -Notes "    Compliance: Level 9`n    Standalone: No"
        (Get-ScriptDeclaration -Path $path).Level | Should -BeNullOrEmpty
    }

    It 'is case insensitive on the keywords' {
        $path = New-TestScript -Notes "    compliance: level 1`n    standalone: yes"
        $result = Get-ScriptDeclaration -Path $path
        $result.Level      | Should -Be 1
        $result.Standalone | Should -BeTrue
    }

    It 'does not fail on a file with no comment-based help at all' {
        $path = Join-Path $TestDrive 'bare.ps1'
        Set-Content -LiteralPath $path -Value 'Get-Date' -Encoding utf8
        { Get-ScriptDeclaration -Path $path } | Should -Not -Throw
        (Get-ScriptDeclaration -Path $path).IsClassified | Should -BeFalse
    }

    It 'reads a Changes line' {
        $path = New-TestScript -Notes "    Compliance: Level 2`n    Standalone: No`n    Changes:    Sets the department attribute on Entra ID users"
        (Get-ScriptDeclaration -Path $path).Changes | Should -Match 'department'
    }

    It 'returns an empty Changes when none is declared' {
        $path = New-TestScript -Notes "    Compliance: Level 1`n    Standalone: No"
        (Get-ScriptDeclaration -Path $path).Changes | Should -BeNullOrEmpty
    }
}

Describe 'Get-ScriptDeclaration - module function files' {

    It 'reads the declaration from the sole function when there is no file-level help' {
        $path = Join-Path $TestDrive 'Get-Thing.ps1'
        Set-Content -LiteralPath $path -Encoding utf8 -Value @'
function Get-Thing {
    <#
    .SYNOPSIS
        Gets a thing.
    .DESCRIPTION
        Gets the thing.
    .NOTES
        Author:     Marcus Mattsson
        Compliance: Level 0
        Standalone: No
    #>
    [CmdletBinding()]
    param()
    'thing'
}
'@
        $result = Get-ScriptDeclaration -Path $path
        $result.Level        | Should -Be 0
        $result.Standalone   | Should -BeFalse
        $result.IsClassified | Should -BeTrue
    }

    It 'prefers file-level help when both are present' {
        $path = Join-Path $TestDrive 'Both.ps1'
        Set-Content -LiteralPath $path -Encoding utf8 -Value @'
<#
.SYNOPSIS
    File level.
.NOTES
    Compliance: Level 2
    Standalone: Yes
#>
function Get-Thing {
    <#
    .SYNOPSIS
        Function level.
    .NOTES
        Compliance: Level 0
        Standalone: No
    #>
    param()
}
'@
        $result = Get-ScriptDeclaration -Path $path
        $result.Level      | Should -Be 2
        $result.Standalone | Should -BeTrue
    }

    It 'does not guess when a file defines two functions and has no file-level help' {
        $path = Join-Path $TestDrive 'Two.ps1'
        Set-Content -LiteralPath $path -Encoding utf8 -Value @'
function Get-One {
    <#
    .SYNOPSIS
        One.
    .NOTES
        Compliance: Level 0
        Standalone: No
    #>
    param()
}
function Get-Two { param() }
'@
        (Get-ScriptDeclaration -Path $path).IsClassified | Should -BeFalse
    }
}
