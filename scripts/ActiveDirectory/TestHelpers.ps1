# Helpers shared by the script-invocation tests. Dot-source from a test's BeforeAll:
#   . (Join-Path $PSScriptRoot '..\TestHelpers.ps1')

function ConvertTo-Splat {
    <#
    .SYNOPSIS
        Turns a token list like @('-UserName', 'a', 'b', '-Confirm:$false', '-WhatIf') into a
        splat hashtable for invoking a script with &.

    .DESCRIPTION
        Splatting the raw strings would hand the text '$false' to -Confirm, which converts to
        $true. Tokens starting with '-' are parameter names; '-Name:$true' / '-Name:$false'
        set a switch explicitly; a name followed by values collects them; a name followed by
        nothing is a switch.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter()] [AllowEmptyCollection()] [string[]]$Arguments = @())

    $splat = @{}
    $key = $null
    foreach ($token in $Arguments) {
        if ($token -like '-*') {
            if ($token -match '^-(\w+):\$(true|false)$') {
                $splat[$Matches[1]] = ($Matches[2] -eq 'true')
                $key = $null
                continue
            }
            $key = $token.Substring(1)
            $splat[$key] = $true
        }
        else {
            if ($null -eq $key) { throw "Value '$token' has no preceding parameter name" }
            if ($splat[$key] -is [bool]) { $splat[$key] = @($token) } else { $splat[$key] = @($splat[$key]) + $token }
        }
    }
    foreach ($name in @($splat.Keys)) {
        if ($splat[$name] -is [array] -and $splat[$name].Count -eq 1) { $splat[$name] = $splat[$name][0] }
    }
    return $splat
}
