# Fake ActiveDirectory module for Pester. See ActiveDirectory.psd1.
#
# Data the tests set before invoking a script:
#   $global:adComputers   objects returned by Get-ADComputer (filter is recorded, not applied)
#   $global:adUsers       objects returned by Get-ADUser, matched on SamAccountName
#   $global:adRecycleBin  object returned by Get-ADOptionalFeature (EnabledScopes decides)
# What the tests read afterwards:
#   $global:adCalls       one string per mutating call, "<Cmdlet>:<Identity>"
#   $global:adFilter      the last -Filter string Get-ADComputer received
#   $global:adDescriptions  Identity -> Description written by Set-ADComputer

function Get-ADComputer {
    [CmdletBinding()]
    param(
        [string]$Filter,
        [string[]]$Properties,
        [string]$SearchBase,
        [string]$Identity,
        [int]$ResultSetSize
    )
    if ($PSBoundParameters.ContainsKey('Filter')) { $global:adFilter = $Filter }
    if ($Identity) {
        $match = @($global:adComputers | Where-Object {
            [string]$_.ObjectGUID -eq $Identity -or $_.DistinguishedName -eq $Identity -or $_.Name -eq $Identity
        })
        if ($match.Count -eq 0) { throw "Cannot find an object with identity: '$Identity'" }
        return $match[0]
    }
    return $global:adComputers
}

function Disable-ADAccount {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)] $Identity)
    $global:adCalls += "Disable-ADAccount:$Identity"
}

function Enable-ADAccount {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)] $Identity)
    $global:adCalls += "Enable-ADAccount:$Identity"
}

function Set-ADComputer {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)] $Identity, [string]$Description)
    $global:adCalls += "Set-ADComputer:$Identity"
    $global:adDescriptions[[string]$Identity] = $Description
}

function Remove-ADComputer {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)] $Identity)
    $global:adCalls += "Remove-ADComputer:$Identity"
}

function Get-ADOptionalFeature {
    [CmdletBinding()]
    param([string]$Filter, [string]$Identity)
    return $global:adRecycleBin
}

function Get-ADUser {
    [CmdletBinding()]
    param([string]$Identity, [string[]]$Properties, [string]$Filter)
    if ($Identity) {
        $match = @($global:adUsers | Where-Object { $_.SamAccountName -eq $Identity })
        if ($match.Count -eq 0) { throw "Cannot find an object with identity: '$Identity'" }
        return $match[0]
    }
    return $global:adUsers
}

function Remove-ADUser {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)] $Identity)
    $global:adCalls += "Remove-ADUser:$Identity"
}

function Restore-ADObject {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)] $Identity)
    $global:adCalls += "Restore-ADObject:$Identity"
}

Export-ModuleMember -Function *
