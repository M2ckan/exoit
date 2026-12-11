function Get-LoggingContract {
    <#
    .SYNOPSIS
        Returns the current Infra.Logging contract: version, template body and body hash.

    .DESCRIPTION
        Reads Templates/Infra.Logging.<version>.ps1 from the Compliance folder, next to this module, once per module
        load and caches the result. STD-025 compares every embedded block against this
        hash, and Update-EmbeddedLogging.ps1 writes blocks from this body, so the grader
        and the generator cannot disagree about what "current" means.

        Public rather than private because Update-EmbeddedLogging.ps1 lives outside the
        module and tests need the hash to build fixtures.

    .PARAMETER Version
        Contract version to load. Defaults to the current one.

    .EXAMPLE
        (Get-LoggingContract).Hash

    .NOTES
        Author:     Marcus Mattsson
        Compliance: Level 0
        Standalone: No
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [ValidatePattern('^v\d+$')]
        [string]$Version = 'v1'
    )

    # Get-Variable rather than a direct read: under Set-StrictMode -Version Latest, which
    # the module sets, an unset script variable is a terminating error.
    $cache = Get-Variable -Name 'LoggingContractCache' -Scope Script -ErrorAction SilentlyContinue
    if ($null -eq $cache) {
        $script:LoggingContractCache = @{}
    }
    if ($script:LoggingContractCache.ContainsKey($Version)) {
        return $script:LoggingContractCache[$Version]
    }

    $templatePath = Join-Path $PSScriptRoot "..\..\Templates\Infra.Logging.$Version.ps1"
    if (-not (Test-Path -LiteralPath $templatePath)) {
        throw "Logging template not found: $templatePath"
    }
    $templatePath = (Resolve-Path -LiteralPath $templatePath).Path

    $body = (Get-Content -LiteralPath $templatePath -Raw).Trim()

    $contract = [pscustomobject]@{
        Version      = $Version
        TemplatePath = $templatePath
        Body         = $body
        Hash         = Get-LoggingBodyHash -Body $body
        StartMarker  = "#region Infra.Logging $Version - GENERATED, DO NOT EDIT - see docs/SCRIPT_STANDARD.md"
    }
    $contract | Add-Member -NotePropertyName EndMarker -NotePropertyValue "#endregion Infra.Logging $Version sha256:$($contract.Hash)"

    $script:LoggingContractCache[$Version] = $contract
    $contract
}
