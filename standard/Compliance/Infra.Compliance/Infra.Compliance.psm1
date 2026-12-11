Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$publicRoot  = Join-Path -Path $PSScriptRoot -ChildPath 'Public'
$privateRoot = Join-Path -Path $PSScriptRoot -ChildPath 'Private'

# Private is loaded first and recursively: Private/Rules/Level0.ps1 sits one level down
# and Get-ComplianceRule calls into it.
$private = @()
if (Test-Path -LiteralPath $privateRoot) {
    $private = @(Get-ChildItem -Path $privateRoot -Filter '*.ps1' -Recurse -File)
}
$public = @(Get-ChildItem -Path $publicRoot -Filter '*.ps1' -File)

foreach ($file in ($private + $public)) {
    . $file.FullName
}

Export-ModuleMember -Function $public.BaseName
