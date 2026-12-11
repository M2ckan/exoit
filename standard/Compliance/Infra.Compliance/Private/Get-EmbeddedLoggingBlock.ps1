function Get-EmbeddedLoggingBlock {
    <#
    .SYNOPSIS
        Locates the generated Infra.Logging region in a script and hashes its body.

    .DESCRIPTION
        Used by Get-ScriptFact to grade STD-022 and STD-025, and by Update-EmbeddedLogging
        to replace the block. Both need the same offsets and the same hash, so the logic
        lives in one place.

        Line endings are normalised to LF before hashing. This repository converts LF to
        CRLF on checkout, so hashing raw bytes would produce a different result on a machine
        with a different core.autocrlf setting and every block would read as tampered with.

    .PARAMETER Content
        The full raw text of the script.

    .EXAMPLE
        Get-EmbeddedLoggingBlock -Content (Get-Content -LiteralPath $path -Raw)

    .NOTES
        Author:     Marcus Mattsson
        Compliance: Level 0
        Standalone: No
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Content
    )

    $pattern = '(?ms)^\#region\s+Infra\.Logging\s+(?<version>v\d+)\b[^\r\n]*\r?\n' +
               '(?<body>.*?)' +
               '^\#endregion\s+Infra\.Logging\s+v\d+\s+sha256:(?<hash>[0-9a-f]{64})[ \t]*\r?$'

    $match = [regex]::Match($Content, $pattern)

    if (-not $match.Success) {
        return [pscustomobject]@{
            Present      = $false
            Version      = $null
            RecordedHash = $null
            ActualHash   = $null
            StartOffset  = -1
            EndOffset    = -1
        }
    }

    [pscustomobject]@{
        Present      = $true
        Version      = $match.Groups['version'].Value
        RecordedHash = $match.Groups['hash'].Value
        ActualHash   = Get-LoggingBodyHash -Body $match.Groups['body'].Value
        StartOffset  = $match.Index
        EndOffset    = $match.Index + $match.Length
    }
}
