function Get-LoggingBodyHash {
    <#
    .SYNOPSIS
        Hashes a logging block body with line endings normalised.

    .DESCRIPTION
        The reader (Get-EmbeddedLoggingBlock) and the writer (Update-EmbeddedLogging) must
        agree on the hash, and this repository converts LF to CRLF on checkout. Hashing raw
        bytes would make every block read as tampered with on a machine with a different
        core.autocrlf setting.

        This is public rather than private because Update-EmbeddedLogging.ps1 lives outside
        the module and calls it.

    .PARAMETER Body
        The block body, without the region marker lines.

    .EXAMPLE
        Get-LoggingBodyHash -Body (Get-Content -LiteralPath $template -Raw)

    .NOTES
        Author:     Marcus Mattsson
        Compliance: Level 0
        Standalone: No
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Body
    )

    $normalised = ($Body -replace "`r`n", "`n").Trim()
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($normalised)

    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try {
        [System.BitConverter]::ToString($sha256.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
    }
    finally {
        $sha256.Dispose()
    }
}
