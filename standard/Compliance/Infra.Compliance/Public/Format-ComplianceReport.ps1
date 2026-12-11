function Format-ComplianceReport {
    <#
    .SYNOPSIS
        Turns compliance results into a console summary, a CSV and a JSON baseline.

    .DESCRIPTION
        Returns a summary object in every mode. With -CompareBaseline the summary also
        carries Added and Removed collections describing how this run differs from the
        stored baseline, which is the form used day to day: a full listing of 300 files is
        unreadable, a list of what changed since last time is not.

        The baseline stores failures only. Passes are not interesting and would make the
        file churn on every unrelated edit.

    .PARAMETER Result
        Results from Test-ComplianceRule.

    .PARAMETER CsvPath
        Optional. Writes one row per result, creating the directory if needed.

    .PARAMETER BaselinePath
        Optional. The JSON baseline to read or write.

    .PARAMETER UpdateBaseline
        Rewrites the baseline from the current results.

    .PARAMETER CompareBaseline
        Populates Added and Removed on the returned summary.

    .PARAMETER Quiet
        Suppresses the console summary.

    .EXAMPLE
        Get-ScriptFact -Path .\src\Entra\Get-Foo.ps1 | Test-ComplianceRule | Format-ComplianceReport

    .NOTES
        Author:     Marcus Mattsson
        Compliance: Level 0
        Standalone: No
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [psobject[]]$Result,

        [string]$CsvPath,
        [string]$BaselinePath,
        [switch]$UpdateBaseline,
        [switch]$CompareBaseline,
        [switch]$Quiet
    )

    $failures = @($Result | Where-Object { $_.Status -eq 'Fail' })

    $summary = [pscustomobject]@{
        FileCount    = @($Result | Select-Object -ExpandProperty Path -Unique).Count
        ResultCount  = @($Result).Count
        ErrorCount   = @($failures | Where-Object { $_.Severity -eq 'Error' }).Count
        WarningCount = @($failures | Where-Object { $_.Severity -eq 'Warning' }).Count
        InfoCount    = @($failures | Where-Object { $_.Severity -eq 'Info' }).Count
        WaivedCount  = @($Result | Where-Object { $_.Status -eq 'Waived' }).Count
        SkippedCount = @($Result | Where-Object { $_.Status -eq 'Skipped' }).Count
        Added        = @()
        Removed      = @()
    }

    if (-not [string]::IsNullOrWhiteSpace($CsvPath)) {
        $csvDirectory = Split-Path -Path $CsvPath -Parent
        if (-not [string]::IsNullOrWhiteSpace($csvDirectory) -and
            -not (Test-Path -LiteralPath $csvDirectory)) {
            $null = New-Item -Path $csvDirectory -ItemType Directory -Force -WhatIf:$false
        }
        $Result | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding utf8 -WhatIf:$false
    }

    # The extra parentheses around each '-f' expression are load-bearing. Inside an index
    # or a method-argument list the comma binds to that list, not to -f, so the format
    # operator would receive one argument and throw on {1}. Same precedence family as the
    # '-f' vs '+' trap in CLAUDE.md.
    if ($CompareBaseline -and -not [string]::IsNullOrWhiteSpace($BaselinePath)) {
        $previous = @()
        if (Test-Path -LiteralPath $BaselinePath) {
            $stored = Get-Content -LiteralPath $BaselinePath -Raw | ConvertFrom-Json
            if ($null -ne $stored.Findings) { $previous = @($stored.Findings) }
        }

        $previousKeys = @{}
        foreach ($finding in $previous) {
            $previousKeys[('{0}|{1}' -f $finding.Path, $finding.RuleId)] = $true
        }

        $currentKeys = @{}
        foreach ($finding in $failures) {
            $currentKeys[('{0}|{1}' -f $finding.Path, $finding.RuleId)] = $true
        }

        $summary.Added = @($failures |
            Where-Object { -not $previousKeys.ContainsKey(('{0}|{1}' -f $_.Path, $_.RuleId)) })
        $summary.Removed = @($previous |
            Where-Object { -not $currentKeys.ContainsKey(('{0}|{1}' -f $_.Path, $_.RuleId)) })
    }

    if ($UpdateBaseline -and -not [string]::IsNullOrWhiteSpace($BaselinePath)) {
        $baselineDirectory = Split-Path -Path $BaselinePath -Parent
        if (-not [string]::IsNullOrWhiteSpace($baselineDirectory) -and
            -not (Test-Path -LiteralPath $baselineDirectory)) {
            $null = New-Item -Path $baselineDirectory -ItemType Directory -Force -WhatIf:$false
        }
        $payload = [pscustomobject]@{
            Generated = (Get-Date).ToString('o')
            Findings  = @($failures | Select-Object Path, RuleId, Severity, Detail)
        }
        $payload | ConvertTo-Json -Depth 6 |
            Set-Content -LiteralPath $BaselinePath -Encoding utf8 -WhatIf:$false
    }

    if (-not $Quiet) {
        Write-Host ''
        Write-Host 'Compliance summary' -ForegroundColor Cyan
        Write-Host ('  Files with findings : {0}' -f $summary.FileCount)
        # Computed first, not inlined as -ForegroundColor (if ...): inside a parenthesised
        # argument PowerShell parses 'if' in argument mode and treats it as a command name.
        $errorColour = if ($summary.ErrorCount -gt 0) { 'Red' } else { 'Green' }
        Write-Host ('  Errors       : {0}' -f $summary.ErrorCount) -ForegroundColor $errorColour
        Write-Host ('  Warnings     : {0}' -f $summary.WarningCount) -ForegroundColor Yellow
        Write-Host ('  Info         : {0}' -f $summary.InfoCount)
        Write-Host ('  Waived       : {0}' -f $summary.WaivedCount)
        Write-Host ('  Skipped      : {0}' -f $summary.SkippedCount)

        if ($failures.Count -gt 0) {
            Write-Host ''
            Write-Host 'Worst files' -ForegroundColor Cyan
            $failures |
                Group-Object Path |
                Sort-Object Count -Descending |
                Select-Object -First 10 |
                ForEach-Object { Write-Host ('  {0,3}  {1}' -f $_.Count, $_.Name) }
        }

        if ($CompareBaseline) {
            Write-Host ''
            Write-Host ('Since baseline: {0} new, {1} fixed' -f
                @($summary.Added).Count, @($summary.Removed).Count) -ForegroundColor Cyan
        }
    }

    $summary
}
