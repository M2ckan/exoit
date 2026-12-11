function Get-Level0Rule {
    <#
    .SYNOPSIS
        Returns the level 0 rule definitions: everything that applies to every .ps1.

    .DESCRIPTION
        Each rule is a hashtable with Id, Level, Severity, Name and a Test scriptblock.
        Test takes one fact object and returns $null to pass, or a detail string to fail.
        The detail is what the report shows, so make it specific: naming the missing help
        keyword is worth more than reporting that one is missing.

    .EXAMPLE
        Get-Level0Rule

    .NOTES
        Author:     Marcus Mattsson
        Compliance: Level 0
        Standalone: No
    #>
    [CmdletBinding()]
    [OutputType([hashtable[]])]
    param()

    @(
        @{
            Id = 'STD-001'; Level = 0; Severity = 'Error'
            Name = 'Comment-based help with SYNOPSIS, DESCRIPTION and NOTES'
            Test = {
                param($Fact)
                # @() around the pipeline is load-bearing: Where-Object returns $null when
                # nothing matches, and $null.Count throws under Set-StrictMode -Version Latest,
                # which the module sets. CLAUDE.md documents this trap; it still caught this rule.
                $missing = @(@('SYNOPSIS', 'DESCRIPTION', 'NOTES') |
                    Where-Object { $_ -notin $Fact.HelpKeywords })
                if ($missing.Count -gt 0) { "Missing help keyword(s): $($missing -join ', ')" }
            }
        }
        @{
            Id = 'STD-002'; Level = 0; Severity = 'Error'
            Name = 'CmdletBinding on the param block'
            Test = {
                param($Fact)
                if (-not $Fact.HasCmdletBinding) {
                    'No [CmdletBinding()] attribute on the param block'
                }
            }
        }
        @{
            Id = 'STD-003'; Level = 0; Severity = 'Warning'
            Name = 'Set-StrictMode -Version Latest'
            Test = {
                param($Fact)
                if (-not $Fact.HasStrictMode) {
                    'No Set-StrictMode. Add it when this script is next worked on and can be tested.'
                }
            }
        }
        @{
            Id = 'STD-004'; Level = 0; Severity = 'Error'
            Name = 'ErrorActionPreference set to Stop'
            Test = {
                param($Fact)
                if (-not $Fact.ErrorActionPreferenceIsStop) {
                    '$ErrorActionPreference is not set to ''Stop'''
                }
            }
        }
        @{
            Id = 'STD-005'; Level = 0; Severity = 'Error'
            Name = 'Requires statement declaring the PowerShell version'
            Test = {
                param($Fact)
                if ($null -eq $Fact.RequiresVersion) { 'No #Requires -Version statement' }
            }
        }
        @{
            Id = 'STD-006'; Level = 0; Severity = 'Warning'
            Name = 'All content in English'
            Test = {
                param($Fact)
                if (@($Fact.NonAsciiStrings).Count -gt 0) {
                    $lines = (@($Fact.NonAsciiStrings) | Select-Object -First 5 -ExpandProperty Line) -join ', '
                    "Non-ASCII content on line(s): $lines"
                }
            }
        }
        @{
            Id = 'STD-007'; Level = 0; Severity = 'Error'
            Name = 'Compliance and Standalone declared in .NOTES'
            Test = {
                param($Fact)
                if (-not $Fact.Declaration.IsClassified) {
                    $missing = @()
                    if ($null -eq $Fact.Declaration.Level)      { $missing += 'Compliance' }
                    if ($null -eq $Fact.Declaration.Standalone) { $missing += 'Standalone' }
                    "Unclassified. Missing .NOTES declaration(s): $($missing -join ', ')"
                }
            }
        }
        @{
            Id = 'STD-008'; Level = 0; Severity = 'Error'
            Name = 'File parses cleanly'
            Test = {
                param($Fact)
                $errors = @($Fact.ParseErrors)
                if ($errors.Count -gt 0) { "$($errors.Count) parse error(s)" }
            }
        }
    )
}
