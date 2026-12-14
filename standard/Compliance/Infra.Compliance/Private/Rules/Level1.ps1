function Get-Level1Rule {
    <#
    .SYNOPSIS
        Returns the level 1 rule definitions: scripts that log, export or report.

    .DESCRIPTION
        Each rule is a hashtable with Id, Level, Severity, Name and a Test scriptblock.
        Test takes one fact object and returns $null to pass, or a detail string to fail.

    .EXAMPLE
        Get-Level1Rule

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
            Id = 'STD-020'; Level = 1; Severity = 'Error'
            Name = 'LogRoot, ExportRoot and ReportRoot parameters'
            Test = {
                param($Fact)
                $missing = @(@('LogRoot', 'ExportRoot', 'ReportRoot') |
                    Where-Object { $_ -notin $Fact.Parameters })
                if ($missing.Count -gt 0) { "Missing parameter(s): $($missing -join ', ')" }
            }
        }
        @{
            Id = 'STD-021'; Level = 1; Severity = 'Error'
            Name = 'Uses Initialize-ScriptPaths and Write-Log'
            Test = {
                param($Fact)
                $missing = @(@('Initialize-ScriptPaths', 'Write-Log') |
                    Where-Object { $_ -notin $Fact.CommandsCalled })
                if ($missing.Count -gt 0) { "Does not call: $($missing -join ', ')" }
            }
        }
        @{
            Id = 'STD-022'; Level = 1; Severity = 'Error'
            Name = 'Logging code matches the Standalone declaration'
            Test = {
                param($Fact)
                $standalone = $Fact.Declaration.Standalone
                $block = $Fact.EmbeddedBlock

                if ($standalone -and -not $block.Present) {
                    return 'Declared Standalone: Yes but carries no #region Infra.Logging block. ' +
                           'Run Update-EmbeddedLogging.ps1 (beside Test-ScriptCompliance.ps1).'
                }
                if (-not $standalone -and $block.Present) {
                    return 'Declared Standalone: No but carries a #region Infra.Logging block. ' +
                           'Either change the declaration or remove the block and dot-source ' +
                           'your shared logging file.'
                }
                if ($block.Present -and $block.RecordedHash -ne $block.ActualHash) {
                    return "Generated block was hand-edited: recorded sha256 " +
                           "$($block.RecordedHash.Substring(0,12)) but content hashes to " +
                           "$($block.ActualHash.Substring(0,12)). Regenerate it."
                }
            }
        }
        @{
            Id = 'STD-023'; Level = 1; Severity = 'Error'
            Name = 'Catch block emits a FATAL line'
            Test = {
                param($Fact)
                if (-not $Fact.HasFatalCatch) {
                    'No catch block emitting a FATAL: line with line number and stack trace'
                }
            }
        }
        @{
            Id = 'STD-024'; Level = 1; Severity = 'Warning'
            Name = 'No output written inside the repository'
            Test = {
                param($Fact)
                $relative = @($Fact.RelativeOutputPaths)
                if ($relative.Count -gt 0) {
                    $shown = $relative |
                        Select-Object -First 3 |
                        ForEach-Object { "$($_.Path) (line $($_.Line))" }
                    "Relative output path(s), which resolve inside the repository: $($shown -join '; ')"
                }
            }
        }
        @{
            Id = 'STD-025'; Level = 1; Severity = 'Warning'
            Name = 'Generated block is at the current contract version'
            Test = {
                param($Fact)
                # Compared against the template's hash, not a literal version string: a
                # block can say v1 and still be a stale v1, which is what three AppGovernance
                # scripts carried undetected. A block that is behind but intact is not
                # broken, so this is a warning: a template change must not turn 180 files
                # red overnight.
                $block = $Fact.EmbeddedBlock
                if (-not $block.Present) { return }

                $contract = Get-LoggingContract
                $fix = 'Regenerate with Update-EmbeddedLogging.ps1 -Path <script> (beside Test-ScriptCompliance.ps1).'

                if ($block.Version -ne $contract.Version) {
                    return "Carries Infra.Logging $($block.Version); current contract is $($contract.Version). $fix"
                }
                if ($block.RecordedHash -ne $contract.Hash) {
                    return ('Block is behind the template: recorded sha256 {0}, template is {1}. {2}' -f
                        $block.RecordedHash.Substring(0, 12), $contract.Hash.Substring(0, 12), $fix)
                }
                if ($block.ActualHash -ne $contract.Hash) {
                    return ('Block content differs from the template: content hashes to {0}, template is {1}. {2}' -f
                        $block.ActualHash.Substring(0, 12), $contract.Hash.Substring(0, 12), $fix)
                }
            }
        }
    )
}
