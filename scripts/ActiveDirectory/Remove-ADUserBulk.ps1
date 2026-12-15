#Requires -Version 5.1
#Requires -Modules ActiveDirectory

<#
.SYNOPSIS
    Removes AD user accounts in bulk from Active Directory, with a before-file, a per-run
    cap and a service-account check.

.DESCRIPTION
    Removes one or more user accounts, given by SamAccountName or listed in a CSV file,
    from Active Directory. Before anything is removed:

      1. Every name is looked up with all attributes; names that are not found are logged
         and skipped.
      2. Accounts carrying a ServicePrincipalName are skipped and reported: they are
         Kerberos targets that never sign in themselves, so verify DC event 4769 (service
         tickets issued) by hand before removing one.
      3. Accounts with adminCount = 1 are skipped and reported. Active Directory sets
         that value on direct and nested members of the protected groups (Domain Admins,
         Enterprise Admins, Schema Admins, Administrators, the operator groups and others)
         and on Administrator and krbtgt. There is no switch to override the skip: remove
         such an account by hand. See Limits in the notes.
      4. The AD Recycle Bin must be enabled, because Restore-ADObject is the rollback.
         -AllowWithoutRecycleBin proceeds anyway, accepting that rollback then means
         recreating the account.
      5. More than -MaxObjects accounts (default 50) stops the run before any change.
         -Force does not bypass the cap; it only skips the typed DELETE confirmation.
      6. The full user objects are written to a timestamped before-file (JSON), and the
         log states the rollback command that restores from it.

    A summary grouped by department, and the number of enabled accounts about to be
    removed, is logged before the first removal. ConfirmImpact is High, so each removal
    prompts unless -Confirm:$false is passed. When more than 10 users would be removed and
    neither -Force nor -WhatIf is given, the operator must also type DELETE to continue.

    WARNING: This operation is destructive. Use -WhatIf first to preview the changes; the
    dry run writes the before-file too, so you can read exactly what would be saved.

.PARAMETER UserName
    Single user name or array of user names (SamAccountName) to remove.

.PARAMETER CsvPath
    Path to a CSV file containing the users to remove. The CSV must have a 'UserName'
    column. Keep input files under C:\ProgramData\Scripts\Input\Remove-ADUserBulk\.

.PARAMETER MaxObjects
    Most accounts one run may remove. Default: 50. A run that would exceed it stops before
    any change and says so; -Force does not override it.

.PARAMETER Force
    Skip the typed DELETE confirmation for batches larger than 10 users. Does not
    suppress the per-user ShouldProcess prompt (pass -Confirm:$false for that) and does
    not raise -MaxObjects.

.PARAMETER AllowWithoutRecycleBin
    Proceed although the AD Recycle Bin is not enabled. Without the Recycle Bin a removed
    account cannot be restored with Restore-ADObject.

.PARAMETER LogRoot
    Root folder for log files. The log is written to
    <LogRoot>\Remove-ADUserBulk\yyyyMMdd\.

.PARAMETER ExportRoot
    Root folder for exports. The before-file is written to
    <ExportRoot>\Remove-ADUserBulk\yyyyMMdd\Users_before_<stamp>.json.

.PARAMETER ReportRoot
    Root folder for reports. This script writes no reports.

.EXAMPLE
    .\Remove-ADUserBulk.ps1 -UserName 'jdoe' -WhatIf
    Previews removing a single user and writes the before-file without making changes.

.EXAMPLE
    .\Remove-ADUserBulk.ps1 -UserName 'jdoe', 'jsmith'
    Removes two users, prompting for confirmation per user.

.EXAMPLE
    .\Remove-ADUserBulk.ps1 -CsvPath 'C:\ProgramData\Scripts\Input\Remove-ADUserBulk\users.csv' -WhatIf
    Previews a bulk removal from the CSV.

.EXAMPLE
    .\Remove-ADUserBulk.ps1 -CsvPath 'C:\ProgramData\Scripts\Input\Remove-ADUserBulk\users.csv' -Force
    Removes every user in the CSV (at most -MaxObjects) without the typed DELETE confirmation.

.NOTES
    Author:     Marcus Mattsson
    Compliance: Level 2
    Standalone: Yes
    Changes:    Deletes the listed AD user accounts (restorable from the Recycle Bin)

    Requires the ActiveDirectory module (RSAT) and rights to delete the user objects.
    Standalone because it runs on a domain controller or management server where this
    repository is absent.

    Limits of the adminCount skip:
    - The value stays 1 after the account leaves the protected group, so a former
      administrator is skipped too.
    - It says nothing about groups that give power without being protected (DnsAdmins,
      Group Policy Creator Owners, your own tier 0 groups) or about delegated rights.
      Read the list before you run it.

    CSV format:
    UserName
    jdoe
    jsmith
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Console echo of the log line, the interactive deletion warning and the fatal-error fallback when logging itself failed; the host display is the intended output')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Generated Infra.Logging block, see the script standard')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'Generated Infra.Logging block, see the script standard')]
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Names')]
    [string[]]$UserName,

    [Parameter(Mandatory, ParameterSetName = 'Csv')]
    [ValidateScript({ Test-Path $_ })]
    [string]$CsvPath,

    [Parameter()]
    [ValidateRange(1, 1000)]
    [int]$MaxObjects = 50,

    [Parameter()]
    [switch]$Force,

    [Parameter()]
    [switch]$AllowWithoutRecycleBin,

    [string]$LogRoot    = 'C:\ProgramData\Scripts\Logs',
    [string]$ExportRoot = 'C:\ProgramData\Scripts\Exports',
    [string]$ReportRoot = 'C:\ProgramData\Scripts\Reports'
)

#region Infra.Logging v1 - GENERATED, DO NOT EDIT - see docs/SCRIPT_STANDARD.md
function Initialize-ScriptPaths {
    <#
    .SYNOPSIS
        Creates the log, export and report directories for the calling script and returns them.

    .DESCRIPTION
        Builds <Root>\<ScriptName>\yyyyMMdd\ under each of the three roots, creates them if
        missing, and returns an object holding every path plus the log file name.

        Also sets $script:LogFile in the calling script's scope, so Write-Log needs no
        -LogFile argument. That is what lets the roughly 6 300 existing Write-Log calls,
        almost none of which pass a log file, keep working unchanged.

    .PARAMETER LogRoot
        Root directory for log files.

    .PARAMETER ExportRoot
        Root directory for data exports.

    .PARAMETER ReportRoot
        Root directory for reports.

    .PARAMETER StateRoot
        Root directory for state kept between runs. The returned StateDir is
        <StateRoot>\<ScriptName>\, with no day folder because state outlives a single run.
        Not created here; a script that keeps state creates it when it first writes.

    .PARAMETER InputRoot
        Root directory for input files. The returned InputDir is <InputRoot>\<ScriptName>\.
        Not created here.

    .EXAMPLE
        $paths = Initialize-ScriptPaths -LogRoot $LogRoot -ExportRoot $ExportRoot -ReportRoot $ReportRoot
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [string]$LogRoot,

        [Parameter(Mandatory)]
        [string]$ExportRoot,

        [Parameter(Mandatory)]
        [string]$ReportRoot,

        [string]$StateRoot = 'C:\ProgramData\Scripts\State',

        [string]$InputRoot = 'C:\ProgramData\Scripts\Input'
    )

    $callerPath = $MyInvocation.PSCommandPath
    if ([string]::IsNullOrWhiteSpace($callerPath)) {
        $scriptName = 'InteractiveSession'
    }
    else {
        # Split-Path rather than [System.IO.Path]: static .NET calls on non-core types fail
        # under Constrained Language Mode (AppLocker/WDAC devices), and this runs before any log exists.
        $scriptName = (Split-Path -Path $callerPath -Leaf) -replace '\.[^.]+$'
    }

    $dayFolder = (Get-Date).ToString('yyyyMMdd')
    $timestamp = (Get-Date).ToString('yyyyMMdd_HHmmss')

    $logDir    = Join-Path -Path $LogRoot    -ChildPath (Join-Path -Path $scriptName -ChildPath $dayFolder)
    $exportDir = Join-Path -Path $ExportRoot -ChildPath (Join-Path -Path $scriptName -ChildPath $dayFolder)
    $reportDir = Join-Path -Path $ReportRoot -ChildPath (Join-Path -Path $scriptName -ChildPath $dayFolder)

    foreach ($directory in @($logDir, $exportDir, $reportDir)) {
        if (-not (Test-Path -LiteralPath $directory)) {
            $null = New-Item -Path $directory -ItemType Directory -Force -WhatIf:$false
        }
    }

    $logFile = Join-Path -Path $logDir -ChildPath ('{0}_{1}.log' -f $scriptName, $timestamp)
    $script:LogFile = $logFile

    # New-Object rather than [pscustomobject]@{}: the cast is refused under Constrained Language Mode.
    New-Object -TypeName PSObject -Property ([ordered]@{
        ScriptName = $scriptName
        DayFolder  = $dayFolder
        Timestamp  = $timestamp
        LogRoot    = $LogRoot
        ExportRoot = $ExportRoot
        ReportRoot = $ReportRoot
        LogDir     = $logDir
        ExportDir  = $exportDir
        ReportDir  = $reportDir
        StateDir   = Join-Path -Path $StateRoot -ChildPath $scriptName
        InputDir   = Join-Path -Path $InputRoot -ChildPath $scriptName
        LogFile    = $logFile
    })
}

function Write-Log {
    <#
    .SYNOPSIS
        Writes a timestamped, colour-coded line to the console and to the script's log file.

    .DESCRIPTION
        The parameter shape is deliberate and must not be changed without a version bump.
        -Message is position 0 and accepts an empty string; -Level is optional and defaults
        to Info; -LogFile is optional and falls back to $script:LogFile. Those three
        decisions are what make roughly 6 300 existing call sites work unchanged.

        Add-Content is called with -WhatIf:$false. In a SupportsShouldProcess script the
        caller's -WhatIf propagates into every downstream cmdlet that supports it, so
        without this a dry run emits one "What if: Performing the operation Add Content"
        line per log entry and buries the actual plan.

    .PARAMETER Message
        The line to write. May be empty: 255 existing call sites pass an empty string to
        produce a blank separator line.

    .PARAMETER Level
        Info, Success, Warning, Warn, Error or Debug. Warn is normalised to Warning, and
        -Severity is accepted as an alias for backward compatibility.

    .PARAMETER LogFile
        Target log file. Defaults to $script:LogFile, set by Initialize-ScriptPaths.
        When neither is set the line goes to the console only.

    .EXAMPLE
        Write-Log 'Connected to Microsoft Graph' -Level Success
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)]
        [AllowEmptyString()]
        [string]$Message,

        [Parameter(Position = 1)]
        [Alias('Severity')]
        [ValidateSet('Info', 'Success', 'Warning', 'Warn', 'Error', 'Debug')]
        [string]$Level = 'Info',

        [string]$LogFile
    )

    # ValidateSet is case-insensitive and passes the caller's casing through, so normalise
    # before formatting: -Level INFO must not produce '[INFO]' where every other line says
    # '[Info]'.
    $normalised = @{
        'info'    = 'Info'
        'success' = 'Success'
        'warning' = 'Warning'
        'warn'    = 'Warning'
        'error'   = 'Error'
        'debug'   = 'Debug'
    }
    $Level = $normalised[$Level.ToLowerInvariant()]

    # A string test rather than $PSBoundParameters.ContainsKey(): the dictionary method is
    # refused under Constrained Language Mode, and an empty -LogFile means the same thing.
    if ([string]::IsNullOrWhiteSpace($LogFile)) {
        # Get-Variable rather than reading $script:LogFile directly: under
        # Set-StrictMode -Version Latest an undefined variable is a terminating error, and
        # every compliant script sets strict mode.
        $scriptScoped = Get-Variable -Name 'LogFile' -Scope Script -ErrorAction SilentlyContinue
        $LogFile = if ($null -ne $scriptScoped) { [string]$scriptScoped.Value } else { '' }
    }

    $line = '[{0}] [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message

    $colour = switch ($Level) {
        'Info'    { 'Cyan' }
        'Success' { 'Green' }
        'Warning' { 'Yellow' }
        'Error'   { 'Red' }
        'Debug'   { 'DarkGray' }
        default   { 'Cyan' }
    }
    Write-Host $line -ForegroundColor $colour

    if (-not [string]::IsNullOrWhiteSpace($LogFile)) {
        try {
            Add-Content -LiteralPath $LogFile -Value $line -Encoding utf8 -ErrorAction Stop -WhatIf:$false
        }
        catch {
            Write-Host ('[{0}] [Warning] Failed to write to log file: {1}' -f
                (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $_.Exception.Message) -ForegroundColor Yellow
        }
    }
}
#endregion Infra.Logging v1 sha256:742ea6dfe9e54c0f74aa2a35a6f15eba28ed6ae8b275258cb7d830729a59e4e4


Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function ConvertTo-PlainRecord {
    <#
    .SYNOPSIS
        Flattens an ADUser (read with -Properties *) into plain values so it survives
        ConvertTo-Json and reads back for the rollback. Collections become string arrays,
        dates become ISO 8601 strings, everything else its string form.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([Parameter(Mandatory)] $User)

    $record = [ordered]@{}
    foreach ($property in ($User.PSObject.Properties | Sort-Object Name)) {
        $value = $property.Value
        if ($null -eq $value) { $record[$property.Name] = $null }
        elseif ($value -is [datetime]) { $record[$property.Name] = $value.ToString('o') }
        elseif ($value -is [bool] -or $value -is [int] -or $value -is [long]) { $record[$property.Name] = $value }
        elseif ($value -is [string]) { $record[$property.Name] = $value }
        elseif ($value -is [byte[]]) { $record[$property.Name] = [Convert]::ToBase64String($value) }
        elseif ($value -is [System.Collections.IEnumerable]) { $record[$property.Name] = @($value | ForEach-Object { [string]$_ }) }
        else { $record[$property.Name] = [string]$value }
    }
    return $record
}

function Get-ADValue {
    <#
    .SYNOPSIS
        Reads one attribute from an ADUser read with -Properties *, or $null when the
        directory object does not carry it. Under Set-StrictMode an absent property is a
        terminating error, and -Properties * only returns attributes that have a value.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Object,
        [Parameter(Mandatory)] [string]$Name
    )
    $property = $Object.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

$paths = $null
try {
    $paths = Initialize-ScriptPaths -LogRoot $LogRoot -ExportRoot $ExportRoot -ReportRoot $ReportRoot
    Write-Log 'WARNING: Starting AD user REMOVAL operation'
    Write-Log "Max objects: $MaxObjects"

    if ($WhatIfPreference) {
        Write-Log '=== WHATIF MODE - NO CHANGES WILL BE MADE ===' -Level Warning
    }

    Import-Module ActiveDirectory -ErrorAction Stop

    # Build user list
    $users = @()

    if ($PSCmdlet.ParameterSetName -eq 'Names') {
        $users = @($UserName)
        Write-Log "Processing $($users.Count) user name(s)"
    }
    else {
        Write-Log "Loading users from CSV: $CsvPath"
        $csvData = @(Import-Csv -Path $CsvPath)

        if ($csvData.Count -eq 0 -or -not ($csvData[0].PSObject.Properties.Name -contains 'UserName')) {
            throw "CSV must include a 'UserName' column and at least one row"
        }

        $users = @($csvData | ForEach-Object { [string]$_.UserName } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        Write-Log "Loaded $($users.Count) users from CSV"
    }

    # Recycle Bin: Restore-ADObject is the rollback, so its absence is a stop unless the
    # operator accepts that rollback means recreating the account.
    $recycleBin = Get-ADOptionalFeature -Filter "Name -eq 'Recycle Bin Feature'" -ErrorAction Stop
    $recycleBinEnabled = ($null -ne $recycleBin) -and (@($recycleBin.EnabledScopes).Count -gt 0)
    if ($recycleBinEnabled) {
        Write-Log 'AD Recycle Bin: enabled (Restore-ADObject is the rollback)' -Level Success
    }
    else {
        $recycleBinMessage = 'The AD Recycle Bin is not enabled, so a removed account cannot be restored with Restore-ADObject.'
        if ($AllowWithoutRecycleBin) {
            Write-Log "$recycleBinMessage Proceeding because -AllowWithoutRecycleBin was given." -Level Warning
        }
        else {
            throw "$recycleBinMessage Enable it (Enable-ADOptionalFeature 'Recycle Bin Feature' -Scope ForestOrConfigurationSet -Target <forest>) or pass -AllowWithoutRecycleBin."
        }
    }

    # Validate all users exist, read every attribute for the before-file
    Write-Log 'Validating user accounts...'
    $validUsers = [System.Collections.Generic.List[object]]::new()
    $spnUsers   = [System.Collections.Generic.List[object]]::new()
    $protectedUsers = [System.Collections.Generic.List[object]]::new()
    $notFound   = [System.Collections.Generic.List[string]]::new()

    foreach ($name in $users) {
        $adUser = $null
        try {
            $adUser = Get-ADUser -Identity $name -Properties * -ErrorAction Stop
        }
        catch {
            Write-Log "  [NOT FOUND] Not found: $name" -Level Warning
            $notFound.Add($name)
            continue
        }

        $spns = @((Get-ADValue -Object $adUser -Name 'ServicePrincipalName') | ForEach-Object { [string]$_ })
        if ($spns.Count -gt 0) {
            Write-Log "  [SPN TARGET] $name has service principal name(s) $($spns -join ', '): other systems authenticate to it. Verify DC event 4769 first. Skipped." -Level Warning
            $spnUsers.Add($adUser)
            continue
        }

        # adminCount = 1: the account is, or once was, a member of a protected group
        # (Domain Admins, Administrators, the operator groups) or is krbtgt.
        if ((Get-ADValue -Object $adUser -Name 'adminCount') -eq 1) {
            Write-Log "  [PROTECTED] $name has adminCount = 1: it is or was a member of a protected group. Remove it by hand if that is intended. Skipped." -Level Warning
            $protectedUsers.Add($adUser)
            continue
        }

        $validUsers.Add($adUser)
        Write-Log ('  Found: {0} ({1}, Dept: {2}, LastLogon: {3}, Enabled: {4})' -f $name,
            (Get-ADValue -Object $adUser -Name 'DisplayName'), (Get-ADValue -Object $adUser -Name 'Department'),
            (Get-ADValue -Object $adUser -Name 'LastLogonDate'), (Get-ADValue -Object $adUser -Name 'Enabled'))
    }

    if ($notFound.Count -gt 0) {
        Write-Log "Warning: $($notFound.Count) user(s) not found in AD" -Level Warning
    }
    if ($spnUsers.Count -gt 0) {
        Write-Log "Warning: $($spnUsers.Count) account(s) skipped as SPN targets" -Level Warning
    }
    if ($protectedUsers.Count -gt 0) {
        Write-Log "Warning: $($protectedUsers.Count) account(s) skipped as protected (adminCount = 1)" -Level Warning
    }

    if ($validUsers.Count -eq 0) {
        Write-Log 'No valid users to process' -Level Warning
        return
    }

    # Display summary
    Write-Log '======================================='
    Write-Log 'REMOVAL SUMMARY'
    Write-Log '======================================='
    Write-Log "Users to remove: $($validUsers.Count)"

    $deptCounts = @($validUsers | Where-Object { Get-ADValue -Object $_ -Name 'Department' } |
        Group-Object -Property { Get-ADValue -Object $_ -Name 'Department' } | Sort-Object Count -Descending)
    if ($deptCounts.Count -gt 0) {
        Write-Log ''
        Write-Log 'By Department:'
        foreach ($dept in $deptCounts) {
            Write-Log "  $($dept.Name): $($dept.Count)"
        }
    }

    $enabledCount = @($validUsers | Where-Object { (Get-ADValue -Object $_ -Name 'Enabled') -eq $true }).Count
    Write-Log ''
    Write-Log "WARNING: $enabledCount enabled user(s) will be removed" -Level $(if ($enabledCount -gt 0) { 'Warning' } else { 'Info' })
    Write-Log '======================================='

    # Cap. -Force does not bypass it: the cap is the change-control limit, -Force only
    # skips the typed confirmation below. Under -WhatIf, warn and keep showing the plan.
    if ($validUsers.Count -gt $MaxObjects) {
        $capMessage = ('STOP: {0} accounts would be removed, more than -MaxObjects {1}. Nothing was changed. ' +
                       'Split the list, or rerun with a deliberately higher -MaxObjects after reviewing it.') -f $validUsers.Count, $MaxObjects
        if ($WhatIfPreference) {
            Write-Log "WhatIf: $capMessage" -Level Warning
        }
        else {
            throw $capMessage
        }
    }

    # Before-file: the full objects, written under -WhatIf too (it is a read) and with
    # -WhatIf:$false so the dry run does not swallow it.
    $beforeFile = Join-Path $paths.ExportDir ('Users_before_{0}.json' -f $paths.Timestamp)
    $records = @($validUsers | ForEach-Object { ConvertTo-PlainRecord -User $_ })
    ConvertTo-Json -InputObject $records -Depth 5 |
        Set-Content -LiteralPath $beforeFile -Encoding UTF8 -WhatIf:$false
    Write-Log "Before-file: $beforeFile"
    # Parenthesised concatenation: -f binds tighter than +, see CLAUDE.md.
    Write-Log (("Rollback (needs the Recycle Bin): (Get-Content -Raw '{0}' | ConvertFrom-Json) | " +
                "ForEach-Object {{ Restore-ADObject -Identity `$_.ObjectGUID }}") -f $beforeFile)

    # Additional typed confirmation for large batches
    if (-not $Force -and -not $WhatIfPreference -and $validUsers.Count -gt 10) {
        Write-Host ''
        Write-Host "WARNING: You are about to remove $($validUsers.Count) user accounts!" -ForegroundColor Yellow
        Write-Host "Rollback: Restore-ADObject from $beforeFile" -ForegroundColor Yellow
        $confirmation = Read-Host "Type 'DELETE' to confirm"

        if ($confirmation -ne 'DELETE') {
            Write-Log 'Operation cancelled by user' -Level Warning
            return
        }
    }

    # Process removals
    $successCount = 0
    $failCount = 0

    Write-Log ''
    Write-Log 'Processing removals...'

    foreach ($user in $validUsers) {
        try {
            if ($PSCmdlet.ShouldProcess($user.SamAccountName, 'Remove user account')) {
                Remove-ADUser -Identity $user.DistinguishedName -Confirm:$false -ErrorAction Stop
                Write-Log ("  [OK] Removed: {0} ({1}). Rollback: Restore-ADObject -Identity '{2}'" -f $user.SamAccountName,
                    (Get-ADValue -Object $user -Name 'DisplayName'), $user.ObjectGUID) -Level Success
                $successCount++
            }
        }
        catch {
            Write-Log "  [FAILED] Failed to remove $($user.SamAccountName): $($_.Exception.Message)" -Level Error
            $failCount++
        }
    }

    # Final summary
    Write-Log '======================================='
    Write-Log 'OPERATION COMPLETE'
    Write-Log '======================================='
    Write-Log "Successfully removed: $successCount" -Level Success
    Write-Log "Failed: $failCount" -Level $(if ($failCount -gt 0) { 'Error' } else { 'Info' })
    Write-Log "Skipped (SPN target): $($spnUsers.Count)" -Level $(if ($spnUsers.Count -gt 0) { 'Warning' } else { 'Info' })
    Write-Log "Skipped (protected, adminCount = 1): $($protectedUsers.Count)" -Level $(if ($protectedUsers.Count -gt 0) { 'Warning' } else { 'Info' })
    Write-Log "Not found: $($notFound.Count)" -Level $(if ($notFound.Count -gt 0) { 'Warning' } else { 'Info' })
    Write-Log "Before-file: $beforeFile"
    Write-Log '======================================='

    if ($failCount -eq 0 -and $notFound.Count -eq 0 -and $spnUsers.Count -eq 0 -and $protectedUsers.Count -eq 0) {
        Write-Log 'All operations completed successfully!' -Level Success
    }
    elseif ($successCount -gt 0) {
        Write-Log 'Completed with skipped or failed accounts - review the log' -Level Warning
    }
}
catch {
    $errorMessage = "FATAL: Script execution failed - $($_.Exception.Message)"
    if ($null -ne $paths -and $null -ne $paths.LogFile) {
        Write-Log $errorMessage -Level Error
        Write-Log ('Error at line: {0}' -f $_.InvocationInfo.ScriptLineNumber) -Level Error
        Write-Log ('Stack trace: {0}' -f $_.ScriptStackTrace) -Level Error
    }
    else {
        Write-Host "$(Get-Date -Format o) [Error] $errorMessage" -ForegroundColor Red
    }
    throw
}
