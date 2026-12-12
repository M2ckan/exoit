#Requires -Version 7.0
#Requires -Modules ExchangeOnlineManagement, Microsoft.Graph.Authentication

<#
.SYNOPSIS
    Read-only inventory of everything that depends on SMTP AUTH (client submission) in an
    Exchange Online tenant, as the consumer check before SMTP AUTH is disabled.

.DESCRIPTION
    SMTP AUTH is controlled by an organization-wide setting (Set-TransportConfig
    -SmtpClientAuthenticationDisabled) and a per-mailbox override (Set-CASMailbox
    -SmtpClientAuthenticationDisabled). On the mailbox, $false = enabled, $true = disabled
    and $null = follow the organization. The mailbox value wins over the organization value:
    https://learn.microsoft.com/exchange/clients-and-mobile-in-exchange-online/authenticated-client-smtp-submission

    The setting controls the protocol, not the authentication method, so disabling it also
    stops OAuth clients (apps with SMTP.SendAsApp or SMTP.Send). Those never appear as a
    basic-auth user sign-in, which is why this script checks consents as well as sign-ins.

    The script reads, and changes nothing:

    1. Organization: TransportConfig.SmtpClientAuthenticationDisabled, the default
       authentication policy and AllowBasicAuthSmtp on every authentication policy.
    2. Mailboxes with an explicit per-mailbox value. Mailboxes set to $false keep SMTP AUTH
       after an organization-wide disable and must be reviewed one by one.
    3. Entra sign-ins with clientAppUsed 'Authenticated SMTP' for the last -Days days,
       summarised as:
       - successful sign-ins per user and IP (the real consumers)
       - error 53003 per user: blocked by Conditional Access AFTER the password was accepted.
         For a legacy protocol this means the password is valid; treat it as compromised
       - error 50053 (smart lockout) and 50126 (bad password) per user: spray pressure
    4. Service principals holding the application role SMTP.SendAsApp on Office 365 Exchange
       Online, and delegated grants containing SMTP.Send on Exchange Online or Microsoft Graph.

    Output (all under <ExportRoot>\Get-SmtpClientAuthInventory\yyyyMMdd\):
    - SmtpAuth_Organization_<ts>.json
    - SmtpAuth_MailboxOverrides_<ts>.csv
    - SmtpAuth_SignIns_<ts>.csv            (every sign-in row)
    - SmtpAuth_Consumers_<ts>.csv          (successful sign-ins per user and IP)
    - SmtpAuth_ValidPassword_<ts>.csv      (error 53003 per user)
    - SmtpAuth_SprayPressure_<ts>.csv      (50053 and 50126 per user)
    - SmtpAuth_AppConsents_<ts>.csv

.PARAMETER Days
    Number of days of sign-in history to read. Default 30, which is also the retention of
    Entra sign-in logs with P1/P2.

.PARAMETER LogRoot
    Root for log files.

.PARAMETER ExportRoot
    Root for exports.

.PARAMETER ReportRoot
    Root for reports. Not used by this script; accepted for compatibility with the shared logging block.

.EXAMPLE
    Connect-ExchangeOnline; Connect-MgGraph -Scopes AuditLog.Read.All, Directory.Read.All
    .\Get-SmtpClientAuthInventory.ps1
    Reads the last 30 days and writes the exports listed above.

.NOTES
    Author:     Marcus Mattsson
    Compliance: Level 1
    Standalone: Yes

    Required roles: Global Reader (or Security Reader plus View-Only Organization Management)
    Graph scopes:   AuditLog.Read.All, Directory.Read.All

    The sign-in query uses Microsoft Graph v1.0 auditLogs/signIns, which returns sign-ins
    that are interactive in nature (a user name and password passed in the request) and
    successful federated sign-ins. A client that authenticates to SMTP with OAuth and
    renews with a refresh token produces non-interactive sign-ins, which this query does
    not return, so absence from this report does not prove that nothing uses SMTP AUTH.
    Sources: Microsoft Learn, "List signIns" (Graph v1.0) and "How to analyze activity
    logs with Microsoft Graph". This limit follows from the documentation and has not been
    confirmed by a run.

    Commercial cloud only. The check for an existing Exchange Online session matches the
    commercial endpoint, the Exchange reconnect passes no environment name, and the Graph
    requests go to the commercial endpoint (graph.microsoft.com), so the script is not
    suitable for sovereign clouds as written.
#>

[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Console echo of the log line and the fatal-error fallback when logging itself failed; the host display is the intended output')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Generated Infra.Logging block, see the script standard')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'Generated Infra.Logging block, see the script standard')]
[CmdletBinding()]
param(
    [ValidateRange(1, 30)]
    [int]$Days = 30,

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

function Get-GraphPaged {
    # Follows @odata.nextLink and writes every item of a Graph collection to the pipeline.
    # Callers wrap the call in @() so that zero or one item still gives an array.
    param([Parameter(Mandatory)][string]$Uri)
    $items = [System.Collections.Generic.List[object]]::new()
    $next = $Uri
    while ($next) {
        $page = Invoke-MgGraphRequest -Method GET -Uri $next -OutputType PSObject
        foreach ($v in @($page.value)) { $items.Add($v) }
        $next = if ($page.PSObject.Properties.Name -contains '@odata.nextLink') { $page.'@odata.nextLink' } else { $null }
    }
    $items
}

$paths = $null
try {
    $paths = Initialize-ScriptPaths -LogRoot $LogRoot -ExportRoot $ExportRoot -ReportRoot $ReportRoot
    $ts = $paths.Timestamp
    Write-Log '=== SMTP AUTH inventory started (read-only) ===' -Level Info

    # --- Connections -------------------------------------------------------------------
    $scopes = @('AuditLog.Read.All', 'Directory.Read.All')
    $context = Get-MgContext
    if (-not $context -or @($scopes | Where-Object { $_ -notin $context.Scopes }).Count -gt 0) {
        Connect-MgGraph -Scopes $scopes -NoWelcome
        $context = Get-MgContext
    }
    Write-Log "Graph: $($context.Account) in tenant $($context.TenantId)" -Level Info

    $exo = Get-ConnectionInformation -ErrorAction SilentlyContinue |
        Where-Object { $_.State -eq 'Connected' -and $_.ConnectionUri -like '*outlook.office365.com*' }
    if (-not $exo) { Connect-ExchangeOnline -ShowBanner:$false }
    $exo = @(Get-ConnectionInformation | Where-Object State -eq 'Connected')[0]
    Write-Log "Exchange Online: $($exo.UserPrincipalName) in tenant $($exo.TenantID)" -Level Info
    if ($exo.TenantID -and $context.TenantId -and $exo.TenantID -ne $context.TenantId) {
        throw "Graph ($($context.TenantId)) and Exchange Online ($($exo.TenantID)) are connected to different tenants"
    }

    # --- 1. Organization -----------------------------------------------------------------
    $transport = Get-TransportConfig
    $orgConfig = Get-OrganizationConfig
    $authPolicies = @(Get-AuthenticationPolicy | Select-Object Name, AllowBasicAuthSmtp)
    $org = [ordered]@{
        ReadAt                           = (Get-Date).ToString('o')
        SmtpClientAuthenticationDisabled = $transport.SmtpClientAuthenticationDisabled
        DefaultAuthenticationPolicy      = $orgConfig.DefaultAuthenticationPolicy
        AuthenticationPolicies           = $authPolicies
    }
    $org | ConvertTo-Json -Depth 4 |
        Out-File -FilePath (Join-Path $paths.ExportDir "SmtpAuth_Organization_$ts.json") -Encoding UTF8
    $orgState = if ($transport.SmtpClientAuthenticationDisabled) { 'DISABLED' } else { 'ENABLED' }
    Write-Log "Organization: SMTP AUTH $orgState (SmtpClientAuthenticationDisabled=$($transport.SmtpClientAuthenticationDisabled))" -Level Info
    Write-Log "Default authentication policy: '$($orgConfig.DefaultAuthenticationPolicy)', policies: $($authPolicies.Count)" -Level Info

    # --- 2. Mailbox overrides ------------------------------------------------------------
    Write-Log 'Reading CAS mailbox settings for all mailboxes (can take a few minutes)' -Level Info
    $cas = @(Get-CASMailbox -ResultSize Unlimited |
        Select-Object Identity, PrimarySmtpAddress, SmtpClientAuthenticationDisabled)
    if ($cas.Count -eq 0) { throw 'Get-CASMailbox returned no mailboxes; refusing to report an empty override list' }
    $overrides = @($cas | Where-Object { $null -ne $_.SmtpClientAuthenticationDisabled } | ForEach-Object {
        [pscustomobject]@{
            PrimarySmtpAddress               = $_.PrimarySmtpAddress
            SmtpClientAuthenticationDisabled = $_.SmtpClientAuthenticationDisabled
            Effect                           = if ($_.SmtpClientAuthenticationDisabled) { 'Disabled (override)' } else { 'Enabled (override, survives an org-wide disable)' }
        }
    })
    $overrides | Export-Csv -Path (Join-Path $paths.ExportDir "SmtpAuth_MailboxOverrides_$ts.csv") -NoTypeInformation -Encoding UTF8 -Delimiter ';'
    $explicitOn = @($overrides | Where-Object { $_.SmtpClientAuthenticationDisabled -eq $false })
    Write-Log "Mailboxes read: $($cas.Count). Explicit overrides: $($overrides.Count), of which explicitly enabled: $($explicitOn.Count)" -Level Info
    foreach ($m in $explicitOn) { Write-Log "  Explicitly enabled: $($m.PrimarySmtpAddress)" -Level Warning }

    # --- 3. Sign-ins ---------------------------------------------------------------------
    $since = (Get-Date).ToUniversalTime().AddDays(-$Days).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $filter = "clientAppUsed eq 'Authenticated SMTP' and createdDateTime ge $since"
    $select = 'createdDateTime,userPrincipalName,ipAddress,status,conditionalAccessStatus,location'
    $uri = 'https://graph.microsoft.com/v1.0/auditLogs/signIns?$top=999&$select=' + $select +
           '&$filter=' + [uri]::EscapeDataString($filter)
    Write-Log "Reading SMTP AUTH sign-ins since $since" -Level Info
    $raw = @(Get-GraphPaged -Uri $uri)
    $signIns = @($raw | ForEach-Object {
        [pscustomobject]@{
            CreatedDateTime   = $_.createdDateTime
            UserPrincipalName = $_.userPrincipalName
            IpAddress         = $_.ipAddress
            Country           = if ($_.location) { $_.location.countryOrRegion } else { '' }
            ErrorCode         = [int]$_.status.errorCode
            FailureReason     = $_.status.failureReason
            CAStatus          = $_.conditionalAccessStatus
        }
    })
    $signIns | Export-Csv -Path (Join-Path $paths.ExportDir "SmtpAuth_SignIns_$ts.csv") -NoTypeInformation -Encoding UTF8 -Delimiter ';'
    Write-Log "SMTP AUTH sign-in rows: $($signIns.Count)" -Level Info

    $consumers = @($signIns | Where-Object ErrorCode -eq 0 | Group-Object UserPrincipalName, IpAddress | ForEach-Object {
        $first = $_.Group[0]
        [pscustomobject]@{
            UserPrincipalName = $first.UserPrincipalName
            IpAddress         = $first.IpAddress
            Country           = $first.Country
            Successes         = $_.Count
            LastSuccess       = ($_.Group | Sort-Object CreatedDateTime -Descending)[0].CreatedDateTime
        }
    } | Sort-Object UserPrincipalName)
    $consumers | Export-Csv -Path (Join-Path $paths.ExportDir "SmtpAuth_Consumers_$ts.csv") -NoTypeInformation -Encoding UTF8 -Delimiter ';'
    Write-Log "Successful SMTP AUTH consumers (user + IP): $($consumers.Count)" -Level Info
    foreach ($c in $consumers) { Write-Log "  $($c.UserPrincipalName) from $($c.IpAddress) ($($c.Country)): $($c.Successes) successes, last $($c.LastSuccess)" -Level Info }

    $validPassword = @($signIns | Where-Object ErrorCode -eq 53003 | Group-Object UserPrincipalName | ForEach-Object {
        [pscustomobject]@{
            UserPrincipalName = $_.Name
            Count             = $_.Count
            SourceIps         = (@($_.Group.IpAddress | Sort-Object -Unique) -join ', ')
            LastSeen          = ($_.Group | Sort-Object CreatedDateTime -Descending)[0].CreatedDateTime
        }
    } | Sort-Object Count -Descending)
    $validPassword | Export-Csv -Path (Join-Path $paths.ExportDir "SmtpAuth_ValidPassword_$ts.csv") -NoTypeInformation -Encoding UTF8 -Delimiter ';'
    if ($validPassword.Count -gt 0) {
        Write-Log "Accounts with error 53003 over SMTP AUTH (password accepted, then blocked by CA): $($validPassword.Count). Treat these passwords as compromised" -Level Warning
        foreach ($v in $validPassword) { Write-Log "  $($v.UserPrincipalName): $($v.Count) times, from $($v.SourceIps)" -Level Warning }
    }
    else { Write-Log 'No 53003 results over SMTP AUTH' -Level Success }

    $spray = @($signIns | Where-Object { $_.ErrorCode -in 50053, 50126 } | Group-Object UserPrincipalName | ForEach-Object {
        [pscustomobject]@{
            UserPrincipalName = $_.Name
            Lockouts50053     = @($_.Group | Where-Object ErrorCode -eq 50053).Count
            BadPassword50126  = @($_.Group | Where-Object ErrorCode -eq 50126).Count
            DistinctIps       = @($_.Group.IpAddress | Sort-Object -Unique).Count
        }
    } | Sort-Object Lockouts50053 -Descending)
    $spray | Export-Csv -Path (Join-Path $paths.ExportDir "SmtpAuth_SprayPressure_$ts.csv") -NoTypeInformation -Encoding UTF8 -Delimiter ';'
    Write-Log "Accounts under spray pressure (50053/50126): $($spray.Count)" -Level Info

    # --- 4. App consents -----------------------------------------------------------------
    $resources = @(
        @{ AppId = '00000002-0000-0ff1-ce00-000000000000'; Name = 'Office 365 Exchange Online' },
        @{ AppId = '00000003-0000-0000-c000-000000000000'; Name = 'Microsoft Graph' }
    )
    $consents = [System.Collections.Generic.List[object]]::new()
    foreach ($r in $resources) {
        $sp = @(Get-GraphPaged -Uri "https://graph.microsoft.com/v1.0/servicePrincipals?`$filter=appId eq '$($r.AppId)'&`$select=id,appRoles")
        if ($sp.Count -eq 0) { Write-Log "Resource service principal not found: $($r.Name)" -Level Warning; continue }
        $resourceId = $sp[0].id

        $role = @($sp[0].appRoles | Where-Object value -eq 'SMTP.SendAsApp')
        if ($role.Count -gt 0) {
            $assigned = @(Get-GraphPaged -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$resourceId/appRoleAssignedTo?`$top=999")
            foreach ($a in @($assigned | Where-Object appRoleId -eq $role[0].id)) {
                $consents.Add([pscustomobject]@{
                    Resource = $r.Name; Type = 'Application'; Permission = 'SMTP.SendAsApp'
                    Principal = $a.principalDisplayName; PrincipalId = $a.principalId; Scope = 'All mailboxes unless limited by Exchange RBAC for Applications'
                })
            }
        }

        $grants = @(Get-GraphPaged -Uri "https://graph.microsoft.com/v1.0/oauth2PermissionGrants?`$filter=resourceId eq '$resourceId'&`$top=999")
        foreach ($g in @($grants | Where-Object { $_.scope -match '(^|\s)SMTP\.Send(\s|$)' })) {
            $client = Invoke-MgGraphRequest -Method GET -OutputType PSObject `
                -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$($g.clientId)?`$select=displayName"
            $consents.Add([pscustomobject]@{
                Resource = $r.Name; Type = 'Delegated'; Permission = 'SMTP.Send'
                Principal = $client.displayName; PrincipalId = $g.clientId
                Scope = if ($g.consentType -eq 'AllPrincipals') { 'All users (admin consent)' } else { "User $($g.principalId)" }
            })
        }
    }
    $consents | Export-Csv -Path (Join-Path $paths.ExportDir "SmtpAuth_AppConsents_$ts.csv") -NoTypeInformation -Encoding UTF8 -Delimiter ';'
    Write-Log "Apps with SMTP.SendAsApp or SMTP.Send: $($consents.Count)" -Level Info
    foreach ($c in $consents) { Write-Log "  $($c.Type) $($c.Permission) on $($c.Resource): $($c.Principal) ($($c.Scope))" -Level Warning }

    Write-Log "Exports: $($paths.ExportDir)" -Level Success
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
finally {
    if ($null -ne $paths) { Write-Log '=== Script completed ===' -Level Info }
}
