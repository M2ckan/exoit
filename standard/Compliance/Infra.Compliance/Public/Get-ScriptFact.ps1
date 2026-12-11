function Get-ScriptFact {
    <#
    .SYNOPSIS
        Extracts every structural fact the compliance rules need, in one AST pass.

    .DESCRIPTION
        This is the only function in the module that knows about AST types. Rules consume
        the object it returns and never parse anything themselves, which is what makes the
        rules testable without files on disk.

        Never throws on a malformed script: parse errors are reported as a property so a
        broken file is graded rather than skipped.

    .PARAMETER Path
        Path to the .ps1 file to inspect.

    .EXAMPLE
        Get-ScriptFact -Path .\src\Entra\Get-Foo.ps1

    .NOTES
        Author:     Marcus Mattsson
        Compliance: Level 0
        Standalone: No
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [string]$Path
    )

    $tokens = $null
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile(
        $Path, [ref]$tokens, [ref]$parseErrors)

    # --- comment-based help -------------------------------------------------
    $helpKeywords = [System.Collections.Generic.List[string]]::new()
    $help = Get-EffectiveHelpContent -Ast $ast
    if ($null -ne $help) {
        if (-not [string]::IsNullOrWhiteSpace($help.Synopsis))    { $helpKeywords.Add('SYNOPSIS') }
        if (-not [string]::IsNullOrWhiteSpace($help.Description)) { $helpKeywords.Add('DESCRIPTION') }
        if (-not [string]::IsNullOrWhiteSpace($help.Notes))       { $helpKeywords.Add('NOTES') }
    }

    # --- param block --------------------------------------------------------
    $parameters = [System.Collections.Generic.List[string]]::new()
    $cmdletBindingArgs = @{}
    $hasCmdletBinding = $false

    if ($null -ne $ast.ParamBlock) {
        foreach ($parameter in $ast.ParamBlock.Parameters) {
            $parameters.Add($parameter.Name.VariablePath.UserPath)
        }

        $binding = $ast.ParamBlock.Attributes |
            Where-Object { $_.TypeName.Name -eq 'CmdletBinding' } |
            Select-Object -First 1

        if ($null -ne $binding) {
            $hasCmdletBinding = $true
            # SupportsShouldProcess written bare - [CmdletBinding(SupportsShouldProcess)] -
            # has ExpressionOmitted true and an implicit $true. That is the form 161 scripts
            # already use, so mishandling it would misreport half the repository.
            foreach ($namedArgument in $binding.NamedArguments) {
                $value = $true
                if (-not $namedArgument.ExpressionOmitted) {
                    $value = ($namedArgument.Argument.Extent.Text -notmatch '(?i)\$false')
                }
                $cmdletBindingArgs[$namedArgument.ArgumentName] = $value
            }
        }
    }

    # --- commands -----------------------------------------------------------
    $commandAsts = @($ast.FindAll(
        { param($node) $node -is [System.Management.Automation.Language.CommandAst] }, $true))

    $commandsCalled = @(
        $commandAsts |
            ForEach-Object { $_.GetCommandName() } |
            Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
            Select-Object -Unique
    )

    $shouldProcessUse = @($ast.FindAll(
        {
            param($node)
            $node -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and
            $node.Member -is [System.Management.Automation.Language.StringConstantExpressionAst] -and
            $node.Member.Value -in @('ShouldProcess', 'ShouldContinue')
        }, $true))

    # Verbs that change state. Cmdlets on the benign list share a verb but change nothing
    # outside the current process, so including them would flood STD-041 with noise.
    # Tune these lists here; no rule file references them.
    $changeVerb = @(
        'Set', 'New', 'Remove', 'Disable', 'Enable', 'Add', 'Update',
        'Rename', 'Move', 'Reset', 'Grant', 'Revoke', 'Restore',
        'Install', 'Uninstall', 'Restart'
    )
    # Start- and Stop- are too broad as verbs (Start-Sleep, Start-Transcript, Start-Process,
    # Start-Job, Stop-Transcript), so only the named commands count.
    $changeCommand = @(
        'Start-Service', 'Stop-Service', 'Start-ScheduledTask', 'Stop-ScheduledTask',
        'Stop-Computer', 'Stop-Process', 'Start-ADSyncSyncCycle'
    )
    # REST calls change state when the method is not a read. Only a literal -Method is
    # inspected: a method held in a variable cannot be classified, and guessing either way
    # would be wrong half the time.
    $restCommand = @('Invoke-MgGraphRequest', 'Invoke-RestMethod', 'Invoke-WebRequest')
    $readMethod  = @('GET', 'HEAD', 'OPTIONS')
    $benignCommand = @(
        'New-Object', 'New-Item', 'New-TimeSpan', 'New-Guid', 'New-Variable',
        'New-PSSession', 'New-TemporaryFile', 'New-ModuleManifest',
        'Add-Member', 'Add-Type', 'Add-Content',
        'Set-Variable', 'Set-StrictMode', 'Set-Location', 'Set-Content',
        'Remove-Variable', 'Remove-PSSession',
        'Update-TypeData', 'Update-FormatData',
        # Installing a prerequisite module for the current user is bootstrap, not the
        # change the script exists to make. CLAUDE.md requires -Scope CurrentUser for it.
        'Install-Module', 'Install-PSResource', 'Install-PackageProvider'
    )

    # Functions the script defines itself are not state changes, whatever they are called.
    # PowerShell's approved-verb guidance actively encourages New-, Set-, Update- and
    # Remove- for internal helpers, so without this every script with helper functions
    # would drown STD-041. Invoke-GitSync.ps1 alone produced 9 false positives.
    $functionDefinitions = @($ast.FindAll(
        { param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true))
    $localFunctionNames = @($functionDefinitions | ForEach-Object { $_.Name } | Select-Object -Unique)

    $stateChangingCmds = [System.Collections.Generic.List[object]]::new()
    foreach ($commandAst in $commandAsts) {
        $name = $commandAst.GetCommandName()
        if ([string]::IsNullOrWhiteSpace($name)) { continue }
        if ($name -in $benignCommand) { continue }
        if ($name -in $localFunctionNames) { continue }

        $isChange = $false
        if ($name -in $changeCommand) {
            $isChange = $true
        }
        elseif ($name -in $restCommand) {
            $method = Get-LiteralParameterValue -CommandAst $commandAst -ParameterName 'Method'
            if ($null -ne $method -and $method.ToUpperInvariant() -notin $readMethod) { $isChange = $true }
        }
        else {
            $verb = ($name -split '-', 2)[0]
            if ($verb -in $changeVerb) { $isChange = $true }
        }
        if (-not $isChange) { continue }

        $stateChangingCmds.Add([pscustomobject]@{
            Name                = $name
            Line                = $commandAst.Extent.StartLineNumber
            InsideShouldProcess = Test-AstInsideShouldProcess `
                -Node $commandAst -ShouldProcessCall $shouldProcessUse
        })
    }

    # --- preferences and requirements ---------------------------------------
    $hasStrictMode = 'Set-StrictMode' -in $commandsCalled

    $errorActionIsStop = $false
    foreach ($assignment in $ast.FindAll(
            { param($node) $node -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true)) {
        if ($assignment.Left.Extent.Text -eq '$ErrorActionPreference' -and
            $assignment.Right.Extent.Text -match "(?i)^'?`"?Stop'?`"?$") {
            $errorActionIsStop = $true
            break
        }
    }

    $requiresVersion = $null
    $requiresModules = @()
    if ($null -ne $ast.ScriptRequirements) {
        $requiresVersion = $ast.ScriptRequirements.RequiredPSVersion
        if ($null -ne $ast.ScriptRequirements.RequiredModules) {
            $requiresModules = @($ast.ScriptRequirements.RequiredModules | ForEach-Object { $_.Name })
        }
    }

    # --- non-ASCII content --------------------------------------------------
    # Everything inside a script file is English (STD-006). A non-ASCII character in a
    # string or comment is the cheapest reliable signal that a Swedish sentence survived.
    $nonAscii = [System.Collections.Generic.List[object]]::new()
    foreach ($token in $tokens) {
        if ($token.Kind -notin @('StringLiteral', 'StringExpandable', 'Comment')) { continue }
        if ($token.Text -cmatch '[^\x00-\x7F]') {
            $nonAscii.Add([pscustomobject]@{
                Line = $token.Extent.StartLineNumber
                Text = $token.Text.Trim()
            })
        }
    }

    # --- local logging functions --------------------------------------------
    $localLogging = [System.Collections.Generic.List[object]]::new()
    foreach ($function in $functionDefinitions) {
        if ($function.Name -in @('Write-Log', 'Initialize-ScriptPaths', 'Resolve-LoggingHelperPath')) {
            $localLogging.Add([pscustomobject]@{
                Name        = $function.Name
                Line        = $function.Extent.StartLineNumber
                StartOffset = $function.Extent.StartOffset
                EndOffset   = $function.Extent.EndOffset
            })
        }
    }

    # --- fatal error frame --------------------------------------------------
    $hasFatalCatch = $false
    foreach ($try in $ast.FindAll(
            { param($node) $node -is [System.Management.Automation.Language.TryStatementAst] }, $true)) {
        foreach ($catchClause in $try.CatchClauses) {
            if ($catchClause.Extent.Text -cmatch 'FATAL') {
                $hasFatalCatch = $true
                break
            }
        }
        if ($hasFatalCatch) { break }
    }

    # --- output written to a relative path ----------------------------------
    # A relative path resolves against the caller's working directory, which for a script
    # run from a checkout is inside the repository. STD-024 forbids that.
    #
    # Only literal string arguments are inspected. '-Path $paths.ExportDir' is a member
    # expression and is skipped: the tool cannot know what a variable holds, and guessing
    # would produce false positives on the majority of correctly written scripts.
    $outputCommand = @(
        'Export-Csv', 'Export-Clixml', 'Export-Excel', 'Out-File',
        'Set-Content', 'Add-Content'
    )
    $pathParameter = @('Path', 'FilePath', 'LiteralPath')

    $relativeOutputPaths = [System.Collections.Generic.List[object]]::new()
    foreach ($commandAst in $commandAsts) {
        $name = $commandAst.GetCommandName()
        if ($name -notin $outputCommand) { continue }

        for ($i = 0; $i -lt $commandAst.CommandElements.Count - 1; $i++) {
            $element = $commandAst.CommandElements[$i]
            if ($element -isnot [System.Management.Automation.Language.CommandParameterAst]) { continue }
            if ($element.ParameterName -notin $pathParameter) { continue }

            $value = $commandAst.CommandElements[$i + 1]
            if ($value -isnot [System.Management.Automation.Language.StringConstantExpressionAst]) { continue }

            if (-not [System.IO.Path]::IsPathRooted($value.Value)) {
                $relativeOutputPaths.Add([pscustomobject]@{
                    Command = $name
                    Path    = $value.Value
                    Line    = $commandAst.Extent.StartLineNumber
                })
            }
        }
    }

    # --- WhatIf handling ----------------------------------------------------
    # In a SupportsShouldProcess script the caller's -WhatIf propagates into every
    # downstream cmdlet that supports it, the logging write included. Without
    # -WhatIf:$false a dry run emits one "What if: Performing the operation Add Content"
    # line per log entry and buries the actual plan.
    $logWriteCommand = @('Add-Content', 'Set-Content', 'Out-File')

    $logWritesWithoutWhatIfFalse = [System.Collections.Generic.List[object]]::new()
    foreach ($commandAst in $commandAsts) {
        $name = $commandAst.GetCommandName()
        if ($name -notin $logWriteCommand) { continue }
        if ($commandAst.Extent.Text -match '(?i)-WhatIf\s*:\s*\$false') { continue }

        # Only writes that are actually logging. A Set-Content that writes a README is the
        # script's real work and SHOULD honour -WhatIf, so flagging it would be backwards.
        # Logging writes are recognised by their target: $LogFile, $script:LogFile or
        # $paths.LogFile.
        if ($commandAst.Extent.Text -notmatch '(?i)\$(script:)?([A-Za-z]+\.)?LogFile\b') { continue }

        $logWritesWithoutWhatIfFalse.Add([pscustomobject]@{
            Command = $name
            Line    = $commandAst.Extent.StartLineNumber
        })
    }

    $referencesWhatIfPreference = @($ast.FindAll(
        {
            param($node)
            $node -is [System.Management.Automation.Language.VariableExpressionAst] -and
            $node.VariablePath.UserPath -eq 'WhatIfPreference'
        }, $true)).Count -gt 0

    # --- generated block ----------------------------------------------------
    $rawContent = Get-Content -LiteralPath $Path -Raw -ErrorAction SilentlyContinue
    if ($null -eq $rawContent) { $rawContent = '' }
    $embeddedBlock = Get-EmbeddedLoggingBlock -Content $rawContent

    [pscustomobject]@{
        Path              = $Path
        ParseErrors       = @($parseErrors)
        HelpKeywords      = $helpKeywords.ToArray()
        Declaration       = Get-ScriptDeclaration -Path $Path
        HasCmdletBinding  = $hasCmdletBinding
        CmdletBindingArgs = $cmdletBindingArgs
        Parameters        = $parameters.ToArray()
        CommandsCalled    = $commandsCalled
        ShouldProcessUse  = $shouldProcessUse
        StateChangingCmds = $stateChangingCmds.ToArray()
        LocalFunctionNames = $localFunctionNames

        HasStrictMode               = $hasStrictMode
        ErrorActionPreferenceIsStop = $errorActionIsStop
        RequiresVersion             = $requiresVersion
        RequiresModules             = $requiresModules
        NonAsciiStrings             = $nonAscii.ToArray()
        LocalLoggingFunctions       = $localLogging.ToArray()
        EmbeddedBlock               = $embeddedBlock
        HasFatalCatch               = $hasFatalCatch
        RelativeOutputPaths         = $relativeOutputPaths.ToArray()
        LogWritesWithoutWhatIfFalse = $logWritesWithoutWhatIfFalse.ToArray()
        ReferencesWhatIfPreference  = $referencesWhatIfPreference
    }
}
