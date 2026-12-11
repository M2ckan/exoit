function Test-AstInsideShouldProcess {
    <#
    .SYNOPSIS
        Decides whether an AST node is guarded by a ShouldProcess call.

    .DESCRIPTION
        Walks upwards from the node through its parents and recognises three shapes:

        1. The node sits in the body of an if clause whose condition calls ShouldProcess
           without negating it: if ($PSCmdlet.ShouldProcess(...)) { <node> }. The call may
           be part of an -and chain. A negated condition does NOT guard its body, because
           if (-not $PSCmdlet.ShouldProcess(...)) { Remove-X } runs the change exactly when
           the operator declined it.

        2. The node sits in the else clause of an if whose single condition is a negated
           ShouldProcess call: if (-not $PSCmdlet.ShouldProcess(...)) { skip } else { <node> }.

        3. An earlier statement in the same block, or in any enclosing block, is an early
           exit of the form if (-not $PSCmdlet.ShouldProcess(...)) { return | continue |
           break | throw | exit }. Everything after it in that block runs only when the
           operator approved, so the node is guarded.

        Offsets are compared rather than object identity because a clause's condition and
        body are separate AST subtrees, and extent comparison is the reliable way to place
        a node in one or the other. A node inside the condition itself is never guarded by
        that condition.

    .PARAMETER Node
        The AST node to place.

    .PARAMETER ShouldProcessCall
        Every ShouldProcess or ShouldContinue invocation found in the script.

    .EXAMPLE
        Test-AstInsideShouldProcess -Node $commandAst -ShouldProcessCall $calls

    .NOTES
        Author:     Marcus Mattsson
        Compliance: Level 0
        Standalone: No
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [System.Management.Automation.Language.Ast]$Node,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Management.Automation.Language.Ast[]]$ShouldProcessCall
    )

    if ($ShouldProcessCall.Count -eq 0) { return $false }

    $current = $Node.Parent
    while ($null -ne $current) {

        if ($current -is [System.Management.Automation.Language.IfStatementAst]) {
            foreach ($clause in $current.Clauses) {
                $guard = Get-ShouldProcessGuard -Condition $clause.Item1 -ShouldProcessCall $ShouldProcessCall
                if ($null -eq $guard) { continue }
                if ($guard.Negated) { continue }

                if (Test-AstWithin -Inner $Node -Outer $clause.Item2) { return $true }
            }

            if ($null -ne $current.ElseClause -and $current.Clauses.Count -eq 1) {
                $guard = Get-ShouldProcessGuard -Condition $current.Clauses[0].Item1 -ShouldProcessCall $ShouldProcessCall
                if ($null -ne $guard -and $guard.Negated -and
                    (Test-AstWithin -Inner $Node -Outer $current.ElseClause)) {
                    return $true
                }
            }
        }
        elseif ($current -is [System.Management.Automation.Language.StatementBlockAst] -or
                $current -is [System.Management.Automation.Language.NamedBlockAst]) {

            foreach ($statement in $current.Statements) {
                # Only statements that end before the node can gate it.
                if ($statement.Extent.EndOffset -gt $Node.Extent.StartOffset) { break }
                if ($statement -isnot [System.Management.Automation.Language.IfStatementAst]) { continue }
                if ($statement.Clauses.Count -ne 1 -or $null -ne $statement.ElseClause) { continue }

                $guard = Get-ShouldProcessGuard -Condition $statement.Clauses[0].Item1 -ShouldProcessCall $ShouldProcessCall
                if ($null -eq $guard -or -not $guard.Negated) { continue }

                if (Test-StatementBlockExits -Block $statement.Clauses[0].Item2) { return $true }
            }
        }

        $current = $current.Parent
    }

    return $false
}

function Get-ShouldProcessGuard {
    <#
    .SYNOPSIS
        Finds a ShouldProcess call inside an if condition and reports whether it is negated.

    .DESCRIPTION
        Returns $null when no known ShouldProcess call lies within the condition's extent.
        Otherwise returns an object with Negated set when the call sits under a -not or !
        unary operator anywhere between itself and the condition root.

    .PARAMETER Condition
        The condition expression (Item1 of an if clause).

    .PARAMETER ShouldProcessCall
        Every ShouldProcess or ShouldContinue invocation found in the script.

    .EXAMPLE
        Get-ShouldProcessGuard -Condition $clause.Item1 -ShouldProcessCall $calls

    .NOTES
        Author:     Marcus Mattsson
        Compliance: Level 0
        Standalone: No
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)]
        [System.Management.Automation.Language.Ast]$Condition,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Management.Automation.Language.Ast[]]$ShouldProcessCall
    )

    foreach ($call in $ShouldProcessCall) {
        if (-not (Test-AstWithin -Inner $call -Outer $Condition)) { continue }

        $negated = $false
        $walker = $call.Parent
        while ($null -ne $walker -and $walker.Extent.StartOffset -ge $Condition.Extent.StartOffset -and
               $walker.Extent.EndOffset -le $Condition.Extent.EndOffset) {
            if ($walker -is [System.Management.Automation.Language.UnaryExpressionAst] -and
                $walker.TokenKind -in @(
                    [System.Management.Automation.Language.TokenKind]::Not,
                    [System.Management.Automation.Language.TokenKind]::Exclaim)) {
                $negated = $true
                break
            }
            if ($walker -eq $Condition) { break }
            $walker = $walker.Parent
        }

        return [pscustomobject]@{ Call = $call; Negated = $negated }
    }

    return $null
}

function Test-AstWithin {
    <#
    .SYNOPSIS
        True when the inner node's extent lies within the outer node's extent.

    .PARAMETER Inner
        The node to place.

    .PARAMETER Outer
        The node whose extent may contain it.

    .EXAMPLE
        Test-AstWithin -Inner $commandAst -Outer $clause.Item2

    .NOTES
        Author:     Marcus Mattsson
        Compliance: Level 0
        Standalone: No
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [System.Management.Automation.Language.Ast]$Inner,

        [Parameter(Mandatory)]
        [System.Management.Automation.Language.Ast]$Outer
    )

    $Inner.Extent.StartOffset -ge $Outer.Extent.StartOffset -and
    $Inner.Extent.EndOffset   -le $Outer.Extent.EndOffset
}

function Test-StatementBlockExits {
    <#
    .SYNOPSIS
        True when a statement block ends by leaving the current flow.

    .DESCRIPTION
        Recognises return, continue, break, throw and exit as the last statement. A block
        that logs and then continues still counts; a block that only logs does not.

    .PARAMETER Block
        The statement block to inspect (Item2 of an if clause).

    .EXAMPLE
        Test-StatementBlockExits -Block $clause.Item2

    .NOTES
        Author:     Marcus Mattsson
        Compliance: Level 0
        Standalone: No
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [System.Management.Automation.Language.StatementBlockAst]$Block
    )

    if ($Block.Statements.Count -eq 0) { return $false }
    $last = $Block.Statements[$Block.Statements.Count - 1]

    $last -is [System.Management.Automation.Language.ReturnStatementAst]   -or
    $last -is [System.Management.Automation.Language.ContinueStatementAst] -or
    $last -is [System.Management.Automation.Language.BreakStatementAst]    -or
    $last -is [System.Management.Automation.Language.ThrowStatementAst]    -or
    $last -is [System.Management.Automation.Language.ExitStatementAst]
}
