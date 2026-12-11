function Get-LiteralParameterValue {
    <#
    .SYNOPSIS
        Returns the literal string value given to a named parameter, or $null.

    .DESCRIPTION
        Handles -Name Value, -Name:Value and -Name 'Value'. A value that is a variable,
        an expression or absent returns $null: the caller cannot know what it holds.

    .PARAMETER CommandAst
        The command to inspect.

    .PARAMETER ParameterName
        The parameter name without the leading dash.

    .EXAMPLE
        Get-LiteralParameterValue -CommandAst $commandAst -ParameterName 'Method'

    .NOTES
        Author:     Marcus Mattsson
        Compliance: Level 0
        Standalone: No
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [System.Management.Automation.Language.CommandAst]$CommandAst,

        [Parameter(Mandatory)]
        [string]$ParameterName
    )

    $elements = $CommandAst.CommandElements
    for ($i = 0; $i -lt $elements.Count; $i++) {
        $element = $elements[$i]
        if ($element -isnot [System.Management.Automation.Language.CommandParameterAst]) { continue }
        if ($element.ParameterName -ne $ParameterName) { continue }

        $value = $element.Argument
        if ($null -eq $value -and $i -lt $elements.Count - 1) { $value = $elements[$i + 1] }

        if ($value -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
            return $value.Value
        }
        return $null
    }
    return $null
}
