@{
    RootModule        = 'Infra.Compliance.psm1'
    ModuleVersion     = '1.0.0'
    GUID              = '2f1b6c84-4d3a-4c2e-9a7f-8c5e1d0b3a96'
    Author            = 'Marcus Mattsson'
    Description       = 'Grades PowerShell scripts against docs/SCRIPT_STANDARD.md.'
    PowerShellVersion = '7.0'

    # Explicit list, never '*'. A wildcard would export the private helpers too.
    FunctionsToExport = @(
        'Format-ComplianceReport'
        'Get-ComplianceRule'
        'Get-ComplianceTarget'
        'Get-LoggingBodyHash'
        'Get-LoggingContract'
        'Get-ScriptDeclaration'
        'Get-ScriptFact'
        'Test-ComplianceRule'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
}
