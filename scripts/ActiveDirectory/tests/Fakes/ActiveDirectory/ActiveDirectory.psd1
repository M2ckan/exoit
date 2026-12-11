@{
    # Test double for the RSAT ActiveDirectory module. Lets scripts with
    # '#Requires -Modules ActiveDirectory' run under Pester on a machine without RSAT.
    # Every cmdlet records its call in $global:adCalls and reads its data from $global:ad*.
    RootModule        = 'ActiveDirectory.psm1'
    ModuleVersion     = '0.0.1'
    GUID              = '1f7d9c7e-4a1b-4b4e-9c6f-6f0e3b1d2a10'
    Author            = 'Marcus Mattsson'
    Description       = 'Fake ActiveDirectory module for Pester tests. Never install for real use.'
    FunctionsToExport = @(
        'Get-ADComputer', 'Disable-ADAccount', 'Enable-ADAccount', 'Set-ADComputer',
        'Remove-ADComputer', 'Get-ADOptionalFeature', 'Get-ADUser', 'Remove-ADUser',
        'Restore-ADObject'
    )
}
