#Requires -Version 5.1

<#
.SYNOPSIS
    Pitfall 3: Get-ItemProperty expands REG_EXPAND_SZ values in the calling process.

.DESCRIPTION
    Windows only. Get-ItemProperty returns a REG_EXPAND_SZ value with its environment variables
    already expanded, using the environment of the process that makes the call. When the caller
    is not the user whose settings are read, %USERPROFILE%\AppData\Local resolves to the caller's
    profile and looks like a redirected folder. Reading the raw value with
    DoNotExpandEnvironmentNames returns the stored text.

    This is a local simulation. It creates a value of type ExpandString under a key named
    HKCU:\Software\exoit-pitfall-<guid>, sets USERPROFILE in this process to a different
    location to play the caller, reads the value both ways, and in a finally block closes the
    key handle, removes the key and restores USERPROFILE. If the key cannot be created the script
    stops with an error; if it cannot be removed a warning with the key path follows the result.
    A real case is a remoting session that reads another user's registry hive; that is not
    reproduced here, only the expansion step is.

    Writes two objects with the properties Form (wrong, then right) and Value (string). Writes
    nothing outside the temporary key. Everything runs in a child scope, so nothing is left
    behind in the calling session, also when the script is dot-sourced.

.EXAMPLE
    pwsh -NoProfile -File .\03-reg-expand-sz.ps1

    Form  Value
    ----  -----
    wrong C:\Users\someone-else\AppData\Local
    right %USERPROFILE%\AppData\Local

.LINK
    https://learn.microsoft.com/en-us/dotnet/api/microsoft.win32.registrykey.getvalue

.NOTES
    Author:   Marcus Mattsson
    Verified: 2026-12-11, PowerShell 7.6.11, Windows 10.0.26300
    Verified: 2026-12-11, Windows PowerShell 5.1.26100.9711, Windows 10.0.26300
    Output in both engines: wrong = 'C:\Users\someone-else\AppData\Local',
    right = '%USERPROFILE%\AppData\Local'
#>

& {
    $path = 'HKCU:\Software\exoit-pitfall-{0}' -f ([guid]::NewGuid().ToString('N'))
    $saved = $env:USERPROFILE
    $key = $null
    try {
        $null = New-Item -Path $path -ErrorAction Stop
        $null = New-ItemProperty -Path $path -Name 'Local AppData' -PropertyType ExpandString -Value '%USERPROFILE%\AppData\Local' -ErrorAction Stop
        $env:USERPROFILE = 'C:\Users\someone-else'

        # The pitfall: the value comes back already expanded with the caller's USERPROFILE.
        $wrong = (Get-ItemProperty -Path $path -ErrorAction Stop).'Local AppData'

        $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($path.Substring('HKCU:\'.Length))
        $right = $key.GetValue('Local AppData', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    }
    finally {
        if ($key) { $key.Close() }
        $env:USERPROFILE = $saved
        if (Test-Path -Path $path) {
            try { Remove-Item -Path $path -Recurse -ErrorAction Stop }
            catch { Write-Warning ('The temporary key {0} could not be removed: {1}' -f $path, $_.Exception.Message) }
        }
    }

    [pscustomobject]@{ Form = 'wrong'; Value = $wrong }
    [pscustomobject]@{ Form = 'right'; Value = $right }
}
