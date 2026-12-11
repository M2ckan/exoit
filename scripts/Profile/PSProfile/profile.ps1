#Requires -Version 7.2

<#
.SYNOPSIS
    Example PowerShell profile that loads the fuzzy search commands.

.DESCRIPTION
    A minimal profile for use with Install-ProfileStub.ps1. The stub that script writes
    into your real profile does nothing except dot-source this file, so every machine
    that has the stub loads the same profile from your repository.

    Install-ProfileStub.ps1 looks for PSProfile\profile.ps1 beside itself. If this file is
    named profile.example.ps1, copy it to profile.ps1 in the same folder. To keep the
    profile elsewhere, point the environment variable MM_PROFILE_PATH at the file.

    This file loads Search.ps1, which defines the commands g, fs and s. Their aliases are
    set globally and replace any alias of the same name you already have. Add your own
    profile content below the dot-source line.

.EXAMPLE
    . .\profile.ps1

    Loads the search commands into the current session, as the stub does at start.

.NOTES
    Author:     Marcus Mattsson
    Compliance: Level 0; ignore STD-002 (dot-sourced by the session profile: a CmdletBinding param block would turn it into an advanced script); ignore STD-003 (Set-StrictMode here would apply to every interactive session); ignore STD-004 ($ErrorActionPreference = 'Stop' here would apply to every interactive session)
    Standalone: No
#>

. (Join-Path $PSScriptRoot 'Search.ps1')
