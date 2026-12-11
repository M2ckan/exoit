#Requires -Version 7.0

<#
.SYNOPSIS
    Scans files, the git index, a revision range or a text for anything that must not be public.

.DESCRIPTION
    The guard of a public repository. Finds three kinds of things:

      1. Secrets, through gitleaks (required, the scan fails without it).
      2. Generic patterns: GUIDs, e-mail addresses, IPv4 and IPv6 addresses, UNC paths,
         onmicrosoft.com tenants, internal host suffixes (.local .lan .corp .internal),
         Windows SIDs, JWTs, private key blocks, credential assignments, connection
         strings, storage account keys and SAS tokens.
      3. A private denylist: words, domains, hosts, networks and GUIDs that identify
         customers, tenants or infrastructure. The denylist is a .psd1 outside the
         repository, found through -DenylistPath or git config exoit.denylist.

    File contents and the repository-relative path of every scanned file are checked;
    a hit in a path is labelled "(path name)". Commit messages and the author and
    committer identities are scanned too, in -Staged mode (the identity git would use
    for the next commit) and in -Range mode (every commit in the range).

    A hit prints file, line, rule and the matched text. Everything printed (values,
    labels, the not-scanned list and error messages) has every span that a denylist
    entry matches masked to its first character, so the output can be logged without
    repeating a private name; the rest stays readable, so file and line say where to look.

    Text in UTF-8, or in UTF-16 or UTF-32 with a byte order mark, is decoded and scanned.
    A file with a NUL byte in its first 8000 bytes and no byte order mark is read as
    UTF-16 when it has that shape (nearly every other byte zero, the rest printable);
    otherwise it is reported as not scanned (binary). Every file with a NUL byte is also
    scanned once more with its NUL bytes removed, read as UTF-8, so an ASCII name inside
    UTF-32, mostly non-Latin UTF-16, mixed or binary content is still found; such a file is
    still listed as not scanned unless its start and end both decode as text. Submodule
    entries are not scanned. The name of an image or font file (the skipped extensions) is
    not checked by the e-mail rule, so a retina image name (logo, an at sign, 2x) is not an
    address. gitleaks findings show
    the first four characters of the secret only.
    Files with a guarded extension (scr, dll, exe, msi, msix, msu, pfx, p12, cer, crt,
    der, jks, ppk) fail unless their repository-relative path is listed in the file
    .publicsafety-allow at the repository root. (No line in this help block may start
    with a dot: the help parser would read it as a keyword and drop the topic.)

    The scanner fails closed: a missing or malformed denylist, a missing gitleaks, a git
    error, a change list from git that it cannot parse, or any other error while scanning
    is exit code 2 and blocks like a hit. Errors before the denylist is loaded print fixed
    text only (no path, no exception message), since nothing can be masked yet. There
    is no bypass switch. Fix the finding, the denylist or the pattern.

.PARAMETER Path
    One or more files or folders to scan. Folders are scanned recursively, .git excluded.

.PARAMETER Staged
    Scan the files staged in the index of the repository at -RepositoryPath (pre-commit),
    plus the author and committer identity git would record.

.PARAMETER Range
    Scan every commit in a revision range such as origin/main..HEAD (pre-push) against its
    first parent: each file the commit adds, changes, renames or retypes, as it is in that
    commit, so a name added in one commit and removed in a later one is still found. Plus
    the commit messages and the identities. A plain revision scans every commit reachable
    from it, the root commit included. A hit in a file is labelled with the short commit
    id, as abc1234:path:line. All file contents are read through one git process.

.PARAMETER Text
    Scan a string, for example a commit message.

.PARAMETER TextFile
    Scan the content of a file as a text, for example the commit message file (commit-msg hook).

.PARAMETER DenylistPath
    The denylist .psd1. Defaults to git config exoit.denylist of the repository.

.PARAMETER RepositoryPath
    The repository root. Defaults to the top level of the git working tree around the
    first -Path, or the current directory.

.PARAMETER AllowFile
    The binary allow list. Defaults to <RepositoryPath>\.publicsafety-allow.

.EXAMPLE
    .\Test-PublicSafety.ps1 -Path .\scripts

.EXAMPLE
    .\Test-PublicSafety.ps1 -Range origin/main..HEAD

.NOTES
    Author:     Marcus Mattsson
    Compliance: Level 0
    Standalone: Yes
    Exit codes: 0 clean, 1 hits, 2 scanner error. (An unknown or missing parameter is
                reported by PowerShell before the script runs, with its own exit code.)

    Denylist shape:
        @{
            Words    = @('CustomerA')
            Domains  = @('customera.example')
            Hosts    = @('SRV-CUSTA01')
            Networks = @('192.0.2.0/24')
            Guids    = @('<tenant, app or object id>')
            Allow    = @('contoso.com', 'noreply@anthropic.com')
        }
    (The example network is a documentation range: the scanner scans its own help too.)

    Words, Domains and Guids match whole: a letter or a digit on either side makes the
    entry part of a longer name, a hyphen or an underscore does not. In Domains a hyphen
    and an underscore are label characters, so a listed domain is not found inside a
    longer label. A Hosts entry is a prefix: it must not follow a letter or a digit, and
    anything may follow it, so SRV-CUSTA is found in SRV-CUSTA01 and SRV-CUSTAPC.
    A Hosts entry must not end in a hyphen (the scan stops with exit 2 and the entry's
    position). Blank entries are ignored.
#>
[CmdletBinding(DefaultParameterSetName = 'Path')]
param(
    [Parameter(ParameterSetName = 'Path', Mandatory, Position = 0)]
    [string[]]$Path,

    [Parameter(ParameterSetName = 'Staged', Mandatory)]
    [switch]$Staged,

    [Parameter(ParameterSetName = 'Range', Mandatory)]
    [string]$Range,

    [Parameter(ParameterSetName = 'Text', Mandatory)]
    [AllowEmptyString()]
    [string]$Text,

    [Parameter(ParameterSetName = 'TextFile', Mandatory)]
    [string]$TextFile,

    [Parameter()]
    [string]$DenylistPath,

    [Parameter()]
    [string]$RepositoryPath,

    [Parameter()]
    [string]$AllowFile
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
# Until the denylist is loaded nothing can be masked, so errors print fixed text only.
$script:DenylistLoaded = $false

# Any error that is not handled is a failed scan, not a hit: exit 2, as the help promises.
trap {
    if ($script:DenylistLoaded) {
        Write-Host "ERROR: Scanning failed: $(Protect-Text $_.Exception.Message)" -ForegroundColor Red
    }
    else {
        Write-Host ('ERROR: Scanning failed before the denylist was loaded: {0}. The message is not shown; it could hold a private name.' -f $_.Exception.GetType().FullName) -ForegroundColor Red
    }
    exit 2
}

$script:EmptyTree = '4b825dc642cb6eb9a060e54bf8d69288fbee4904'
$script:GuardedExtensions = @('.scr', '.dll', '.exe', '.msi', '.msix', '.msu', '.pfx', '.p12', '.cer', '.crt', '.der', '.jks', '.ppk')
$script:SkippedExtensions = @('.png', '.jpg', '.jpeg', '.gif', '.ico', '.webp', '.woff', '.woff2', '.ttf', '.otf', '.pdf', '.zip', '.7z', '.intunewin')
# Loopback, unspecified, broadcast, the documentation ranges, and the public resolvers that
# appear in every connectivity check (Cloudflare, Google, Quad9).
$script:ExemptIPv4 = @('^127\.', '^0\.0\.0\.0$', '^255\.255\.255\.255$', '^192\.0\.2\.', '^198\.51\.100\.', '^203\.0\.113\.',
                       '^1\.1\.1\.1$', '^1\.0\.0\.1$', '^8\.8\.8\.8$', '^8\.8\.4\.4$', '^9\.9\.9\.9$')
# Values no denylist needs to allow: the null GUID.
$script:BuiltInAllow = @('00000000-0000-0000-0000-000000000000')
$script:IPv4Pattern = '(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])'
# Filled once the denylist is read; used to mask everything the scanner prints.
$script:DenylistRules = @()
$script:DenylistNetworks = @()
$script:BlobReader = $null

function Get-MaskedValue {
    param([string]$Value)
    if ([string]::IsNullOrEmpty($Value)) { return $Value }
    return $Value.Substring(0, 1) + ('*' * ($Value.Length - 1))
}

function Protect-Text {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $mask = [System.Text.RegularExpressions.MatchEvaluator] { param($m) Get-MaskedValue $m.Value }
    foreach ($rule in $script:DenylistRules) { $Text = $rule.Regex.Replace($Text, $mask) }
    if ($script:DenylistNetworks.Count -gt 0) {
        $maskNetwork = [System.Text.RegularExpressions.MatchEvaluator] {
            param($m)
            if ((Test-IPv4Octets $m.Value) -and (Test-InNetwork -Address $m.Value -Networks $script:DenylistNetworks)) { Get-MaskedValue $m.Value }
            else { $m.Value }
        }
        $Text = [regex]::Replace($Text, $script:IPv4Pattern, $maskNetwork)
    }
    return $Text
}

function Stop-Scanner {
    # Message is fixed text. Detail (a path, a revision) is shown only once the denylist is
    # loaded, and then masked.
    param([int]$Code, [string]$Message, [string]$Detail)
    if ($Detail -and $script:DenylistLoaded) { $Message = "$Message $Detail" }
    Write-Host "ERROR: $(Protect-Text $Message)" -ForegroundColor Red
    exit $Code
}

function New-Rule {
    param([string]$Name, [string]$Pattern)
    [pscustomobject]@{ Name = $Name; Regex = [regex]::new($Pattern, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase) }
}

function Get-BuiltInRule {
    @(
        New-Rule 'Guid'             '\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b'
        New-Rule 'Email'            '\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b'
        New-Rule 'IPv4'             $script:IPv4Pattern
        New-Rule 'IPv6'             '(?<![\w:])(?:2[0-9a-f]{3}|fd[0-9a-f]{2}):(?:[0-9a-f]{0,4}:){1,6}[0-9a-f]{0,4}(?![\w:])'
        New-Rule 'UncPath'          '\\\\[\w.-]+\\[\w$.-]+'
        New-Rule 'OnMicrosoft'      '\b[\w-]+\.onmicrosoft\.com\b'
        New-Rule 'InternalHost'     '\b[\w-]+(?:\.[\w-]+)*\.(?:local|lan|corp|internal)\b(?!\.[\w-])'
        New-Rule 'Sid'              '\bS-1-5-21-\d+-\d+-\d+(?:-\d+)?\b'
        New-Rule 'Jwt'              '\beyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]{10,}\b'
        New-Rule 'PrivateKey'       '-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED |DSA )?PRIVATE KEY-----'
        New-Rule 'Credential'       '\b(?:password|passwd|pwd|secret|token|apikey|api_key|client_secret)\s*[=:]\s*[''"][^''"]{4,}[''"]'
        New-Rule 'ConnectionString' '\b(?:Server|Data Source)=[^;]+;.*\b(?:Password|Pwd)=[^;]+'
        New-Rule 'StorageKey'       '\bAccountKey=[A-Za-z0-9+/]{40,}={0,2}'
        New-Rule 'SasToken'         '[?&]sig=[A-Za-z0-9%+/]{20,}'
    )
}

function Get-DenylistRule {
    param([hashtable]$Denylist)
    $rules = @()
    # A letter or a digit next to an entry makes it part of a longer name; a hyphen or an
    # underscore does not, so ACME is found in ACME-PC01 and acme_srv but not in ACMEVILLE.
    # A domain keeps the hyphen and underscore as label characters, so acme.example is not
    # found in my-acme.example. A host entry is a prefix: nothing after it is checked.
    $nameEdge = '[\p{L}\p{N}]'
    $sets = @(
        @{ Name = 'Denylist.Word';   Items = $Denylist.Words;   Before = $nameEdge; After = $nameEdge }
        @{ Name = 'Denylist.Domain'; Items = $Denylist.Domains; Before = '[\w-]';   After = '[\w-]' }
        @{ Name = 'Denylist.Host';   Items = $Denylist.Hosts;   Before = $nameEdge; After = $null }
        @{ Name = 'Denylist.Guid';   Items = $Denylist.Guids;   Before = $nameEdge; After = $nameEdge }
    )
    foreach ($set in $sets) {
        $items = @($set.Items)
        if ($items.Count -eq 0) { continue }
        $alternation = ($items | ForEach-Object { [regex]::Escape($_) }) -join '|'
        $pattern = "(?<!$($set.Before))(?:$alternation)"
        if ($set.After) { $pattern += "(?!$($set.After))" }
        $rules += New-Rule $set.Name $pattern
    }
    return $rules
}

function Resolve-Repository {
    # Runs before the denylist is loaded: messages name the parameter, never the path.
    if ($RepositoryPath) {
        if (-not (Test-Path -LiteralPath $RepositoryPath -PathType Container)) { Stop-Scanner 2 'The -RepositoryPath folder was not found.' }
        return (Resolve-Path -LiteralPath $RepositoryPath).Path
    }
    $start = if ($PSCmdlet.ParameterSetName -eq 'Path') { $Path[0] } else { (Get-Location).Path }
    if (-not (Test-Path -LiteralPath $start)) { Stop-Scanner 2 'The first -Path entry was not found.' }
    if (Test-Path -LiteralPath $start -PathType Leaf) { $start = [System.IO.Path]::GetDirectoryName((Resolve-Path -LiteralPath $start).Path) }
    $top = git -C $start rev-parse --show-toplevel 2>$null
    if ($LASTEXITCODE -eq 0 -and $top) { return (Resolve-Path -LiteralPath $top).Path }
    return (Resolve-Path -LiteralPath $start).Path
}

function Get-Denylist {
    param([string]$Repository)
    $file = $DenylistPath
    if (-not $file) {
        $file = git -C $Repository config --get exoit.denylist 2>$null
        if ($LASTEXITCODE -ne 0) { $file = $null }
    }
    if (-not $file) { Stop-Scanner 2 'No denylist. Pass -DenylistPath or set git config exoit.denylist (tools/Install-Guard.ps1 does).' }
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { Stop-Scanner 2 'The denylist file was not found (from -DenylistPath or git config exoit.denylist).' }
    # An error here can quote the whole file (Import-PowerShellDataFile echoes a dynamic
    # expression with its context), so only the exception type is shown.
    try {
        $data = Import-PowerShellDataFile -LiteralPath $file
        $clean = @{}
        foreach ($key in 'Words', 'Domains', 'Hosts', 'Networks', 'Guids', 'Allow') {
            $list = @(if ($data.ContainsKey($key)) { $data[$key] | ForEach-Object { [string]$_ } })
            if ($key -eq 'Hosts') {
                for ($i = 0; $i -lt $list.Count; $i++) {
                    if (-not [string]::IsNullOrWhiteSpace($list[$i]) -and $list[$i].Trim().EndsWith('-')) {
                        Stop-Scanner 2 "Denylist Hosts entry $($i + 1) (counted from 1) ends in a hyphen. A Hosts entry is a prefix; remove the trailing hyphen."
                    }
                }
            }
            # Blank or whitespace-only entries are ignored in every list.
            $clean[$key] = @($list | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })
        }
    }
    catch {
        Stop-Scanner 2 ('The denylist could not be read: {0}. Fix the file; its content is not shown.' -f $_.Exception.GetType().FullName)
    }
    return $clean
}

function Get-AllowedBinary {
    param([string]$Repository)
    $file = if ($AllowFile) { $AllowFile } else { Join-Path $Repository '.publicsafety-allow' }
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { return @() }
    return @(Get-Content -LiteralPath $file | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') })
}

function ConvertTo-IPv4Number {
    param([string]$Address)
    $bytes = [System.Net.IPAddress]::Parse($Address).GetAddressBytes()
    [Array]::Reverse($bytes)
    return [BitConverter]::ToUInt32($bytes, 0)
}

function Test-IPv4Octets {
    param([string]$Address)
    foreach ($octet in $Address -split '\.') { if ([int]$octet -gt 255) { return $false } }
    return $true
}

function Test-ExemptIPv4 {
    param([string]$Address)
    foreach ($pattern in $script:ExemptIPv4) { if ($Address -match $pattern) { return $true } }
    return $false
}

function Test-InNetwork {
    param([string]$Address, [string[]]$Networks)
    $value = ConvertTo-IPv4Number $Address
    foreach ($cidr in $Networks) {
        if (-not $cidr) { continue }
        $network, $bits = $cidr -split '/', 2
        if (-not $bits) { $bits = 32 }
        # 0xFFFFFFFF is parsed as the int32 -1, so the all-ones mask is written in decimal.
        $mask = [uint32]((([uint64]4294967295) -shl (32 - [int]$bits)) -band [uint64]4294967295)
        if (($value -band $mask) -eq ((ConvertTo-IPv4Number $network) -band $mask)) { return $true }
    }
    return $false
}

function Test-Allowed {
    param([string]$Value, [string[]]$Allow)
    foreach ($entry in $Allow) {
        if (-not $entry) { continue }
        if ($Value -ieq $entry -or $Value -ilike "*@$entry" -or $Value -ilike "*.$entry") { return $true }
    }
    return $false
}

function Find-Hit {
    param([string]$Label, [string[]]$Lines, [object[]]$Rules, [hashtable]$Denylist)
    $hits = [System.Collections.Generic.List[object]]::new()
    # An empty file arrives as $null: no lines, no hits.
    if ($null -eq $Lines) { return $hits }
    for ($i = 0; $i -lt $Lines.Count; $i++) {
        $line = $Lines[$i]
        if ([string]::IsNullOrEmpty($line)) { continue }
        if ($line -match '^\s*Co-Authored-By:') { continue }
        foreach ($rule in $Rules) {
            foreach ($match in $rule.Regex.Matches($line)) {
                $value = $match.Value
                $name = $rule.Name
                if ($name -eq 'IPv4') {
                    if (-not (Test-IPv4Octets $value)) { continue }
                    if (Test-ExemptIPv4 $value) { continue }
                    # A four part version right after "Version(", "Version =" or "Version:" is not an address.
                    if ($line.Substring(0, $match.Index) -match '(?i)version\w*\s*[(=:]\s*[''"]?\s*$') { continue }
                    if (Test-InNetwork -Address $value -Networks $Denylist.Networks) { $name = 'Denylist.Network' }
                }
                if (Test-Allowed -Value $value -Allow (@($Denylist.Allow) + $script:BuiltInAllow)) { continue }
                $hits.Add([pscustomobject]@{ Path = $Label; Line = $i + 1; Rule = $name; Match = $value })
            }
        }
    }
    return $hits
}

function Get-ExtensionKind {
    param([string]$RelativePath)
    $extension = [System.IO.Path]::GetExtension($RelativePath).ToLowerInvariant()
    if ($script:GuardedExtensions -contains $extension) { return 'guarded' }
    if ($script:SkippedExtensions -contains $extension) { return 'skip' }
    return $null
}

function Test-WideTextBom {
    param([byte[]]$Bytes)
    if ($Bytes.Length -lt 2) { return $false }
    # FF FE is UTF-16 LE (and the start of UTF-32 LE), FE FF is UTF-16 BE, 00 00 FE FF is UTF-32 BE.
    if ($Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE) { return $true }
    if ($Bytes[0] -eq 0xFE -and $Bytes[1] -eq 0xFF) { return $true }
    if ($Bytes.Length -ge 4 -and $Bytes[0] -eq 0 -and $Bytes[1] -eq 0 -and $Bytes[2] -eq 0xFE -and $Bytes[3] -eq 0xFF) { return $true }
    return $false
}

function Get-Utf16ByteOrder {
    param([byte[]]$Bytes, [int]$Offset, [int]$Length)
    # UTF-16 without a byte order mark: in nearly every pair one byte is zero (the high byte
    # of a Latin character) and the other is printable. LE puts the zero second, BE first.
    $pairs = [Math]::Floor($Length / 2)
    if ($pairs -lt 1) { return $null }
    $zeroSecond = 0; $zeroFirst = 0; $printFirst = 0; $printSecond = 0
    for ($i = $Offset; $i -lt $Offset + $pairs * 2; $i += 2) {
        $first = $Bytes[$i]; $second = $Bytes[$i + 1]
        if ($second -eq 0) { $zeroSecond++ }
        if ($first -eq 0) { $zeroFirst++ }
        if ($first -ge 32 -or $first -eq 9 -or $first -eq 10 -or $first -eq 13) { $printFirst++ }
        if ($second -ge 32 -or $second -eq 9 -or $second -eq 10 -or $second -eq 13) { $printSecond++ }
    }
    $threshold = 0.9 * $pairs
    if ($zeroSecond -ge $threshold -and $printFirst -ge $threshold) { return 'LE' }
    if ($zeroFirst -ge $threshold -and $printSecond -ge $threshold) { return 'BE' }
    return $null
}

function ConvertFrom-ContentByte {
    param([byte[]]$Bytes)
    # Kind 'text' means the whole file was decoded; 'skip' means it is reported as not
    # scanned. Lines is the decoded text, if any. Stripped is a second view for any file with
    # a NUL byte: the NUL bytes removed and the rest read as UTF-8, so ASCII inside UTF-16,
    # UTF-32, mixed or binary content is still scanned.
    if ($Bytes.Length -eq 0) { return [pscustomobject]@{ Kind = 'text'; Lines = @(); Stripped = $null } }
    $stripped = $null
    if ([Array]::IndexOf($Bytes, [byte]0) -ge 0) {
        $latin1 = [System.Text.Encoding]::Latin1
        $kept = $latin1.GetBytes($latin1.GetString($Bytes).Replace([string][char]0, ''))
        $stripped = @([System.Text.UTF8Encoding]::new($false).GetString($kept) -split "`r?`n")
    }
    $headLength = [Math]::Min(8000, $Bytes.Length)
    if ((Test-WideTextBom $Bytes) -or [Array]::IndexOf($Bytes, [byte]0, 0, $headLength) -lt 0) {
        # The reader honours a UTF-8, UTF-16 or UTF-32 byte order mark and reads UTF-8 without one.
        $reader = [System.IO.StreamReader]::new([System.IO.MemoryStream]::new($Bytes), [System.Text.UTF8Encoding]::new($false), $true)
        try { $content = $reader.ReadToEnd() }
        finally { $reader.Dispose() }
        return [pscustomobject]@{ Kind = 'text'; Lines = @($content -split "`r?`n"); Stripped = $stripped }
    }
    $order = Get-Utf16ByteOrder -Bytes $Bytes -Offset 0 -Length $headLength
    if ($order) {
        $content = [System.Text.UnicodeEncoding]::new($order -eq 'BE', $false).GetString($Bytes)
        # Fully scanned only when the end of the file has the same shape as the start.
        $tailStart = [Math]::Max(0, $Bytes.Length - 8000)
        if ($tailStart % 2 -eq 1) { $tailStart-- }
        $tailOrder = Get-Utf16ByteOrder -Bytes $Bytes -Offset $tailStart -Length ($Bytes.Length - $tailStart)
        $kind = if ($tailOrder -eq $order) { 'text' } else { 'skip' }
        return [pscustomobject]@{ Kind = $kind; Lines = @($content -split "`r?`n"); Stripped = $stripped }
    }
    return [pscustomobject]@{ Kind = 'skip'; Lines = @(); Stripped = $stripped }
}

function Invoke-GitText {
    param([string]$Repository, [string[]]$Arguments)
    # Output read as UTF-8 bytes, not through PowerShell's console decoding.
    $info = [System.Diagnostics.ProcessStartInfo]::new('git')
    foreach ($argument in @('-C', $Repository) + $Arguments) { $info.ArgumentList.Add($argument) }
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.UseShellExecute = $false
    $process = [System.Diagnostics.Process]::Start($info)
    try {
        $buffer = [System.IO.MemoryStream]::new()
        $errorText = $process.StandardError.ReadToEndAsync()
        $process.StandardOutput.BaseStream.CopyTo($buffer)
        $process.WaitForExit()
        $null = $errorText.Result
        $code = $process.ExitCode
    }
    finally { $process.Dispose() }
    if ($code -ne 0) { Stop-Scanner 2 "git $($Arguments -join ' ') failed in $Repository. Fetch first if a remote commit is unknown locally." }
    return [System.Text.UTF8Encoding]::new($false).GetString($buffer.ToArray())
}

function ConvertFrom-RawDiff {
    param([string]$Raw)
    # git --raw -z: ":<old mode> <new mode> <old id> <new id> <status>" NUL path NUL, and for
    # a rename or copy NUL old path NUL new path NUL. git log puts "\x01<commit>" NUL before
    # each commit's entries (the format given by the caller).
    # Anything else fails closed: a list the scanner cannot read is not a clean list.
    $unreadable = 'git produced a change list the scanner does not understand. Nothing was scanned.'
    $entries = [System.Collections.Generic.List[object]]::new()
    $commit = $null
    $tokens = $Raw -split "`0"
    for ($i = 0; $i -lt $tokens.Count; $i++) {
        $token = $tokens[$i].TrimStart("`n")
        if ($token.Length -eq 0) { continue }
        # Compare characters, not strings: a culture-aware StartsWith ignores the \x01 marker.
        if ($token[0] -eq [char]1) {
            $commit = $token.Substring(1)
            if ($commit -notmatch '^[0-9a-f]{40,64}$') { Stop-Scanner 2 $unreadable }
            continue
        }
        if ($token[0] -ne [char]':') { Stop-Scanner 2 $unreadable }
        $fields = $token.Substring(1) -split ' '
        if ($fields.Count -ne 5 -or $fields[3] -notmatch '^[0-9a-f]{40,64}$' -or $fields[4] -notmatch '^[ACDMRTUX]\d*$') { Stop-Scanner 2 $unreadable }
        $pathCount = if ($fields[4] -match '^[RC]') { 2 } else { 1 }
        if ($i + $pathCount -ge $tokens.Count) { Stop-Scanner 2 $unreadable }
        $i += $pathCount
        $entryPath = $tokens[$i]
        if ([string]::IsNullOrEmpty($entryPath)) { Stop-Scanner 2 $unreadable }
        $entries.Add([pscustomobject]@{ Commit = $commit; Mode = $fields[1]; Id = $fields[3]; Path = $entryPath })
    }
    return , $entries
}

function Read-GitBlob {
    param([string]$Repository, [string]$Id)
    # One git cat-file --batch process per scan; each object is read by its declared size.
    if (-not $script:BlobReader) {
        $info = [System.Diagnostics.ProcessStartInfo]::new('git')
        foreach ($argument in @('-C', $Repository, 'cat-file', '--batch')) { $info.ArgumentList.Add($argument) }
        $info.RedirectStandardInput = $true
        $info.RedirectStandardOutput = $true
        $info.RedirectStandardError = $true
        $info.UseShellExecute = $false
        $info.StandardInputEncoding = [System.Text.UTF8Encoding]::new($false)
        $script:BlobReader = [System.Diagnostics.Process]::Start($info)
        $script:BlobReaderErrors = $script:BlobReader.StandardError.ReadToEndAsync()
    }
    $script:BlobReader.StandardInput.Write("$Id`n")
    $script:BlobReader.StandardInput.Flush()
    $stream = $script:BlobReader.StandardOutput.BaseStream
    $header = [System.Text.StringBuilder]::new()
    while (($byte = $stream.ReadByte()) -ne 10) {
        if ($byte -lt 0) { Stop-Scanner 2 'git cat-file --batch ended early' }
        $null = $header.Append([char]$byte)
    }
    if ($header.ToString() -notmatch '^[0-9a-f]+ blob (\d+)$') { Stop-Scanner 2 "git cat-file --batch could not read blob $Id" }
    $size = [int]$Matches[1]
    $bytes = [byte[]]::new($size)
    $read = 0
    while ($read -lt $size) {
        $count = $stream.Read($bytes, $read, $size - $read)
        if ($count -le 0) { Stop-Scanner 2 'git cat-file --batch ended early' }
        $read += $count
    }
    $null = $stream.ReadByte()
    return , $bytes
}

function Stop-GitBlobReader {
    if (-not $script:BlobReader) { return }
    $script:BlobReader.StandardInput.Close()
    $null = $script:BlobReader.WaitForExit(5000)
    $script:BlobReader.Dispose()
    $script:BlobReader = $null
}

function Invoke-Gitleaks {
    param([string[]]$Arguments, [string]$InputText)
    $exe = Get-Command gitleaks -ErrorAction SilentlyContinue
    if (-not $exe) { Stop-Scanner 2 'gitleaks is not installed. Run tools/Install-Guard.ps1 or: winget install --id Gitleaks.Gitleaks' }
    $report = Join-Path ([System.IO.Path]::GetTempPath()) ('publicsafety-{0}.json' -f [guid]::NewGuid().ToString('N'))
    try {
        $common = @('--no-banner', '--exit-code', '1', '--report-format', 'json', '--report-path', $report)
        if ($null -ne $InputText) {
            $null = $InputText | & $exe.Source @Arguments @common 2>&1
        }
        else {
            $null = & $exe.Source @Arguments @common 2>&1
        }
        $code = $LASTEXITCODE
        if ($code -notin 0, 1) { Stop-Scanner 2 "gitleaks failed with exit code $code (arguments: $($Arguments -join ' '))" }
        $hits = @()
        if ($code -eq 1 -and (Test-Path -LiteralPath $report)) {
            $findings = Get-Content -LiteralPath $report -Raw | ConvertFrom-Json
            foreach ($finding in @($findings)) {
                $hits += [pscustomobject]@{ Path = $finding.File; Line = $finding.StartLine; Rule = "gitleaks.$($finding.RuleID)"; Match = $finding.Secret }
            }
        }
        elseif ($code -eq 1) {
            $hits += [pscustomobject]@{ Path = '(gitleaks)'; Line = 0; Rule = 'gitleaks'; Match = 'finding reported without a report file' }
        }
        return $hits
    }
    finally {
        Remove-Item -LiteralPath $report -ErrorAction SilentlyContinue
    }
}

# ---------------------------------------------------------------------------------------

$repository = Resolve-Repository
$denylist = Get-Denylist -Repository $repository
$script:DenylistRules = @(Get-DenylistRule -Denylist $denylist)
$script:DenylistNetworks = @($denylist.Networks)
$script:DenylistLoaded = $true
$rules = @(Get-BuiltInRule) + $script:DenylistRules
# An image or font name with an at sign (a retina suffix) is not an e-mail address.
$pathRulesForSkipped = @($rules | Where-Object { $_.Name -ne 'Email' })
$allowedBinaries = Get-AllowedBinary -Repository $repository

$hits = [System.Collections.Generic.List[object]]::new()
$notScanned = [System.Collections.Generic.List[string]]::new()
$submodules = [System.Collections.Generic.List[string]]::new()

function Add-FileResult {
    param([string]$Label, [string]$RelativePath, [string]$Kind, [string[]]$Lines)
    switch ($Kind) {
        'text'    { foreach ($hit in (Find-Hit -Label $Label -Lines $Lines -Rules $rules -Denylist $denylist)) { $hits.Add($hit) } }
        'skip'    { $notScanned.Add($Label) }
        'guarded' {
            $relative = $RelativePath -replace '\\', '/'
            if ($allowedBinaries -contains $relative) { $notScanned.Add("$Label (allowed)") }
            else { $hits.Add([pscustomobject]@{ Path = $Label; Line = 0; Rule = 'Binary'; Match = 'guarded extension, not in .publicsafety-allow' }) }
        }
    }
}

function Add-ContentResult {
    param([string]$Label, [object]$Content)
    # The decoded text and, for a file with NUL bytes, the stripped view; one hit per line,
    # rule and value.
    $seen = [System.Collections.Generic.HashSet[string]]::new()
    $found = @()
    if ($Content.Lines.Count -gt 0) { $found += @(Find-Hit -Label $Label -Lines $Content.Lines -Rules $rules -Denylist $denylist) }
    if ($null -ne $Content.Stripped) { $found += @(Find-Hit -Label $Label -Lines $Content.Stripped -Rules $rules -Denylist $denylist) }
    foreach ($hit in $found) {
        if ($seen.Add(('{0}|{1}|{2}' -f $hit.Line, $hit.Rule, $hit.Match))) { $hits.Add($hit) }
    }
    if ($Content.Kind -ne 'text') { $notScanned.Add($Label) }
}

function Add-PathNameResult {
    param([string]$Label, [string]$RelativePath)
    $pathRules = if ((Get-ExtensionKind -RelativePath $RelativePath) -eq 'skip') { $pathRulesForSkipped } else { $rules }
    foreach ($hit in (Find-Hit -Label "$Label (path name)" -Lines @($RelativePath) -Rules $pathRules -Denylist $denylist)) { $hits.Add($hit) }
}

function Add-GitEntryResult {
    param([object]$Entry)
    $label = if ($Entry.Commit) { '{0}:{1}' -f $Entry.Commit.Substring(0, 7), $Entry.Path } else { $Entry.Path }
    Add-PathNameResult -Label $label -RelativePath $Entry.Path
    if ($Entry.Mode -eq '160000') { $submodules.Add($label); return }
    $kind = Get-ExtensionKind -RelativePath $Entry.Path
    if ($kind) { Add-FileResult -Label $label -RelativePath $Entry.Path -Kind $kind -Lines @() }
    else { Add-ContentResult -Label $label -Content (ConvertFrom-ContentByte -Bytes (Read-GitBlob -Repository $repository -Id $Entry.Id)) }
}

function Hide-Secret {
    param([string]$Value)
    if ([string]::IsNullOrEmpty($Value)) { return $Value }
    if ($Value.Length -le 8) { return '*' * $Value.Length }
    return $Value.Substring(0, 4) + ('*' * ($Value.Length - 4))
}

function Add-TextResult {
    param([string]$Label, [string[]]$Lines)
    foreach ($hit in (Find-Hit -Label $Label -Lines $Lines -Rules $rules -Denylist $denylist)) { $hits.Add($hit) }
}

switch ($PSCmdlet.ParameterSetName) {
    'Path' {
        foreach ($entry in $Path) {
            if (-not (Test-Path -LiteralPath $entry)) { Stop-Scanner 2 'A -Path entry was not found:' -Detail $entry }
            $isLeaf = Test-Path -LiteralPath $entry -PathType Leaf
            $files = if ($isLeaf) { @(Get-Item -LiteralPath $entry) }
                     else { @(Get-ChildItem -LiteralPath $entry -File -Recurse -Force | Where-Object { $_.FullName -notmatch '[\\/]\.git[\\/]' }) }
            foreach ($file in $files) {
                $label = [System.IO.Path]::GetRelativePath($repository, $file.FullName)
                Add-PathNameResult -Label $label -RelativePath $label
                $kind = Get-ExtensionKind -RelativePath $label
                if ($kind) { Add-FileResult -Label $label -RelativePath $label -Kind $kind -Lines @() }
                else { Add-ContentResult -Label $label -Content (ConvertFrom-ContentByte -Bytes ([System.IO.File]::ReadAllBytes($file.FullName))) }
            }
            foreach ($hit in (Invoke-Gitleaks -Arguments @('dir', (Resolve-Path -LiteralPath $entry).Path))) { $hits.Add($hit) }
        }
    }
    'Staged' {
        $raw = Invoke-GitText -Repository $repository -Arguments @('diff', '--cached', '--raw', '--no-abbrev', '-z', '--diff-filter=ACMRT')
        foreach ($entry in (ConvertFrom-RawDiff -Raw $raw)) { Add-GitEntryResult -Entry $entry }
        $identity = @(
            (git -C $repository var GIT_AUTHOR_IDENT 2>$null)
            (git -C $repository var GIT_COMMITTER_IDENT 2>$null)
        ) | ForEach-Object { [string]$_ -replace '\s+\d+\s+[+-]\d{4}$', '' }
        Add-TextResult -Label 'commit-identity' -Lines $identity
        foreach ($hit in (Invoke-Gitleaks -Arguments @('git', '--pre-commit', '--staged', $repository))) { $hits.Add($hit) }
    }
    'Range' {
        # Every commit against its first parent (the root against the empty tree), so content
        # that a later commit in the range removes is still scanned. One git log for the list.
        $raw = Invoke-GitText -Repository $repository -Arguments @('log', '--reverse', '--raw', '--no-abbrev', '-z', '--root',
            '--diff-merges=first-parent', '--diff-filter=ACMRT', '--format=%x01%H', $Range)
        foreach ($entry in (ConvertFrom-RawDiff -Raw $raw)) { Add-GitEntryResult -Entry $entry }
        $messages = @(git -C $repository log --format=%B $Range 2>$null)
        if ($LASTEXITCODE -ne 0) { Stop-Scanner 2 "git log $Range failed in $repository" }
        Add-TextResult -Label 'commit-message' -Lines $messages
        $authors = @(git -C $repository log --format='%an <%ae>%n%cn <%ce>' $Range 2>$null | Sort-Object -Unique)
        Add-TextResult -Label 'commit-author' -Lines $authors
        foreach ($hit in (Invoke-Gitleaks -Arguments @('git', "--log-opts=$Range", $repository))) { $hits.Add($hit) }
    }
    'Text' {
        Add-TextResult -Label 'text' -Lines @($Text -split "`r?`n")
        foreach ($hit in (Invoke-Gitleaks -Arguments @('stdin') -InputText $Text)) { $hits.Add($hit) }
    }
    'TextFile' {
        if (-not (Test-Path -LiteralPath $TextFile -PathType Leaf)) { Stop-Scanner 2 "Text file not found: $TextFile" }
        $content = Get-Content -LiteralPath $TextFile -Raw
        if ($null -eq $content) { $content = '' }
        Add-TextResult -Label (Split-Path -Leaf $TextFile) -Lines @($content -split "`r?`n")
        foreach ($hit in (Invoke-Gitleaks -Arguments @('stdin') -InputText $content)) { $hits.Add($hit) }
    }
}
Stop-GitBlobReader

foreach ($hit in ($hits | Sort-Object Path, Line, Rule)) {
    $shown = if ($hit.Rule -like 'Denylist.*') { Get-MaskedValue ([string]$hit.Match) }
             elseif ($hit.Rule -like 'gitleaks*') { Protect-Text (Hide-Secret ([string]$hit.Match)) }
             else { Protect-Text ([string]$hit.Match) }
    Write-Host ('{0}:{1}  {2}  {3}' -f (Protect-Text ([string]$hit.Path)), $hit.Line, $hit.Rule, $shown) -ForegroundColor Yellow
}
if ($notScanned.Count -gt 0) {
    Write-Host ('Not scanned (binary): {0}' -f (($notScanned | ForEach-Object { Protect-Text $_ }) -join ', ')) -ForegroundColor DarkGray
}
if ($submodules.Count -gt 0) {
    Write-Host ('Not scanned (submodule): {0}' -f (($submodules | ForEach-Object { Protect-Text $_ }) -join ', ')) -ForegroundColor DarkGray
}
if ($hits.Count -gt 0) {
    Write-Host ('FAIL: {0} hit(s). Fix the content, the denylist or the pattern. There is no bypass.' -f $hits.Count) -ForegroundColor Red
    exit 1
}
Write-Host 'Clean.' -ForegroundColor Green
exit 0
