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

    How file content is read (-Path, -Staged, -Range; -TextFile reads the message file as
    UTF-8, or by its byte order mark if it has one). The decision is made on the whole
    file, never on a sample:
      - A byte order mark (UTF-8, UTF-16 or UTF-32) decides the encoding. Content after a
        UTF-8 mark that is not valid UTF-8 is handled like the cases below that have no
        mark (listed, read again as UTF-8 with replacements and as Latin-1, or through the
        binary views if it has NUL bytes). After a UTF-16 or
        UTF-32 mark the bytes are also read as UTF-8, so ASCII or UTF-8 behind a wrong mark
        is found; if the file has NUL bytes, the two binary views below are searched too.
        Such a file is listed as not fully scanned only when the reading by its mark holds
        no ASCII letter and no white space at all while the UTF-8 reading does. A file with
        a mark that is otherwise only partly in another encoding is not listed, and a name
        there is found only where its bytes are ASCII or UTF-8.
      - No mark and no NUL byte: UTF-8. A file that is not valid UTF-8 is listed as not
        fully scanned and searched twice: as UTF-8 with the invalid bytes replaced, and as
        Latin-1 (so a Latin-1 or Windows-1252 name is found, except one with a letter that
        Windows-1252 puts in 0x80 to 0x9F).
      - No mark, NUL bytes, and every character in U+0001 to U+00FF when read as UTF-16 LE
        (or else BE): decoded as UTF-16. That reading is exact. If the length is odd, the
        even part is read this way, the binary views below are searched too, and the file
        is listed as not fully scanned.
      - Every other file with NUL bytes is binary or mixed. It is listed as not fully
        scanned, and two views of it are searched, both read as UTF-8: one with each run of
        NUL bytes replaced by a line break, so the strings of a binary string table stay
        apart, and one with the NUL bytes removed, so ASCII in UTF-16 or UTF-32 is joined.
        A value found in both views is reported once. A hit from the first view is
        labelled "(NUL-separated)" and its line number counts strings, not lines of the
        file. Found in such a file: a name whose bytes between NUL bytes are ASCII or
        UTF-8, under the same boundary rule as everywhere (a listed name directly next to a
        letter or a digit is not matched). Not found: a name with a letter outside ASCII
        written in UTF-16 or UTF-32 (a Nordic letter, for example), and anything compressed
        or otherwise encoded.
      - A file with NUL bytes larger than -MaxBinarySize is not searched. It is reported
        as a hit (rule TooLarge) and blocks; see -MaxBinarySize.
    The list "Not fully scanned" names exactly the files that the cases above say are
    listed. Files with a skipped extension (images, fonts, pdf, zip, 7z, intunewin) are not
    read at all and are listed as "Not scanned". Submodule entries are not scanned and are
    listed.

    Path names: an e-mail match in a path is left out only when the match is an image or
    font name with a retina suffix: a name, an at sign, digits with an optional decimal
    part, the letter x, a dot and one of png, jpg, jpeg, gif, ico, webp, svg, woff, woff2,
    ttf or otf. Every other e-mail match in a path is reported, whatever the extension.

    gitleaks findings show the first four characters of the secret only.
    Files with a guarded extension (scr, dll, exe, msi, msix, msu, pfx, p12, cer, crt,
    der, jks, ppk) fail unless their repository-relative path is listed in the file
    .publicsafety-allow at the repository root. (No line in this help block may start
    with a dot: the help parser would read it as a keyword and drop the topic.)

    The scanner fails closed: a missing or malformed denylist (see the shape below), a
    missing gitleaks, a git error, a change list from git that it cannot parse, or any
    other error while scanning is exit code 2 and blocks like a hit. Errors before the
    denylist is loaded print fixed text with at most the allowed key names, positions,
    line and column numbers, exception types and error ids: never a path, an exception
    message, an unknown key or a value, since nothing can be masked yet. There is no
    bypass switch. Fix the finding, the denylist or the pattern.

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

.PARAMETER MaxBinarySize
    The largest file with NUL bytes, in bytes, that is searched (default 16 MB). Searching
    such a file can need up to about 40 times its size in memory (measured on a 30 MB file:
    about 11 times for UTF-16 text, about 36 times for random binary content), because
    PowerShell copies a string argument of every .NET call. A larger file with NUL bytes is
    a hit (rule TooLarge), so it blocks instead of passing unsearched. The git hooks and
    the publish tool do not pass this parameter, so such a file cannot go through them at
    that size, and the allow file does not cover it (it lists guarded extensions only).
    Keep the file out of the repository, or the owner scans it by hand with a higher
    limit and decides.

.EXAMPLE
    .\Test-PublicSafety.ps1 -Path C:\path\to\your\repo

.EXAMPLE
    .\Test-PublicSafety.ps1 -Range origin/main..HEAD

.NOTES
    Author:     Marcus Mattsson
    Compliance: Level 0
    Standalone: Yes
    Exit codes: 0 clean, 1 hits, 2 scanner error (but see Limits).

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

    The denylist is checked before anything is scanned. Only the six keys above are
    allowed; each is a list of plain strings written as @(...); a Networks entry is an
    IPv4 address or a CIDR range with no octet written with a leading zero; and Words,
    Domains, Hosts, Networks and Guids together hold at least one entry. Anything else
    stops the scan with exit 2 and a message that names the allowed key and the entry's
    position, never a value; an unknown key is named only by its position among the
    top-level keys and its line, never by its text. A file that cannot be read is
    reported with the exception type and error id, and for a parse error with line and
    column numbers.

    Limits:
      - A wrong or missing parameter is reported by PowerShell before the script runs:
        exit code 1, not 2, and PowerShell echoes the argument it could not bind. Every
        caller treats any exit code other than 0 as a block.
      - A masked value shows its first character and its length.
      - A listed Words, Domains or Guids entry directly next to a letter or a digit is not
        matched (the boundary rule above), and neither is a Hosts entry after one.
      - Git LFS pointer files are scanned as text; the content stored in LFS is not.
      - In -Range mode a hit is reported once for every commit that adds or changes the
        file, so one finding can repeat.
      - Content: see "How file content is read" above. Not found there: a non-ASCII name
        in UTF-16 or UTF-32 inside a binary or mixed file; a name after a byte order mark
        in an encoding that is neither the mark's nor UTF-8 (Latin-1, for example), and
        such a file is not listed if the mark's reading looks like text; a name with a
        Windows-1252 letter in 0x80 to 0x9F in a file that is not UTF-8; and anything
        compressed or encoded. Submodules and files with a skipped extension are not read.
      - A file with NUL bytes above -MaxBinarySize blocks the hooks and the publish tool;
        they cannot raise the limit.
      - Commit messages and author and committer identities are requested from git as
        UTF-8 (-c i18n.logOutputEncoding=UTF-8) and read as UTF-8 bytes. In -Staged,
        -Range and -TextFile a repository whose i18n.commitEncoding is set to anything
        but UTF-8, an empty value included, is refused with exit 2. A commit already
        stored with a wrong encoding label (UTF-8 bytes labelled latin1, for example) is
        read wrongly, and a non-ASCII listed word in it can be missed; this is not
        detected.
      - -TextFile (the commit-msg hook) reads the message file as UTF-8, or by its byte
        order mark if it has one, so a message file written in another encoding without
        a mark can hide a non-ASCII listed word from that hook; the later -Range scan
        reads the stored commit.
      - The repository root and the exoit.denylist path that git reports
        are read as console text: a path with non-ASCII letters can come out mangled, and
        the scan then stops with exit 2.
      - Not seen in ordinary text, one form each:
        - a listed value written in decomposed Unicode (NFD), a letter plus a combining mark;
        - a listed value percent-encoded, as in a URL;
        - a listed value written as HTML entities;
        - a listed value written with JSON \uXXXX escapes;
        - a listed GUID written without hyphens;
        - a listed network written in any form other than dotted decimal (hexadecimal, one
          integer, IPv4-mapped IPv6);
        - an IPv4 address with a leading-zero octet in content is read as octal: it is
          still an IPv4 hit, named Denylist.Network only when its octal value falls in a
          listed network, and an octet that has a leading zero and an 8 or a 9 stops the
          scan with exit 2;
        - a listed domain written defanged (a dot in brackets) or as punycode.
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
    [string]$AllowFile,

    [Parameter()]
    [ValidateRange(1, 2147483591)]
    [long]$MaxBinarySize = 16MB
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
$script:LineBreak = [regex]::new("`n")
# Commit messages and identities come out of git as UTF-8 whatever the repository's
# i18n.logOutputEncoding says, and are read as bytes (Invoke-GitText), not as console text.
$script:GitUtf8 = @('-c', 'i18n.logOutputEncoding=UTF-8')
$script:NulRun = [regex]::new('\x00+')
# Read as UTF-16, a file is plain Latin text only if no character is NUL or above U+00FF.
$script:NotLatinUtf16 = [regex]::new('[^\x01-\xFF]')
# A text with none of these is not plausible as the reading of a byte order mark.
$script:AsciiLetterOrSpace = [regex]::new('[A-Za-z\t\n\r ]')
# A retina image or font name (name, at sign, 2x or 1.5x, extension) is not an e-mail address.
$script:RetinaName = [regex]::new('^[\w.+-]+@\d+(?:\.\d+)?x\.(?:png|jpe?g|gif|ico|webp|svg|woff2?|ttf|otf)$', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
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
    # expression with its context), so only the exception type, the error id and, for a
    # parse error, line and column numbers are shown.
    $unreadable = 'The denylist could not be read: {0}. Fix the file; its content is not shown.'
    try {
        $fullName = (Resolve-Path -LiteralPath $file).ProviderPath
        $parseErrors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($fullName, [ref]$null, [ref]$parseErrors)
    }
    catch {
        Stop-Scanner 2 ($unreadable -f (Get-ErrorCause $_))
    }
    if ($parseErrors.Count -gt 0) {
        $where = @($parseErrors | Select-Object -First 3 | ForEach-Object {
                'line {0}, column {1} ({2})' -f $_.Extent.StartLineNumber, $_.Extent.StartColumnNumber, $_.ErrorId
            }) -join '; '
        Stop-Scanner 2 ($unreadable -f "parse error at $where")
    }
    try { $data = Import-PowerShellDataFile -LiteralPath $fullName }
    catch { Stop-Scanner 2 ($unreadable -f (Get-ErrorCause $_)) }

    # The shape is checked before anything is scanned: a list the scanner would misread is
    # not a clean list. Messages name keys and positions, never values.
    $known = @('Words', 'Domains', 'Hosts', 'Networks', 'Guids', 'Allow')
    # An unknown key could itself be a private name, so it is named by its position in the
    # file only. The order comes from the parsed file; the data hashtable has none.
    $root = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.HashtableAst] }, $false)
    # Kept as the collection itself: PowerShell would unroll a single key/value tuple.
    $pairs = @()
    if ($root) { $pairs = $root.KeyValuePairs }
    for ($i = 0; $i -lt $pairs.Count; $i++) {
        $keyAst = $pairs[$i].Item1
        $keyName = if ($keyAst -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $keyAst.Value } else { $null }
        if ($known -notcontains $keyName) {
            Stop-Scanner 2 ('The denylist has an unknown key: key {0} of {1} at the top level (counted from 1, in file order), line {2}. Allowed keys: {3}.' -f ($i + 1), $pairs.Count, $keyAst.Extent.StartLineNumber, ($known -join ', '))
        }
    }
    foreach ($key in $data.Keys) {
        if ($known -notcontains $key) { Stop-Scanner 2 ('The denylist has an unknown key. Allowed keys: {0}.' -f ($known -join ', ')) }
    }
    $clean = @{}
    foreach ($key in $known) {
        $list = @()
        if ($data.ContainsKey($key)) {
            $value = $data[$key]
            if ($value -isnot [array]) { Stop-Scanner 2 "Denylist $key is not a list. Write it as $key = @('...')." }
            for ($i = 0; $i -lt $value.Count; $i++) {
                if ($value[$i] -isnot [string]) { Stop-Scanner 2 "Denylist $key entry $($i + 1) (counted from 1) is not a plain string." }
            }
            $list = $value
        }
        for ($i = 0; $i -lt $list.Count; $i++) {
            if ([string]::IsNullOrWhiteSpace($list[$i])) { continue }
            $entry = $list[$i].Trim()
            if ($key -eq 'Hosts' -and $entry.EndsWith('-')) {
                Stop-Scanner 2 "Denylist Hosts entry $($i + 1) (counted from 1) ends in a hyphen. A Hosts entry is a prefix; remove the trailing hyphen."
            }
            if ($key -eq 'Networks' -and -not (Test-NetworkEntry $entry)) {
                Stop-Scanner 2 "Denylist Networks entry $($i + 1) (counted from 1) is not an IPv4 address or CIDR range."
            }
        }
        # Blank or whitespace-only entries are ignored in every list.
        $clean[$key] = @($list | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })
    }
    $entries = 0
    foreach ($key in 'Words', 'Domains', 'Hosts', 'Networks', 'Guids') { $entries += $clean[$key].Count }
    if ($entries -eq 0) { Stop-Scanner 2 'The denylist has no entries in Words, Domains, Hosts, Networks or Guids. An empty denylist protects nothing.' }
    return $clean
}

function Get-ErrorCause {
    # The innermost exception type and the error id: fixed identifiers, never file content.
    param([System.Management.Automation.ErrorRecord]$Record)
    $exception = $Record.Exception
    while ($exception.InnerException) { $exception = $exception.InnerException }
    return '{0}, error id {1}' -f $exception.GetType().FullName, ($Record.FullyQualifiedErrorId -split ',')[0]
}

function Test-NetworkEntry {
    param([string]$Entry)
    if ($Entry -notmatch '^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:/(\d{1,2}))?$') { return $false }
    # An octet with a leading zero is refused: .NET would read it as octal.
    foreach ($group in 1..4) { if ([int]$Matches[$group] -gt 255 -or ($Matches[$group].Length -gt 1 -and $Matches[$group][0] -eq [char]'0')) { return $false } }
    if ($Matches.ContainsKey(5) -and [int]$Matches[5] -gt 32) { return $false }
    return $true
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
    # Rules apply per line (lines end at LF or CRLF). Each rule first runs over the whole
    # text and only the lines its matches touch are then checked one by one, so a large
    # text costs one regex pass per rule. No line is missed: every look-around in the
    # rules treats a line break like the start or end of the text, so a match within a
    # line is also a match in the whole text, and the scan resumes at a line start.
    param([string]$Label, [string]$Text, [object[]]$Rules, [hashtable]$Denylist)
    $hits = [System.Collections.Generic.List[object]]::new()
    if ([string]::IsNullOrEmpty($Text)) { return $hits }
    $allow = @($Denylist.Allow) + $script:BuiltInAllow
    # Building a large view leaves garbage of several times its size; collect it first.
    if ($Text.Length -gt 1MB) { [GC]::Collect() }
    foreach ($rule in $Rules) {
        $lineNumber = 1
        $counted = 0
        $next = 0
        $match = $rule.Regex.Match($Text)
        while ($match.Success) {
            $pos = if ($match.Index -eq 0) { 0 } else { $Text.LastIndexOf([char]10, $match.Index - 1) + 1 }
            if ($pos -lt $next) { $pos = $next }
            $last = $match.Index + [Math]::Max($match.Length, 1) - 1
            while ($pos -le $last -and $pos -lt $Text.Length) {
                $end = $Text.IndexOf([char]10, $pos)
                if ($end -lt 0) { $end = $Text.Length }
                $lineNumber += $script:LineBreak.Count($Text.Substring($counted, $pos - $counted))
                $counted = $pos
                $line = $Text.Substring($pos, $end - $pos)
                if ($end -lt $Text.Length -and $line.Length -gt 0 -and $line[-1] -eq [char]13) { $line = $line.Substring(0, $line.Length - 1) }
                Add-LineHit -Hits $hits -Label $Label -LineNumber $lineNumber -Line $line -Rule $rule -Denylist $Denylist -Allow $allow
                $pos = $end + 1
                $next = $pos
            }
            if ($next -ge $Text.Length) { break }
            # NextMatch, not Match($Text, ...): PowerShell copies a string argument of every
            # .NET call several times over (method logging), which is costly for a large text.
            do { $match = $match.NextMatch() } while ($match.Success -and $match.Index + $match.Length -le $next)
        }
        # Those copies are garbage at once; collect them before the next rule makes more.
        if ($Text.Length -gt 1MB) { [GC]::Collect() }
    }
    return $hits
}

function Add-LineHit {
    param($Hits, [string]$Label, [int]$LineNumber, [string]$Line, [object]$Rule, [hashtable]$Denylist, [string[]]$Allow)
    if ($Line.Length -eq 0) { return }
    if ($Line -match '^\s*Co-Authored-By:') { return }
    foreach ($match in $Rule.Regex.Matches($Line)) {
        $value = $match.Value
        $name = $Rule.Name
        if ($name -eq 'IPv4') {
            if (-not (Test-IPv4Octets $value)) { continue }
            if (Test-ExemptIPv4 $value) { continue }
            # A four part version right after "Version(", "Version =" or "Version:" is not an address.
            if ($Line.Substring(0, $match.Index) -match '(?i)version\w*\s*[(=:]\s*[''"]?\s*$') { continue }
            if (Test-InNetwork -Address $value -Networks $Denylist.Networks) { $name = 'Denylist.Network' }
        }
        if (Test-Allowed -Value $value -Allow $Allow) { continue }
        $Hits.Add([pscustomobject]@{ Path = $Label; Line = $LineNumber; Rule = $name; Match = $value })
    }
}

function Get-ExtensionKind {
    param([string]$RelativePath)
    $extension = [System.IO.Path]::GetExtension($RelativePath).ToLowerInvariant()
    if ($script:GuardedExtensions -contains $extension) { return 'guarded' }
    if ($script:SkippedExtensions -contains $extension) { return 'skip' }
    return $null
}

function Get-ByteOrderMark {
    # The encoding a byte order mark declares, its length, or $null without one.
    # FF FE 00 00 is UTF-32 LE, so it is tested before FF FE (UTF-16 LE).
    param([byte[]]$Bytes)
    $n = $Bytes.Length
    if ($n -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) { return @{ Encoding = [System.Text.UTF8Encoding]::new($false, $true); Length = 3 } }
    if ($n -ge 4 -and $Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE -and $Bytes[2] -eq 0 -and $Bytes[3] -eq 0) { return @{ Encoding = [System.Text.UTF32Encoding]::new($false, $false); Length = 4 } }
    if ($n -ge 4 -and $Bytes[0] -eq 0 -and $Bytes[1] -eq 0 -and $Bytes[2] -eq 0xFE -and $Bytes[3] -eq 0xFF) { return @{ Encoding = [System.Text.UTF32Encoding]::new($true, $false); Length = 4 } }
    if ($n -ge 2 -and $Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE) { return @{ Encoding = [System.Text.UnicodeEncoding]::new($false, $false); Length = 2 } }
    if ($n -ge 2 -and $Bytes[0] -eq 0xFE -and $Bytes[1] -eq 0xFF) { return @{ Encoding = [System.Text.UnicodeEncoding]::new($true, $false); Length = 2 } }
    return $null
}

function Invoke-GitText {
    # -FailureMessage replaces the default message on failure; {0} is the exit code. The exit
    # code of the last call is kept in $script:GitExitCode.
    param([string]$Repository, [string[]]$Arguments, [int[]]$AllowedExitCodes = @(0), [string]$FailureMessage)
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
    $script:GitExitCode = $code
    if ($AllowedExitCodes -notcontains $code) {
        if ($FailureMessage) { Stop-Scanner 2 ($FailureMessage -f $code) }
        Stop-Scanner 2 "git $($Arguments -join ' ') failed in $Repository. Fetch first if a remote commit is unknown locally."
    }
    return [System.Text.UTF8Encoding]::new($false).GetString($buffer.ToArray())
}

function Assert-CommitEncoding {
    # Commit text is requested from git as UTF-8. With i18n.commitEncoding set to anything
    # else, git labels new UTF-8 commits with that encoding and then converts them a second
    # time on output, so a listed word can be missed: refuse instead of scanning wrongly.
    # git config --get exits 1 when the option is unset and 0 when it is set, also when it is
    # set to an empty value (git then writes an empty encoding header). Any other exit code is
    # a git failure; it runs before the denylist is loaded, so its message names no path.
    $value = Invoke-GitText -Repository $repository -Arguments @('config', '--get', 'i18n.commitEncoding') -AllowedExitCodes 0, 1 -FailureMessage 'git could not read its configuration for the repository being scanned (exit {0}). Fix the git configuration and scan again.'
    if ($script:GitExitCode -eq 1) { return }
    $value = $value.Trim()
    if ($value -in 'utf-8', 'utf8') { return }
    $shown = if ($value -eq '') { 'an empty value' } elseif ($value -match '^[A-Za-z0-9._-]{1,40}$') { $value } else { 'a non-standard value' }
    Stop-Scanner 2 ("The repository stores commit text with i18n.commitEncoding={0}; this scanner reads commit text as UTF-8 only. Unset the option (git config --unset i18n.commitEncoding) and scan again." -f $shown)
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
if ($PSCmdlet.ParameterSetName -in 'Staged', 'Range', 'TextFile') { Assert-CommitEncoding }
$denylist = Get-Denylist -Repository $repository
$script:DenylistRules = @(Get-DenylistRule -Denylist $denylist)
$script:DenylistNetworks = @($denylist.Networks)
$script:DenylistLoaded = $true
$rules = @(Get-BuiltInRule) + $script:DenylistRules
$allowedBinaries = Get-AllowedBinary -Repository $repository

$hits = [System.Collections.Generic.List[object]]::new()
$notScanned = [System.Collections.Generic.List[string]]::new()
$partlyScanned = [System.Collections.Generic.List[string]]::new()
$submodules = [System.Collections.Generic.List[string]]::new()

function Add-FileResult {
    param([string]$Label, [string]$RelativePath, [string]$Kind)
    switch ($Kind) {
        'skip'    { $notScanned.Add($Label) }
        'guarded' {
            $relative = $RelativePath -replace '\\', '/'
            if ($allowedBinaries -contains $relative) { $notScanned.Add("$Label (allowed)") }
            else { $hits.Add([pscustomobject]@{ Path = $Label; Line = 0; Rule = 'Binary'; Match = 'guarded extension, not in .publicsafety-allow' }) }
        }
    }
}

function Add-ViewHit {
    # One view of a file's content. Within a view one hit per line, rule and value; a value
    # that an earlier view of the same file already reported is not repeated.
    param([string]$Label, [string]$Text, [System.Collections.Generic.HashSet[string]]$Reported)
    $inView = [System.Collections.Generic.HashSet[string]]::new()
    $values = [System.Collections.Generic.List[string]]::new()
    foreach ($hit in (Find-Hit -Label $Label -Text $Text -Rules $rules -Denylist $denylist)) {
        $value = '{0}|{1}' -f $hit.Rule, $hit.Match
        if ($Reported.Contains($value)) { continue }
        if ($inView.Add(('{0}|{1}' -f $hit.Line, $value))) { $hits.Add($hit); $values.Add($value) }
    }
    foreach ($value in $values) { $null = $Reported.Add($value) }
}

function Add-ContentResult {
    # The encoding is decided on the whole content (see the help). Views are built one at a
    # time and dropped after use, so a large file is not held in several copies at once.
    param([string]$Label, [byte[]]$Bytes)
    if ($Bytes.Length -eq 0) { return }
    $hasNul = [Array]::IndexOf($Bytes, [byte]0) -ge 0
    if ($hasNul -and $Bytes.Length -gt $MaxBinarySize) {
        $hits.Add([pscustomobject]@{ Path = $Label; Line = 0; Rule = 'TooLarge'; Match = ('file with NUL bytes over -MaxBinarySize ({0} bytes), not searched. It cannot go through the hooks or the publish tool at this size (they use the default limit). Keep it out of the repository, or have the owner scan it by hand with a higher -MaxBinarySize and decide; the allow file does not cover it.' -f $MaxBinarySize) })
        return
    }
    $reported = [System.Collections.Generic.HashSet[string]]::new()
    $complete = $true
    $binaryViews = $hasNul
    $mark = Get-ByteOrderMark $Bytes
    $wideMark = $mark -and $mark.Length -ne 3
    $plausible = $true
    $text = $null
    if ($mark) {
        try { $text = $mark.Encoding.GetString($Bytes, $mark.Length, $Bytes.Length - $mark.Length) }
        catch [System.Text.DecoderFallbackException] { $complete = $false }
    }
    elseif (-not $hasNul) {
        try { $text = [System.Text.UTF8Encoding]::new($false, $true).GetString($Bytes) }
        catch [System.Text.DecoderFallbackException] { $complete = $false }
    }
    else {
        # Exact UTF-16 only: every character U+0001 to U+00FF, read as LE or else as BE. Of an
        # odd-length file the even part is read and the file is listed.
        $even = $Bytes.Length - $Bytes.Length % 2
        $text = [System.Text.UnicodeEncoding]::new($false, $false).GetString($Bytes, 0, $even)
        if ($script:NotLatinUtf16.IsMatch($text)) {
            $text = [System.Text.UnicodeEncoding]::new($true, $false).GetString($Bytes, 0, $even)
            if ($script:NotLatinUtf16.IsMatch($text)) { $text = $null; $complete = $false }
        }
        if ($null -ne $text -and $even -eq $Bytes.Length) { $binaryViews = $false }
        elseif ($null -ne $text) { $complete = $false }
    }

    if ($null -ne $text) {
        $plausible = $script:AsciiLetterOrSpace.IsMatch($text)
        Add-ViewHit -Label $Label -Text $text -Reported $reported
        $text = $null
    }
    elseif (-not $hasNul) {
        # Not valid UTF-8: as UTF-8 with the invalid bytes replaced, then as Latin-1.
        Add-ViewHit -Label $Label -Text ([System.Text.UTF8Encoding]::new($false).GetString($Bytes)) -Reported $reported
        Add-ViewHit -Label $Label -Text ([System.Text.Encoding]::Latin1.GetString($Bytes)) -Reported $reported
    }
    if ($wideMark) {
        # After a UTF-16 or UTF-32 mark the bytes are also read as UTF-8, for ASCII or UTF-8
        # behind a wrong mark. The file is listed when the marked reading has no ASCII letter
        # or white space at all while this reading has some.
        $view = [System.Text.UTF8Encoding]::new($false).GetString($Bytes, $mark.Length, $Bytes.Length - $mark.Length)
        if (-not $plausible -and $script:AsciiLetterOrSpace.IsMatch($view)) { $complete = $false }
        Add-ViewHit -Label $Label -Text $view -Reported $reported
        $view = $null
    }
    if ($binaryViews) {
        # NUL bytes removed (joins ASCII in UTF-16 or UTF-32), then each run of NUL bytes as a
        # line break (keeps the strings of a binary string table apart).
        $utf8 = [System.Text.UTF8Encoding]::new($false).GetString($Bytes)
        $view = $utf8.Replace([string][char]0, '')
        Add-ViewHit -Label $Label -Text $view -Reported $reported
        $view = $script:NulRun.Replace($utf8, "`n")
        $utf8 = $null
        Add-ViewHit -Label "$Label (NUL-separated)" -Text $view -Reported $reported
        $view = $null
        [GC]::Collect()
    }
    if (-not $complete) { $partlyScanned.Add($Label) }
}

function Add-PathNameResult {
    param([string]$Label, [string]$RelativePath)
    foreach ($hit in (Find-Hit -Label "$Label (path name)" -Text $RelativePath -Rules $rules -Denylist $denylist)) {
        if ($hit.Rule -eq 'Email' -and $script:RetinaName.IsMatch($hit.Match)) { continue }
        $hits.Add($hit)
    }
}

function Add-GitEntryResult {
    param([object]$Entry)
    $label = if ($Entry.Commit) { '{0}:{1}' -f $Entry.Commit.Substring(0, 7), $Entry.Path } else { $Entry.Path }
    Add-PathNameResult -Label $label -RelativePath $Entry.Path
    if ($Entry.Mode -eq '160000') { $submodules.Add($label); return }
    $kind = Get-ExtensionKind -RelativePath $Entry.Path
    if ($kind) { Add-FileResult -Label $label -RelativePath $Entry.Path -Kind $kind }
    else { Add-ContentResult -Label $label -Bytes (Read-GitBlob -Repository $repository -Id $Entry.Id) }
}

function Hide-Secret {
    param([string]$Value)
    if ([string]::IsNullOrEmpty($Value)) { return $Value }
    if ($Value.Length -le 8) { return '*' * $Value.Length }
    return $Value.Substring(0, 4) + ('*' * ($Value.Length - 4))
}

function Add-TextResult {
    param([string]$Label, [string[]]$Lines)
    foreach ($hit in (Find-Hit -Label $Label -Text ($Lines -join "`n") -Rules $rules -Denylist $denylist)) { $hits.Add($hit) }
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
                if ($kind) { Add-FileResult -Label $label -RelativePath $label -Kind $kind }
                else { Add-ContentResult -Label $label -Bytes ([System.IO.File]::ReadAllBytes($file.FullName)) }
            }
            foreach ($hit in (Invoke-Gitleaks -Arguments @('dir', (Resolve-Path -LiteralPath $entry).Path))) { $hits.Add($hit) }
        }
    }
    'Staged' {
        $raw = Invoke-GitText -Repository $repository -Arguments @('diff', '--cached', '--raw', '--no-abbrev', '-z', '--diff-filter=ACMRT')
        foreach ($entry in (ConvertFrom-RawDiff -Raw $raw)) { Add-GitEntryResult -Entry $entry }
        $identity = @(
            (Invoke-GitText -Repository $repository -Arguments ($script:GitUtf8 + @('var', 'GIT_AUTHOR_IDENT'))).TrimEnd()
            (Invoke-GitText -Repository $repository -Arguments ($script:GitUtf8 + @('var', 'GIT_COMMITTER_IDENT'))).TrimEnd()
        ) | ForEach-Object { [string]$_ -replace '\s+\d+\s+[+-]\d{4}$', '' }
        Add-TextResult -Label 'commit-identity' -Lines $identity
        foreach ($hit in (Invoke-Gitleaks -Arguments @('git', '--pre-commit', '--staged', $repository))) { $hits.Add($hit) }
    }
    'Range' {
        # Every commit against its first parent (the root against the empty tree), so content
        # that a later commit in the range removes is still scanned. One git log for the list.
        $raw = Invoke-GitText -Repository $repository -Arguments ($script:GitUtf8 + @('log', '--reverse', '--raw', '--no-abbrev', '-z', '--root',
            '--diff-merges=first-parent', '--diff-filter=ACMRT', '--format=%x01%H', $Range))
        foreach ($entry in (ConvertFrom-RawDiff -Raw $raw)) { Add-GitEntryResult -Entry $entry }
        $messages = @((Invoke-GitText -Repository $repository -Arguments ($script:GitUtf8 + @('log', '--format=%B', $Range))) -split "`r?`n")
        Add-TextResult -Label 'commit-message' -Lines $messages
        $authors = @((Invoke-GitText -Repository $repository -Arguments ($script:GitUtf8 + @('log', '--format=%an <%ae>%n%cn <%ce>', $Range))) -split "`r?`n" |
            Where-Object { $_ } | Sort-Object -Unique)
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
if ($partlyScanned.Count -gt 0) {
    Write-Host ('Not fully scanned (binary, mixed or not UTF-8; see the help): {0}' -f (($partlyScanned | ForEach-Object { Protect-Text $_ }) -join ', ')) -ForegroundColor DarkGray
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
