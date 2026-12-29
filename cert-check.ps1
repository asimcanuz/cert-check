<#
.SYNOPSIS
Checks whether a site's certificate chain is trusted by the root stores of different Android and iOS versions.

.EXAMPLE
.\cert-check.ps1 -Url https://example.com
Checks the chain the server sends now.

.EXAMPLE
.\cert-check.ps1 -Url example.com -Certificate .\fullchain.pem
Checks a chain from a file (for example before it is uploaded); does not connect to the server.

.EXAMPLE
.\cert-check.ps1 -Url example.com -Certificate .\intermediates.pem
The file has only CA certificates: takes the server certificate from the site and combines the two.

.EXAMPLE
.\cert-check.ps1 example.com ios
Checks only iOS. Use android for only Android; without it both are checked.

.EXAMPLE
.\cert-check.ps1 -Url example.com -iOS 15,16,17
Checks only these versions. With -Android or -iOS alone, the other system is skipped.

.NOTES
Exit codes: 0 = trusted everywhere, 1 = at least one version fails, 2 = the check could not run.
Uses the AOSP and Apple root lists and openssl. It does not replace a test on a real device.
"iOS latest" is Apple's newest list, which iOS 18 and later receive separately from system updates.
iOS may download a missing intermediate by itself; this check does not count on that.
#>
param(
    [Parameter(Mandatory = $true, Position = 0)][string]$Url,
    [Parameter(Position = 1)][ValidateSet('Android', 'iOS')][string]$Only,
    [string[]]$Certificate,
    [ValidateSet(7, 8, 9, 10, 11, 12, 13, 14, 15, 16)][int[]]$Android,
    [ValidateSet('12', '13', '14', '15', '16', '17', '18', '26', 'latest')][string[]]$iOS
)

if (($Only -eq 'iOS' -and $Android) -or ($Only -eq 'Android' -and $iOS)) {
    Write-Host "ERROR: '$Only' was chosen, but versions of the other system were given" -ForegroundColor Red
    exit 2
}
if (-not $Android -and -not $iOS) {
    if ($Only -ne 'iOS') { $Android = 7..16 }
    if ($Only -ne 'Android') { $iOS = '12', '13', '14', '15', '16', '17', '18', '26', 'latest' }
}

# Native tools write to stderr; in PowerShell 5.1 'Stop' would turn that into an exception.
$ErrorActionPreference = 'Continue'
$rootsDir = Join-Path $PSScriptRoot 'roots'
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('cert-check-' + [guid]::NewGuid().ToString('N'))
$pemPattern = '(?s)-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----'

function Find-OpenSsl {
    $cmd = Get-Command openssl.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd) { return $cmd.Source }
    foreach ($p in "$env:ProgramFiles\Git\mingw64\bin\openssl.exe", "$env:ProgramFiles\Git\usr\bin\openssl.exe") {
        if (Test-Path $p) { return $p }
    }
    throw 'openssl.exe not found. Install Git for Windows or add openssl to PATH.'
}

function Get-Target([string]$Text) {
    if ($Text -notmatch '^[a-z][a-z0-9+.-]*://') { $Text = "https://$Text" }
    $uri = $null
    if (-not [Uri]::TryCreate($Text, [UriKind]::Absolute, [ref]$uri) -or -not $uri.Host) { throw "Invalid URL: $Text" }
    if ($uri.Scheme -ne 'https') { throw "Only https is supported: $Text" }
    [pscustomobject]@{
        Name = $uri.IdnHost
        Port = $uri.Port
        IsIp = $uri.HostNameType -in 'IPv4', 'IPv6'
        Peer = if ($uri.HostNameType -eq 'IPv6') { "[$($uri.IdnHost)]:$($uri.Port)" } else { "$($uri.IdnHost):$($uri.Port)" }
    }
}

function ConvertTo-Cert([string]$Pem) {
    $b64 = $Pem -replace '-----[A-Z ]+-----', '' -replace '\s', ''
    $x = New-Object Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, [Convert]::FromBase64String($b64))
    $bc = $x.Extensions | Where-Object { $_ -is [Security.Cryptography.X509Certificates.X509BasicConstraintsExtension] }
    [pscustomobject]@{
        Name    = $x.GetNameInfo('SimpleName', $false)
        Issuer  = $x.GetNameInfo('SimpleName', $true)
        Expires = $x.NotAfter
        X509    = $x
        IsCa    = [bool]($bc -and $bc.CertificateAuthority)
        Pem     = "-----BEGIN CERTIFICATE-----`n" + ($b64 -replace '(.{64})', "`$1`n").TrimEnd() + "`n-----END CERTIFICATE-----`n"
    }
}

function Get-FileCerts([string[]]$Paths) {
    foreach ($p in $Paths) {
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { throw "Certificate file not found: $p" }
        $full = (Resolve-Path -LiteralPath $p).ProviderPath
        # Only certificate blocks are read; a private key in the same file is ignored.
        $found = [regex]::Matches([IO.File]::ReadAllText($full), $pemPattern)
        if ($found.Count) { $found | ForEach-Object { ConvertTo-Cert $_.Value } }
        else {
            try { ConvertTo-Cert ([Convert]::ToBase64String((New-Object Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $full -ErrorAction Stop).RawData)) }
            catch { throw "No PEM or DER certificate in $p" }
        }
    }
}

function Get-ServerCerts($Target) {
    $tcp = New-Object Net.Sockets.TcpClient
    try {
        if (-not $tcp.ConnectAsync($Target.Name, $Target.Port).Wait(10000)) { throw 'timeout' }
    } catch { throw "Cannot connect to $($Target.Peer): $($_.Exception.GetBaseException().Message)" }
    finally { $tcp.Dispose() }

    $sni = if ($Target.IsIp) { @('-noservername') } else { @('-servername', $Target.Name) }
    $text = ('' | & $openssl s_client -connect $Target.Peer @sni -showcerts 2>$null) -join "`n"
    $found = [regex]::Matches($text, $pemPattern)
    if (-not $found.Count) { throw "$($Target.Peer) sent no certificate (TLS handshake failed)" }
    $found | ForEach-Object { ConvertTo-Cert $_.Value }
}

function Update-RootStores([int[]]$Versions) {
    $missing = @($Versions | Where-Object { -not (Test-Path "$rootsDir\android-$_.pem") })
    if (-not $missing) { return }
    Write-Host "Downloading AOSP root lists: Android $($missing -join ', ') (only once)"
    New-Item -ItemType Directory -Force $rootsDir | Out-Null
    $curlArgs = @('-sSf', '-Z', '--retry', '2', '--max-time', '60')
    foreach ($v in $missing) {
        $curlArgs += '-o', "$tmp\$v.tar.gz", "https://android.googlesource.com/platform/system/ca-certificates/+archive/refs/tags/android-$v.0.0_r1/files.tar.gz"
    }
    & "$env:SystemRoot\System32\curl.exe" @curlArgs
    foreach ($v in $missing) {
        if (-not (Test-Path "$tmp\$v.tar.gz")) { throw "Could not download the Android $v root list" }
        New-Item -ItemType Directory "$tmp\$v" | Out-Null
        & "$env:SystemRoot\System32\tar.exe" -xzf "$tmp\$v.tar.gz" -C "$tmp\$v"
        $pems = @(Get-ChildItem "$tmp\$v" -File | ForEach-Object { [regex]::Matches([IO.File]::ReadAllText($_.FullName), $pemPattern) } | ForEach-Object Value)
        # AOSP lists have well over 100 roots; fewer means a broken download, so don't keep it.
        if ($pems.Count -lt 100) { throw "The Android $v root list looks incomplete ($($pems.Count) roots)" }
        [IO.File]::WriteAllText("$rootsDir\android-$v.pem", ($pems -join "`n") + "`n")
    }
}

# Apple publishes a new list for some minor versions too (for example 17 and 17.4).
function Get-IosStores([string[]]$Versions) {
    foreach ($v in '12', '13', '13.4', '14', '14.2', '15', '15.1', '16', '16.5', '17', '17.4', '18', '26', 'latest') {
        if (($v -split '\.')[0] -notin $Versions) { continue }
        if (-not (Test-Path "$rootsDir\ios-$v.pem")) { throw "roots\ios-$v.pem is missing. Create it with: python update-ios-roots.py" }
        $v
    }
}

# Apple's own rules for TLS server certificates: support.apple.com/103769 and 102028.
function Get-IosRuleProblems($Cert) {
    $x = $Cert.X509
    $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($x)
    if ($rsa -and $rsa.KeySize -lt 2048) { "RSA key is $($rsa.KeySize) bits, at least 2048 needed" }
    if ($x.SignatureAlgorithm.FriendlyName -match 'sha1|md5') { "weak signature $($x.SignatureAlgorithm.FriendlyName)" }
    if (-not ($x.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' })) { 'no Subject Alternative Name' }
    $start = $x.NotBefore.ToUniversalTime()
    $days = ($x.NotAfter - $x.NotBefore).TotalDays
    if ($start -ge [datetime]'2019-07-01') {
        $usage = $x.Extensions | Where-Object { $_ -is [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension] }
        if (-not ($usage -and ($usage.EnhancedKeyUsages | Where-Object { $_.Value -eq '1.3.6.1.5.5.7.3.1' }))) { 'not marked for TLS server use' }
        $max = if ($start -ge [datetime]'2020-09-01') { 398 } else { 825 }
        if ($days -gt $max) { "valid for $([int]$days) days, at most $max allowed" }
    }
}

$exit = 2
try {
    $openssl = Find-OpenSsl
    $target = Get-Target $Url
    New-Item -ItemType Directory $tmp -ErrorAction Stop | Out-Null

    if ($Certificate) {
        $chain = @(Get-FileCerts $Certificate)
        $source = 'file'
        if (-not ($chain | Where-Object { -not $_.IsCa })) {
            $chain = @(Get-ServerCerts $target | Select-Object -First 1) + $chain
            $source = 'server certificate from the site + CA certificates from the file'
        }
    } else {
        $chain = @(Get-ServerCerts $target)
        $source = 'sent by the server'
    }
    $leaf = if ($chain[0].IsCa) { $chain | Where-Object { -not $_.IsCa } | Select-Object -First 1 } else { $chain[0] }
    if (-not $leaf) { $leaf = $chain[0] }
    $others = @($chain | Where-Object { $_ -ne $leaf })
    if ($Android) { Update-RootStores $Android }
    $stores = @($Android | Where-Object { $_ } | Sort-Object -Unique | ForEach-Object { [pscustomobject]@{ Name = "Android $_"; File = "$rootsDir\android-$_.pem" } })
    if ($iOS) { $stores += Get-IosStores $iOS | ForEach-Object { [pscustomobject]@{ Name = "iOS $_"; File = "$rootsDir\ios-$_.pem" } } }

    Write-Host "`n$($target.Peer) - $($chain.Count) certificate(s), $source"
    $n = 0
    foreach ($c in @($leaf) + $others) {
        $n++
        Write-Host ("  {0}. {1}`n     issued by {2}, expires {3:yyyy-MM-dd} UTC" -f $n, $c.Name, $c.Issuer, $c.Expires.ToUniversalTime())
    }

    [IO.File]::WriteAllText("$tmp\leaf.pem", $leaf.Pem)
    $verify = @('verify', '-no-CApath', '-no-CAstore', '-show_chain', '-purpose', 'sslserver')
    $verify += if ($target.IsIp) { '-verify_ip', $target.Name } else { '-verify_hostname', $target.Name }
    if ($others) {
        [IO.File]::WriteAllText("$tmp\others.pem", -join $others.Pem)
        $verify += '-untrusted', "$tmp\others.pem"
    }

    Write-Host ''
    $failed = @()
    foreach ($v in $stores) {
        $out = @(& $openssl @verify -CAfile $v.File "$tmp\leaf.pem" 2>&1 | ForEach-Object { "$_" })
        if ($LASTEXITCODE -eq 0) {
            $root = ($out | Where-Object { $_ -match '^depth=' } | Select-Object -Last 1) -replace '^.*(CN|OU) ?= ?', ''
            Write-Host ('  {0,-11} OK      root: {1}' -f $v.Name, $root) -ForegroundColor Green
        } else {
            $failed += $v.Name
            $reason = ($out | Where-Object { $_ -match 'depth lookup: ' } | Select-Object -First 1) -replace '^.*depth lookup: ', ''
            if (-not $reason) { $reason = $out -join ' ' }
            Write-Host ('  {0,-11} FAILED  {1}' -f $v.Name, $reason) -ForegroundColor Red
        }
    }

    if ($iOS) {
        $problems = @(Get-IosRuleProblems $leaf)
        if ($problems) {
            $failed += 'iOS rules'
            Write-Host "  iOS rules   FAILED  $($problems -join '; ')" -ForegroundColor Red
        } else { Write-Host '  iOS rules   OK      key, signature, name, usage and lifetime' -ForegroundColor Green }
        if (-not ($leaf.X509.Extensions | Where-Object { $_.Oid.Value -eq '1.3.6.1.4.1.11129.2.4.2' })) {
            Write-Host '  WARNING: no Certificate Transparency record in the certificate; iOS needs one unless the server sends it another way' -ForegroundColor Yellow
        }
    }

    Write-Host ''
    $days = [int][Math]::Floor(($leaf.Expires - (Get-Date)).TotalDays)
    if ($days -lt 30) { Write-Host "WARNING: the server certificate expires in $days day(s)" -ForegroundColor Yellow }
    if ($failed) { Write-Host "RESULT: FAILED on $($failed -join ', ')" -ForegroundColor Red; $exit = 1 }
    else { Write-Host 'RESULT: trusted on all checked versions' -ForegroundColor Green; $exit = 0 }
} catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
} finally {
    if (Test-Path $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force }
}
exit $exit
