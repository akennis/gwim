# brw01: log in to gwim with headless Edge as a domain user, and check that the
# server authenticated the user with Kerberos. Everything here can run again,
# so "test" picks up changes to it.
Wait-Until 'the domain trust' { Test-ComputerSecureChannel }

$target = "https://${webFqdn}:8446/"

# --- The Local intranet zone ----------------------------------------------
# Edge sends Windows credentials without asking only to a site in the Local
# intranet zone, unless the AuthServerAllowlist policy names it. This is what
# Group Policy's "Site to Zone Assignment List" leaves on a member: a key for
# the registrable domain (the last two labels, which is how Windows looks
# sites up) under the policy ZoneMap, with "*" = 1, the Local intranet zone,
# for every protocol. No allow-list is set, so it is the zone that lets the
# credentials go.
$ie = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings'
$registrable = ($lab.domain.Split('.') | Select-Object -Last 2) -join '.'
$map = "$ie\ZoneMap\Domains\$registrable"
$null = New-Item -Force $map
Set-ItemProperty $map '*' 1 -Type DWord
# "Logon options" for the zone: automatic logon only in the Intranet zone,
# the Windows default, set so nothing else can change it.
$null = New-Item -Force "$ie\Zones\1"
Set-ItemProperty "$ie\Zones\1" '1A00' 0x20000 -Type DWord
$edgePolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
Remove-ItemProperty $edgePolicy AuthServerAllowlist -ErrorAction SilentlyContinue
# Set only for the NTLM fallback suite, below; gone if a run was cut short.
Remove-ItemProperty $edgePolicy EnableAuthNegotiatePort -ErrorAction SilentlyContinue
# Settings an earlier version of this script made, which Windows ignored.
Remove-ItemProperty $ie Security_HKLM_only -ErrorAction SilentlyContinue
Remove-Item "$ie\ZoneMapKey" -Recurse -ErrorAction SilentlyContinue

# IE Enhanced Security Configuration, on by default on Windows Server, maps
# sites through lists of its own. Off for administrators and users, as Server
# Manager turns it off: clearing the Active Setup flags alone waits for an
# interactive logon, which never comes here.
foreach ($id in '{A509B1A7-37EF-4b3f-8CFC-4F3A74704073}', '{A509B1A8-37EF-4b3f-8CFC-4F3A74704073}') {
    $key = "HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\$id"
    if (Test-Path $key) { Set-ItemProperty $key IsInstalled 0 -Type DWord }
}
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap' IEHarden 0 -Type DWord
# No check here: asked as SYSTEM, which runs this script, Windows puts every
# site in the Internet zone, localhost too. The browser suite's first test
# asks as the user Edge runs as.

# --- DNS, time and TLS ----------------------------------------------------
# Edge asks for a ticket for HTTP/<the name it resolved>, which must be the
# name that holds the SPN: web01's own A record, not an address or an alias.
$answer = @(Resolve-DnsName $webFqdn -Type A -DnsOnly)
$alias = $answer | Where-Object Type -eq 'CNAME'
if ($alias -or $cfg.webIp -notin $answer.IPAddress) {
    throw "$webFqdn resolves to $(($answer | ForEach-Object { if ($_.IPAddress) { $_.IPAddress } else { $_.NameHost } }) -join ', '), not to the A record $($cfg.webIp)"
}

# Kerberos refuses a clock more than 5 minutes off the KDC's. Members take
# their time from the domain; resynchronise once if it has drifted.
function Get-Skew {
    $sample = w32tm /stripchart /computer:$dcFqdn /samples:1 /dataonly | Select-String '([+-]\d+\.\d+)s'
    if ($sample) { [double]$sample.Matches[0].Groups[1].Value }
}
$skew = Get-Skew
if ($null -eq $skew -or [Math]::Abs($skew) -ge 60) {
    $null = w32tm /resync /force
    $skew = Get-Skew
}
if ($null -ne $skew -and [Math]::Abs($skew) -ge 240) { throw "the clock is ${skew}s off $dcFqdn's" }
$clock = if ($null -eq $skew) { "cannot read $dcFqdn's clock" } else { '{0:+0.000;-0.000}s off {1}' -f $skew, $dcFqdn }

# Checks the server's certificate the way Windows does, against the machine's
# trusted roots, where join.ps1 put the lab's root. Edge trusts them too.
Wait-Until "a trusted TLS connection to $target" -Seconds 120 {
    $tcp = New-Object Net.Sockets.TcpClient($webFqdn, 8446)
    try {
        $tls = New-Object Net.Security.SslStream($tcp.GetStream())
        $tls.AuthenticateAsClient($webFqdn)
        $tls.IsAuthenticated
    } finally { $tcp.Dispose() }
}
Write-Output "$target resolves to $($cfg.webIp) and has a trusted certificate; clock $clock"

# --- Node.js, Playwright and Edge -----------------------------------------
# Pinned, and the download checked against its published SHA-256.
$nodeVersion = 'v24.24.0'
$nodeSha256 = '97cde0e6f2bfc44422cdb37ea507ca06f257b8bd70852ee532d44684e46561fc'
$nodeDir = "$work\node-$nodeVersion-win-x64"
if (-not (Test-Path "$nodeDir\node.exe")) {
    $zip = "$work\node.zip"
    Wait-Until "the download of Node.js $nodeVersion" -Seconds 120 {
        Invoke-WebRequest -UseBasicParsing -OutFile $zip "https://nodejs.org/dist/$nodeVersion/node-$nodeVersion-win-x64.zip"
        $true
    }
    $hash = (Get-FileHash -Algorithm SHA256 $zip).Hash
    if ($hash -ne $nodeSha256) { throw "node-$nodeVersion-win-x64.zip has SHA-256 $hash, want $nodeSha256" }
    cmd /c "tar.exe -xf $zip -C $work 2>&1"
    if ($LASTEXITCODE) { throw "cannot unpack $zip" }
    Remove-Item $zip
}
$node = "$nodeDir\node.exe"

# The test and the lock file come from the working copy on every "test".
# playwright-core is the library alone: it downloads no browser.
$browserDir = "$work\browser"
$null = New-Item -ItemType Directory -Force $browserDir
foreach ($f in 'package.json', 'package-lock.json', 'edge-login.mjs', 'auth-policy.ps1') { $null = Get-Blob "browser/$f" $browserDir }
# Through cmd, which merges stderr: Windows PowerShell would turn each npm
# warning on stderr into an error, and stop. No path under $work has a space,
# so none needs quotes, which cmd /c would mangle.
$out = cmd /c "cd /d $browserDir && $nodeDir\npm.cmd ci --no-audit --no-fund --ignore-scripts 2>&1"
if ($LASTEXITCODE) { $out | Select-Object -Last 10 | ForEach-Object { Write-Output $_ }; throw 'npm ci failed' }

# Windows Server 2022 with Desktop Experience comes with Edge. Install it if
# an image ever does not.
function Find-Edge {
    "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe" |
        Where-Object { Test-Path $_ } | Select-Object -First 1
}
$edge = Find-Edge
if (-not $edge) {
    Write-Output 'Edge is missing; installing it'
    $out = cmd /c "$node $browserDir\node_modules\playwright-core\cli.js install msedge 2>&1"
    $out | Select-Object -Last 5 | ForEach-Object { Write-Output $_ }
    $edge = Find-Edge
    if (-not $edge) { throw 'cannot install Edge' }
}
Write-Output "Edge $((Get-Item $edge).VersionInfo.ProductVersion), Node.js $nodeVersion"

# --- The suite ------------------------------------------------------------
# As alice, in a batch logon of her own, like the suites on cli01: Edge uses
# that logon's Kerberos credentials, and the test checks and purges that
# logon's tickets. --use-system-ca: the replay test connects from Node.js,
# which then trusts the lab's root as Windows does.
$test = "`"$node`" --use-system-ca browser\edge-login.mjs --server-url $target --edge `"$edge`" --user alice --realm $($lab.domain)"
$suites = @(
    @{ name = 'browser-edge'; user = 'alice'; run = $test }
    # Edge's EnableAuthNegotiatePort policy makes it ask for a ticket for an
    # SPN no account has, so Negotiate falls back to NTLM, which the server
    # must refuse. A machine policy, so it is set around this suite alone.
    @{ name = 'browser-edge-ntlm'; user = 'alice'; run = "$test --mode ntlm-fallback"
        before = {
            if (-not (Test-Path $edgePolicy)) { $null = New-Item $edgePolicy }
            Set-ItemProperty $edgePolicy EnableAuthNegotiatePort 1 -Type DWord
        }
        after = { Remove-ItemProperty $edgePolicy EnableAuthNegotiatePort -ErrorAction SilentlyContinue } }
)
Invoke-Suites $suites
exit [int]($failedSuites -gt 0)
