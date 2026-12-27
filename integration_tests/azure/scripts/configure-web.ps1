# web01, after the restart: run every server the suites need, side by side, as
# the service account.
Wait-Until 'the domain trust' { Test-ComputerSecureChannel }

# This script runs again for every "test", so stop what the last run started.
Get-ScheduledTask -TaskName 'server-*' -ErrorAction SilentlyContinue | Stop-ScheduledTask
Wait-Until 'the previous servers to exit' -Seconds 60 {
    Get-Process testserver, min-win-server -ErrorAction SilentlyContinue | Stop-Process -Force
    -not (Get-Process testserver, min-win-server -ErrorAction SilentlyContinue)
}

$cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object Subject -eq "CN=$webFqdn"
if (-not $cert) {
    $cert = Import-PfxCertificate -FilePath (Get-Blob 'pki/web01.pfx') -Password $labPassword -CertStoreLocation Cert:\LocalMachine\My
}
$key = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
$keyFile = "$env:ProgramData\Microsoft\Crypto\Keys\$($key.Key.UniqueName)"
$null = icacls $keyFile /grant "$($lab.netbios)\$($lab.serviceAccount):R"
if ($LASTEXITCODE) { throw "cannot grant the service account access to $keyFile" }

$null = icacls "$work\logs" /grant 'Users:(OI)(CI)M'
$null = Get-Blob 'bin/testserver.exe'
$null = Get-Blob 'bin/min-win-server.exe'

$secure = "$work\min-win-server.exe -cert-subject $webFqdn -allowed-domains $($lab.netbios),$($lab.domain)" +
    " -ldap-address ${dcFqdn}:636 -ldap-service-account-spn ldap/$dcFqdn -ldap-users-dn `"$usersDN`""
$servers = @(
    @{ port = 8080; run = "$work\testserver.exe -addr :8080 -use-ntlm=true" }
    @{ port = 8081; run = "$work\testserver.exe -addr :8081 -use-ntlm=false" }
    @{ port = 8443; run = "$secure -server-addr :8443 -channel-binding required" }
    @{ port = 8444; run = "$secure -server-addr :8444 -channel-binding when-supported" }
    @{ port = 8445; run = "$secure -server-addr :8445 -channel-binding off" }
    # For Edge on brw01: web01's certificate, which a browser verifies, and a
    # /whoami page that reports the mechanism of the token the server received
    # and returns the token, for the browser suite to replay.
    @{ port = 8446; run = "$work\testserver.exe -addr :8446 -use-ntlm=false -cert-subject $webFqdn -channel-binding required -echo-token$(if ($cfg.logTokens) { ' -log-tokens' })" }
)

$ports = [int[]]$servers.port
if (-not (Get-NetFirewallRule -DisplayName 'gwim lab' -ErrorAction SilentlyContinue)) {
    $null = New-NetFirewallRule -DisplayName 'gwim lab' -Direction Inbound -Protocol TCP -LocalPort $ports -Action Allow
}
foreach ($s in $servers) { Start-AsDomainUser "server-$($s.port)" $lab.serviceAccount $s.run }
try {
    Wait-Until 'the gwim servers' -Seconds 120 {
        $up = (Get-NetTCPConnection -State Listen).LocalPort
        -not ($ports | Where-Object { $_ -notin $up })
    }
} catch {
    Get-ChildItem "$work\logs\*.log" | ForEach-Object { Write-Output "== $($_.Name)"; Get-Content $_ -Tail 5 }
    throw
}
Write-Output "gwim servers listening on $($ports -join ', ')"
