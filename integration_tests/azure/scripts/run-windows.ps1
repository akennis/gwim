# cli01: run the suites that need a Windows client, each as a domain user. A
# client on web01 itself would not do: Windows falls back to NTLM on loopback.
Wait-Until 'the domain trust' { Test-ComputerSecureChannel }
foreach ($exe in 'integration', 'directory', 'certrotation') { $null = Get-Blob "bin/$exe.test.exe" }

# Where certrotation and rotate-certs.ps1 on web01 leave their markers. In a
# file, so that the SAS is not on the logged command line.
$signals = "$work\rotation-signals.json"
@{ url = "$($cfg.containerUrl)/rotation/$($cfg.runId)"; sas = $cfg.sas } | ConvertTo-Json | Set-Content -Encoding Ascii $signals

$go = '-test.v -test.count=1'
$suites = @(
    # First, so web01's half does not wait. About 8 minutes: it waits for
    # the old certificate to expire.
    @{ name = 'certrotation'; user = 'alice'; timeout = 900
        run = "certrotation.test.exe $go -server-url https://${webFqdn}:8447/ -signals $signals" }
    @{ name = 'ntlm'; user = 'alice'; run = "integration.test.exe $go -server-url https://${webFqdn}:8080/ -auth-mode ntlm" }
    @{ name = 'kerberos'; user = 'alice'; run = "integration.test.exe $go -server-url https://${webFqdn}:8081/ -auth-mode kerberos" }
)
foreach ($u in $lab.users | Where-Object login) {
    $suites += @{ name = "directory-$($u.sam)"; user = $u.sam
        run = "directory.test.exe $go -fixture directory.json -dc $dcFqdn -server-url https://${webFqdn}:8443/" }
}

Invoke-Suites $suites
exit [int]($failedSuites -gt 0)
