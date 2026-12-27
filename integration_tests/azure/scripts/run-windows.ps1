# cli01: run the suites that need a Windows client, each as a domain user. A
# client on web01 itself would not do: Windows falls back to NTLM on loopback.
Wait-Until 'the domain trust' { Test-ComputerSecureChannel }
foreach ($exe in 'integration', 'directory') { $null = Get-Blob "bin/$exe.test.exe" }

$go = '-test.v -test.count=1'
$suites = @(
    @{ name = 'ntlm'; user = 'alice'; run = "integration.test.exe $go -server-url https://${webFqdn}:8080/ -auth-mode ntlm" }
    @{ name = 'kerberos'; user = 'alice'; run = "integration.test.exe $go -server-url https://${webFqdn}:8081/ -auth-mode kerberos" }
)
foreach ($u in $lab.users | Where-Object login) {
    $suites += @{ name = "directory-$($u.sam)"; user = $u.sam
        run = "directory.test.exe $go -fixture directory.json -dc $dcFqdn -server-url https://${webFqdn}:8443/" }
}

Invoke-Suites $suites
exit [int]($failedSuites -gt 0)
