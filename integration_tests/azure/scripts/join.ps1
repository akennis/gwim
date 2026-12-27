# web01, cli01 and brw01: join the domain. gwim-it.ps1 restarts the VM afterwards.
$nic = Get-NetIPConfiguration | Where-Object IPv4DefaultGateway | Select-Object -First 1
Set-DnsClientServerAddress -InterfaceIndex $nic.InterfaceIndex -ServerAddresses $cfg.dcIp
Clear-DnsClientCache
Wait-Until 'the domain in DNS' { Resolve-DnsName "_ldap._tcp.dc._msdcs.$($lab.domain)" -Type SRV }

$null = Import-Certificate -FilePath (Get-Blob 'pki/root.cer') -CertStoreLocation Cert:\LocalMachine\Root

$credential = New-Object PSCredential("$($lab.netbios)\gwimadmin", $labPassword)
Wait-Until 'the domain join' -Seconds 180 {
    Add-Computer -DomainName $lab.domain -Credential $credential -Force -WarningAction SilentlyContinue
    $true
}
Write-Output "$env:COMPUTERNAME joined $($lab.domain); restart needed"
