# web01, during "test": the server's half of cli01's certrotation suite
# (integration_tests/certrotation). It makes a throwaway root and three
# certificates named gwim-rotation, starts testserver on 8447 with the old
# one, and changes the store step by step while the client checks what the
# running server serves:
#
#   old      expires a few minutes after it is made, so it is inside gwim's
#            7-day refresh window from the start
#   renewal  expires in 30 days; first added with a key the service account
#            cannot read, then made readable
#   decoy    expires after the renewal but is for client authentication only,
#            so the server must never pick it
#
# The two sides take turns through marker blobs under rotation/<runId>/. The
# certificates use their own name, so the lab's other servers never pick them
# up, and their own root, so the lab root's key, deleted after "up", is not
# needed.
$port = 8447
$name = 'gwim-rotation'
$rootName = 'gwim rotation root'
$task = "server-$port"
$retrySeconds = 10
$oldLifetime = New-TimeSpan -Minutes 6
$signalBase = "$($cfg.containerUrl)/rotation/$($cfg.runId)"

function Send-Signal([string]$Signal, [string]$Body = (Get-Date).ToUniversalTime().ToString('o')) {
    $null = Invoke-WebRequest -UseBasicParsing -Method Put -Body $Body -ContentType 'application/octet-stream' `
        -Headers @{ 'x-ms-blob-type' = 'BlockBlob' } -Uri "$signalBase/${Signal}?$($cfg.sas)"
}

function Test-Signal([string]$Signal) {
    try {
        $null = Invoke-WebRequest -UseBasicParsing -Uri "$signalBase/${Signal}?$($cfg.sas)"
        $true
    } catch {
        if ($_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq 404) { return $false }
        throw
    }
}

# Waits for the client's marker. Long enough for the client to start: it runs
# after cli01 has downloaded its files, and waits for the old certificate to
# expire before its last steps.
function Wait-Signal([string]$Signal, [int]$Seconds = 900) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        $seen = $aborted = $false
        try {
            $seen = Test-Signal $Signal
            if (-not $seen) { $aborted = Test-Signal 'abort-client' }
        } catch { Write-Output "checking for ${Signal}: $_" }
        if ($seen) { return }
        if ($aborted) { throw "the client gave up while web01 waited for $Signal" }
        Start-Sleep -Seconds 2
    }
    throw "timed out waiting for the client's $Signal"
}

function Get-ServerProcess {
    $listen = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($listen) { Get-Process -Id $listen.OwningProcess -ErrorAction SilentlyContinue }
}

function Get-RotationCertificates([string]$Store = 'My') {
    Get-ChildItem "Cert:\LocalMachine\$Store" | Where-Object { $_.Subject -in "CN=$name", "CN=$rootName" }
}

try {
    # --- Step 0: undo an earlier run --------------------------------------
    # configure-web.ps1 stops this server too, but a "test" run that failed
    # before it, or this script run by hand, can leave it running.
    Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
    Wait-Until 'the previous rotation server to exit' -Seconds 60 {
        Get-ServerProcess | Stop-Process -Force
        -not (Get-ServerProcess)
    }
    Get-RotationCertificates My | ForEach-Object { Remove-Item $_.PSPath -DeleteKey }
    Get-RotationCertificates Root | ForEach-Object { Remove-Item $_.PSPath }

    Wait-Signal 'client-waiting'

    # --- Step 1: certificates and the server ------------------------------
    # CNG keys, as in promote-dc.ps1: gwim cannot use legacy CSP keys.
    $cng = @{ Provider = 'Microsoft Software Key Storage Provider'; KeyAlgorithm = 'RSA'; KeyLength = 2048; HashAlgorithm = 'SHA256' }
    $now = Get-Date
    $root = New-SelfSignedCertificate @cng -Type Custom -Subject "CN=$rootName" -CertStoreLocation Cert:\LocalMachine\My `
        -KeyUsage CertSign, CRLSign, DigitalSignature -NotBefore $now.AddHours(-1) -NotAfter $now.AddDays(60) `
        -TextExtension '2.5.29.19={critical}{text}ca=1&pathlength=0'
    $rootCer = "$work\rotation-root.cer"
    $null = Export-Certificate -Cert $root -FilePath $rootCer
    $null = Import-Certificate -FilePath $rootCer -CertStoreLocation Cert:\LocalMachine\Root

    # Valid from half an hour back, in case the machines' clocks differ.
    function New-RotationCertificate([datetime]$NotAfter, [string]$Eku) {
        New-SelfSignedCertificate @cng -Type Custom -Signer $root -Subject "CN=$name" -DnsName $name `
            -KeyUsage DigitalSignature, KeyEncipherment -TextExtension "2.5.29.37={text}$Eku" `
            -KeyExportPolicy Exportable -CertStoreLocation Cert:\LocalMachine\My -NotBefore $now.AddMinutes(-30) -NotAfter $NotAfter
    }
    $serverAuth = '1.3.6.1.5.5.7.3.1'
    $clientAuth = '1.3.6.1.5.5.7.3.2'
    $old = New-RotationCertificate $now.Add($oldLifetime) $serverAuth
    $renewal = New-RotationCertificate $now.AddDays(30) $serverAuth
    $decoy = New-RotationCertificate $now.AddDays(31) $clientAuth

    # The renewal and the decoy wait in files until step 3; the root's key
    # is not needed again.
    $pfx = @{}
    foreach ($c in @{ renewal = $renewal; decoy = $decoy }.GetEnumerator()) {
        $pfx[$c.Key] = "$work\rotation-$($c.Key).pfx"
        $null = Export-PfxCertificate -Cert $c.Value -FilePath $pfx[$c.Key] -Password $labPassword -ChainOption EndEntityCertOnly
        Remove-Item "Cert:\LocalMachine\My\$($c.Value.Thumbprint)" -DeleteKey
    }
    Remove-Item "Cert:\LocalMachine\My\$($root.Thumbprint)" -DeleteKey
    Grant-KeyAccess $old $lab.serviceAccount

    $run = "$work\testserver.exe -addr :$port -use-ntlm=false -cert-subject $name -cert-refresh-retry ${retrySeconds}s -channel-binding required"
    Start-AsDomainUser $task $lab.serviceAccount $run
    Wait-Until 'the rotation server' -Seconds 120 { Get-ServerProcess }
    $server = Get-ServerProcess
    $started = $server.StartTime
    Write-Output ('old {0} expires {1:u}; renewal {2}; decoy {3}' -f $old.Thumbprint, $old.NotAfter.ToUniversalTime(), $renewal.Thumbprint, $decoy.Thumbprint)
    Write-Output "server pid $($server.Id), $($server.HandleCount) handles"

    Send-Signal 'ready' (@{
            old          = $old.Thumbprint
            renewal      = $renewal.Thumbprint
            decoy        = $decoy.Thumbprint
            root         = [Convert]::ToBase64String($root.RawData)
            retrySeconds = $retrySeconds
        } | ConvertTo-Json -Compress)

    # --- Step 3: the renewal, but with a key the server cannot read ---------
    Wait-Signal 'baseline-done'
    $handlesBefore = (Get-Process -Id $server.Id).HandleCount
    $null = Import-PfxCertificate -FilePath $pfx.renewal -Password $labPassword -CertStoreLocation Cert:\LocalMachine\My
    $decoyCert = Import-PfxCertificate -FilePath $pfx.decoy -Password $labPassword -CertStoreLocation Cert:\LocalMachine\My
    # Readable, so that it is refused for its purpose alone.
    Grant-KeyAccess $decoyCert $lab.serviceAccount
    Send-Signal 'renewal-locked'

    # --- Step 4: the renewal's key made readable ----------------------------
    Wait-Signal 'locked-checked'
    # Each refresh in step 3 found the old certificate again and must have
    # released it. A rise here of a few handles per retry would be a leak;
    # logged, not checked, until the numbers prove steady.
    $handlesAfter = (Get-Process -Id $server.Id).HandleCount
    Write-Output "server handles while the renewal was locked: $handlesBefore before, $handlesAfter after"
    Grant-KeyAccess (Get-Item "Cert:\LocalMachine\My\$($renewal.Thumbprint)") $lab.serviceAccount
    # The marker carries the time, which the client measures the switch from.
    $unlocked = (Get-Date).ToUniversalTime()
    Send-Signal 'renewal-unlocked' $unlocked.ToString('o')
    Write-Output ('renewal key unlocked at {0:yyyy-MM-ddTHH:mm:ss.fffZ}' -f $unlocked)

    # --- Step 6: the old certificate removed, as an administrator would -----
    Wait-Signal 'expiry-checked'
    Remove-Item "Cert:\LocalMachine\My\$($old.Thumbprint)" -DeleteKey
    Send-Signal 'old-removed'

    # --- Step 7: the same server process throughout -------------------------
    Wait-Signal 'done'
    $current = Get-ServerProcess
    if (-not $current -or $current.Id -ne $server.Id -or $current.StartTime -ne $started) {
        throw "the rotation server restarted during the run (pid $($server.Id) at the start, $($current.Id) now)"
    }
    # testserver logs each change of the certificate it serves.
    $lines = @(Get-Content "$work\logs\$task.log" | Where-Object { $_ -match 'TestServer: serving certificate [0-9A-F]+' })
    $served = @($lines | ForEach-Object { if ($_ -match 'serving certificate ([0-9A-F]+)') { $Matches[1] } })
    $lines | ForEach-Object { Write-Output ($_ -replace '^TestServer: ', '') }
    if (($served -join ',') -ne "$($old.Thumbprint),$($renewal.Thumbprint)") {
        throw "the server should have served the old certificate, then the renewal, and nothing else"
    }
    Write-Output "rotation: server pid $($server.Id) moved from $($old.Thumbprint) to $($renewal.Thumbprint) without a restart"
} catch {
    try { Send-Signal 'abort-web' "$_" } catch { Write-Output "could not send abort-web: $_" }
    throw
} finally {
    Remove-Item "$work\rotation-*.pfx" -ErrorAction SilentlyContinue
}
