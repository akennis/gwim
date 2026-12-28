# Prepended by gwim-it.ps1 to every Windows script, after "param([string]$Config)".
# $Config is base64 JSON: containerUrl, sas, password, dcIp, webIp, logTokens and runId.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
trap {
    Write-Output "FAILED: $_"
    Write-Output $_.ScriptStackTrace
    exit 1
}

$cfg = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Config)) | ConvertFrom-Json
$work = 'C:\gwim'
$null = New-Item -ItemType Directory -Force "$work\logs"

function Get-Blob([string]$Name, [string]$Dir = $work) {
    $path = Join-Path $Dir (Split-Path $Name -Leaf)
    # Windows can hold a program's file for a moment after the program ends.
    Wait-Until "the download of $Name" -Seconds 60 {
        Invoke-WebRequest -UseBasicParsing -Uri "$($cfg.containerUrl)/${Name}?$($cfg.sas)" -OutFile $path
        $true
    }
    $path
}

function Send-Blob([string]$Path, [string]$Name) {
    $null = Invoke-WebRequest -UseBasicParsing -Method Put -InFile $Path -ContentType 'application/octet-stream' `
        -Headers @{ 'x-ms-blob-type' = 'BlockBlob' } -Uri "$($cfg.containerUrl)/${Name}?$($cfg.sas)"
}

# Repeats a script block until it returns something truthy.
function Wait-Until([string]$What, [scriptblock]$Test, [int]$Seconds = 600) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    $last = ''
    while ((Get-Date) -lt $deadline) {
        try { if (& $Test) { return } } catch { $last = $_ }
        Start-Sleep -Seconds 3
    }
    throw "timed out waiting for $What. $last"
}

$labPassword = ConvertTo-SecureString $cfg.password -AsPlainText -Force
$lab = Get-Content -Raw (Get-Blob 'directory.json') | ConvertFrom-Json
$dcFqdn = "dc01.$($lab.domain)"
$webFqdn = "web01.$($lab.domain)"
$domainDN = ($lab.domain.Split('.') | ForEach-Object { "DC=$_" }) -join ','
$usersDN = "OU=$($lab.usersOU),$domainDN"

# Lets a domain account read the private key of a LocalMachine certificate,
# which only SYSTEM and administrators can when it is imported or made. The
# key must be a CNG one, as every lab key is.
function Grant-KeyAccess($Cert, [string]$Sam) {
    $key = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Cert)
    $keyFile = "$env:ProgramData\Microsoft\Crypto\Keys\$($key.Key.UniqueName)"
    $null = icacls $keyFile /grant "$($lab.netbios)\${Sam}:R"
    if ($LASTEXITCODE) { throw "cannot grant $Sam access to $keyFile" }
}

# Runs a command line as a domain account, in a batch logon of its own. That
# logon holds the account's real Kerberos credentials, which is what gwim uses.
function Start-AsDomainUser([string]$Name, [string]$Sam, [string]$CommandLine) {
    $account = "$($lab.netbios)\$Sam"
    # Members of this built-in group may log on as a batch job.
    if (-not (Get-LocalGroupMember 'Performance Log Users' | Where-Object Name -eq $account)) {
        Add-LocalGroupMember 'Performance Log Users' -Member $account
    }
    $cmd = "$work\$Name.cmd"
    $exit = "$work\logs\$Name.exit"
    Remove-Item $exit -ErrorAction SilentlyContinue
    Set-Content -Encoding Ascii $cmd @(
        '@echo off'
        "cd /d $work"
        "$CommandLine > `"$work\logs\$Name.log`" 2>&1"
        # Redirection first: "echo 0> file" would redirect handle 0 instead.
        "> `"$exit`" echo %ERRORLEVEL%"
    )
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument "/c $cmd"
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero)
    $null = Register-ScheduledTask -Force -TaskName $Name -Action $action -Settings $settings `
        -User $account -Password $cfg.password
    Start-ScheduledTask -TaskName $Name
}

# Runs each suite (name, user, run) as its user, one at a time, uploads its log
# to results/, and prints one line for it. A suite may also have before and
# after: script blocks run as SYSTEM around it, after even if it fails; and
# timeout: the seconds it may take, 300 if not given. Sets $failedSuites to
# how many failed: a return value would take in everything it prints.
#
# A suite passes only with exit code 0, at least one passed test and no skipped
# one. The Kerberos tests skip themselves when there is no ticket; in this lab
# that is a failure, or a broken setup would look green.
function Invoke-Suites([object[]]$Suites) {
    $null = icacls "$work\logs" /grant 'Users:(OI)(CI)M'
    $lines = @()
    $script:failedSuites = 0
    foreach ($s in $Suites) {
        $log = "$work\logs\$($s.name).log"
        $code = 'timeout'
        try {
            if ($s.before) { & $s.before }
            Start-AsDomainUser $s.name $s.user $s.run
            $limit = if ($s.timeout) { $s.timeout } else { 300 }
            Wait-Until $s.name -Seconds $limit { Get-Content "$work\logs\$($s.name).exit" }
            $code = "$(Get-Content "$work\logs\$($s.name).exit")".Trim()
        } catch {
            Stop-ScheduledTask -TaskName $s.name -ErrorAction SilentlyContinue
        } finally {
            if ($s.after) { & $s.after }
        }

        $text = if (Test-Path $log) { @(Get-Content $log) } else { @() }
        $skips = @($text -match '--- SKIP').Count
        $passes = @($text -match '--- PASS').Count
        $ok = $code -eq '0' -and $skips -eq 0 -and $passes -gt 0
        $lines += '{0} {1,-16} passed={2} skipped={3} exit={4}' -f $(if ($ok) { 'PASS' } else { 'FAIL' }), $s.name, $passes, $skips, $code
        if (-not $ok) {
            $script:failedSuites++
            # Run Command returns only the last 4 KB of output, so show just
            # the failures and test messages; the whole log is in results/.
            Write-Output "== $($s.name): failures and messages"
            $text -match '--- FAIL|^ {4,}\S|^klist:|^panic:' | Select-Object -Last 12 |
                ForEach-Object { Write-Output "  $(if ($_.Length -gt 200) { $_.Substring(0, 200) + '...' } else { $_ })" }
        }
        if (Test-Path $log) { Send-Blob $log "results/$($s.name).log" }
    }
    # Last, so that the 4 KB keeps them.
    $lines | ForEach-Object { Write-Output $_ }
}
