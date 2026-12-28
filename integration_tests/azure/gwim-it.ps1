#!/usr/bin/env pwsh
#Requires -Version 7.2
<#
.SYNOPSIS
  Stands up an Active Directory lab in Azure, runs gwim's integration tests in it, and removes it.
.EXAMPLE
  ./gwim-it.ps1 all      # up, test, and down even if something failed
.EXAMPLE
  ./gwim-it.ps1 up       # then edit code and repeat "test"; finish with "down"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory, Position = 0)]
    [ValidateSet('up', 'test', 'down', 'all', 'reap')]
    [string]$Command,

    # Names the resource group, so several labs can exist at once.
    [ValidatePattern('^[a-z0-9-]{1,40}$')]
    [string]$Name = 'dev',

    [string]$Location = 'westus3',
    [string]$VmSize = 'Standard_D2as_v4',

    # How long before "reap" may delete a forgotten lab.
    [ValidateRange(1, 72)]
    [int]$Hours = 4,

    # For "test": the browser suite's server logs every Negotiate token in
    # full, to capture real ones as test fixtures. Not for routine runs: the
    # logs, and CI's artifacts, then hold the lab's login tokens.
    [switch]$CaptureTokens
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$repo = Resolve-Path "$PSScriptRoot/../.."
$group = "gwim-it-$Name"
$stateDir = "$PSScriptRoot/.lab"
$stateFile = "$stateDir/$Name.json"
# The same addresses are set in infra/lab.bicep.
$dcIp = '10.10.0.4'
$webIp = '10.10.0.5'
$clock = [Diagnostics.Stopwatch]::StartNew()

function Step([string]$Text) { Write-Host ('[{0:mm\:ss}] {1}' -f $clock.Elapsed, $Text) -ForegroundColor Cyan }

# The application, not this function: PowerShell ignores case.
$azCli = (Get-Command az -CommandType Application | Select-Object -First 1).Source
function Az {
    $out = & $azCli @args --only-show-errors
    if ($LASTEXITCODE) { throw "az $($args[0..2] -join ' ') failed" }
    $out
}

function Get-State {
    if (-not (Test-Path $stateFile)) { throw "no lab named '$Name' was started from here; run 'up' first" }
    Get-Content -Raw $stateFile | ConvertFrom-Json
}

# --- Run Command -----------------------------------------------------------
# Scripts reach the VMs through Azure's control plane, so no port is open to
# the internet. This calls the REST API directly because az has no safe way to
# pass a secret script parameter from Windows.

function Invoke-Arm([string]$Method, [string]$Path, $Body) {
    $token = Az account get-access-token --query accessToken -o tsv
    $request = @{
        Method            = $Method
        Uri               = "https://management.azure.com$Path"
        Headers           = @{ Authorization = "Bearer $token" }
        MaximumRetryCount = 5
        RetryIntervalSec  = 5
    }
    if ($Body) {
        $request.Body = ConvertTo-Json $Body -Depth 10
        $request.ContentType = 'application/json; charset=utf-8'
    }
    Invoke-RestMethod @request
}

function Start-VmScript($State, [string]$Vm, [string]$Script, [string]$Config, [int]$TimeoutMinutes = 20) {
    $text = Get-Content -Raw "$PSScriptRoot/scripts/$Script"
    if ($Script.EndsWith('.ps1')) {
        $text = "param([string]`$Config)`n" + (Get-Content -Raw "$PSScriptRoot/scripts/common.ps1") + "`n" + $text
    }
    # A new name each time: Azure may not rerun a command that has not changed.
    $id = '{0}-{1:HHmmss}' -f [IO.Path]::GetFileNameWithoutExtension($Script), (Get-Date)
    $path = "/subscriptions/$($State.subscription)/resourceGroups/$group/providers/Microsoft.Compute/virtualMachines/$Vm/runCommands/$id"
    $null = Invoke-Arm Put "${path}?api-version=2024-07-01" @{
        location   = $State.location
        properties = @{
            source              = @{ script = $text -replace "`r" }
            protectedParameters = @(@{ name = 'CONFIG'; value = $Config })
            timeoutInSeconds    = $TimeoutMinutes * 60
        }
    }
    [pscustomobject]@{ Vm = $Vm; Script = $Script; Path = $path; Deadline = (Get-Date).AddMinutes($TimeoutMinutes + 5) }
}

# Waits for a script, prints its output and deletes it. Returns whether it
# succeeded.
function Wait-VmScript($Job) {
    while ($true) {
        Start-Sleep -Seconds 5
        $properties = (Invoke-Arm Get "$($Job.Path)?`$expand=instanceView&api-version=2024-07-01").properties
        $view = $properties.instanceView
        if ($view.executionState -in 'Succeeded', 'Failed', 'TimedOut', 'Canceled') { break }
        if ($properties.provisioningState -eq 'Failed') { break }
        if ((Get-Date) -gt $Job.Deadline) { throw "$($Job.Script) on $($Job.Vm) never reported back" }
    }
    foreach ($text in $view.output, $view.error) {
        if ($text) { $text.TrimEnd() -split "`r?`n" | ForEach-Object { Write-Host "  $($Job.Vm): $_" } }
    }
    # Azure allows only a few managed run commands on a VM, and every call adds
    # one, so a long series of "test" runs would reach the limit.
    try { $null = Invoke-Arm Delete "$($Job.Path)?api-version=2024-07-01" }
    catch { Write-Warning "could not delete $($Job.Script) on $($Job.Vm): $_" }
    $view.executionState -eq 'Succeeded' -and $view.exitCode -eq 0
}

function Invoke-VmScript($State, [string[]]$Vm, [string]$Script, [string]$Config) {
    $jobs = @($Vm | ForEach-Object { Start-VmScript $State $_ $Script $Config })
    foreach ($job in $jobs) {
        if (-not (Wait-VmScript $job)) { throw "$Script failed on $($job.Vm)" }
    }
}

function Restart-LabVm($State, [string[]]$Vm) {
    # An array even for one VM: splatting a bare string passes its letters.
    $ids = @($Vm | ForEach-Object { "/subscriptions/$($State.subscription)/resourceGroups/$group/providers/Microsoft.Compute/virtualMachines/$_" })
    $null = Az vm restart --ids @ids
}

# --- Files -----------------------------------------------------------------

# Test binaries are cross-compiled here, so no VM needs Go or the source.
function Build-Binaries([string]$Out) {
    Remove-Item -Recurse -Force $Out -ErrorAction SilentlyContinue
    $null = New-Item -ItemType Directory "$Out/bin"
    $integration = 'test', '-c', '-tags', 'integration', '-o'
    $builds = @(
        @{ os = 'windows'; dir = '.'; out = 'testserver.exe'; pkg = './integration_tests/cmd/testserver'; go = 'build', '-o' }
        @{ os = 'windows'; dir = '.'; out = 'min-win-server.exe'; pkg = './examples/min-win-server'; go = 'build', '-o' }
        @{ os = 'windows'; dir = '.'; out = 'integration.test.exe'; pkg = './integration_tests'; go = $integration }
        @{ os = 'windows'; dir = '.'; out = 'directory.test.exe'; pkg = './integration_tests/directory'; go = $integration }
        @{ os = 'windows'; dir = '.'; out = 'certrotation.test.exe'; pkg = './integration_tests/certrotation'; go = $integration }
        @{ os = 'linux'; dir = 'integration_tests/krb5multileg'; out = 'krb5multileg.test'; pkg = '.'; go = $integration }
    )
    $saved = $env:GOOS, $env:GOARCH, $env:CGO_ENABLED
    try {
        $env:GOARCH = 'amd64'
        $env:CGO_ENABLED = '0'
        foreach ($b in $builds) {
            $env:GOOS = $b.os
            $goArgs = $b.go + "$Out/bin/$($b.out)" + $b.pkg
            Push-Location "$repo/$($b.dir)"
            try { & go @goArgs } finally { Pop-Location }
            if ($LASTEXITCODE) { throw "go $($goArgs -join ' ') failed" }
        }
    } finally { $env:GOOS, $env:GOARCH, $env:CGO_ENABLED = $saved }
    Copy-Item "$PSScriptRoot/directory.json" $Out
    # The browser test needs no build: brw01 installs its one package itself.
    $null = New-Item -ItemType Directory "$Out/browser"
    Copy-Item "$repo/integration_tests/browser/*" "$Out/browser" -Include package.json, package-lock.json, *.mjs, *.ps1
}

function Connect-Storage($State) {
    $env:AZURE_STORAGE_ACCOUNT = $State.storage
    $env:AZURE_STORAGE_KEY = Az storage account keys list -g $group -n $State.storage --query '[0].value' -o tsv
}

function Publish-Binaries {
    Build-Binaries "$stateDir/$Name"
    $null = Az storage blob upload-batch -d lab -s "$stateDir/$Name" --overwrite
}

# What every VM script receives: a two-hour SAS, the lab's password, the
# addresses of dc01 and web01, and an ID for this run, which keeps the
# rotation suite's markers apart from an earlier run's.
function New-Config($State) {
    $expiry = (Get-Date).ToUniversalTime().AddHours(2).ToString("yyyy-MM-dd'T'HH:mm'Z'")
    $sas = Az storage container generate-sas -n lab --permissions rcw --https-only --expiry $expiry -o tsv
    $json = @{
        containerUrl = "https://$($State.storage).blob.core.windows.net/lab"
        sas          = $sas
        password     = $State.password
        dcIp         = $dcIp
        webIp        = $webIp
        logTokens    = [bool]$CaptureTokens
        runId        = '{0:yyyyMMdd-HHmmss}-{1}' -f (Get-Date).ToUniversalTime(), (Get-Random -Maximum 100000)
    } | ConvertTo-Json -Compress
    [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
}

# --- Commands --------------------------------------------------------------

function Invoke-Up {
    $subscription = Az account show --query id -o tsv
    if ((Az group exists -n $group) -eq 'true') { throw "$group already exists; run 'down' first" }

    # One random password per lab. Letters and digits only, so no shell can
    # mangle it; the prefix satisfies the complexity rule.
    $chars = [char[]]'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'
    $password = 'Gw1' + -join (1..25 | ForEach-Object { $chars[[Security.Cryptography.RandomNumberGenerator]::GetInt32($chars.Count)] })
    if ($env:GITHUB_ACTIONS) { Write-Host "::add-mask::$password" }

    Step 'Deploying the network, storage and five VMs'
    $env:GWIM_IT_GROUP = $group
    $env:GWIM_IT_LOCATION = $Location
    $env:GWIM_IT_EXPIRES = (Get-Date).ToUniversalTime().AddHours($Hours).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
    $env:GWIM_IT_VM_SIZE = $VmSize
    $env:GWIM_IT_PASSWORD = $password
    try {
        $storage = Az deployment sub create -n $group -l $Location -p "$PSScriptRoot/infra/main.bicepparam" `
            --query properties.outputs.storageAccountName.value -o tsv
    } finally { $env:GWIM_IT_PASSWORD = $null }

    $null = New-Item -ItemType Directory -Force $stateDir
    $state = [pscustomobject]@{ subscription = $subscription; location = $Location; storage = $storage; password = $password }
    $state | ConvertTo-Json | Set-Content $stateFile
    if (-not $IsWindows) { chmod 600 $stateFile }

    Step 'Building and uploading the servers and tests'
    Connect-Storage $state
    Publish-Binaries
    $config = New-Config $state

    Step 'Creating the forest on dc01'
    Invoke-VmScript $state dc01 promote-dc.ps1 $config
    Restart-LabVm $state dc01

    Step 'Creating users and groups'
    Invoke-VmScript $state dc01 configure-dc.ps1 $config

    Step 'Joining web01, cli01 and brw01'
    Invoke-VmScript $state web01, cli01, brw01 join.ps1 $config
    Restart-LabVm $state web01, cli01, brw01

    Step 'Starting the gwim servers'
    Invoke-VmScript $state web01 configure-web.ps1 $config
    Step "Ready. '$group' costs money until you run: ./gwim-it.ps1 down -Name $Name"
}

function Invoke-Test([switch]$Fresh) {
    $state = Get-State
    Connect-Storage $state
    if (-not $Fresh) {
        # Pick up code changes, on the servers too.
        Step 'Rebuilding'
        Publish-Binaries
    }
    $config = New-Config $state
    if (-not $Fresh) {
        Step 'Restarting the gwim servers'
        Invoke-VmScript $state web01 configure-web.ps1 $config
    }

    Step 'Running the suites'
    # rotate-certs.ps1 is web01's half of cli01's certrotation suite.
    $jobs = @(
        Start-VmScript $state cli01 run-windows.ps1 $config 45
        Start-VmScript $state lnx01 run-linux.sh $config 30
        Start-VmScript $state brw01 run-browser.ps1 $config 30
        Start-VmScript $state web01 rotate-certs.ps1 $config 30
    )
    $results = @($jobs | ForEach-Object { Wait-VmScript $_ })
    # The servers' side of each login, kept with the test logs. A failure
    # here loses only those logs, so it does not fail the run.
    if (-not (Wait-VmScript (Start-VmScript $state web01 collect-logs.ps1 $config 5))) {
        Write-Warning "could not collect the server logs from web01"
    }

    $logs = "$PSScriptRoot/results/$Name"
    Remove-Item -Recurse -Force $logs -ErrorAction SilentlyContinue
    $null = New-Item -ItemType Directory $logs
    $null = Az storage blob download-batch -s lab -d $logs --pattern 'results/*'
    Step "Logs are in $logs"
    if ($results -contains $false) { throw 'integration tests failed' }
    Step 'All suites passed'
}

# Empty when there is no such deployment. Listing, rather than "show", keeps
# that case apart from a failed lookup, which throws.
function Get-DeploymentState([string]$Target) {
    Az deployment sub list --query "[?name=='$Target'].properties.provisioningState" -o tsv |
        Select-Object -First 1
}

# A deployment keeps running in Azure after az is interrupted, for example when
# a job is cancelled during "up". Deleting the group under it would not be
# enough: a deployment that has not yet created the group would create it
# afterwards, with nothing left to delete it. So this cancels it and waits.
# Returns $true only once the deployment is known to have stopped, or to be
# missing; failed lookups and cancels are retried until the deadline.
function Stop-LabDeployment([string]$Target) {
    $done = 'Succeeded', 'Failed', 'Canceled'
    $deadline = (Get-Date).AddMinutes(10)
    $cancelled = $false
    while ($true) {
        try {
            $state = Get-DeploymentState $Target
            if (-not $state -or $state -in $done) { return $true }
            if (-not $cancelled) {
                Step "The deployment of $Target is still $state; cancelling it"
                # This fails if it finished meanwhile; the next lookup tells.
                & $azCli deployment sub cancel -n $Target --only-show-errors
                $cancelled = -not $LASTEXITCODE
            }
        } catch { Write-Warning "could not check the deployment of ${Target}: $_" }
        if ((Get-Date) -gt $deadline) {
            Write-Warning "could not confirm that the deployment of $Target stopped"
            return $false
        }
        Start-Sleep -Seconds 10
    }
}

function Remove-Group([string]$Target) {
    if ((Az group exists -n $Target) -ne 'true') { Step "$Target does not exist"; return }
    $state = & $azCli group show -n $Target --query properties.provisioningState -o tsv --only-show-errors 2>$null
    if ($state -eq 'Deleting') {
        # An earlier teardown, interrupted, already asked for this.
        Step "$Target is already being deleted; waiting"
    } else {
        # Force deletion skips the graceful shutdown nobody needs here.
        $null = Az group delete -n $Target --yes --no-wait --force-deletion-types Microsoft.Compute/virtualMachines
    }
    $null = Az group wait -n $Target --deleted --interval 15 --timeout 1800
    if ((Az group exists -n $Target) -eq 'true') { throw "$Target still exists" }
}

# The group is deleted even when the deployment could not be stopped, because
# that is what ends the cost. Deleting it usually makes the deployment fail,
# so it is checked again; if it still may be running, this throws, as it could
# build the group again. Such a group has its expires tag, so reap deletes it.
function Remove-LabGroup([string]$Target) {
    $stopped = Stop-LabDeployment $Target
    Remove-Group $Target
    if (-not $stopped) {
        if (-not (Stop-LabDeployment $Target)) {
            throw "the deployment of $Target may still be running and create the group again; run down again later"
        }
        # It may have built the group again before it stopped.
        Remove-Group $Target
    }
    Step "$Target is gone, and everything billable with it"
}

function Invoke-Down {
    Step "Deleting $group"
    Remove-LabGroup $group
    # Only a free history entry, but the lab should leave nothing at all.
    & $azCli deployment sub delete -n $group --only-show-errors 2>$null
    Remove-Item -Recurse -Force $stateFile, "$stateDir/$Name" -ErrorAction SilentlyContinue
}

function Invoke-Reap {
    $groups = Az group list --tag purpose=gwim-it --query '[].{name:name, expires:tags.expires}' -o json | ConvertFrom-Json
    $now = [DateTimeOffset]::UtcNow
    $failed = @()
    foreach ($g in $groups) {
        # Without the tag nothing says when the lab may go, so leave it to a person.
        if (-not $g.expires) { Write-Warning "$($g.name) has no expires tag; delete it by hand if it is not in use"; continue }
        if ([DateTimeOffset]$g.expires -ge $now) { continue }
        Step "$($g.name) has expired"
        # One group that will not go must not keep the others.
        try {
            Remove-LabGroup $g.name
            & $azCli deployment sub delete -n $g.name --only-show-errors 2>$null
        } catch { Write-Warning "$($g.name): $_"; $failed += $g.name }
    }
    if ($failed) { throw "could not delete $($failed -join ', ')" }
    Step 'Nothing else has expired'
}

switch ($Command) {
    'up' { Invoke-Up }
    'test' { Invoke-Test }
    'down' { Invoke-Down }
    'reap' { Invoke-Reap }
    'all' {
        # Refuse before the try block, so its teardown cannot delete a lab
        # that this run did not create.
        if ((Az group exists -n $group) -eq 'true') { throw "$group already exists; run 'down' first" }
        try { Invoke-Up; Invoke-Test -Fresh } finally { Invoke-Down }
    }
}
