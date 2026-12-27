# web01, after the suites: upload the servers' logs to results/web01/, next to
# the test logs. The servers still hold them open, so they are read through a
# share that allows that, then uploaded from a copy.
$copy = "$work\upload.log"
foreach ($log in Get-ChildItem "$work\logs\server-*.log") {
    Get-Content -Raw $log.FullName | Set-Content -NoNewline $copy
    Send-Blob $copy "results/web01/$($log.Name)"
}
Remove-Item $copy -ErrorAction SilentlyContinue
Write-Output "uploaded $(@(Get-ChildItem "$work\logs\server-*.log").Count) server logs"
