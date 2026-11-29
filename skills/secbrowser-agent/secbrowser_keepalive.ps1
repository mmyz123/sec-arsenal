# KeepAlive supervisor: probes RPC every 20s, relaunches on 2 consecutive misses.
$ErrorActionPreference = "SilentlyContinue"
[Net.WebRequest]::DefaultWebProxy = $null
$env:NO_PROXY = "127.0.0.1,localhost"
$exe = "<USERPROFILE>\Desktop\SecBrowser\publish\SecBrowser\SecBrowser-Agent.exe"
$log = "<USERPROFILE>\.workbuddy\skills\secbrowser-agent\keepalive.log"
$relaunchArgs = @("--keepalive-monitor")
$misses = 0
function Probe {
    try {
        $r = Invoke-WebRequest -Uri "http://127.0.0.1:8890/" -Method POST `
            -Body '{"jsonrpc":"2.0","id":1,"method":"agent.status","params":{}}' `
            -ContentType "application/json" -UseBasicParsing -TimeoutSec 3 -Proxy $null
        return ($r.StatusCode -eq 200)
    } catch { return $false }
}
function LogLine([string]$rpc, [string]$action, [string]$detail = "") {
    $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
    $obj = [ordered]@{ ts = $ts; rpc = $rpc; action = $action }
    if ($detail) { $obj.detail = $detail }
    Add-Content -Path $log -Value ($obj | ConvertTo-Json -Compress) -Encoding UTF8
}
LogLine -rpc "?" -action "SUPERVISOR_START" -detail "watching pid=47300"
while ($true) {
    Start-Sleep -Seconds 20
    if (Probe) {
        $misses = 0
        LogLine -rpc "true" -action "OK"
    } else {
        $misses++
        LogLine -rpc "false" -action "MISS" -detail "consecutive=$misses"
        if ($misses -ge 2) {
            $alive = Get-Process -Name "SecBrowser-Agent" -ErrorAction SilentlyContinue
            if ($alive) { Stop-Process -Id $alive.Id -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 2 }
            Start-Process -FilePath $exe -ArgumentList $relaunchArgs | Out-Null
            LogLine -rpc "false" -action "RELAUNCH"
            $misses = 0
        }
    }
}