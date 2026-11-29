# tests/Test-RefusedTarget.ps1
# known-issues #1 配套：verdict=refused 在本机不可注入（Windows 防火墙静默丢 SYN、不回 RST，
# 本机任意关闭端口一律 timeout）。本脚本把 #1 的「候选注入点」判定自动化：
#   1) 基线：本机关闭端口 -> 期望 timeout-silent（复现 #1 现象本身）
#   2) 候选 A：WSL2 IP 的关闭端口（WSL 内核回 RST）-> 期望 refused-rst
#   3) 候选 B：用户指定的远端容器/非 Windows 实验机 -> 期望 refused-rst
#   4) 候选 C：本机 SO_LINGER(0) 诱饵 -> established-then-rst（只覆盖错误归类分支，
#      不等于 SYN 阶段 refused，不可作 TARGET_UNREACHABLE(refused) 正向注入点）
#   5) 端到端：对 refused-rst 候选打一次 browser.navigate，确认 RPC 诊断 verdict=refused
# 用法：直接运行；或用 -RemoteHost 传远端候选：
#   powershell -File tests/Test-RefusedTarget.ps1 -RemoteHost "172.17.0.2"
# 落盘纪律：UTF-8 带 BOM（known-issues #7）；探活/调用一律绕代理（Invoke-SecAgent 已内置）。

param(
    [string[]]$RemoteHosts = @(),
    [int[]]$ClosedPorts = @(1, 9, 39999),
    [int]$DecoyPort = 45999,
    [switch]$SkipE2E,
    [switch]$SkipWsl
)

# param 必须是脚本首语句（PowerShell 硬语法）——dot-source 只能放在 param 之后，
# 否则 ParserError「赋值表达式无效」，整个脚本跑不起来（B2 零号靶实跑抓到此错）。
. "$PSScriptRoot/Invoke-SecAgent.ps1"

# 端口判定：refused-rst = 明确收到 RST（可作 refused 注入点）；
# timeout-silent = 静默丢包（本机防火墙形态，不可注入）；connected = 端口开着。
function Test-PortVerdict {
    param([string]$HostName, [int]$Port, [int]$TimeoutMs = 3000)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.ConnectAsync($HostName, $Port)
        try {
            if (-not $iar.Wait($TimeoutMs)) {
                return @{ Verdict = "timeout-silent"; Detail = "no SYN-ACK/RST within ${TimeoutMs}ms (silently dropped)" }
            }
        } catch [System.AggregateException] {
            # 连接在 Wait 期间立即 faulted（本机防火墙回 RST 的形态）——Task.Wait 把
            # 内层 SocketException 包成 AggregateException 抛出，须解包判 ConnectionRefused
            $se = $_.Exception.InnerExceptions | Where-Object { $_ -is [System.Net.Sockets.SocketException] } | Select-Object -First 1
            if ($se -and $se.SocketErrorCode -eq [System.Net.Sockets.SocketError]::ConnectionRefused) {
                return @{ Verdict = "refused-rst"; Detail = "RST received ($($se.NativeErrorCode))" }
            }
            return @{ Verdict = "other"; Detail = [string]$_.Exception.InnerException }
        }
        if ($client.Connected) { return @{ Verdict = "connected"; Detail = "port open" } }
        return @{ Verdict = "refused"; Detail = "connect finished without connection" }
    } catch [System.Net.Sockets.SocketException] {
        $code = $_.Exception.SocketErrorCode
        if ($code -eq [System.Net.Sockets.SocketError]::ConnectionRefused) {
            return @{ Verdict = "refused-rst"; Detail = "RST received ($($_.Exception.NativeErrorCode))" }
        }
        return @{ Verdict = "other"; Detail = [string]$code }
    } finally {
        try { $client.Close() } catch {}
    }
}

# 已建连被 RST（区别于 SYN 阶段 refused）：连上后写一发，对端 LingerState(0) 硬关 -> ConnectionReset。
function Test-EstablishedThenRst {
    param([string]$HostName, [int]$Port, [int]$TimeoutMs = 3000)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.ConnectAsync($HostName, $Port)
        try {
            if (-not $iar.Wait($TimeoutMs)) { return @{ Verdict = "timeout-silent"; Detail = "connect timed out" } }
        } catch [System.AggregateException] {
            $se = $_.Exception.InnerExceptions | Where-Object { $_ -is [System.Net.Sockets.SocketException] } | Select-Object -First 1
            if ($se -and $se.SocketErrorCode -eq [System.Net.Sockets.SocketError]::ConnectionRefused) {
                return @{ Verdict = "refused-rst"; Detail = "RST at connect" }
            }
            return @{ Verdict = "other"; Detail = [string]$_.Exception.InnerException }
        }
        if (-not $client.Connected) { return @{ Verdict = "refused-rst"; Detail = "RST at connect" } }
        $stream = $client.GetStream()
        $buf = [byte[]](0x41)
        $stream.Write($buf, 0, 1)
        $stream.Flush()
        Start-Sleep -Milliseconds 300
        if (-not $stream.CanRead) { return @{ Verdict = "established-then-rst"; Detail = "reset after connect" } }
        return @{ Verdict = "connected"; Detail = "stayed open (no RST)" }
    } catch [System.Net.Sockets.SocketException] {
        $code = $_.Exception.SocketErrorCode
        if ($code -eq [System.Net.Sockets.SocketError]::ConnectionReset) {
            return @{ Verdict = "established-then-rst"; Detail = "RST after established ($($_.Exception.NativeErrorCode))" }
        }
        return @{ Verdict = "other"; Detail = [string]$code }
    } finally {
        try { $client.Close() } catch {}
    }
}

# 诱饵：accept 一次后 LingerState(0) 硬关（对已建连发 RST）。
function Start-RstDecoy {
    param([int]$Port)
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $Port)
    $listener.Start()
    $job = Start-Job -ArgumentList $Port -ScriptBlock {
        param($p)
        $l = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $p)
        $l.Start()
        $c = $l.AcceptTcpClientAsync()
        if (-not $c.Wait(15000)) { $l.Stop(); return }
        try {
            $c.Result.Client.LingerState = New-Object System.Net.Sockets.LingerOption($true, 0)
            $c.Result.Client.Close()
        } catch {}
        $l.Stop()
    }
    return @{ Listener = $listener; Job = $job }
}

# 端到端：经 RPC 打一次，确认 diagnostics.verdict（api.md S1 语义化失败）。
# 实测（2026-10-12）：失败时 verdict 在 error.data.diagnostics.verdict（TARGET_TIMEOUT/
# TARGET_UNREACHABLE 走 error 通道）；成功/部分失败才可能在 result.data 或 result 下——
# 三处都要查，只查 result 两处会把 timeout/refused 候选误判成 no-verdict。
function Test-NavigateVerdict {
    param([string]$Url)
    if (-not (Assert-SecReady)) { return @{ Verdict = "app-not-ready"; Detail = "launch failed" } }
    try {
        $r = Invoke-SecAgent 'browser.navigate' ('{"url":"' + $Url + '","timeoutMs":6000}')
        $j = $r | ConvertFrom-Json
        $v = $j.result.data.diagnostics.verdict
        if (-not $v) { $v = $j.result.diagnostics.verdict }
        if (-not $v) { $v = $j.error.data.diagnostics.verdict }
        if (-not $v) { $v = $j.result.data.deprecatedCode }
        if (-not $v) {
            $ok = [bool]$j.result.ok
            $code = $j.error.data.code
            return @{ Verdict = "no-verdict"; Detail = "ok=$ok code=$code (see full response)" }
        }
        return @{ Verdict = [string]$v; Detail = "RPC diagnostics.verdict" }
    } catch {
        return @{ Verdict = "rpc-error"; Detail = $_.Exception.Message }
    }
}

$rows = New-Object System.Collections.Generic.List[object]

# 1) 基线：本机封闭端口（#1 现象复现——期望 timeout-silent）
$base = Test-PortVerdict "127.0.0.1" 1
$rows.Add([pscustomobject]@{ Candidate = "baseline 127.0.0.1:1 (local closed)"; Result = $base.Verdict; Detail = $base.Detail; Usable = "n/a (expect timeout-silent)" })

# 2) 候选 A：WSL2 IP（自动探测；探测失败/被沙箱拦截则跳过——-SkipWsl 用于
#    wsl.exe 在 Program Blacklist 的环境，避免 hard block 中断整轮）
$wslIp = $null
if (-not $SkipWsl) {
    try {
        $wslOut = & wsl.exe hostname -I 2>$null
        if ($wslOut) { $wslIp = ($wslOut -split '\s+' | Where-Object { $_ -match '^\d+\.' } | Select-Object -First 1) }
    } catch {}
}
if ($wslIp) {
    foreach ($p in $ClosedPorts) {
        $v = Test-PortVerdict $wslIp $p
        $rows.Add([pscustomobject]@{ Candidate = "WSL2 ${wslIp}:$p (closed)"; Result = $v.Verdict; Detail = $v.Detail; Usable = $(if ($v.Verdict -eq "refused-rst") { "YES - refused injection point" } else { "no" }) })
    }
} else {
    $rows.Add([pscustomobject]@{ Candidate = "WSL2 auto-detect"; Result = "skipped"; Detail = "wsl.exe unavailable or no IP"; Usable = "manual: Test-NetConnection <wsl-ip> -Port <closed>" })
}

# 3) 候选 B：用户指定远端（容器/非 Windows 实验机）
foreach ($h in $RemoteHosts) {
    if (-not $h) { continue }
    foreach ($p in $ClosedPorts) {
        $v = Test-PortVerdict $h $p
        $rows.Add([pscustomobject]@{ Candidate = "remote ${h}:$p (closed)"; Result = $v.Verdict; Detail = $v.Detail; Usable = $(if ($v.Verdict -eq "refused-rst") { "YES - refused injection point" } else { "no" }) })
    }
}

# 4) 候选 C：本机 SO_LINGER(0) 诱饵（established-then-rst，仅错误归类分支）
$decoy = Start-RstDecoy -Port $DecoyPort
Start-Sleep -Milliseconds 500
$dv = Test-EstablishedThenRst "127.0.0.1" $DecoyPort
$rows.Add([pscustomobject]@{ Candidate = "local SO_LINGER decoy :$DecoyPort"; Result = $dv.Verdict; Detail = $dv.Detail; Usable = "classification branch only - NOT a SYN-refused injection point" })
Stop-Job $decoy.Job -ErrorAction SilentlyContinue; Remove-Job $decoy.Job -Force -ErrorAction SilentlyContinue
$decoy.Listener.Stop()

# 5) 端到端：对 refused-rst 候选验证 RPC verdict=refused
if (-not $SkipE2E) {
    $rstTargets = @()
    foreach ($r in $rows) {
        if ($r.Result -eq "refused-rst") {
            $hp = ($r.Candidate -replace '^.*?((?:\d{1,3}\.){3}\d{1,3}):(\d+).*$', '$1:$2')
            if ($hp -match '^\d') { $rstTargets += $hp }
        }
    }
    if ($rstTargets.Count -gt 0) {
        foreach ($t in $rstTargets) {
            $e2e = Test-NavigateVerdict ("http://$t/")
            $rows.Add([pscustomobject]@{ Candidate = "E2E navigate http://$t/"; Result = $e2e.Verdict; Detail = $e2e.Detail; Usable = $(if ($e2e.Verdict -eq "refused") { "CONFIRMED - usable for TARGET_UNREACHABLE(refused)" } else { "not confirmed" }) })
        }
    } else {
        $rows.Add([pscustomobject]@{ Candidate = "E2E navigate"; Result = "skipped"; Detail = "no refused-rst candidate found"; Usable = "n/a" })
    }
}

$rows | Format-Table -AutoSize Candidate, Result, Detail, Usable | Out-String | Write-Host

$confirmed = @($rows | Where-Object { $_.Usable -like "CONFIRMED*" -or $_.Usable -like "YES*" }).Count
Write-Host "== 汇总 == usable-as-refused=$confirmed ; 判读纪律：本机 timeout != refused（known-issues #1）"
if ($confirmed -eq 0) { Write-Host "结论：本环境未找到可用的 refused 注入点——验收改走 timeout/dns_fail 覆盖，或换会回 RST 的网段/容器。" }
