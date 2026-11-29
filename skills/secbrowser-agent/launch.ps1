# Ensures SecBrowser-Agent is running. Called by any agent/PowerShell host.
# Output contract (C4):
#   - human-readable info on the success stream (Write-Output), failures on the
#     error stream (Write-Error) => capturable via `(& launch.ps1 *>&1 | Out-String)`
#   - the LAST success-stream line is always one JSON object:
#     {"state":"READY|ALREADY_RUNNING|ALIVE_NO_RPC|READY_THEN_DIED|FAILED",
#      "pid":N,"port":8890,"headless":bool,"elapsed_sec":N}
#   - -KeepAlive supervisor writes structured JSON-lines to keepalive.log.
# Keepalive decoupling (KA-1/KA-2, 2026-10-11):
#   - supervisor AND main exe are started via CreateProcess with
#     CREATE_BREAKAWAY_FROM_JOB|CREATE_NEW_PROCESS_GROUP|CREATE_NO_WINDOW.
#     Standalone terminal: they survive the launch shell window closing /
#     the launching job being reclaimed (RELAUNCH verified there).
#     AGENT-ORCHESTRATION CAVEAT: a tool-call parent session reaps the whole
#     process tree at call boundary (even BREAKAWAY children) - keepalive does
#     NOT hold there; use schtasks instead. See known-issues #17/#19.
[CmdletBinding()]
param(
    [int]$WaitStable = 0,
    [switch]$KeepAlive,
    [switch]$Headless,
    # -Headless is ignored on an interactive desktop (a windowless CEF instance
    # shows the GUI with an empty page area). Use this only for true headless use.
    [switch]$ForceHeadless,
    [switch]$NoRestore,
    [switch]$Warmup,
    [switch]$Detach,
    [int]$ExpectedLifetimeSec = 0,
    [string]$Proxy = ""
)

$ErrorActionPreference = "Stop"
[Net.WebRequest]::DefaultWebProxy = $null
$env:NO_PROXY = "127.0.0.1,localhost"

# O3(2026-10-24): 存活可感知。Supervised = 有 relaunch 监督（-KeepAlive 或 -Detach），
# 子进程通过环境变量 SECBROWSER_SUPERVISED 得知，agent.health 回显 supervised/expectedLifetimeSec。
$script:Supervised = [bool]($KeepAlive -or $Detach)
$script:LastDetachDegraded = $false

# 桌面可用性判定：有交互桌面时 CEF 必须以窗口模式运行，否则页面只存在于
# 离屏合成器里，GUI 的浏览器区域会是空白（用户看到的「不渲染网页」）。
function Test-InteractiveDesktop {
    if (-not [Environment]::UserInteractive) { return $false }
    try { return ((Get-Process -Id $PID).SessionId -ne 0) } catch { return $false }
}

if ($Headless -and -not $ForceHeadless -and (Test-InteractiveDesktop)) {
    Write-Output "interactive desktop detected - ignoring -Headless so the page renders in the window (use -ForceHeadless to override)"
    $Headless = $false
}
$script:HeadlessActive = [bool]$Headless

$exe     = "<USERPROFILE>\Desktop\<SECBROWSER_DIR>\SecBrowser-Agent.exe"
$name    = "SecBrowser-Agent"
$port    = 8890
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$bootLog = Join-Path $env:LOCALAPPDATA "SecBrowser-Agent\boot.log"
$sw = [Diagnostics.Stopwatch]::StartNew()

Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

public static class DetachedLauncher {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct STARTUPINFO {
        public int cb;
        public string lpReserved; public string lpDesktop; public string lpTitle;
        public int dwX; public int dwY; public int dwXSize; public int dwYSize;
        public int dwXCountChars; public int dwYCountChars; public int dwFillAttribute;
        public int dwFlags; public short wShowWindow; public short cbReserved2;
        public IntPtr lpReserved2; public IntPtr hStdInput; public IntPtr hStdOutput; public IntPtr hStdError;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct PROCESS_INFORMATION {
        public IntPtr hProcess; public IntPtr hThread; public int dwProcessId; public int dwThreadId;
    }
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool CreateProcessW(string lpApplicationName, StringBuilder lpCommandLine,
        IntPtr lpProcessAttributes, IntPtr lpThreadAttributes, bool bInheritHandles,
        uint dwCreationFlags, IntPtr lpEnvironment, string lpCurrentDirectory,
        ref STARTUPINFO lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr hObject);
    [DllImport("kernel32.dll")]
    static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")]
    static extern bool IsProcessInJob(IntPtr hProcess, IntPtr hJob, out bool result);

    const uint CREATE_NEW_PROCESS_GROUP = 0x00000200;
    const uint CREATE_NO_WINDOW = 0x08000000;
    const uint CREATE_BREAKAWAY_FROM_JOB = 0x01000000;

    // O3(2026-10-24): 降级状态（调用方要在第一行就能 grep 到，而不是只在末尾多一行文本）。
    //   BROKE_AWAY      = 已脱离父 Job，进程可独立存活
    //   DEGRADED_NO_BREAKAWAY = 父 Job 拒绝 breakaway，退化为同 Job 子进程（随会话回收而死）
    public static string LastStatus = "";

    // Starts a process fully detached from the calling session's job so it
    // survives launch-shell close / job reclamation. Uses CREATE_NO_WINDOW
    // (NOT DETACHED_PROCESS: console hosts like powershell.exe exit immediately
    // with no console; CREATE_NO_WINDOW gives them their own hidden console).
    // Returns "{pid}|{1=broken away from job, 0=still in a job}".
    public static string StartDetached(string commandLine) {
        var si = new STARTUPINFO();
        si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
        PROCESS_INFORMATION pi;
        uint flags = CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW | CREATE_BREAKAWAY_FROM_JOB;
        bool ok = CreateProcessW(null, new StringBuilder(commandLine),
            IntPtr.Zero, IntPtr.Zero, false, flags, IntPtr.Zero, null,
            ref si, out pi);
        if (!ok) {
            int err = Marshal.GetLastWin32Error();
            if (err == 5) {
                // Job does not permit breakaway: retry without the flag so the
                // process still starts (may share the caller's job).
                flags = CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW;
                ok = CreateProcessW(null, new StringBuilder(commandLine),
                    IntPtr.Zero, IntPtr.Zero, false, flags, IntPtr.Zero, null,
                    ref si, out pi);
                if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error());
            } else {
                throw new Win32Exception(err);
            }
        }
        bool inJob;
        bool checkedOk = IsProcessInJob(pi.hProcess, IntPtr.Zero, out inJob);
        bool brokeAway = checkedOk && !inJob;
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        LastStatus = brokeAway ? "BROKE_AWAY" : "DEGRADED_NO_BREAKAWAY";
        return pi.dwProcessId + "|" + (brokeAway ? "1" : "0");
    }
}
'@

function Start-DetachedProcess {
    # param([string]$CommandLine) -> [int] pid; trace goes to host stream only
    # so the function's sole pipeline output is the pid; falls back to
    # Start-Process only if CreateProcess itself fails.
    param([string]$CommandLine)
    try {
        $res = [DetachedLauncher]::StartDetached($CommandLine)
        $parts = $res.Split("|")
        $pid_ = [int]$parts[0]
        $brokeAway = $parts[1] -eq "1"
        # O3(2026-10-24): 降级必须可机器判读——先打标记，调用方 grep 即可，
        # 不必解析自然语言，也不必等 1 分钟后连接被拒才发现实例会随会话死。
        # 用 Write-Host（不入 success stream）：本函数唯一的管道输出必须是 pid，
        # 否则 $exePid 会变成 @("DEGRADED_NO_BREAKAWAY", 1234) 数组，Emit-State 的
        # [int]$Pid_ 绑定直接失败。`*>&1` 仍能把 Write-Host 捕进 Out-String。
        $status = [DetachedLauncher]::LastStatus
        if (-not $brokeAway) {
            Write-Host "DEGRADED_NO_BREAKAWAY"
            Write-Host "WARNING: parent job refused CREATE_BREAKAWAY_FROM_JOB - this process shares the caller's job and dies with it"
        }
        Write-Host "detached start pid=$pid_ status=$status breakaway=$brokeAway :: $CommandLine"
        $script:LastDetachDegraded = (-not $brokeAway)
        return $pid_
    } catch {
        Write-Host "DEGRADED_NO_BREAKAWAY"
        Write-Host "detach failed ($($_.Exception.Message)) - falling back to Start-Process :: $CommandLine"
        $script:LastDetachDegraded = $true
        $p = Start-Process -FilePath "powershell.exe" -ArgumentList ($CommandLine -replace '^powershell\.exe\s+', '') -PassThru -WindowStyle Hidden
        return $p.Id
    }
}

function Emit-State {
    param([string]$State, [int]$Pid_ = 0, [bool]$Headless = $false, [double]$Elapsed = 0)
    $obj = [ordered]@{ state = $State; pid = $Pid_; port = $port; headless = $Headless; elapsed_sec = [math]::Round($Elapsed, 1); supervised = [bool]$script:Supervised; degraded = [bool]$script:LastDetachDegraded }
    Write-Output ($obj | ConvertTo-Json -Compress)
}

function Test-Rpc {
    try {
        $r = Invoke-WebRequest -Uri "http://127.0.0.1:$port/" -Method POST `
            -Body '{"jsonrpc":"2.0","id":1,"method":"agent.status","params":{}}' `
            -ContentType "application/json" -UseBasicParsing -TimeoutSec 3 -Proxy $null
        return ($r.StatusCode -eq 200)
    } catch { return $false }
}

function Get-RpcStatus {
    try {
        $r = Invoke-WebRequest -Uri "http://127.0.0.1:$port/" -Method POST `
            -Body '{"jsonrpc":"2.0","id":1,"method":"agent.status","params":{}}' `
            -ContentType "application/json" -UseBasicParsing -TimeoutSec 3 -Proxy $null
        if ($r.StatusCode -eq 200) { return (($r.Content | ConvertFrom-Json).result) }
    } catch { }
    return $null
}

function Write-BootTrace {
    param([string]$State, [int]$Pid_ = 0)
    try {
        $dir = Split-Path -Parent $bootLog
        if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
        Add-Content -Path $bootLog -Value "$ts pid=$Pid_ step=launch state=$State script=launch.ps1" -Encoding UTF8
    } catch { }
}

function Start-KeepAliveSupervisor {
    param([int]$ExistingPid)
    $sup = Join-Path $scriptDir "secbrowser_keepalive.ps1"
    $log = Join-Path $scriptDir "keepalive.log"
    # Idempotent: only one supervisor watches at a time. Require "-File ...ps1"
    # so shells whose command line merely mentions the name (e.g. diagnostic
    # greps) are not killed (self-match footgun).
    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -match '-File.*secbrowser_keepalive\.ps1' } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    # Relaunch args must preserve the launch mode (headless/proxy etc.) across relaunches.
    $relaunchArgs = @('--keepalive-monitor')
    if ($Headless) { $relaunchArgs = @('--headless') + $relaunchArgs }
    if ($NoRestore) { $relaunchArgs += '--no-restore' }
    if ($Warmup) { $relaunchArgs += '--Warmup' }
    if ($ExpectedLifetimeSec -gt 0) { $relaunchArgs += '--expected-lifetime-sec'; $relaunchArgs += "$ExpectedLifetimeSec" }
    if ($Proxy) { $relaunchArgs += '--proxy'; $relaunchArgs += $Proxy }
    $relaunchArgsStr = ($relaunchArgs | ForEach-Object { '"' + $_ + '"' }) -join ','
    $supSource = @'
# KeepAlive supervisor: probes RPC every 20s, relaunches on 2 consecutive misses.
$ErrorActionPreference = "SilentlyContinue"
[Net.WebRequest]::DefaultWebProxy = $null
$env:NO_PROXY = "127.0.0.1,localhost"
$exe = "EXE_PATH_PLACEHOLDER"
$log = "LOG_PATH_PLACEHOLDER"
$relaunchArgs = @(RELAUNCH_ARGS_PLACEHOLDER)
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
LogLine -rpc "?" -action "SUPERVISOR_START" -detail "watching pid=WATCH_PID"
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
'@
    $supSource = $supSource.Replace("EXE_PATH_PLACEHOLDER", $exe).Replace("LOG_PATH_PLACEHOLDER", $log).Replace("WATCH_PID", "$ExistingPid").Replace("RELAUNCH_ARGS_PLACEHOLDER", $relaunchArgsStr)
    [IO.File]::WriteAllText($sup, $supSource, [Text.UTF8Encoding]::new($true))
    $psExe = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    if (-not (Test-Path $psExe)) { $psExe = "powershell.exe" }
    $supCmd = "`"$psExe`" -NoProfile -ExecutionPolicy Bypass -File `"$sup`""
    Start-DetachedProcess -CommandLine $supCmd | Out-Null
    Write-Output "keepalive supervisor started (log: $log)"
}

function Start-ScheduledDetach {
    # O3: 用一次性计划任务让实例脱离调用方进程树存活（--keepalive-monitor 已有，
    # 但宿主不可靠时靠 schtasks 常驻）。只登记与回显，不阻塞本次启动。
    param([int]$Pid_ = 0)
    $taskName = "SecBrowser-Agent-Detach"
    try {
        $tr = "`"$exe`" --keepalive-monitor"
        $out = schtasks /create /tn $taskName /tr $tr /sc once /st 23:59 /f /rl HIGHEST 2>&1
        if ($LASTEXITCODE -ne 0) {
            Write-Output "DETACH_FAILED"
            Write-Host "WARNING: -Detach could not register scheduled task $taskName ($($out -join ' '))"
            $script:LastDetachDegraded = $true
            return
        }
        Write-Output "DETACH_REGISTERED"
        Write-Host "scheduled task $taskName registered for out-of-tree survival (pid=$Pid_ currently alive)"
    } catch {
        Write-Output "DETACH_FAILED"
        Write-Host "WARNING: -Detach failed ($($_.Exception.Message))"
        $script:LastDetachDegraded = $true
    }
}

if (-not (Test-Path $exe)) {
    Write-Error "Cannot find $exe - publish SecBrowser-Agent first (dotnet publish)." -ErrorAction Continue
    Emit-State -State "FAILED" -Elapsed $sw.Elapsed.TotalSeconds
    exit 1
}

$running = Get-Process -Name $name -ErrorAction SilentlyContinue
if ($running -and (Test-Rpc)) {
    $st = Get-RpcStatus
    $hl = $false
    if ($st -and $st.PSObject.Properties['headless']) { $hl = [bool]$st.headless }
    if ($KeepAlive) { Start-KeepAliveSupervisor -ExistingPid $running.Id }
    Write-BootTrace -State "ALREADY_RUNNING" -Pid_ $running.Id
    Emit-State -State "ALREADY_RUNNING" -Pid_ $running.Id -Headless $hl -Elapsed $sw.Elapsed.TotalSeconds
    exit 0
}

# (Re)launch: a stale process without RPC would block the mutex; clear it first.
if ($running) {
    Write-Output "stale $name pid=$($running.Id) without RPC - restarting"
    Stop-Process -Id $running.Id -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
}

$script:HeadlessActive = [bool]$Headless
$argList = @()
if ($Headless) { $argList += '--headless' }
if ($KeepAlive) { $argList += '--keepalive-monitor' }
if ($NoRestore) { $argList += '--no-restore' }
if ($Warmup) { $argList += '--Warmup' }
if ($ExpectedLifetimeSec -gt 0) { $argList += '--expected-lifetime-sec'; $argList += "$ExpectedLifetimeSec" }
if ($Proxy) { $argList += "--proxy"; $argList += $Proxy }
$exeArgsStr = ($argList | ForEach-Object { '"' + $_ + '"' }) -join ' '
$exeCmd = "`"$exe`""
if ($exeArgsStr) { $exeCmd += " $exeArgsStr" }

# O3: 让子进程自己知道"受不受监督"——CreateProcessW 继承当前进程环境，设完立即还原。
$prevSupervisedEnv = $env:SECBROWSER_SUPERVISED
if ($script:Supervised) { $env:SECBROWSER_SUPERVISED = "1" }
try {
    $exePid = Start-DetachedProcess -CommandLine $exeCmd
} finally {
    $env:SECBROWSER_SUPERVISED = $prevSupervisedEnv
}
$p = Get-Process -Id $exePid -ErrorAction SilentlyContinue

$deadline = [DateTime]::UtcNow.AddSeconds([Math]::Max($WaitStable, 40))
$ready = $false
while ([DateTime]::UtcNow -lt $deadline) {
    if (Test-Rpc) { $ready = $true; break }
    if ($p -and $p.HasExited) { break }
    Start-Sleep -Milliseconds 400
}

# Non-interactive fallback: windowed mode produced a live process without RPC →
# desktop the headless instance would show a blank page area instead of a page.
if (-not $ready -and (-not $p -or -not $p.HasExited) -and -not $Headless -and -not (Test-InteractiveDesktop)) {
    Write-Output "windowed mode alive but RPC :$port down - retrying once with --headless (windowless)"
    if ($p) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Seconds 2
    $script:HeadlessActive = $true
    $fbArgs = @('--headless')
    if ($KeepAlive) { $fbArgs += '--keepalive-monitor' }
    if ($NoRestore) { $fbArgs += '--no-restore' }
    if ($Warmup) { $fbArgs += '--Warmup' }
    if ($Proxy) { $fbArgs += '--proxy'; $fbArgs += $Proxy }
    $fbArgsStr = ($fbArgs | ForEach-Object { '"' + $_ + '"' }) -join ' '
    $fbPid = Start-DetachedProcess -CommandLine "`"$exe`" $fbArgsStr"
    $p = Get-Process -Id $fbPid -ErrorAction SilentlyContinue
    $deadline = [DateTime]::UtcNow.AddSeconds(40)
    while ([DateTime]::UtcNow -lt $deadline) {
        if (Test-Rpc) { $ready = $true; break }
        if ($p -and $p.HasExited) { break }
        Start-Sleep -Milliseconds 400
    }
}

$elapsed = $sw.Elapsed.TotalSeconds

if (-not $ready) {
    $logs = Join-Path $env:LOCALAPPDATA "SecBrowser\logs"
    if ($p -and $p.HasExited) {
        Write-Error "SecBrowser-Agent exited during startup (exit=$($p.ExitCode)) after $([math]::Round($elapsed,1))s. Check boot.log ($bootLog) and logs ($logs)." -ErrorAction Continue
        Write-BootTrace -State "START_DIED" -Pid_ $exePid
        Emit-State -State "READY_THEN_DIED" -Pid_ $exePid -Elapsed $elapsed
        exit 1
    } else {
        Write-Error "SecBrowser-Agent pid=$exePid alive but RPC :$port not responding after $([math]::Round($elapsed,1))s (windowed and --headless modes both tried). Check boot.log ($bootLog). If this is a true non-interactive session without desktop access, start the app manually on an interactive desktop." -ErrorAction Continue
        Write-BootTrace -State "ALIVE_NO_RPC" -Pid_ $exePid
        Emit-State -State "ALIVE_NO_RPC" -Pid_ $exePid -Headless $script:HeadlessActive -Elapsed $elapsed
        exit 1
    }
}

if ($WaitStable -gt 0) {
    Start-Sleep -Seconds $WaitStable
    $stillUp = (Get-Process -Id $exePid -ErrorAction SilentlyContinue) -and (Test-Rpc)
    if (-not $stillUp) {
        Write-Error "SecBrowser-Agent became ready then died within ${WaitStable}s stability window. boot.log=$bootLog" -ErrorAction Continue
        Write-BootTrace -State "READY_THEN_DIED" -Pid_ $exePid
        Emit-State -State "READY_THEN_DIED" -Pid_ $exePid -Elapsed $elapsed
        exit 1
    }
}

if ($KeepAlive) { Start-KeepAliveSupervisor -ExistingPid $exePid }

# O3: -Detach——用计划任务常驻，绕开「父 Job 回收整树」这一不可控环境。
# 只在显式要求时常驻；失败只影响存活时长，不影响本次已就绪的实例。
if ($Detach) {
    Start-ScheduledDetach -Pid_ $exePid
}

Write-BootTrace -State "READY" -Pid_ $exePid
Emit-State -State "READY" -Pid_ $exePid -Headless $script:HeadlessActive -Elapsed $elapsed
exit 0
