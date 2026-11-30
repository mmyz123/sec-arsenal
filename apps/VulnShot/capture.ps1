<# 
capture.ps1 - 纯截图器（PrintWindow，不含开窗逻辑）
用法: powershell -ExecutionPolicy Bypass -File capture.ps1 -OutDir "C:\tmp\py" -Title "VULNSHOT_CMD_TEST"
参数:
  -OutDir        截图输出目录（必填）
  -Title         窗口标题关键词（精确匹配优先 -like，无命中时回退 CASCADIA 类 + -match）
  -Wait          按 title 轮询窗口最多 N 秒（默认 8）
  -SettleSeconds 定位到窗口后再等 N 秒让内容渲染完（默认 3）
  -FallbackCrop  PrintWindow 黑图时自动走 CopyFromScreen
  -Probe         截图成功后自动调 probe.py（venv 全路径）

两步分离流程:
  1. 外部开窗跑命令（evidence.bat / wt.exe），内容稳定后
  2. 运行本脚本截图（不含 Start-Process）
#>
param(
    [string]$OutDir,
    [string]$Title = "cmd",
    [int]$Wait = 8,
    [int]$SettleSeconds = 3,
    [switch]$FallbackCrop,
    [switch]$Probe,
    [switch]$ListWindows,
    [int]$MultiShot = 1,
    [switch]$NoClose,
    [switch]$ForceClose,
    [switch]$AssertInput,
    [string]$AssertPattern = "<USERPROFILE>>|curl|POST|GET|select|INSERT|UPDATE",
    [Alias('Pid')][int]$TargetPid = 0,
    [string]$Pids = ""
)

$ErrorActionPreference = "Continue"
if ($OutDir -and -not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }

# ── Win32 类型定义 ──
Add-Type -AssemblyName System.Drawing
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public class CapW32 {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left; public int Top; public int Right; public int Bottom; }
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr hdc, uint flags);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int cmd);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr h);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lp);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr h, StringBuilder s, int max);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassName(IntPtr h, StringBuilder s, int max);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr SendMessage(IntPtr h, uint msg, IntPtr wParam, IntPtr lParam);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  public delegate bool EnumProc(IntPtr h, IntPtr lp);
}
"@

# DPI 感知（高分屏下坐标不缩放偏移）
[void][CapW32]::SetProcessDPIAware()

function Get-VisibleWindows {
    $res = New-Object System.Collections.ArrayList
    $cb = [CapW32+EnumProc]{
        param($h, $lp)
        if ([CapW32]::IsWindowVisible($h)) {
            $tb = New-Object System.Text.StringBuilder 512
            [void][CapW32]::GetWindowText($h, $tb, 512)
            $cbn = New-Object System.Text.StringBuilder 512
            [void][CapW32]::GetClassName($h, $cbn, 512)
            [void]$script:res.Add([pscustomobject]@{ H = $h; CLS = $cbn.ToString(); T = $tb.ToString() })
        }
        return $true
    }
    $script:res = $res
    [void][CapW32]::EnumWindows($cb, [IntPtr]::Zero)
    return $res
}

function Get-ProcName([IntPtr]$hw) {
    [uint32]$procId = 0
    [void][CapW32]::GetWindowThreadProcessId($hw, [ref]$procId)
    if ($procId -eq 0) { return "" }
    $p = Get-Process -Id $procId -ErrorAction SilentlyContinue
    if ($p) { return $p.Name } else { return "" }
}

function Test-PersistentApp([IntPtr]$hw) {
    $name = (Get-ProcName $hw).ToLower()
    if (-not $name) { return $false }
    $white = @('nemuplayer','mumunx*','mumup*','nox*','dnplayer','hd-*','leidian*','bluestacks*','adb')
    foreach ($w in $white) {
        if ($name -like $w) { return $true }
    }
    return $false
}

# ── ListWindows 诊断模式 ──
if ($ListWindows) {
    $wins = Get-VisibleWindows
    foreach ($w in $wins) {
        Write-Output "$($w.H) | $($w.CLS) | $($w.T)"
    }
    exit 0
}

# ── Step 0: -Pids 多PID并发截（跳过单窗口流程）──
if ($Pids) {
    $pidList = $Pids -split ',' | ForEach-Object { [int]$_.Trim() } | Where-Object { $_ -gt 0 }
    if ($pidList.Count -eq 0) {
        Write-Output "ERROR=invalid_pids"
        exit 1
    }
    Start-Sleep -Seconds $SettleSeconds
    foreach ($p in $pidList) {
        # 找该 PID 的主窗口
        $pTgt = $null
        $wins = Get-VisibleWindows
        $pTgt = $wins | Where-Object {
            $winPid = 0
            [void][CapW32]::GetWindowThreadProcessId($_.H, [ref]$winPid)
            $winPid -eq $p
        } | Select-Object -First 1
        if (-not $pTgt) {
            Write-Output "SKIP_PID=${p}:not_found"
            continue
        }
        $pHw = $pTgt.H
        if ([CapW32]::IsIconic($pHw)) { [void][CapW32]::ShowWindow($pHw, 9) }
        Start-Sleep -Milliseconds 500
        # PrintWindow 截图
        $pr = New-Object CapW32+RECT
        [void][CapW32]::GetWindowRect($pHw, [ref]$pr)
        $pw = $pr.Right - $pr.Left
        $ph = $pr.Bottom - $pr.Top
        if ($pw -le 0 -or $ph -le 0) {
            Write-Output "SKIP_PID=${p}:zero_size"
            continue
        }
        $pBmp = New-Object System.Drawing.Bitmap($pw, $ph)
        $pGfx = [System.Drawing.Graphics]::FromImage($pBmp)
        $pGfx.CopyFromScreen($pr.Left, $pr.Top, 0, 0, [System.Drawing.Size]::new($pw, $ph))
        $pFile = Join-Path $OutDir "capture_$p.png"
        $pBmp.Save($pFile, [System.Drawing.Imaging.ImageFormat]::Png)
        $pGfx.Dispose(); $pBmp.Dispose()
        if (Test-Path $pFile) {
            Write-Output "OUT=$pFile"
        } else {
            Write-Output "SKIP_PID=${p}:save_failed"
        }
    }
    exit 0
}

# ── Step 1: 轮询窗口 ──
$tgt = $null
$deadline = [DateTime]::Now.AddSeconds($Wait)
while ([DateTime]::Now -lt $deadline) {
    Start-Sleep -Milliseconds 500
    $wins = Get-VisibleWindows
    if ($TargetPid -gt 0) {
        # N5: -Pid 精确匹配（用 GetWindowThreadProcessId 反查进程主窗口）
        $tgt = $wins | Where-Object {
            $winPid = 0
            [void][CapW32]::GetWindowThreadProcessId($_.H, [ref]$winPid)
            $winPid -eq $TargetPid
        } | Select-Object -First 1
    } else {
        # Title 模糊匹配
        $tgt = $wins | Where-Object { $_.T -like "*$Title*" } | Select-Object -First 1
        # 回退：CASCADIA 类 + match
        if (-not $tgt) { $tgt = $wins | Where-Object { $_.CLS -eq 'CASCADIA_HOSTING_WINDOW_CLASS' -and $_.T -match $Title } | Select-Object -First 1 }
    }
    if ($tgt) { break }
}

if (-not $tgt) {
    Write-Output "TARGET=NOT_FOUND"
    exit 1
}

$hw = $tgt.H
# 等待内容渲染
Start-Sleep -Seconds $SettleSeconds
# 最小化恢复（确保非 iconic）
if ([CapW32]::IsIconic($hw)) { [void][CapW32]::ShowWindow($hw, 9) }

# ── Step 2: PrintWindow 截图（MultiShot 循环）──
$r = New-Object CapW32+RECT
[void][CapW32]::GetWindowRect($hw, [ref]$r)
$w = $r.Right - $r.Left
$h = $r.Bottom - $r.Top

$lastFile = $null
for ($shot = 1; $shot -le $MultiShot; $shot++) {
    if ($shot -gt 1) { Start-Sleep -Seconds 1 }

    $bmp = New-Object System.Drawing.Bitmap($w, $h)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $hdc = $g.GetHdc()
    $ok = [CapW32]::PrintWindow($hw, $hdc, 2)
    $g.ReleaseHdc($hdc); $g.Dispose()

    if ($MultiShot -gt 1) {
        $f = Join-Path $OutDir ("win_shot_{0:D2}.png" -f $shot)
    } else {
        $f = Join-Path $OutDir "win_shot.png"
    }
    $bmp.Save($f, [System.Drawing.Imaging.ImageFormat]::Png)
    $c = $bmp.GetPixel([int]($w/2), [int]($h/2))
    $bmp.Dispose()
    $lastFile = $f

    Write-Output "PRINTWINDOW shot=$shot/$MultiShot ok=$ok size=$((Get-Item $f).Length) center=$($c.R),$($c.G),$($c.B) rect=$($w)x$($h)"

    # 黑图回退（仅首轮）
    if ($shot -eq 1 -and $c.R -eq 0 -and $c.G -eq 0 -and $c.B -eq 0) {
        if ($FallbackCrop) {
            [void][CapW32]::ShowWindow($hw, 5)
            [void][CapW32]::SetForegroundWindow($hw)
            Start-Sleep -Milliseconds 1500
            $r2 = New-Object CapW32+RECT
            [void][CapW32]::GetWindowRect($hw, [ref]$r2)
            $bmp2 = New-Object System.Drawing.Bitmap(($r2.Right-$r2.Left), ($r2.Bottom-$r2.Top))
            $g2 = [System.Drawing.Graphics]::FromImage($bmp2)
            $g2.CopyFromScreen((New-Object System.Drawing.Point($r2.Left, $r2.Top)), [System.Drawing.Point]::Empty, $bmp2.Size)
            $g2.Dispose()
            $f2 = Join-Path $OutDir "win_shot_crop.png"
            $bmp2.Save($f2, [System.Drawing.Imaging.ImageFormat]::Png); $bmp2.Dispose()
            Write-Output "SCREENCROP size=$((Get-Item $f2).Length)"
            $lastFile = $f2
        } else {
            Write-Output "PRINTWINDOW_BLACK no-fallback"
        }
    }
}

# ── Step 3: probe.py 可选（仅最后一张）──
if ($Probe -and $lastFile -and (Test-Path $lastFile)) {
    $venvPy = "<USERPROFILE>\.workbuddy\binaries\python\envs\default\Scripts\python.exe"
    $probeScript = Join-Path $PSScriptRoot "probe.py"
    if ((Test-Path $venvPy) -and (Test-Path $probeScript)) {
        $probeOut = Join-Path $OutDir "probe_out.json"
        & $venvPy $probeScript $lastFile --ocr 2>$null | Out-File -FilePath $probeOut -Encoding UTF8
        Write-Output "PROBE_OUT=$probeOut"
    }
}

# ── Step 3.5: AssertInput 内容门控 ──
if ($AssertInput -and $lastFile -and (Test-Path $lastFile)) {
    $venvPy = "<USERPROFILE>\.workbuddy\binaries\python\envs\default\Scripts\python.exe"
    $probeScript = Join-Path $PSScriptRoot "probe.py"
    $assertMaxRetry = 2
    $assertPassed = $false
    for ($retry = 0; $retry -le $assertMaxRetry; $retry++) {
        if ($retry -gt 0) {
            # 重试：等窗口渲染后重截
            Start-Sleep -Seconds 2
            # 重新截图（复用 PrintWindow）
            if ($tgt) {
                $rect = New-Object CapW32+RECT
                [void][CapW32]::GetWindowRect($hw, [ref]$rect)
                $rw = $rect.Right - $rect.Left
                $rh = $rect.Bottom - $rect.Top
                if ($rw -gt 0 -and $rh -gt 0) {
                    $bmp = New-Object System.Drawing.Bitmap($rw, $rh)
                    $gfx = [System.Drawing.Graphics]::FromImage($bmp)
                    $gfx.CopyFromScreen($rect.Left, $rect.Top, 0, 0, [System.Drawing.Size]::new($rw, $rh))
                    $lastFile = Join-Path $OutDir "capture_retry_$retry.png"
                    $bmp.Save($lastFile, [System.Drawing.Imaging.ImageFormat]::Png)
                    $gfx.Dispose(); $bmp.Dispose()
                }
            }
        }
        # 用 probe 检查文本
        if ((Test-Path $venvPy) -and (Test-Path $probeScript) -and (Test-Path $lastFile)) {
            $probeJson = & $venvPy $probeScript $lastFile 2>$null
            try {
                $probeData = $probeJson | ConvertFrom-Json
                $lines = $probeData.lines
                $found = $false
                foreach ($l in $lines) {
                    if ($l.text -match $AssertPattern) { $found = $true; break }
                }
                if ($found) { $assertPassed = $true; break }
            } catch { }
        }
    }
    if ($assertPassed) {
        Write-Output "ASSERT_INPUT=PASS"
    } else {
        Write-Output "ASSERT_INPUT=FAIL"
        exit 2
    }
}

# ── Step 4: 可选关闭窗口 ──
# 仅对临时/可关闭窗口安全；对模拟器、播放器等持久类 App 会终止其进程。
if ($NoClose) {
    Write-Output "NOCLOSE=skipped"
} elseif (-not $ForceClose -and (Test-PersistentApp $hw)) {
    Write-Output "PERSISTENT_APP_PROTECTED=$(Get-ProcName $hw)"
} else {
    [void][CapW32]::SendMessage($hw, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero)
    Write-Output "CLOSED=wm_close"
}

Write-Output "OK"
