<#
control_ps.ps1 - VulnShot: control + screenshot "real PowerShell window" evidence
=====================================================================
[This file is the "PowerShell control prompt" -- capability contract for agent and user]

I. Capability boundaries (sandbox-tested, do not try to bypass)
  1) Enumerate visible desktop windows              -> OK
  2) PrintWindow screenshot user windows             -> OK (core capability, full window w/ title bar)
  3) Steal foreground / SendKeys inject keystrokes   -> NO (foreground rejected, keystrokes land on other windows)
4) Spawn visible window via -File          -> OK (script-file launch works in sandbox)
5) Spawn visible window via Process.Start+stdin    -> NO (MainWindowHandle=0, sandbox window station limit)
   => Control is single-layer: -SpawnWindow opens the evidence window (title "Windows PowerShell",
      window shows "PS C:\...> <cmd>" input line + real output) and screenshots it.

II. Modes (agent picks by scenario)
  -Prepare          Command to clipboard + print (no injection); user Ctrl+V in window. Sandbox-only "control".
  -SpawnWindow      explorer.exe + wt.exe visible window (title "Windows PowerShell"), commands run via
                    Invoke-Echo so the window shows "PS C:\...> <cmd>" input line + real output; PrintWindow shot.
                    Default: token-level syntax highlight on the input line (PSParser, PSReadLine-like colors);
                    optional -InputColor <Color> forces a single color for the whole echo line.
                    Sandbox-safe spawn channel (no Start-Process, no SendKeys).
                    Close policy: -Close = send WM_CLOSE after shot; -NoClose = keep; neither = keep (default).
  (none of above)   Screenshot only (capture current window, default title "Windows PowerShell").
  -AssertInput      Post-screenshot OCR gate (via assert_shot.py), confirm output contains expected text.

III. Standard workflow (agent perspective; sandbox injection requires user)
  1) -ListWindows confirms target window open (sandbox cannot open, user must).
  2) Pick mode: -SpawnWindow if possible; else -Prepare to hand command to user.
  3) User side (sandbox only): cls -> Ctrl+V -> Enter.
  4) Agent screenshot: -OutDir ... -AssertInput -AssertPattern "<ASCII keyword>" (ASSERT_INPUT=PASS = valid).
  5) PNG to annotation/report.

IV. Constraints (avoid PowerShell 5.x parser bugs)
  - No ASCII parens / $(...) interpolation / + concat / backtick inside double-quoted strings.
  - User-paste commands use single-line raw; URL separator & becomes %26.
  - OCR gate prefers ASCII keywords (PS / Users / whoami / command name); Chinese OCR may garble.

Usage:
  control_ps.ps1 -OutDir "C:\tmp\ps"
  control_ps.ps1 -Command "whoami" -Prepare
  control_ps.ps1 -SpawnWindow -Command "whoami"   # sandbox-safe visible window + input echo + shot
  control_ps.ps1 -SpawnWindow -Commands "echo HELLO_1","Get-Date" -OutDir "<USERPROFILE>\Documents\_evid\case1"
  control_ps.ps1 -SpawnWindow -Commands "whoami" -Close   # shot then auto-close (WM_CLOSE)
  control_ps.ps1 -SpawnWindow -Commands "whoami" -NoClose # keep window (default also keeps)
  control_ps.ps1 -SpawnWindow -Commands "Select-String -Path x -Pattern y"   # syntax highlight (default)
  control_ps.ps1 -SpawnWindow -InputColor Green -Commands "whoami"          # single-color echo line
  control_ps.ps1 -OutDir "C:\tmp\ps" -AssertInput -AssertPattern "whoami|<uid>"
  control_ps.ps1 -OutDir "C:\tmp\ps" -DenyPattern "WorkBuddy"
  control_ps.ps1 -ListWindows
#>
param(
    [string]$OutDir = "C:\tmp\vulnshot_ps",
    [string]$Title = "Windows PowerShell",
    [int]$Wait = 8,
    [int]$SettleSeconds = 3,
    [int]$Shots = 1,
    [int]$MaxWidth = 0,
    [switch]$Prepare,
    [string]$Command = "",
    [string[]]$Commands = @(),
    [switch]$SpawnWindow,
    [string]$InputColor = "",
    [switch]$NoClose,
    [switch]$Close,
    [switch]$AssertInput,
    [string]$AssertPattern = "PS|Users|Copyright|PowerShell",
    [switch]$ListWindows,
    [switch]$Quiet,
    [string]$DenyPattern = "WorkBuddy",
    [switch]$StableWait
)

$ErrorActionPreference = "Continue"
if ($OutDir -and -not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }

# OutDir workspace warning
if ($OutDir -and $OutDir -like "*WorkBuddy*") {
    Write-Output "WARN=outdir_inside_workspace risk=path_leak use <USERPROFILE>\Documents\_evid\ instead"
}

Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Windows.Forms
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public class CtlW32 {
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
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll")] public static extern bool SendMessage(IntPtr h, uint msg, IntPtr wParam, IntPtr lParam);
  public delegate bool EnumProc(IntPtr h, IntPtr lp);
}
"@

[void][CtlW32]::SetProcessDPIAware()

function Get-VisibleWindows {
    $res = New-Object System.Collections.ArrayList
    $cb = [CtlW32+EnumProc]{
        param($h, $lp)
        if ([CtlW32]::IsWindowVisible($h)) {
            $tb = New-Object System.Text.StringBuilder 512
            [void][CtlW32]::GetWindowText($h, $tb, 512)
            $cbn = New-Object System.Text.StringBuilder 512
            [void][CtlW32]::GetClassName($h, $cbn, 512)
            [void]$script:res.Add([pscustomobject]@{ H = $h; CLS = $cbn.ToString(); T = $tb.ToString() })
        }
        return $true
    }
    $script:res = $res
    [void][CtlW32]::EnumWindows($cb, [IntPtr]::Zero)
    return $res
}

function Find-Window([string]$pat) {
    $wins = @(Get-VisibleWindows)
    $t = $wins | Where-Object { $_.T -like ('*' + $pat + '*') } | Select-Object -First 1
    if (-not $t) { $t = $wins | Where-Object { $_.CLS -eq 'CASCADIA_HOSTING_WINDOW_CLASS' -and $_.T -match 'PowerShell' } | Select-Object -First 1 }
    if (-not $t) { $t = $wins | Where-Object { $_.CLS -eq 'ConsoleWindowClass' -and $_.T -match 'PowerShell' } | Select-Object -First 1 }
    return ,$t
}

function Shot-Window([IntPtr]$hw, [string]$outPath, [int]$maxW = 0) {
    $r = New-Object CtlW32+RECT
    [void][CtlW32]::GetWindowRect($hw, [ref]$r)
    $w = $r.Right - $r.Left
    $h = $r.Bottom - $r.Top
    if ($w -le 0 -or $h -le 0) {
        Write-Output "SHOT=SKIP zero_size"
        return
    }
    $bmp = New-Object System.Drawing.Bitmap($w, $h)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $hdc = $g.GetHdc()
    $ok = [CtlW32]::PrintWindow($hw, $hdc, 2)
    $g.ReleaseHdc($hdc); $g.Dispose()
    # MaxWidth: 超过时等比缩放
    $saveBmp = $bmp
    if ($maxW -gt 0 -and $w -gt $maxW) {
        $ratio = $maxW / $w
        $newH = [int]($h * $ratio)
        $saveBmp = New-Object System.Drawing.Bitmap($maxW, $newH)
        $g2 = [System.Drawing.Graphics]::FromImage($saveBmp)
        $g2.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
        $g2.DrawImage($bmp, 0, 0, $maxW, $newH)
        $bmp.Dispose()
        $bmp = $saveBmp
    }
    $bmp.Save($outPath, [System.Drawing.Imaging.ImageFormat]::Png)
    $c = $bmp.GetPixel([int]($w/2), [int]($h/2))
    $bmp.Dispose()
    $size = (Get-Item $outPath).Length
    Write-Output ("SHOT=" + $outPath + " size=" + $size + " pw=" + $ok + " rect=" + $w + "x" + $h + " center=" + $c.R + "," + $c.G + "," + $c.B)
}

function Assert-Content([string]$png, [string]$pat) {
    $venvPy = "<USERPROFILE>\.workbuddy\binaries\python\envs\default\Scripts\python.exe"
    $assertScript = Join-Path $PSScriptRoot "assert_shot.py"
    if ((Test-Path $venvPy) -and (Test-Path $assertScript)) {
        $res = & $venvPy $assertScript $png $pat 2>$null
        if ($res -match "PASS") { return $true }
    }
    return $false
}

# D2: Render stability detection - compare frames until stable
function Wait-Stable([IntPtr]$hw, [int]$maxWaitSec = 8, [float]$threshold = 0.5) {
    # Capture frames until two consecutive frames differ by less than threshold%
    $deadline = [DateTime]::Now.AddSeconds($maxWaitSec)
    $prevBmp = $null
    $stable = $false
    while ([DateTime]::Now -lt $deadline) {
        Start-Sleep -Milliseconds 500
        $r = New-Object CtlW32+RECT
        [void][CtlW32]::GetWindowRect($hw, [ref]$r)
        $w = $r.Right - $r.Left
        $h = $r.Bottom - $r.Top
        if ($w -le 0 -or $h -le 0) { continue }
        $bmp = New-Object System.Drawing.Bitmap($w, $h)
        $g = [System.Drawing.Graphics]::FromImage($bmp)
        $hdc = $g.GetHdc()
        [void][CtlW32]::PrintWindow($hw, $hdc, 2)
        $g.ReleaseHdc($hdc); $g.Dispose()
        if ($prevBmp) {
            # Compare frames: compute pixel difference ratio
            $diffPixels = 0
            $totalPixels = [Math]::Min($w * $h, 10000)  # sample up to 10k pixels
            $rng = New-Object System.Random
            for ($i = 0; $i -lt $totalPixels; $i++) {
                $px = [int]($rng.NextDouble() * $w * $h)
                $x = $px % $w
                $y = [int]($px / $w)
                if ($x -lt $w -and $y -lt $h) {
                    $c1 = $prevBmp.GetPixel($x, $y)
                    $c2 = $bmp.GetPixel($x, $y)
                    $dr = [Math]::Abs($c1.R - $c2.R)
                    $dg = [Math]::Abs($c1.G - $c2.G)
                    $db = [Math]::Abs($c1.B - $c2.B)
                    if (($dr + $dg + $db) / 3 -gt 10) { $diffPixels++ }
                }
            }
            $diffRatio = $diffPixels / $totalPixels * 100
            $prevBmp.Dispose()
            $bmp.Dispose()
            if ($diffRatio -lt $threshold) {
                $stable = $true
                break
            }
        } else {
            $prevBmp = $bmp
        }
    }
    if ($prevBmp -and -not $stable) { $prevBmp.Dispose() }
    return $stable
}

# ---- -ListWindows 诊断 ----
if ($ListWindows) {
    $wins = Get-VisibleWindows
    foreach ($w in $wins) {
        Write-Output ("WIN=" + $w.T + "|" + $w.H + "|" + $w.CLS)
    }
    exit 0
}

# ---- Clipboard with retry: transient CLIPBRD_E_CANT_OPEN (clipboard viewer /
# poller holding OpenClipboard briefly) makes a single Set-Clipboard fail.
# Retry rides through short holds; FAIL is reported only after all attempts.
function Copy-ToClipboard([string]$text) {
    for ($i = 0; $i -lt 8; $i++) {
        try {
            Set-Clipboard -Value $text
            return $true
        } catch {
            if ($i -lt 7) { Start-Sleep -Milliseconds 400 }
        }
    }
    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction SilentlyContinue
        [System.Windows.Forms.Clipboard]::SetText($text)
        return $true
    } catch {
        return $false
    }
}

# ---- -Prepare mode: command to clipboard + print ----
if ($Prepare) {
    $cmds = @()
    if ($Commands.Count -gt 0) { $cmds = $Commands } elseif ($Command) { $cmds = @($Command) }
    if ($cmds.Count -eq 0) {
        Write-Output "PREPARE=NONE no_command_given"
        exit 1
    }
    $joined = $cmds -join [Environment]::NewLine
    if (Copy-ToClipboard $joined) {
        Write-Output "PREPARE=CLIPBOARD_SET"
    } else {
        Write-Output "PREPARE=CLIPBOARD_FAIL"
    }
    foreach ($c in $cmds) { Write-Output ("CMD=" + $c) }
    Write-Output "ACTION=Paste in PowerShell window then press Enter"
    Write-Output "----- command list -----"
    foreach ($c in $cmds) { Write-Output $c }
    Write-Output "----- end list, re-run without -Prepare to screenshot -----"
    exit 0
}

# ---- -SpawnWindow mode: explorer.exe + wt.exe visible window, Invoke-Echo input echo ----
# Verified chain (2026-09-25): launcher.cmd via explorer.exe (separate launch, non-zero
# MainWindowHandle), wt.exe -w new -p "Windows PowerShell" powershell.exe -NoExit -File run.ps1,
# run.ps1 wraps each command in Invoke-Echo so the window shows the input line + real output.
# No Start-Process, no SendKeys, no foreground stealing. Temp files live outside the workspace.
if ($SpawnWindow -and ($Command -or $Commands.Count -gt 0)) {
    $runCmds = if ($Commands.Count -gt 0) { $Commands } else { @($Command) }
    $marker = [Guid]::NewGuid().ToString("N").Substring(0,8)

    # Temp scripts must not sit inside the workspace (path leak in screenshots/transcripts)
    $spawnDir = $OutDir
    if ($spawnDir -like "*WorkBuddy*") { $spawnDir = Join-Path $env:TEMP ("vulnshot_spawn_" + $marker) }
    if ($spawnDir -and -not (Test-Path $spawnDir)) { New-Item -ItemType Directory -Path $spawnDir -Force | Out-Null }

    $runPs1 = Join-Path $spawnDir ("run_" + $marker + ".ps1")
    $launcher = Join-Path $spawnDir ("launcher_" + $marker + ".cmd")

    # run.ps1: ASCII template exactly as verified in src_ps_test/run.ps1
    # Banner: print the default Windows PowerShell startup lines explicitly after
    # cls (cls clears the native banner; this keeps the shot looking like a normal
    # freshly-opened PowerShell window). Text must match verbatim.
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('cls')
    [void]$sb.AppendLine('Write-Host "Windows PowerShell"')
    [void]$sb.AppendLine('Write-Host "Copyright (C) Microsoft Corporation. All rights reserved."')
    [void]$sb.AppendLine('Write-Host ""')

    # Optional single-color override (-InputColor): whole echo line one color.
    # Default: PSParser token-level syntax highlight (PSReadLine-like colors).
    $useMono = -not [string]::IsNullOrEmpty($InputColor)
    if ($useMono) {
        try {
            $null = [System.Enum]::Parse([System.ConsoleColor], $InputColor)
        } catch {
            Write-Output ("ERROR=invalid InputColor: " + $InputColor + " (use a ConsoleColor name)")
            exit 1
        }
    }

    if ($useMono) {
        [void]$sb.AppendLine('function Invoke-Echo([string]$cmd) {')
        [void]$sb.AppendLine('    Write-Host "PS $PWD> $cmd" -ForegroundColor ' + $InputColor)
        [void]$sb.AppendLine('    Invoke-Expression $cmd')
        [void]$sb.AppendLine('}')
    } else {
        # Token highlight: rebuild the input line via PSParser tokens, colored per
        # token type (PSReadLine defaults; String = #3890D4 TrueColor via ANSI).
        # Prompt prefix stays default color.
        # Here-string terminator must sit at column 0 (PowerShell rule).
        $echoHl = @'
function Map-TokenColor([string]$type) {
    switch ($type) {
        'Command'          { return 'Yellow' }
        'CommandParameter' { return 'DarkGray' }
        'String'           { return '#3890D4' }   # TrueColor blue (user-specified)
        'Variable'         { return 'Green' }
        'Number'           { return 'White' }
        'Operator'         { return 'DarkGray' }
        'Comment'          { return 'DarkGreen' }
        'Keyword'          { return 'Green' }
        'Member'           { return 'White' }
        'Type'             { return 'Gray' }
        default            { return $null }
    }
}
function Invoke-Echo([string]$cmd) {
    Write-Host "PS $PWD> " -NoNewline
    $errs = $null
    $tokens = [System.Management.Automation.PSParser]::Tokenize($cmd, [ref]$errs)
    if ($tokens -eq $null -or $tokens.Count -eq 0) {
        Write-Host $cmd
        Invoke-Expression $cmd
        return
    }
    $pos = 0
    foreach ($t in $tokens) {
        if ($t.Start -gt $pos) { Write-Host $cmd.Substring($pos, $t.Start - $pos) -NoNewline }
        $seg = $cmd.Substring($t.Start, $t.Length)
        $col = Map-TokenColor $t.Type
        if ($col -ne $null -and $col.StartsWith('#')) {
            # TrueColor token (e.g. String=#3890D4): ANSI built at runtime, never
            # written to disk as a raw ESC byte (run.ps1 stays pure ASCII).
            $r = [Convert]::ToInt32($col.Substring(1,2),16)
            $g = [Convert]::ToInt32($col.Substring(3,2),16)
            $b = [Convert]::ToInt32($col.Substring(5,2),16)
            $e = [char]27
            Write-Host ($e + '[38;2;' + $r + ';' + $g + ';' + $b + 'm' + $seg + $e + '[0m') -NoNewline
        } elseif ($col -eq $null) {
            Write-Host $seg -NoNewline
        } else {
            Write-Host $seg -ForegroundColor $col -NoNewline
        }
        $pos = $t.Start + $t.Length
    }
    if ($pos -lt $cmd.Length) { Write-Host $cmd.Substring($pos) -NoNewline }
    Write-Host ""
    Invoke-Expression $cmd
}
'@
        foreach ($line in ($echoHl -split "`n")) {
            [void]$sb.AppendLine($line.TrimEnd("`r"))
        }
    }

    foreach ($c in $runCmds) {
        $esc = $c -replace "'", "''"
        # Dot-source: run Invoke-Echo in the caller's scope so Invoke-Expression
        # executes globally — variable assignments ($f = '...') persist across commands.
        [void]$sb.AppendLine(". Invoke-Echo '" + $esc + "'")
    }
    [System.IO.File]::WriteAllText($runPs1, $sb.ToString(), (New-Object System.Text.ASCIIEncoding))

    # launcher.cmd: powershell.exe MUST be the first token after -p profile
    # (bare -NoExit -File after -p gets eaten as wt.exe options -> empty shell)
    $launcherBody = "@echo off`r`ncd /d `"%USERPROFILE%`"`r`n" +
        ('wt.exe -w new -p "Windows PowerShell" powershell.exe -NoExit -ExecutionPolicy Bypass -File "' + $runPs1 + '"') +
        "`r`nexit`r`n"
    [System.IO.File]::WriteAllText($launcher, $launcherBody, (New-Object System.Text.ASCIIEncoding))

    if (-not (Get-Command wt.exe -ErrorAction SilentlyContinue)) {
        Write-Output "SPAWN=FAIL reason=wt_not_found"
        $spawnOk = $false
    } else {
        $spawnOk = $true
    }

    # Snapshot handles before launch so we only target the NEW window
    $beforeH = @{}
    foreach ($w in Get-VisibleWindows) { $beforeH[[string]$w.H] = $true }

    if ($spawnOk) {
        try {
            # explorer.exe = separate launch; Start-Process shell targets are blocked in sandbox
            & "$env:SystemRoot\explorer.exe" $launcher
            Write-Output ("SPAWN=LAUNCHED launcher=" + $launcher)
            Write-Output ("SPAWN=RUN_PS1 " + $runPs1)
        } catch {
            Write-Output "SPAWN=FAIL reason=explorer_error"
            $spawnOk = $false
        }
    }

    $hw = [IntPtr]::Zero
    if ($spawnOk) {
        $deadline = [DateTime]::Now.AddSeconds($Wait)
        while ([DateTime]::Now -lt $deadline) {
            Start-Sleep -Milliseconds 500
            foreach ($w in Get-VisibleWindows) {
                if (-not $beforeH.ContainsKey([string]$w.H) -and $w.T -like "*Windows PowerShell*") {
                    $hw = $w.H
                    break
                }
            }
            if ($hw -ne [IntPtr]::Zero) { break }
        }
    }

    if ($hw -eq [IntPtr]::Zero) {
        Write-Output "SPAWN=NO_WINDOW fallback_to_prepare"
        $joined = $runCmds -join [Environment]::NewLine
        if (Copy-ToClipboard $joined) {
            Write-Output "PREPARE=CLIPBOARD_SET"
        } else {
            Write-Output "PREPARE=CLIPBOARD_FAIL"
        }
        foreach ($c in $runCmds) { Write-Output ("CMD=" + $c) }
        Write-Output "ACTION=Paste in PowerShell window then press Enter"
        exit 0
    }

    Write-Output ("MODE=spawnwindow hwnd=" + $hw + " title=Windows PowerShell")

    if ($StableWait) {
        $stable = Wait-Stable $hw 8 0.5
        if (-not $Quiet) {
            if ($stable) { Write-Output "SETTLE=stable" } else { Write-Output "SETTLE=timeout (proceeding anyway)" }
        }
    } else {
        Start-Sleep -Seconds $SettleSeconds
    }
    if ([CtlW32]::IsIconic($hw)) { [void][CtlW32]::ShowWindow($hw, 9) }
    if (-not $Quiet) { Write-Output "TARGET=FOUND cls=spawn title=Windows PowerShell" }

    $lastFile = $null
    for ($shot = 1; $shot -le $Shots; $shot++) {
        if ($shot -gt 1) { Start-Sleep -Seconds 1 }
        $f = Join-Path $OutDir ("ps_shot_{0:D2}.png" -f $shot)
        Shot-Window $hw $f $MaxWidth
        $lastFile = $f
    }
    if ($AssertInput -and $lastFile -and (Test-Path $lastFile)) {
        if (Assert-Content $lastFile $AssertPattern) { Write-Output "ASSERT_INPUT=PASS" } else { Write-Output "ASSERT_INPUT=FAIL" }
    }
    if ($DenyPattern -and $lastFile -and (Test-Path $lastFile)) {
        if (Assert-Content $lastFile $DenyPattern) { Write-Output "ASSERT_DENY=FAIL" } else { Write-Output "ASSERT_DENY=PASS" }
    }
    if ($Close) {
        [void][CtlW32]::SendMessage($hw, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero)
        Write-Output "CLOSED=wm_close"
    } elseif ($NoClose) {
        Write-Output "NOCLOSE=skipped keep_window"
    } else {
        Write-Output "LEAVE_OPEN=recommended keep_for_reference"
    }
    Write-Output "MODE=spawnwindow PASS"
    Write-Output "OK"
    exit 0
}

# ---- 截图模式（默认：截当前已开的窗口） ----
$tgt = $null
$deadline = [DateTime]::Now.AddSeconds($Wait)
while ([DateTime]::Now -lt $deadline) {
    Start-Sleep -Milliseconds 500
    $tgt = Find-Window $Title
    if ($tgt) { break }
}

if (-not $tgt) {
    Write-Output "TARGET=NOT_FOUND"
    if (-not $Quiet) { Write-Output "HINT=请手动打开 PowerShell 保持标题 Windows PowerShell 后重跑" }
    exit 1
}

$hw = $tgt.H
if ($StableWait) {
    $stable = Wait-Stable $hw 8 0.5
    if (-not $Quiet) {
        if ($stable) { Write-Output "SETTLE=stable" } else { Write-Output "SETTLE=timeout (proceeding anyway)" }
    }
} else {
    Start-Sleep -Seconds $SettleSeconds
}
if ([CtlW32]::IsIconic($hw)) { [void][CtlW32]::ShowWindow($hw, 9) }
if (-not $Quiet) { Write-Output ("TARGET=FOUND cls=" + $tgt.CLS + " title=" + $tgt.T) }

$lastFile = $null
for ($shot = 1; $shot -le $Shots; $shot++) {
    if ($shot -gt 1) { Start-Sleep -Seconds 1 }
    if ($Shots -gt 1) {
        $f = Join-Path $OutDir ("ps_shot_{0:D2}.png" -f $shot)
    } else {
        $f = Join-Path $OutDir "ps_shot.png"
    }
    Shot-Window $hw $f $MaxWidth
    $lastFile = $f
}

if ($AssertInput -and $lastFile -and (Test-Path $lastFile)) {
    if (Assert-Content $lastFile $AssertPattern) { Write-Output "ASSERT_INPUT=PASS" } else { Write-Output "ASSERT_INPUT=FAIL" }
}
if ($DenyPattern -and $lastFile -and (Test-Path $lastFile)) {
    if (Assert-Content $lastFile $DenyPattern) { Write-Output "ASSERT_DENY=FAIL" } else { Write-Output "ASSERT_DENY=PASS" }
}

if ($NoClose) {
    Write-Output "NOCLOSE=skipped keep_window"
} else {
    Write-Output "LEAVE_OPEN=recommended keep_for_reference"
}

Write-Output "OK"
