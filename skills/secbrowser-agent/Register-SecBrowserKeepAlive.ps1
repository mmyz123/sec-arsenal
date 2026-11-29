# Register-SecBrowserKeepAlive.ps1
# Purpose: register SecBrowser-Agent + its keepalive supervisor as an INDEPENDENT
#          scheduled task so the process tree SURVIVES agent-tool call boundaries (#19).
#          Under agent-tool orchestration (Bash/PowerShell calling launch.ps1), the
#          parent session reclaims the whole process tree at call end, so the in-script
#          -KeepAlive supervisor dies too. schtasks runs in its own session and persists.
#
# Usage:
#   .\Register-SecBrowserKeepAlive.ps1                       # register + start (onlogon, highest)
#   .\Register-SecBrowserKeepAlive.ps1 -User alice -Password '***'   # run as specific user
#   .\Register-SecBrowserKeepAlive.ps1 -Unregister           # remove task
#
# All RPC calls bypass the system proxy (127.0.0.1). Run from the skill directory.
# After registering, the agent-tool scenario no longer needs to keep the browser alive
# within a single call -- the task owns the process tree across calls.

param(
  [string]$TaskName  = "SecBrowserKeepAlive",
  [string]$SkillDir  = $PSScriptRoot,
  [switch]$Headless  = $true,
  [string]$User      = "",
  [string]$Password  = "",
  [switch]$Unregister
)

$ErrorActionPreference = "Stop"
$launch = Join-Path $SkillDir "launch.ps1"
if (-not (Test-Path $launch)) { Write-Error "launch.ps1 not found at $launch"; exit 1 }

if ($Unregister) {
  schtasks /delete /tn $TaskName /f 2>$null
  Write-Host "[*] Task '$TaskName' removed (if it existed)."
  exit 0
}

# Build the trigger command: launch.ps1 keeps the exe + supervisor alive in its own session.
$tr = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$launch`""
if ($Headless) { $tr += " -Headless" }
$tr += " -KeepAlive -WaitStable 3"

# /sc onlogon survives reboots; /rl highest gives the supervisor enough rights.
$cmd = "schtasks /create /tn `"$TaskName`" /tr `"$tr`" /sc onlogon /rl highest /f"
if ($User -and $Password) { $cmd += " /ru `"$User`" /rp `"$Password`" /it" }

Write-Host "[*] Registering task:"
Write-Host "    $cmd"
Invoke-Expression $cmd

Write-Host "[*] Starting task '$TaskName'..."
schtasks /run /tn $TaskName 2>$null

Start-Sleep -Seconds 5
try {
  $r = Invoke-WebRequest -Uri "http://127.0.0.1:8890/" -Method POST `
    -Body '{"jsonrpc":"2.0","id":1,"method":"agent.status","params":{}}' `
    -ContentType "application/json" -UseBasicParsing -TimeoutSec 3 -Proxy $null
  $state = ($r.Content | ConvertFrom-Json).result.state
  Write-Host "[+] SecBrowser-Agent is UP (state=$state). Keepalive task registered and owns the process tree."
} catch {
  Write-Warning "[-] Task started but RPC not answering yet. Check %LOCALAPPDATA%\SecBrowser-Agent\boot.log and the skill keepalive.log. Under agent-tool orchestration this task (not the tool session) now owns the process tree."
}
