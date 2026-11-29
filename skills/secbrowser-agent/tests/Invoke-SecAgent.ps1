# tests/Invoke-SecAgent.ps1
# Standard harness for SecBrowser-Agent test / acceptance scripts.
# Dot-source at the top of any test script:
#   . "$PSScriptRoot/Invoke-SecAgent.ps1"
#
# Fixes known-issues #7 (PowerShell 5.1 decodes no-BOM .ps1 as GBK -> Chinese assertions
# mismatch into "fake FAIL") by (a) always writing test scripts with UTF-8 BOM and
# (b) always sending RPC bodies as raw UTF-8 bytes with proxy bypass + sane timeout.

$ErrorActionPreference = "Stop"
$ProgressPreference   = "SilentlyContinue"   # kill Invoke-WebRequest progress spam on slow calls

function Invoke-SecAgent {
  param(
    [string]$Method,
    [string]$ParamsJson = '{}',
    [int]$TimeoutSec = 90
  )
  $body = @{ jsonrpc='2.0'; id=1; method=$Method; params=(ConvertFrom-Json $ParamsJson) } | ConvertTo-Json -Depth 5
  # MUST send raw UTF-8 bytes: PS defaults to local codepage (GBK/936) which corrupts
  # Chinese / non-ASCII params (server echoes actual:"??????").
  $bytes = [System.Text.Encoding]::UTF8.GetBytes($body)
  $resp  = Invoke-WebRequest -Uri 'http://127.0.0.1:8890/' -Method POST -Body $bytes `
            -ContentType 'application/json; charset=utf-8' -UseBasicParsing -TimeoutSec $TimeoutSec -Proxy $null
  [System.Text.Encoding]::UTF8.GetString($resp.RawContentStream.ToArray())
}

function Assert-SecReady {
  try {
    $r = Invoke-WebRequest -Uri "http://127.0.0.1:8890/" -Method POST `
      -Body '{"jsonrpc":"2.0","id":1,"method":"agent.status","params":{}}' `
      -ContentType "application/json" -UseBasicParsing -TimeoutSec 3 -Proxy $null
    if (($r.Content | ConvertFrom-Json).result) { return $true }
  } catch {}
  # not ready -> launch (idempotent, ready-polling built in)
  & "$PSScriptRoot/../launch.ps1" -WaitStable 3
  return $?
}

function Write-SecTestScript {
  param(
    [string]$Path,
    [string]$Content
  )
  # Force UTF-8 WITH BOM so PowerShell 5.1 decodes Chinese correctly (known-issues #7).
  $bom  = [byte[]](0xEF, 0xBB, 0xBF)
  $data = [System.Text.Encoding]::UTF8.GetBytes($Content)
  [System.IO.File]::WriteAllBytes($Path, ($bom + $data))
}

function Reset-TestServer {
  # C2 template rule: counter-dependent acceptance (limit3/navlimit "1st/2nd 429 ->
  # 3rd 200") MUST clear residual counters before the run instead of assuming a
  # fresh test_server process (known-issues #14). Best-effort: returns $true on
  # success, $false when test_server is not up (caller decides whether that is fatal).
  try {
    $r = Invoke-WebRequest -Uri 'http://127.0.0.1:8777/__reset' -Method POST `
      -Body '' -ContentType 'application/json' -UseBasicParsing -TimeoutSec 3 -Proxy $null
    return ($r.StatusCode -eq 200)
  } catch {
    return $false
  }
}

function Assert-TestServerCounters {
  # Same as Reset-TestServer but Fails the run when test_server is unreachable —
  # for suites whose assertions cannot pass without a live local target.
  if (-not (Reset-TestServer)) {
    throw "test_server 127.0.0.1:8777 not reachable - cannot reset counters (/__reset). Start it first: py test_server.py"
  }
  return $true
}
