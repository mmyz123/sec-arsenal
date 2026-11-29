[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Debug',
    [switch]$SkipTests,
    # Build then produce the binary that launch.ps1 actually starts (publish\SecBrowser\).
    # Default: on for Release, off for Debug - a release build is meant to be run; a dev
    # build does not need to refresh the publish directory. Override: -Publish:$false.
    [bool]$Publish = ($Configuration -eq 'Release')
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

# Delivery-chain baseline: the artifact must be NEWER than the moment this build started,
# otherwise a skipped copy left the previous binary in place.
$buildStart = Get-Date

$dotnet = Join-Path $env:USERPROFILE '.dotnet\dotnet.exe'
if (-not (Test-Path $dotnet)) {
    $cmd = Get-Command dotnet -ErrorAction Stop
    $dotnet = $cmd.Source
}

$env:DOTNET_ROOT = Split-Path -Parent $dotnet
Write-Host "dotnet: $dotnet"

& $dotnet build (Join-Path $root 'src\SecBrowser\SecBrowser.csproj') -c $Configuration
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$testProj = Join-Path $root 'tests\SecBrowser.Tests\SecBrowser.Tests.csproj'
if (-not $SkipTests -and (Test-Path $testProj)) {
    # 不带 --no-build：上面的 build 只编译了 src 项目，测试项目未被编译。
    # 用 --no-build 会跑上一次的测试 dll —— 新写的守卫测试静默不生效，
    # 结果仍是「全绿」，让人以为围栏立起来了（实测：新增 7 个用例后总数仍是 187，
    # 显式编译才变成 194）。
    & $dotnet test $testProj -c $Configuration
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

if ($Publish) {
    # launch.ps1 only starts the exe under publish\; a build without publish cannot be run.
    $proj = Join-Path $root 'src\SecBrowser\SecBrowser.csproj'
    $out = Join-Path $root 'publish\SecBrowser'
    Write-Host "publish: $out"
    # Self-contained is a hard requirement: the delivery target has no .NET runtime
    # installed, so the publish directory must carry its own runtime. Do not let a
    # stale framework-dependent runtimeconfig.json / half-copied output survive.
    & $dotnet publish $proj -c $Configuration --self-contained true -o $out
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    # Trust only the timestamp. MSBuild's incremental check can skip the copy, leaving the
    # PREVIOUS binary in place; the user then runs an exe that does not know the new RPCs.
    $artifact = Join-Path $out 'SecBrowser-Agent.dll'
    if (-not (Test-Path $artifact)) {
        Write-Host "FAIL: artifact missing: $artifact" -ForegroundColor Red
        exit 1
    }
    $stamp = (Get-Item $artifact).LastWriteTime
    if ($stamp -lt $buildStart) {
        Write-Host "FAIL: artifact is older than this build ($stamp < $buildStart); publish did not really regenerate" -ForegroundColor Red
        exit 1
    }

    # Self-contained gate: runtimeconfig must declare includedFrameworks, and the
    # host/runtime DLLs must be present app-locally. Probe the runtimeconfig text
    # instead of trusting the project property (a stale/mixed publish used to pass
    # the timestamp check while still failing to start without DOTNET_ROOT).
    $rc = Join-Path $out 'SecBrowser-Agent.runtimeconfig.json'
    if (-not (Test-Path $rc)) {
        Write-Host "FAIL: runtimeconfig missing: $rc" -ForegroundColor Red
        exit 1
    }
    $rcText = Get-Content -Raw -LiteralPath $rc
    if ($rcText -notmatch '"includedFrameworks"') {
        Write-Host "FAIL: $rc is framework-dependent (no includedFrameworks); this build needs an installed .NET runtime" -ForegroundColor Red
        exit 1
    }
    foreach ($runtimeFile in @('coreclr.dll', 'hostfxr.dll', 'hostpolicy.dll')) {
        if (-not (Test-Path (Join-Path $out $runtimeFile))) {
            Write-Host "FAIL: self-contained runtime file missing: $runtimeFile" -ForegroundColor Red
            exit 1
        }
    }

    Write-Host "publish OK: $artifact ($stamp); self-contained runtime present"
}
