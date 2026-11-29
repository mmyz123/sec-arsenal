<#
.SYNOPSIS
    SecArsenal installer for WorkBuddy and other coding agents (Windows PowerShell 5.1+).

.DESCRIPTION
    Installs the portable SKILL.md library and the vuln-hunter expert into the
    target agent. WorkBuddy uses its native layout; Claude Code, Codex CLI,
    Gemini CLI, Cursor, GitHub Copilot, OpenCode and the ~/.agents open standard
    get their own directories plus an entry file. Sources: local checkout,
    local zip, or GitHub release. Every install is recorded in a manifest.

.EXAMPLE
    .\install.ps1
    WorkBuddy auto-detect (local folder when skills/ and experts/ are adjacent).

.EXAMPLE
    .\install.ps1 -Agent claude
    Install into ~/.claude (skills + subagent + CLAUDE.md).

.EXAMPLE
    iex "& { $(irm https://raw.githubusercontent.com/mmyz123/sec-arsenal/main/install.ps1) } -Agent codex -Repo 'mmyz123/sec-arsenal'"

.EXAMPLE
    .\install.ps1 -Agent auto
    Detect which agent directories exist and use the first supported one.

.EXAMPLE
    .\install.ps1 -CheckOnly ; .\install.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [ValidateSet('Auto', 'Local', 'Zip', 'GitHub')]
    [string]$Source = 'Auto',

    [string]$Repo = $env:SECARSENAL_REPO,

    [string]$Tag = 'latest',

    [string]$ZipPath,

    [string]$WorkBuddyDir = "$env:USERPROFILE\.workbuddy",

    [string]$AgentHome = "$env:USERPROFILE",

    [ValidateSet('workbuddy', 'claude', 'codex', 'gemini', 'cursor', 'copilot', 'opencode', 'agents', 'auto')]
    [string]$Agent = 'workbuddy',

    [string]$Python,

    [ValidateSet('core', 'all', 'skills', 'expert', 'apps')]
    [string]$Components = 'core',

    [switch]$InstallDeps,

    [switch]$NoRegister,

    [switch]$CheckOnly,

    [switch]$Uninstall,

    [switch]$Force,

    [ValidateSet('classic', 'unified')]
    [string]$Layout = 'unified',

    [string]$UnifiedRoot = "$env:USERPROFILE\sec-arsenal"
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # PS 5.1 floods the console during Expand-archive
$ManifestPath = Join-Path $WorkBuddyDir 'sec-arsenal-install.json'
$ExpertName = 'vuln-hunter'
$InstallVersion = '1.4.0'
$AdapterRef = if ($Tag -eq 'latest') { 'main' } else { $Tag }
$AdapterUrl = "https://raw.githubusercontent.com/$Repo/$AdapterRef/tools/adapt.py"

function Log([string]$msg) { Write-Host "[SecArsenal] $msg" }
function Ok([string]$msg) { Write-Host "[SecArsenal] OK  $msg" -ForegroundColor Green }
function Warn([string]$msg) { Write-Host "[SecArsenal] WARN $msg" -ForegroundColor Yellow }
function Fail([string]$msg) { throw $msg }

function Test-HasPackage([string]$dir) {
    return ((Test-Path (Join-Path $dir 'skills')) -and (Test-Path (Join-Path $dir 'experts')))
}

function Get-Manifest() {
    if (Test-Path $ManifestPath) {
        try { return (Get-Content -Path $ManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json) }
        catch { Warn "manifest unreadable, ignoring: $ManifestPath" }
    }
    return $null
}

function Save-Manifest($manifest) {
    New-Item -ItemType Directory -Path $WorkBuddyDir -Force | Out-Null
    $json = $manifest | ConvertTo-Json -Depth 8
    [System.IO.File]::WriteAllText($ManifestPath, $json, (New-Object System.Text.UTF8Encoding($false)))
}

function Resolve-Package() {
    param([ref]$TempDir)

    $mode = $Source
    if ($mode -eq 'Auto') {
        if ($PSScriptRoot -and (Test-HasPackage $PSScriptRoot)) { $mode = 'Local' }
        elseif ($ZipPath) { $mode = 'Zip' }
        else { $mode = 'GitHub' }
    }

    if ($mode -eq 'Local') {
        if (-not $PSScriptRoot) { Fail 'Local install needs a script file; use -Zip or -Source GitHub.' }
        if (-not (Test-HasPackage $PSScriptRoot)) { Fail "No skills/ and experts/ next to $PSScriptRoot" }
        Log "source: local folder $PSScriptRoot"
        return $PSScriptRoot
    }

    $tmp = Join-Path $env:TEMP ("sec-arsenal-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    $TempDir.Value = $tmp
    $pkg = Join-Path $tmp 'pkg'
    New-Item -ItemType Directory -Path $pkg -Force | Out-Null

    if ($mode -eq 'Zip') {
        if (-not $ZipPath -or -not (Test-Path $ZipPath)) { Fail 'Specify an existing -ZipPath for zip install.' }
        $archive = (Resolve-Path $ZipPath).Path
    }
    else {
        if (-not $Repo -or $Repo -notmatch '^[^/]+/[^/]+$') {
            Fail 'GitHub install needs -Repo owner/repo (or $env:SECARSENAL_REPO).'
        }
        $api = if ($Tag -eq 'latest') {
            "https://api.github.com/repos/$Repo/releases/latest"
        } else {
            "https://api.github.com/repos/$Repo/releases/tags/$Tag"
        }
        Log "querying release: $Repo ($Tag)"
        try {
            $release = Invoke-RestMethod -Uri $api -Headers @{ 'User-Agent' = 'SecArsenal-Installer' }
            $asset = $release.assets | Where-Object { $_.name -like '*.zip' } | Select-Object -First 1
        } catch { $asset = $null }

        if ($asset) {
            $archive = Join-Path $tmp 'release.zip'
            Log "downloading $($asset.name)"
            Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $archive -UseBasicParsing

            # checksums.txt is optional; when published, verify before extracting.
            $sumAsset = $release.assets | Where-Object { $_.name -like '*checksum*' } | Select-Object -First 1
            if ($sumAsset) {
                $sumFile = Join-Path $tmp 'checksums.txt'
                try {
                    Invoke-WebRequest -Uri $sumAsset.browser_download_url -OutFile $sumFile -UseBasicParsing
                    $line = Get-Content $sumFile | Where-Object { $_ -match '([0-9a-fA-F]{64})\s+\*?([^\s]+)' } |
                        Where-Object { $Matches[2] -like '*.zip' } | Select-Object -First 1
                    if ($line) {
                        $expected = $Matches[1]
                        $actual = (Get-FileHash -Path $archive -Algorithm SHA256).Hash
                        if ($actual.ToLower() -ne $expected.ToLower()) { Fail "SHA256 mismatch: expected $expected, got $actual" }
                        Ok 'SHA256 verified'
                    } else { Warn 'checksums.txt found but no zip hash entry' }
                } catch { Warn "checksum verification skipped: $_" }
            } else { Warn 'release has no checksums.txt; skipping hash verification' }
        }
        else {
            # No release asset: fall back to the source archive, still fully usable.
            $branch = if ($Tag -eq 'latest') { 'main' } else { $Tag }
            $archive = Join-Path $tmp 'source.zip'
            $url = "https://github.com/$Repo/archive/refs/heads/$branch.zip"
            Log "no release zip; downloading source archive $url"
            try { Invoke-WebRequest -Uri $url -OutFile $archive -UseBasicParsing }
            catch { Fail "download failed: $_" }
        }
    }

    # .NET extraction avoids PowerShell 5.1's Expand-Archive progress-bar flood.
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
    [System.IO.Compression.ZipFile]::ExtractToDirectory($archive, $pkg)
    $root = Get-ChildItem -Path $pkg -Directory | Where-Object { Test-HasPackage $_.FullName } | Select-Object -First 1
    if (-not $root) { Fail 'package has no skills/ and experts/ at its root' }
    Log "source: $mode"
    return $root.FullName
}

function Rewrite-Placeholders([string[]]$paths) {
    Log 'rewriting local path placeholders'
    $uid = $env:USERPROFILE
    foreach ($base in $paths) {
        if (-not (Test-Path $base)) { continue }
        Get-ChildItem -Path $base -Recurse -File -Include *.md, *.ps1, *.json, *.py, *.txt, *.toml -ErrorAction SilentlyContinue |
            ForEach-Object {
                $p = $_.FullName
                try {
                    $text = [System.IO.File]::ReadAllText($p)
                    if ($text.IndexOf('<USERPROFILE>') -lt 0) { return }
                    $new = $text.Replace('<USERPROFILE>', $uid)
                    [System.IO.File]::WriteAllText($p, $new, (New-Object System.Text.UTF8Encoding($false)))
                } catch { }
            }
    }
}

function Register-Expert([string]$expertDst, $manifest) {
    $marketDir = Join-Path $WorkBuddyDir 'plugins\marketplaces\my-experts'
    $metaDir = Join-Path $marketDir '.codebuddy-plugin'
    $marketFile = Join-Path $metaDir 'marketplace.json'
    New-Item -ItemType Directory -Path $metaDir -Force | Out-Null

    $market = $null
    if (Test-Path $marketFile) {
        try { $market = Get-Content -Path $marketFile -Raw -Encoding UTF8 | ConvertFrom-Json } catch { }
    }
    if (-not $market) {
        $market = [pscustomobject]@{
            name = 'my-experts'
            description = 'my-experts marketplace (SecArsenal)'
            plugins = @()
        }
    }
    if (-not $market.plugins) { $market | Add-Member -NotePropertyName plugins -NotePropertyValue @() -Force }

    $pluginJson = Join-Path $expertDst '.codebuddy-plugin\plugin.json'
    $desc = 'SecArsenal vulnerability hunter'
    $version = $InstallVersion
    if (Test-Path $pluginJson) {
        try {
            $pj = Get-Content -Path $pluginJson -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($pj.description) { $desc = $pj.description }
            if ($pj.version) { $version = $pj.version }
        } catch { }
    }

    $list = @($market.plugins | Where-Object { $_.name -ne $ExpertName }) + @([pscustomobject]@{
        name = $ExpertName
        source = './plugins/' + $ExpertName
        description = $desc
        version = $version
    })
    $market.plugins = $list
    $json = $market | ConvertTo-Json -Depth 10
    [System.IO.File]::WriteAllText($marketFile, $json, (New-Object System.Text.UTF8Encoding($false)))
    $manifest.expertRegistered = $true
    Ok "expert registered in $marketFile"
}

function Install-Apps([string]$src, $manifest) {
    $appsDst = Join-Path $WorkBuddyDir 'apps\sec-arsenal'
    New-Item -ItemType Directory -Path $appsDst -Force | Out-Null
    foreach ($app in Get-ChildItem -Path (Join-Path $src 'apps') -Directory) {
        $dest = Join-Path $appsDst $app.Name
        Copy-Item -Path $app.FullName -Destination $dest -Recurse -Force
        $manifest.createdPaths += $dest
        Log "app installed: $($app.Name) -> $dest"
    }

    if ($InstallDeps) {
        $py = Get-Command python -ErrorAction SilentlyContinue
        if (-not $py) { Warn 'python not found; skipped app dependency installation' }
        else {
            foreach ($app in Get-ChildItem -Path $appsDst -Directory) {
                $req = Join-Path $app.FullName 'requirements.txt'
                if (-not (Test-Path $req)) { continue }
                $venv = Join-Path $app.FullName '.venv'
                Log "creating venv for $($app.Name)"
                & $py.Source -m venv $venv
                if (Test-Path (Join-Path $venv 'Scripts\python.exe')) {
                    & (Join-Path $venv 'Scripts\python.exe') -m pip install --quiet -r $req
                    if ($LASTEXITCODE -eq 0) { Ok "deps installed: $($app.Name)" }
                    else { Warn "pip install failed for $($app.Name) (see pip output above)" }
                }
            }
        }
    }
}

function Backup-Path([string]$path, $manifest) {
    if (-not (Test-Path $path)) { return }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $backupRoot = Join-Path $WorkBuddyDir ('.sec-arsenal-backup-' + $stamp)
    $target = Join-Path $backupRoot ($path.Substring($WorkBuddyDir.Length).TrimStart('\'))
    New-Item -ItemType Directory -Path (Split-Path $target) -Force | Out-Null
    Copy-Item -Path $path -Destination $target -Recurse -Force
    $manifest.backupDir = $backupRoot
    Log "existing content backed up to $backupRoot"
}

function Test-PythonWorks([string]$exe) {
    try {
        & $exe -c "pass" 2>$null | Out-Null
        return ($LASTEXITCODE -eq 0)
    } catch { return $false }
}

function Resolve-Python() {
    if ($Python) { return $Python }
    # Some Windows systems put a Microsoft Store redirector first on PATH: it
    # prints a version but exits 9009 for real work. Probe each candidate.
    $candidates = @()
    foreach ($c in @('python', 'python3', 'py')) {
        $found = Get-Command $c -ErrorAction SilentlyContinue
        if ($found) { $candidates += $found.Source }
    }
    $candidates += @(
        "$env:LOCALAPPDATA\Programs\Python\Python313\python.exe",
        "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe",
        "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe",
        "$env:LOCALAPPDATA\Python\bin\python.exe",
        "$env:USERPROFILE\.workbuddy\binaries\python\versions\3.13.12\python.exe"
    )
    foreach ($exe in $candidates) {
        if ($exe -and (Test-Path $exe) -and (Test-PythonWorks $exe)) { return $exe }
    }
    Fail 'Python is required for cross-agent install. Install Python 3 or pass -Python.'
}

function Get-Adapter([string]$fromPackage) {
    # Preference order: the release package we just downloaded (always version-
    # matched and needs no extra network), then a local checkout, then API.
    if ($fromPackage) {
        $inPkg = Join-Path $fromPackage 'tools\adapt.py'
        if (Test-Path $inPkg) { return $inPkg }
    }
    $local = Join-Path $PSScriptRoot 'tools\adapt.py'
    if ($local -and (Test-Path $local)) { return $local }
    if (-not $Repo) { Fail 'Need -Repo to download the adapter when running from URL.' }

    # raw.githubusercontent.com is often unreachable; api.github.com is more
    # reliable and returns the file as base64.
    $api = "https://api.github.com/repos/$Repo/contents/tools/adapt.py"
    try {
        $resp = Invoke-RestMethod -Uri $api -Headers @{ 'User-Agent' = 'SecArsenal-Installer' }
        $tmp = Join-Path $env:TEMP 'sec-arsenal-adapt.py'
        [System.IO.File]::WriteAllBytes($tmp, [Convert]::FromBase64String(($resp.content -replace '\s', '')))
        return $tmp
    } catch { Warn "API adapter fetch failed, trying raw host: $_" }

    try {
        $tmp = Join-Path $env:TEMP 'sec-arsenal-adapt.py'
        Invoke-WebRequest -Uri $AdapterUrl -OutFile $tmp -UseBasicParsing
        return $tmp
    } catch { Fail "could not download adapter: $_" }
}

function Invoke-Adapter([string]$adapter, [string]$py, [string[]]$extra) {
    $args = @($adapter) + $extra
    & $py @args
    if ($LASTEXITCODE -ne 0) { Fail "adapter exited with code $LASTEXITCODE" }
}

function Do-CrossAgent() {
    $py = Resolve-Python
    $common = @('--agent', $Agent, '--home', $AgentHome, '--source', 'CrossAgent')
    if ($NoRegister) { $common += '--no-register' }
    if ($Components -eq 'all' -or $Components -eq 'apps') { $common += @('--components', $Components) }

    if ($CheckOnly) { Invoke-Adapter (Get-Adapter '') $py (@('--check') + $common); return }
    if ($Uninstall) { Invoke-Adapter (Get-Adapter '') $py (@('--uninstall') + $common); return }

    $tempDir = $null
    try {
        $pkgRoot = Resolve-Package ([ref]$tempDir)
        $adapter = Get-Adapter $pkgRoot
        Invoke-Adapter $adapter $py (@('--pkg', $pkgRoot) + $common)
    }
    finally {
        if ($tempDir -and (Test-Path $tempDir)) { Remove-Item -Path $tempDir -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

function Do-Check() {
    Log 'installation status'
    $m = Get-Manifest
    if (-not $m) { Warn 'no install manifest found (not installed, or installed by an older version)' }
    else {
        Ok "version $($m.version), installed $($m.installedAt), source $($m.source)"
    }

    $skillDir = Join-Path $WorkBuddyDir 'skills'
    $n = if (Test-Path $skillDir) { (Get-ChildItem $skillDir -Directory | Measure-Object).Count } else { 0 }
    if ($n -gt 0) { Ok "skills: $n directories in $skillDir" } else { Warn 'no skills installed' }

    $expertDst = Join-Path $WorkBuddyDir "plugins\marketplaces\my-experts\plugins\$ExpertName"
    if (Test-Path (Join-Path $expertDst '.codebuddy-plugin\plugin.json')) { Ok "expert files: $expertDst" }
    else { Warn "expert files missing: $expertDst" }

    $marketFile = Join-Path $WorkBuddyDir 'plugins\marketplaces\my-experts\.codebuddy-plugin\marketplace.json'
    if (Test-Path $marketFile) {
        $market = Get-Content $marketFile -Raw -Encoding UTF8 | ConvertFrom-Json
        if (@($market.plugins | Where-Object { $_.name -eq $ExpertName }).Count -gt 0) { Ok 'expert registered in marketplace' }
        else { Warn 'expert NOT registered in marketplace' }
    } else { Warn 'marketplace.json missing' }

    $leftover = 0
    foreach ($p in @($skillDir, $expertDst)) {
        if (-not (Test-Path $p)) { continue }
        $leftover += (Get-ChildItem $p -Recurse -File -Include *.md, *.json, *.py, *.ps1 -ErrorAction SilentlyContinue |
            Where-Object { (Get-Content $_.FullName -Raw) -like '*<USERPROFILE>*' } | Measure-Object).Count
    }
    if ($leftover -eq 0) { Ok 'no unresolved <USERPROFILE> placeholders' }
    else { Warn "$leftover files still contain <USERPROFILE>" }

    foreach ($tool in @('python', 'git', 'adb', 'frida', 'nuclei', 'sqlmap')) {
        if (Get-Command $tool -ErrorAction SilentlyContinue) { Ok "external tool present: $tool" }
        else { Warn "external tool missing: $tool (see README)" }
    }
}

function Do-Uninstall() {
    $m = Get-Manifest
    if (-not $m) { Fail "no install manifest at $ManifestPath; nothing to remove" }

    $removed = 0
    foreach ($path in @($m.createdPaths)) {
        if (-not $path) { continue }
        $full = [System.IO.Path]::GetFullPath($path)
        if (-not $full.StartsWith([System.IO.Path]::GetFullPath($WorkBuddyDir), [System.StringComparison]::OrdinalIgnoreCase)) {
            Warn "refusing to remove path outside WorkBuddyDir: $full"; continue
        }
        if (Test-Path $full) { Remove-Item -LiteralPath $full -Recurse -Force -ErrorAction SilentlyContinue; $removed++ }
    }
    if ($removed -gt 0) { Log "removed $removed installed directories" }

    $expertDst = Join-Path $WorkBuddyDir "plugins\marketplaces\my-experts\plugins\$ExpertName"
    if (Test-Path $expertDst) { Remove-Item -LiteralPath $expertDst -Recurse -Force -ErrorAction SilentlyContinue; Log 'removed expert files' }

    $marketFile = Join-Path $WorkBuddyDir 'plugins\marketplaces\my-experts\.codebuddy-plugin\marketplace.json'
    if (Test-Path $marketFile) {
        try {
            $market = Get-Content $marketFile -Raw -Encoding UTF8 | ConvertFrom-Json
            $market.plugins = @($market.plugins | Where-Object { $_.name -ne $ExpertName })
            [System.IO.File]::WriteAllText($marketFile, ($market | ConvertTo-Json -Depth 10), (New-Object System.Text.UTF8Encoding($false)))
            Log 'expert unregistered'
        } catch { Warn "could not update marketplace.json: $_" }
    }

    Remove-Item -LiteralPath $ManifestPath -Force -ErrorAction SilentlyContinue
    if ($m.backupDir -and (Test-Path $m.backupDir)) { Log "pre-install backup kept at $($m.backupDir)" }
    Ok 'uninstalled. Restart WorkBuddy.'
}

try {
    function Invoke-Unified() {
        $py = Resolve-Python
        $pkgRoot = Resolve-Package ([ref]$tempDir)
        $ua = Join-Path $pkgRoot 'tools\unified.py'
        if (-not (Test-Path $ua)) { $ua = Join-Path $PSScriptRoot 'tools\unified.py' }
        if (-not (Test-Path $ua)) { Fail 'unified.py not found in package or local checkout' }
        $uaArgs = @($ua, '--root', $UnifiedRoot, 'install', '--pkg', $pkgRoot, '--agent', $Agent, '--home', $AgentHome)
        & $py $uaArgs
        if ($LASTEXITCODE -ne 0) { Fail "unified layout failed with code $LASTEXITCODE" }
        $binDir = Join-Path $UnifiedRoot 'bin'
        Log "unified root: $UnifiedRoot"
        Log "CLI: $binDir\secars.cmd  (add to PATH to use 'secars' anywhere)"
        Log 'next: secars status | secars check | secars list'
    }

    if ($Layout -eq 'unified' -and -not $CheckOnly -and -not $Uninstall) {
        $tempDir = $null
        try { Invoke-Unified }
        finally { if ($tempDir -and (Test-Path $tempDir)) { Remove-Item -Path $tempDir -Recurse -Force -ErrorAction SilentlyContinue } }
        exit 0
    }

    if ($Agent -ne 'workbuddy') { Do-CrossAgent; exit 0 }

    if ($CheckOnly) { Do-Check; exit 0 }
    if ($Uninstall) { Do-Uninstall; exit 0 }

    if (-not (Test-Path $WorkBuddyDir)) {
        if ($PSBoundParameters.ContainsKey('WorkBuddyDir')) {
            New-Item -ItemType Directory -Path $WorkBuddyDir -Force | Out-Null
            Log "created custom config dir: $WorkBuddyDir"
        } else {
            Fail "WorkBuddy config dir not found: $WorkBuddyDir (install WorkBuddy first or pass -WorkBuddyDir)"
        }
    }

    $tempDir = $null
    try {
        $pkgRoot = Resolve-Package ([ref]$tempDir)

        $existing = Get-Manifest
        if ($existing -and -not $Force) {
            Log "existing install detected ($($existing.version)); updating in place"
        }

        $skillSrc = Join-Path $pkgRoot 'skills'
        $expertSrc = Join-Path $pkgRoot "experts\$ExpertName"
        if (-not (Test-Path $skillSrc)) { Fail 'package missing skills/' }
        if (-not (Test-Path $expertSrc)) { Fail "package missing experts/$ExpertName/" }

        $manifest = [pscustomobject]@{
            version = $InstallVersion
            installedAt = (Get-Date).ToString('s')
            source = $Source
            repo = $Repo
            components = $Components
            createdPaths = @()
            backupDir = $null
            expertRegistered = $false
        }

        $skillDst = Join-Path $WorkBuddyDir 'skills'
        if ($Components -in @('core', 'all', 'skills')) {
            $preSkills = @()
            if (Test-Path $skillDst) { $preSkills = @(Get-ChildItem $skillDst -Directory | ForEach-Object { $_.Name }) }
            if (Test-Path $skillDst) { Backup-Path $skillDst $manifest }
            New-Item -ItemType Directory -Path $skillDst -Force | Out-Null
            Copy-Item -Path (Join-Path $skillSrc '*') -Destination $skillDst -Recurse -Force
            # Track only directories this installer added, so uninstall never
            # removes a skill the user already had.
            foreach ($d in Get-ChildItem $skillDst -Directory) {
                if ($preSkills -notcontains $d.Name) { $manifest.createdPaths += $d.FullName }
            }
            $catalogSrc = Join-Path $pkgRoot 'SKILLS.md'
            if (Test-Path $catalogSrc) {
                $catalogDst = Join-Path $skillDst 'SKILLS.md'
                Copy-Item -Path $catalogSrc -Destination $catalogDst -Force
                $manifest.createdPaths += $catalogDst
                Ok "feature catalog: $catalogDst"
            }
            Ok "skills installed to $skillDst"
        }

        $pluginDst = Join-Path $WorkBuddyDir "plugins\marketplaces\my-experts\plugins\$ExpertName"
        if ($Components -in @('core', 'all', 'expert')) {
            $expertExisted = Test-Path $pluginDst
            if ($expertExisted) { Backup-Path $pluginDst $manifest }
            New-Item -ItemType Directory -Path (Split-Path $pluginDst) -Force | Out-Null
            Copy-Item -Path $expertSrc -Destination $pluginDst -Recurse -Force
            if (-not $expertExisted) { $manifest.createdPaths += $pluginDst }
            Ok "expert installed to $pluginDst"
            if (-not $NoRegister) { Register-Expert $pluginDst $manifest }
        }

        Rewrite-Placeholders @($skillDst, $pluginDst)

        if ($Components -in @('all', 'apps')) { Install-Apps $pkgRoot $manifest }

        Save-Manifest $manifest
        Ok "install complete. Restart WorkBuddy and select the '$ExpertName' expert."
        $catalogDst = Join-Path $skillDst 'SKILLS.md'
        if (Test-Path $catalogDst) { Log "what can it do: $catalogDst" }
        Log 'try: "I have written authorization for example.com, run sec-workflow and show each step"'
        Log 'status check: .\install.ps1 -CheckOnly'
        Log 'external binaries (SecBrowser CEF, adb/frida, CLI tools) are not installed - see README.md'
    }
    finally {
        if ($tempDir -and (Test-Path $tempDir)) { Remove-Item -Path $tempDir -Recurse -Force -ErrorAction SilentlyContinue }
    }
}
catch {
    Write-Error "install failed: $_"
    exit 1
}
