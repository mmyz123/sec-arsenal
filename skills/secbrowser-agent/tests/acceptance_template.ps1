# tests/acceptance_template.ps1
# 验收脚本模板（C2 固化）。复制本文件改名后，替换「<TEST CASES>」区即可。
#
# 固定纪律（顺序不能乱）：
#   1) dot-source Invoke-SecAgent.ps1（UTF-8 字节体 / 绕代理 / 超时兜底，known-issues #7）
#   2) Assert-SecReady：应用不在就跑 launch.ps1（幂等，就绪即测）
#   3) Assert-TestServerCounters：计数器相关验收（/api/limit3、/api/navlimit 的
#      "第1/2次429 -> 第3次200"类断言）必须先清零——残留计数会造成假失败（known-issues #14）。
#      test_server 不可达时该函数直接 throw，避免"没靶机还在跑业务断言"的假红。
#   4) 每个用例过 Check，末尾汇总，FAIL>0 时 exit 1（供 CI/回归套件判定）。
#
# 落盘纪律：UTF-8 带 BOM（#7）；写完先过 scripts/verify_references.py 不断链。

. "$PSScriptRoot/Invoke-SecAgent.ps1"

$script:Pass = 0
$script:Fail = 0

function Check {
    param([string]$Name, [scriptblock]$Body)
    try {
        & $Body
        $script:Pass++
        Write-Host "[PASS] $Name"
    } catch {
        $script:Fail++
        Write-Host "[FAIL] $Name :: $($_.Exception.Message)"
    }
}

function Assert-That {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}

# ---------- 基建（固定顺序） ----------
Assert-SecReady | Out-Null
Assert-TestServerCounters | Out-Null   # 计数器清零；test_server 没起会在此 throw

# ---------- <TEST CASES>（示例两条，替换为实际用例） ----------

# 示例 1：探活形态（agent.status 有 result 即就绪）
Check "agent.status returns result" {
    $r = Invoke-SecAgent 'agent.status' '{}' | ConvertFrom-Json
    Assert-That ($null -ne $r.result) "agent.status 无 result"
}

# 示例 2：计数器类断言的标准姿势——依赖"先 Reset 再打"（#14）。
# limit3 端点：第 1/2 次 429，第 3 次 200；若不清零，上一轮残留会让第 1 次就 200。
Check "limit3: first two 429, third 200" {
    $s1 = (Invoke-SecAgent 'repeater.send' '{"url":"http://127.0.0.1:8777/api/limit3","method":"GET"}' | ConvertFrom-Json).result.status
    $s2 = (Invoke-SecAgent 'repeater.send' '{"url":"http://127.0.0.1:8777/api/limit3","method":"GET"}' | ConvertFrom-Json).result.status
    $s3 = (Invoke-SecAgent 'repeater.send' '{"url":"http://127.0.0.1:8777/api/limit3","method":"GET"}' | ConvertFrom-Json).result.status
    Assert-That ($s1 -eq 429) "1st expected 429, got $s1"
    Assert-That ($s2 -eq 429) "2nd expected 429, got $s2"
    Assert-That ($s3 -eq 200) "3rd expected 200, got $s3"
}

# ---------- 汇总 ----------
Write-Host "== 汇总 == PASS=$script:Pass FAIL=$script:Fail"
if ($script:Fail -gt 0) { exit 1 }
exit 0
