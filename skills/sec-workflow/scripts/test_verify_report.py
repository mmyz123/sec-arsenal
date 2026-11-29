# -*- coding: utf-8 -*-
"""verify_report.py 回归测试（改 verify_report.py / gen_report.py 后必跑）。

背景：verify_report 是「报告↔台账闭环」的机器门禁（R0–R5），此前零回归测试；
第九轮 #6/#12 把 R1 改成对象级三方核对、R4 接入 findings.md 对象级第三方源，
本测试固化这两处的注入用例：
  U1–U4  单元级：findings_snapshot_keys 占位行剔除 / report_finding_keys 对象级抽取
  RP1     findings.md 有而报告无（对象级）→ R4 WARN（中间轮 finding 蒸发无信号）
  RP2     快照 finding 被报告候选行覆盖 → R4 不报
  RP3     init_ledger 模板占位行（<host>/<端点>）不触发 R4 WARN
  RP4     快照资产名带 scheme（https://…）按包含匹配，不误报
  RP5     报告有、台账无（对象级：同资产换对象名）→ R1 FAIL
  RP6     台账 VIOLATED/证实对象报告未提及 → R1 WARN（漏交付）
  RP7     合规三方（台账 VIOLATED ↔ 报告候选 ↔ findings.md）→ 0 FAIL
  RP8     快照含报告完全未提的 host → R4 WARN
"""
import io, os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, 'gen_report.py')
VERIFY = os.path.join(HERE, 'verify_report.py')
BASE = os.path.join(tempfile.gettempdir(), 'secwf_vrep_test')
shutil.rmtree(BASE, ignore_errors=True)

sys.path.insert(0, HERE)
from pathlib import Path                                    # noqa: E402
from verify_report import (findings_snapshot_keys,          # noqa: E402
                           report_finding_keys)

fails = []
def check(ok, name, msg=""):
    print("%s  | %s" % ("PASS" if ok else "MISS", name))
    if not ok:
        fails.append(name)
        if msg:
            print("      >> " + msg)


COV = """# 覆盖台账

### a.example.com 授权矩阵 [web] [标准] [判定依据]

| 对象\\角色 | 匿名 | 低权 | 自己 | 他人 | 管理员 | 证据 |
| --- | --- | --- | --- | --- | --- | --- |
| order.list | SAFE|req#1 sha256:ab12cd | 未测 | 未测 | 未测 | 未测 | curl "https://a.example.com/o" → 200 req#1 |
| order.delete | VIOLATED|req#2 reqhash:cd34ef56 | 未测 | 未测 | 未测 | 未测 | curl -X DELETE "https://a.example.com/o/9" → 200 req#2 |

靶子行为基线：WAF 无 / 限流无 429 / 错误页默认错误页 / 登录门控无 / 两路：repeater 直连 200 与浏览器导航 200 一致

### 序列/状态机

| 序列 | 步骤 | 观测 |
|---|---|---|
| S1 同token两次 | 重放 | 第二次仍 200 req#2 |

### 模板外对象/流

| 对象/流 | 来源 | 假设 | 业务推理链 | 状态 |
|---|---|---|---|---|
| 优惠券叠加 | 业务直觉 | 满减券可叠加 | 若服务端不校验券叠加规则，同一订单叠加多张满减券可造成价格低于成本导致资金损失 | 已验证 |

### 未测原因

| 端点 | 态 | 原因 |
| --- | --- | --- |
| admin.panel | blocked(需凭证) | 缺管理员账号 |

### 类台账

- tested: 越权读|idor-broken-object-authorization|已排除
- tested: 越权删|idor-broken-object-authorization|已证实(req#2)
- not_tested: 竞态|race-condition|reason:需并发条件
- 能力升级轮回访：endpoint_diff 无新增
"""

FIVE = """### 五态分档
| 档 | 说明 |
|---|---|
| 端点不可见 | 无 |
| 需凭证 | 无 |
| 限流暂弃 | 无 |
| 超出授权范围 | 无 |
| 已验证安全 | order.list |
"""

TPL_FINDINGS = """# Finding 快照（跨轮不丢 · 每轮收尾追加）

| 编号 | 资产 | 类型 | 端点 | 严重度(初判) | 证据指纹(req#/curl) | 状态 | 关联假设 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| F-001 | <host> | <类型> | <端点> | 待定 | req#N reqhash:xxxx | 已验证 | L-XX |
"""


def mk(name, report, findings=None):
    d = os.path.join(BASE, name)
    os.makedirs(d, exist_ok=True)
    io.open(os.path.join(d, 'coverage.md'), 'w', encoding='utf-8').write(COV)
    io.open(os.path.join(d, '报告草稿.md'), 'w', encoding='utf-8').write(report)
    if findings is not None:
        io.open(os.path.join(d, 'findings.md'), 'w', encoding='utf-8').write(findings)
    return d


def run_vr(d):
    r = subprocess.run([sys.executable, VERIFY, d], capture_output=True, text=True,
                       encoding='utf-8', errors='replace')
    return r.returncode, r.stdout + r.stderr


def section(out, rid):
    """抽 [rid] 段的 (level, msg) 列表（输出按 rid 分节打印）。"""
    res, cur = [], None
    for line in out.splitlines():
        m = re.match(r"\[(R\d+)\]\s*$", line.strip())
        if m:
            cur = m.group(1)
            continue
        if cur == rid:
            mm = re.match(r"\s+(FAIL|WARN|PASS)\s+(.*)", line)
            if mm:
                res.append((mm.group(1), mm.group(2)))
    return res


RPT_OK = """# 测试报告草稿

## 发现与证据

## V-01 越权删 — a.example.com

- **候选** a.example.com｜order.delete｜匿名 列 VIOLATED|req#2 reqhash:cd34ef56

""" + FIVE

# ---- U1–U4 单元级 ----
du = os.path.join(BASE, 'u')
os.makedirs(du, exist_ok=True)
io.open(os.path.join(du, 'findings.md'), 'w', encoding='utf-8').write(TPL_FINDINGS)
sk = findings_snapshot_keys(Path(du))
check(sk == set(), "U1 findings_snapshot_keys 剔除模板占位行（<host>/<端点>）", str(sk))

objs = {"a.example.com": {"order.list", "order.delete", "越权删"}}
rk = report_finding_keys("## V-01 越权删 — a.example.com", objs)
check(rk == {("a.example.com", "越权删")},
      "U2 类台账证实行按类名匹配（## V-NN 类名 — host）", str(rk))
rk = report_finding_keys("- **候选** a.example.com｜order.delete｜匿名 列 VIOLATED|req#2", objs)
check(rk == {("a.example.com", "order.delete")},
      "U3 候选行按矩阵对象名匹配（最长具体对象）", str(rk))
rk = report_finding_keys("## V-01 全新漏洞 — a.example.com", objs)
check(rk == {("a.example.com", None)},
      "U4 无已知对象名 → host 级兜底 (host, None)", str(rk))

# ---- RP1 快照有而报告无（对象级）→ R4 WARN ----
d1 = mk('rp1', RPT_OK,
        "| F-001 | a.example.com | 越权读 | order.list | 中 | req#1 sha256:ab12cd | 已验证 | L-01 |\n")
rc, out = run_vr(d1)
r4 = section(out, "R4")
check(rc == 0 and any(lv == "WARN" and "a.example.com|order.list" in m for lv, m in r4),
      "RP1 findings.md 有而报告无（对象级）→ R4 WARN（finding 蒸发无信号）", out[-600:])

# ---- RP2 快照 finding 被报告候选行覆盖 → R4 不报 ----
d2 = mk('rp2', RPT_OK,
        "| F-001 | a.example.com | 越权删 | order.delete | 高 | req#2 reqhash:cd34ef56 | 已验证 | L-01 |\n")
rc, out = run_vr(d2)
r4 = section(out, "R4")
check(rc == 0 and not any(lv == "WARN" for lv, _m in r4),
      "RP2 快照 finding 被报告覆盖 → R4 无 WARN", out[-600:])

# ---- RP3 模板占位行不触发 R4 WARN ----
d3 = mk('rp3', RPT_OK, TPL_FINDINGS)
rc, out = run_vr(d3)
r4 = section(out, "R4")
check(rc == 0 and not any(lv == "WARN" for lv, _m in r4),
      "RP3 init_ledger 模板占位行不计入对象级核对", out[-600:])

# ---- RP4 快照资产名带 scheme 按包含匹配 ----
d4 = mk('rp4', RPT_OK,
        "| F-001 | https://a.example.com | 越权删 | order.delete | 高 | req#2 reqhash:cd34ef56 | 已验证 | L-01 |\n")
rc, out = run_vr(d4)
r4 = section(out, "R4")
check(rc == 0 and not any(lv == "WARN" for lv, _m in r4),
      "RP4 快照资产名带 scheme（https://…）按包含匹配不误报", out[-600:])

# ---- RP5 报告有、台账无（对象级）→ R1 FAIL ----
RPT_GHOST = """# 测试报告草稿

## 发现与证据

## V-01 越权读 — a.example.com

- **候选** a.example.com｜order.list｜匿名 列 VIOLATED|req#1 reqhash:ab12cd

""" + FIVE
d5 = mk('rp5', RPT_GHOST)
rc, out = run_vr(d5)
r1 = section(out, "R1")
check(rc == 1 and any(lv == "FAIL" and "a.example.com|order.list" in m for lv, m in r1),
      "RP5 报告 finding 对象台账无对应（同资产换对象名）→ R1 FAIL", out[-700:])

# ---- RP6 台账有、报告无 → R1 WARN（漏交付） ----
RPT_NONE = "# 测试报告草稿\n\n> 无 VIOLATED 候选（本轮无已证实发现）。\n\n" + FIVE
d6 = mk('rp6', RPT_NONE)
rc, out = run_vr(d6)
r1 = section(out, "R1")
check(rc == 0 and any(lv == "WARN" and "order.delete" in m for lv, m in r1),
      "RP6 台账 VIOLATED 对象报告未提及 → R1 WARN（漏交付）", out[-700:])

# ---- RP7 合规三方 → 0 FAIL ----
d7 = mk('rp7', RPT_OK,
        "| F-001 | a.example.com | 越权删 | order.delete | 高 | req#2 reqhash:cd34ef56 | 已验证 | L-01 |\n")
rc, out = run_vr(d7)
r1w = [m for lv, m in section(out, "R1") if lv in ("FAIL", "WARN")]
r4w = [m for lv, m in section(out, "R4") if lv in ("FAIL", "WARN")]
check(rc == 0 and not r1w and not r4w,
      "RP7 合规三方（台账 VIOLATED ↔ 报告候选 ↔ findings.md）→ 0 FAIL 0 WARN",
      "R1:%s R4:%s" % (r1w, r4w))

# ---- RP8 快照含报告完全未提的 host → R4 WARN ----
d8 = mk('rp8', RPT_OK,
        "| F-001 | b.example.com | 越权删 | coupon.use | 高 | req#9 reqhash:99887766 | 已验证 | L-09 |\n")
rc, out = run_vr(d8)
r4 = section(out, "R4")
check(rc == 0 and any(lv == "WARN" and "b.example.com|coupon.use" in m for lv, m in r4),
      "RP8 快照含报告未提 host 的 finding → R4 WARN", out[-600:])

# ---- RP9 手写 bullet 形态 finding 行被识别（src6 实测形态回归） ----
COV2 = """# 覆盖台账

### mcpgateway.dev.qira.example.com 授权矩阵 [web] [标准] [判定依据]

| 对象\\角色 | 匿名 | 低权 | 自己 | 他人 | 管理员 | 证据 |
| --- | --- | --- | --- | --- | --- | --- |
| /openapi.json | VIOLATED|req#27 respSha256:aa11bb22 | 未测 | 未测 | 未测 | 未测 | curl "https://mcpgateway.dev.qira.example.com/openapi.json" → 200 req#27 |

靶子行为基线：WAF 无 / 限流无 429 / 错误页默认错误页 / 登录门控无 / 两路：repeater 直连 200 与浏览器导航 200 一致

### 未测原因

| 端点 | 态 | 原因 |
| --- | --- | --- |
| /v0.1/admin/users | blocked(需凭证) | 缺管理员账号 |

### 类台账

- tested: openapi.json 匿名|api-recon-and-docs|已证实(req#27)
- 能力升级轮回访：endpoint_diff 无新增
"""
d9 = os.path.join(BASE, 'rp9')
os.makedirs(d9, exist_ok=True)
io.open(os.path.join(d9, 'coverage.md'), 'w', encoding='utf-8').write(COV2)
io.open(os.path.join(d9, '报告草稿.md'), 'w', encoding='utf-8').write("""# 测试报告草稿

1. **mcpgateway.dev.qira.example.com `/openapi.json` 匿名可读**（VIOLATED·低危）
   - 完整 schema 匿名可读，含管理端点契约。

| mcpgateway openapi.json 匿名 | **已证实（低危）** |
""")
rc, out = run_vr(d9)
r1 = section(out, "R1")
check(rc == 0 and not any(lv in ("FAIL", "WARN") for lv, _m in r1),
      "RP9 手写 bullet/表格行提及 finding → R1 不误报漏交付（src6 实测形态）", out[-700:])

# ---- RP10 否定语境豁免：「非 VIOLATED」prose 不产假 FAIL ----
RPT_NEG = """# 测试报告草稿

覆盖率说明：a.example.com 的 order.list 匿名格为 SAFE，非 VIOLATED；本轮该对象无 VIOLATED 候选。
""" + FIVE
d10 = mk('rp10', RPT_NEG)
rc, out = run_vr(d10)
r1 = section(out, "R1")
check(rc == 0 and not any(lv == "FAIL" for lv, _m in r1),
      "RP10 否定语境（非/无 VIOLATED）不吃假 FAIL", out[-700:])

# ---- RP11 官方模板形态（### [V-N] + 资产/端点字段）不产假 FAIL ----
# 注意设计边界：模板式报告用路径（/api/order/9）而非矩阵对象名（order.delete）
# 表述 finding——对象级核对无法自动建立 路径↔对象名 映射，②方向对「对象名
# 未在报告出现」给 WARN 提示作者补名或说明（人工裁决，WARN 不挡交付）；
# 但 FAIL 方向（凭空结论）对模板段不得误杀——本用例固化此边界。
RPT_TPL = """# 测试报告草稿

### [V-1] 越权删

- **资产/端点**: a.example.com DELETE /api/order/9
- **等级**: 高（定级依据一句话）
""" + FIVE
d11 = mk('rp11', RPT_TPL)
rc, out = run_vr(d11)
r1 = section(out, "R1")
check(rc == 0 and not any(lv == "FAIL" for lv, _m in r1),
      "RP11 官方模板 finding 段不产假 FAIL（### [V-N]/资产/端点被识别）", out[-700:])
check(any(lv == "WARN" and "order.delete" in m for lv, m in r1),
      "RP11 矩阵对象名未出现时 ②方向给命名差异 WARN（人工裁决，设计内）", str(r1))

# ---- RP12 gen_report 覆盖率摘要行（含字面 VIOLATED 计数）不产 R1 假 FAIL ----
RPT_SUMMARY = """# 测试报告草稿

## 一、范围与资产状态

| 资产 | 类型 |
|---|---|
| a.example.com | web |

## 二、覆盖率摘要

- a.example.com 授权矩阵 [web] [标准] [判定依据]: 格子 10 | SAFE 2 | VIOLATED 0 | 未测/搁置 8（须逐格见于未测原因段） | 测透率(SAFE+VIOLATED)=20% | 类台账 3 类: 证实 0 / 排除 2 / 搁置 0 / 未测 1 | 类测透率=66%

## 三、发现与证据

> 本轮无已证实发现。

""" + FIVE
d12 = mk('rp12', RPT_SUMMARY)
rc, out = run_vr(d12)
r1 = section(out, "R1")
check(rc == 0 and not any(lv == "FAIL" for lv, _m in r1),
      "RP12 覆盖率摘要行（字面 VIOLATED 计数）不产 R1 假 FAIL", out[-700:])

# ---- RP13/RP14 标准覆盖段（R6）：S31/S32 的读数必须有交付物消费者 ----
LED = {
    "schema": "sec-workflow.ledger.v1",
    "authorized_scope": ["a.example.com"],
    "assets": [{
        "host": "a.example.com", "type": "web", "tier": "标准", "status": "[x]",
        "roles": [], "matrix": {}, "sections": {}, "hypotheses": [],
        "class_ledger": {
            "tested": [{"kind": "tested",
                        "segs": ["越权", "idor-broken-object-authorization", "已证实"],
                        "cls": "越权", "playbook": "idor-broken-object-authorization",
                        "reason": "", "result": "已证实"}],
            "not_tested": [],
        },
    }],
}


def mk_ledger(name, report):
    d = mk(name, report)
    io.open(os.path.join(d, 'ledger.json'), 'w', encoding='utf-8').write(
        __import__('json').dumps(LED, ensure_ascii=False, indent=2))
    return d


# 报告缺「标准覆盖」段 → R6 WARN（门禁算出的覆盖率没进交付物）
d13 = mk_ledger('rp13', RPT_OK)
rc, out = run_vr(d13)
r6 = section(out, "R6")
check(any(lv == "WARN" and "标准覆盖" in m for lv, m in r6),
      "RP13 报告缺「标准覆盖」段 → R6 WARN（S31/S32 读数无交付物消费者）", out[-700:])

# 报告标准覆盖数字与台账重算不符 → R6 FAIL（手改数字）
RPT_STD_BAD = RPT_OK + """
## 二之三、标准覆盖（ASVS 章节 / WSTG 类目）

| 标准 | 章/类目总数 | 已覆盖 | 零覆盖与交代 |
| --- | --- | --- | --- |
| ASVS 章节 | 14 | 99 | 零覆盖项均已交代 |
"""
d14 = mk_ledger('rp14', RPT_STD_BAD)
rc, out = run_vr(d14)
r6 = section(out, "R6")
check(any(lv == "FAIL" and "ASVS" in m for lv, m in r6),
      "RP14 报告标准覆盖数字被手改 → R6 FAIL", out[-700:])

print("=" * 60)
total = 19
print("结果：%d/%d 命中" % (total - len(fails), total))
if fails:
    print("失败用例：", fails)
    sys.exit(1)
print("全部通过 ✅")
