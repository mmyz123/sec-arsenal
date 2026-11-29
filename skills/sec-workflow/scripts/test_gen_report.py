# -*- coding: utf-8 -*-
"""gen_report.py 回归测试（改 gen_report.py / verify_report.py 后必跑）。

背景：gen_report 直接写报告草稿、被 §6 当正式交付环节，此前零回归测试。
本测试固化两类实测缺陷：
  G1 假设度量灌水：来源串 "A/B" 曾被计成通道 B（`"B" in src` 子串匹配）
  G2 类台账箭头格式下统计与校验器口径一致（parse_class_entries 共享）
  G3 资产清单 6 列透传（原截断到 5 列）
  G4 端到端：脚手架台账 → 报告草稿含覆盖率摘要 + 假设质量度量
  G9 有 ledger.json → §5.1 结构化坐标，且矩阵候选按 req# 去重（不重复报同一发现）
  G10 无 ledger.json → 回退 Markdown 路径（老台账不受影响）
"""
import io, os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, 'gen_report.py')
VERIFY = os.path.join(HERE, 'verify_report.py')
BASE = os.path.join(tempfile.gettempdir(), 'secwf_genrep_test')
shutil.rmtree(BASE, ignore_errors=True)

sys.path.insert(0, HERE)
import ledgerlib as L  # noqa: E402
from gen_report import (hypothesis_metrics, class_ledger_stats, parse_todo,  # noqa: E402
                        parse_hypotheses, five_state_counts, violated_rows)

fails = []
_total = [0]


def check(ok, name, msg=""):
    # 断言总数不写死（曾写 `14` 而实际 15 条 check —— 目测计数必错的老病）
    _total[0] += 1
    print(("%s  | %s" % ("PASS" if ok else "MISS", name)))
    if not ok:
        fails.append(name)
        if msg:
            print("      >> " + msg)


# ---- G1 假设度量：通道精确匹配（"A/B" 不计 B 也不计 A）----
hyps = [
    ["L-01", "越权", "u", "r", "B", "已验证"],          # 真 B（已验证=已证实同义词）
    ["L-02", "越权", "u", "r", "A", "待验证"],          # 真 A
    ["L-03", "越权", "u", "r", "A/B", "待验证"],        # 混合串：不计 A 不计 B
    ["L-04", "越权", "u", "r", "B1", "待验证"],         # 序号变体：计 B
    ["L-05", "越权", "u", "r", "表外", "已排除"],        # 表外
    ["L-06", "越权", "u", "r", "", "待验证"],           # 未标
]
ch, st = hypothesis_metrics(hyps)
check(ch == {"A": 1, "B": 2, "表外": 1, "未标": 2},
      "G1 假设度量通道精确匹配（A/B 两端都不计）", str(ch))
check(st["已证实"] == 1 and st["已排除"] == 1 and st["待验证"] == 4,
      "G1 状态分桶正确（已验证=已证实）", str(st))

# ---- G2 类台账箭头容错 + verdict 末段（与 verify_ledger 同口径）----
arrow_lines = ["### 类台账", "",
               "- tested: 注入面→sqli-sql-injection→已排除",
               "- not_tested: 竞态面→race-condition→reason:需并发"]
pipe_lines = ["### 类台账", "",
              "- tested: 注入面|sqli-sql-injection|已排除",
              "- not_tested: 竞态面|race-condition|reason:需并发"]
a, p = class_ledger_stats(arrow_lines), class_ledger_stats(pipe_lines)
check(a == p and a["排除"] == 1 and a["未测"] == 1,
      "G2 箭头/竖线类台账统计一致（verdict 取末段）", f"arrow={a} pipe={p}")

# ---- G3 资产清单 6 列透传 ----
d = os.path.join(BASE, 'g3')
os.makedirs(d)
io.open(os.path.join(d, '资产待办清单.md'), 'w', encoding='utf-8').write(
    "| 资产 | 类型 | 级别 | 状态 | 备注 | 负责人 |\n| --- | --- | --- | --- | --- | --- |\n"
    "| a.example.com | web | 标准 | [x] | 凭证：格子6 | 我 |\n")
from pathlib import Path
rows = parse_todo(Path(d))
check(len(rows) == 1 and len(rows[0]) == 6, "G3 6 列清单全列透传", str(rows))

# ---- G4 端到端：gen_report 产出含摘要与度量；verify_report 不误报 ----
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
io.open(os.path.join(d, 'coverage.md'), 'w', encoding='utf-8').write(COV)
io.open(os.path.join(d, '资产待办清单.md'), 'w', encoding='utf-8').write(
    "| 资产 | 类型 | 级别 | 状态 | 备注 | 负责人 |\n| --- | --- | --- | --- | --- | --- |\n"
    "| a.example.com | web | 高价值 | [x] | 门禁凭证：格子10 SAFE1 VIOLATED1 抽检req#1 sha256:ab12cd | 我 |\n")
io.open(os.path.join(d, '逻辑漏洞预判.md'), 'w', encoding='utf-8').write(
    "| 假设编号 | 类型 | URL | 理由 | 来源(A/B) | 状态 |\n| --- | --- | --- | --- | --- | --- |\n"
    "| L-01 | 越权删 | https://a.example.com/o | 删除接口或未校验归属 | B | 已验证 |\n"
    "| L-02 | 越权读 | https://a.example.com/o | 列表接口可遍历 | A | 已排除 |\n")
io.open(os.path.join(d, 'evidence_export.json'), 'w', encoding='utf-8').write(
    '{"items": [{"reqId": 1, "respSha256": "ab12cd"}, {"reqId": 2, "respSha256": "cd34ef56"}]}')
io.open(os.path.join(d, 'findings.md'), 'w', encoding='utf-8').write(
    "| F-001 | a.example.com | 越权删 | order.delete | 高 | req#2 reqhash:cd34ef56 | 已验证 | L-01 |\n")

r = subprocess.run([sys.executable, SCRIPT, d, '--sec-report'], capture_output=True,
                   text=True, encoding='utf-8', errors='replace')
rep = io.open(os.path.join(d, '报告草稿.md'), encoding='utf-8').read()
check(r.returncode == 0 and os.path.exists(os.path.join(d, '报告草稿.md')),
      "G4a gen_report 端到端退出码 0", (r.stdout + r.stderr)[-300:])
check(re.search(r"格子 \d+ \| SAFE 1 \| VIOLATED 1", rep) is not None,
      "G4b 报告含覆盖率摘要（原样引用口径）", rep[:600])
check('假设质量度量' in rep and '通道 B 业务推理 1' in rep, "G4c 报告含假设质量度量", rep[:900])
check('| 分档 | 格数 | 硬要求 |' in rep and '已验证安全' in rep and '空白格' in rep,
      "G4d 报告含按未测原因的分档表")

rv = subprocess.run([sys.executable, VERIFY, d], capture_output=True, text=True,
                    encoding='utf-8', errors='replace')
check(rv.returncode == 0, "G4e verify_report 对合规草稿 0 FAIL", rv.stdout[-500:])

# ---- G9 读 `ledger.json`：结构化 finding 进 5.1，矩阵候选按 req# 去重 ----
# 病灶：CWE/CVSS/复测只存在于 `ledger.json` 字段里，只解析 Markdown 会让
# 「台账 11 条带 CWE、报告 0 条」静默发生（verify_report 的 R4 只核对象级、不核坐标）。
import json as _json
_lg = {"schema": "x", "fnd_cols": ["编号", "资产", "类型", "端点", "严重度(初判)",
                                   "证据指纹(req#/curl)", "状态", "关联假设",
                                   "CWE", "CVSS向量", "复测"],
       "findings": [{"id": "F-001", "host": "a.example.com", "kind": "越权删除",
                     "endpoint": "/o/9", "severity": "高", "cwe": "CWE-639",
                     "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
                     "retest": "未复测", "fingerprint": "req#2 reqhash:cd34ef56",
                     "status": "已验证", "hypotheses": "L-01"}]}
io.open(os.path.join(d, 'ledger.json'), 'w', encoding='utf-8').write(
    _json.dumps(_lg, ensure_ascii=False))
r9 = subprocess.run([sys.executable, SCRIPT, d], capture_output=True, text=True,
                    encoding='utf-8', errors='replace')
rep9 = io.open(os.path.join(d, '报告草稿.md'), encoding='utf-8').read()
check(r9.returncode == 0 and '### 5.1 结构化发现' in rep9 and 'CWE-639' in rep9
      and 'CVSS:3.1/AV:N' in rep9,
      "G9a 有 ledger.json 时 §5.1 输出结构化坐标（CWE/CVSS 向量）",
      (r9.stdout + r9.stderr)[-300:])
check('order.delete' not in rep9.split('### 5.2')[1] if '### 5.2' in rep9 else True,
      "G9b 矩阵里同一 finding（同 req#2）不再作为候选重复报出", rep9[-600:])
rv9 = subprocess.run([sys.executable, VERIFY, d], capture_output=True, text=True,
                     encoding='utf-8', errors='replace')
check(rv9.returncode == 0, "G9c 新链路报告过报告门禁 0 FAIL（台账键已含 findings）",
      rv9.stdout[-600:])

# ---- G10 无 ledger.json 时走回退路径（不输出 5.1，老台账不受影响）----
os.remove(os.path.join(d, 'ledger.json'))
r10 = subprocess.run([sys.executable, SCRIPT, d], capture_output=True, text=True,
                     encoding='utf-8', errors='replace')
rep10 = io.open(os.path.join(d, '报告草稿.md'), encoding='utf-8').read()
check(r10.returncode == 0 and '### 5.1 结构化发现' not in rep10,
      "G10 无 ledger.json → 不输出 5.1（Markdown 回退路径）", rep10[-400:])

# ---- G5 预判表列序变体：来源列不在第 5 列也照表头读准（第九轮 #13）----
d5 = os.path.join(BASE, 'g5')
os.makedirs(d5)
io.open(os.path.join(d5, '逻辑漏洞预判.md'), 'w', encoding='utf-8').write(
    "| 编号 | 来源 | 类型 | 假设 | 状态 |\n| --- | --- | --- | --- | --- |\n"
    "| L-01 | B | 越权删 | 删除接口或未校验归属 | 已验证 |\n"
    "| L-02 | A | 越权读 | 列表接口可遍历 | 已排除 |\n"
    "| L-03 | 表外 | 资金 | 券叠加可低于成本 | 已验证 |\n")
rows5, cols5 = parse_hypotheses(Path(d5))
ch5, st5 = hypothesis_metrics(rows5, cols5)
check(cols5["src"] == 1 and cols5["status"] == 4,
      "G5a 表头驱动定位来源/状态列（不硬编码 r[4]/r[5]）", str(cols5))
check(ch5 == {"A": 1, "B": 1, "表外": 1, "未标": 0},
      "G5b 列序变体下通道度量仍准确", str(ch5))

# ---- G6 VIOLATED 独立分桶：不掺进「已验证安全」（第九轮 #11）----
buckets = five_state_counts([("a.example.com 授权矩阵", COV.splitlines())])
check(buckets["VIOLATED"] == 1 and buckets["SAFE"] == 1,
      "G6 VIOLATED 与 SAFE 严格分桶（不把漏洞数当覆盖战绩）", str(buckets))

# ---- G7 备注列含 VIOLATED 文本不产生候选发现（第九轮 #14）----
cov7 = COV.replace(
    '| order.list | SAFE|req#1 sha256:ab12cd | 未测 | 未测 | 未测 | 未测 | curl "https://a.example.com/o" → 200 req#1 |',
    '| order.list | SAFE|req#1 sha256:ab12cd | 未测 | 未测 | 未测 | 未测 | curl "https://a.example.com/o" → 200 req#1 | 备注：历史轮次见过 VIOLATED 详情 |')
vs7 = violated_rows(cov7.splitlines())
check(len(vs7) == 1 and vs7[0]["obj"] == "order.delete",
      "G7 备注列 VIOLATED 文本不凭空产生候选（只扫角色列）", str(vs7))

# ---- G8 五态括号变体落对桶：限流暂弃(WAF拦截) 进「限流/暂弃」而非「未标注」（第十轮 #26）----
cov8 = COV.replace(
    '| order.delete | VIOLATED|req#2 reqhash:cd34ef56 | 未测 | 未测 | 未测 | 未测 |',
    '| order.delete | VIOLATED|req#2 reqhash:cd34ef56 | 限流暂弃(WAF拦截) | 未测 | 未测 | 未测 |')
b8 = five_state_counts([("a.example.com 授权矩阵", cov8.splitlines())])
b8_base = five_state_counts([("a.example.com 授权矩阵", COV.splitlines())])
check(b8["rate_limited"] == 1 and b8["blank"] == b8_base["blank"] - 1,
      "G8 括号变体（限流暂弃(WAF拦截)）按状态词落限流桶而非空白",
      f"variant={b8} base={b8_base}")

# ---- G11 未测原因分档：按「为什么没测」分桶，不按状态词（本轮核心）----
# 同一格 `not_tested(需凭证)` 与 `not_tested(红线…)` 的状态词完全相同，只有括号注
# 区分；只按状态词分桶会把「缺账号」读成「端点看不见」、把红线读成没测到。
REASON_COV = COV.replace(
    '| order.delete | VIOLATED|req#2 reqhash:cd34ef56 | 未测 | 未测 | 未测 | 未测 |',
    '| order.delete | VIOLATED|req#2 reqhash:cd34ef56 | not_tested(需凭证)'
    ' | blocked(需会话码) | blocked(网络不可达·内网 IP) | not_tested(红线内不落盘) |')
br = five_state_counts([("a.example.com 授权矩阵", REASON_COV.splitlines())])
check(br["need_credential"] == 2,
      "G11a not_tested(需凭证)/blocked(需会话码) 归「需凭证」（原被读成端点不可见）", str(br))
check(br["unreachable"] == 1,
      "G11b blocked(网络不可达) 归「不可达」（原被读成需凭证，复测会去要账号）", str(br))
check(br["redline"] == 1, "G11c not_tested(红线…) 归「红线主动不测」", str(br))

# ---- G12 `—`（显式不适用）与空白（漏填）分桶，不混为一谈 ----
cov12 = COV.replace(
    '| order.list | SAFE|req#1 sha256:ab12cd | 未测 | 未测 | 未测 | 未测 |',
    '| order.list | SAFE|req#1 sha256:ab12cd | 无此攻击面(结构性不存在) | — | 未测 | 未测 |')
b12 = five_state_counts([("a.example.com 授权矩阵", cov12.splitlines())])
check(b12["structural"] == 2 and b12["blank"] == 6,
      "G12 「无此攻击面」与「—」归结构性 N/A，「未测」占位归空白（两种事实不混桶）", str(b12))

# ---- G13 分类不出来的必须落到「未归类」桶，不静默落进任何桶 ----
cov13 = COV.replace(
    '| order.list | SAFE|req#1 sha256:ab12cd | 未测 | 未测 | 未测 | 未测 |',
    '| order.list | SAFE|req#1 sha256:ab12cd | 情况比较复杂 | 未测 | 未测 | 未测 |')
b13 = five_state_counts([("a.example.com 授权矩阵", cov13.splitlines())])
check(b13.get("unknown") == 1,
      "G13 无法归类的原因落「未归类」桶（报告会显式标出，不冒充已分类）", str(b13))
check({"未归类", "不可达", "结构性 N/A"} <= set(L.REASON_LABELS.values()),
      "G14 分档措辞表覆盖新桶（报告表格与摘要行共用同一份标签）")

# ---- G15 标准覆盖段：S31/S32 的读数必须进报告 ----
# 病灶：门禁侧算了 ASVS/WSTG 覆盖率，报告侧零消费者——覆盖率只活在校验器 PASS 行，
# 交付物无法回答「覆盖了哪几章、哪几章零覆盖」，零覆盖项在报告上完全不可见。
d15 = os.path.join(BASE, 'g15')
os.makedirs(d15)
io.open(os.path.join(d15, 'coverage.md'), 'w', encoding='utf-8').write(COV)
_lg15 = {"schema": "x", "authorized_scope": ["a.example.com"], "assets": [{
    "host": "a.example.com", "type": "web", "tier": "标准", "status": "[x]",
    "roles": [], "matrix": {}, "sections": {}, "hypotheses": [],
    "class_ledger": {"tested": [{"kind": "tested",
                                 "segs": ["越权", "idor-broken-object-authorization", "已证实"],
                                 "cls": "越权", "playbook": "idor-broken-object-authorization",
                                 "reason": "", "result": "已证实"}],
                     "not_tested": []}}]}
io.open(os.path.join(d15, 'ledger.json'), 'w', encoding='utf-8').write(
    _json.dumps(_lg15, ensure_ascii=False))
r15 = subprocess.run([sys.executable, SCRIPT, d15], capture_output=True, text=True,
                     encoding='utf-8', errors='replace')
rep15 = io.open(os.path.join(d15, '报告草稿.md'), encoding='utf-8').read()
check(r15.returncode == 0 and '## 二之三、标准覆盖' in rep15
      and '| ASVS 章节 |' in rep15 and '| WSTG 类目 |' in rep15,
      "G15a 有 ledger.json → 报告输出 ASVS/WSTG 标准覆盖段",
      (r15.stdout + r15.stderr)[-300:])
check('零覆盖' in rep15.split('## 二之三')[1].split('## 三、')[0],
      "G15b 零覆盖项在报告里显式列出（不写成「已覆盖」）", rep15[-800:])
rv15 = subprocess.run([sys.executable, VERIFY, d15], capture_output=True, text=True,
                      encoding='utf-8', errors='replace')
check('PASS 标准覆盖段已呈现' in rv15.stdout,
      "G15c 报告门禁 R6 对标准覆盖段判 PASS（覆盖数与台账一致）", rv15.stdout[-600:])

print("=" * 60)
print("结果：%d/%d 命中" % (_total[0] - len(fails), _total[0]))
if fails:
    print("失败用例：", fails)
    sys.exit(1)
print("全部通过 ✅")
