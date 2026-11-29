#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""`import_ledger.py` 专属注入测试（Markdown 台账 → ledger.json 迁移器）

为什么单独一套：迁移器是**唯一**允许用正则从散文里猜语义的地方（其余下游一律走结构化
字段）。它猜错的代价是**静默丢数据**——旧格式的某段原文没被读进 `ledger.json`，渲染时
就永久消失，且没有任何门禁会报（渲染与结构化源自洽）。故必须对「保真」与「抗畸形」
单独建套：

  A. 保真：两处原文各存各的字段（清单「类型」列 vs 段头 `[type]`；清单「备注」列 vs
     段头 note）；状态格**保留括号注**；findings 表格不被吸进 preamble。
  B. 抗畸形：单元格内**未转义裸 `|`** 不得让角色列被甩偏（合回位置须按「角色列是否仍是
     规范状态词」选，而非盲目合末列）。
  C. 解析口径：授权范围只抽域形态 token（中文说明不入 scope）；类台账 `reason:` 前缀剥离；
     `## 未证实` 段归入 unconfirmed；表头行不得变成数据行。
  D. 闭环：import → render → legacy `verify_ledger` 必须 FAIL 0（迁移器产出的台账不得
     被自家门禁误伤）；import → render → 再 import 语义稳定（往返幂等）。

用法：python test_import_ledger.py
"""
import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import import_ledger as IL                                   # noqa: E402
import ledgerlib as L                                        # noqa: E402

FP1 = 'curl "https://probe.example.com/js/app.js" → 200 sha256:abcdef123456'
FP2 = 'curl "https://api.test.example.com/u" → 200 sha256:deadbeef1234'

TODO_MD = """> 授权范围（红线 #1 越界守卫）：probe.example.com / *.test.example.com（SRC 登记授权域，与 SRC 一致）
> 说明行：此行为作者备注，须保真回放。

| 资产 | 类型 | 级别 | 优先级 | 状态 | 备注 |
| --- | --- | --- | --- | --- | --- |
| probe.example.com | web | 高价值 | P1 | [~] | 管理后台·静态托管 |
| api.test.example.com | mobile_special | 标准 | P2 | [ ] | 移动端 API 网关 |
"""

# 判定依据列内含**未转义裸 `|`**（真实 case：`标题「Portal | Powered by BOMGAR」`）；
# 角色列必须仍解析为规范状态词——盲合末列会把首列残片甩进「匿名」列。
COV_MD = """# 覆盖台账（import 测试）

> 前言：本行为作者说明，须保真回放。
> 五态口径：SAFE / VIOLATED / not_tested / blocked / 限流暂弃。

### probe.example.com 授权矩阵 [web] [高价值] [管理后台·openresty 边缘]

| 对象\\角色 | 匿名 | 低权 | 自己 | 他人 | 管理员 | 证据 |
| --- | --- | --- | --- | --- | --- | --- |
| 判定依据：标题「Portal | Powered by BOMGAR」的 XSS | SAFE | SAFE | 未测 | 未测 | 未测 | %s |
| `POST /user/delete` | SAFE | blocked(需凭证) | blocked(需凭证) | blocked(需凭证) | blocked(需凭证) | %s |

靶子行为基线（E14）：WAF 形态=EdgeOne / 限流阈值=未测 / 错误页=默认 / 登录门控=有 / 两路基线=一致

### 序列/状态机（CP4 · 高价值必填）

| 序列 | 步骤 | 观测 |
|---|---|---|
| 同 token 两次 | ①取 token ②重放 | 第二次仍成功 |

### 模板外对象/流（CP5 · 防模板锚定）
| 对象/流 | 来源 | 假设 | 业务推理链(因→果,≥20字) | 状态 |
| --- | --- | --- | --- | --- |
| 构建产物的"环境矩阵"泄露 | 表外 | app.js 内硬编码多环境起址 | 前端为多环境统一构建故生产包内保留内网地址，攻击者据此获得内网拓扑与非生产入口 | 已证实 |

### 未测原因（§6 报告门禁数据源）
| 端点 | 态 | 原因 |
| --- | --- | --- |
| `POST /user/delete` | blocked(需凭证) | 需有效登录态 |

### 类台账（轨道一 · 竖线分隔：类|playbook|结果）
tested:安全响应头|security-headers|已排除(OSS 直出)
not_tested:越权/BOLA|api-authorization-and-bola|reason:需有效凭证才能判定

### 系统性横向类（CP6 · 逐类交代）
| 类 | 端点/入口 | 假设与结论 | 证据 |
| --- | --- | --- | --- |
| CORS 反射凭据 | 静态资源响应 | 不适用 | curl -I 无 ACAO |
| SSRF | 无 URL 类参数 | not_tested(端点不可见) | — |
| 越权读配置 | /config.js | 已排除 | curl → 404 |
| 批量枚举 | /admin/*Export | not_tested(端点不可见) | curl → 404 |

- 能力升级轮回访：endpoint_diff 无新增

### api.test.example.com 授权矩阵 [mobile_special] [标准] [移动端 API·网关]

| 对象\\角色 | 匿名 | 低权 | 自己 | 他人 | 管理员 | 证据 |
| --- | --- | --- | --- | --- | --- | --- |
| `GET /api/user` | SAFE | SAFE | SAFE | 未测 | 未测 | %s inherit:edge-openresty |

## 共享面簇（CP8 · 跨资产共享面）

> 前言：仅在有跨资产共享面时写本段；无则整段删除。

| 簇 | 种类 | 成员 | 共享面 | 共享指纹 | 结论 |
| --- | --- | --- | --- | --- | --- |
| edge-openresty | 网关/WAF | probe.example.com、api.test.example.com | 未知路径统一 404（同一 openresty 边缘层） | %s | SAFE |
> 两站同一边缘层，共享面只测一次。
""" % (FP1, FP2, FP2, FP1)

PRED_MD = """# 逻辑漏洞预判（import 测试）

> 本行为作者说明，须保真回放。

## probe.example.com（开放面）

| 假设编号 | 类型 | URL | 假设与推理 | 来源 | 状态 |
| --- | --- | --- | --- | --- | --- |
| H-01 | 越权 | /admin/userList | 若管理接口仅靠前端隐藏，则直接请求可读全量用户 | B（业务语义：后台用户管理） | 已证实 |
| H-02 | 注入 | /search | 参数像 ID 可直接遍历 | A | 未测 |
"""

FND_MD = """# Finding 快照（import 测试）

> 本行为作者说明，不得被吸进 body preamble。

| 编号 | 资产 | 类型 | 端点 | 级别 | 指纹 | 状态 | 假设 |
|---|---|---|---|---|---|---|---|
| F-001 | probe.example.com | 越权 | /admin/userList | 建议-中 | req#1 sha256:abcdef123456 | 已验证 | H-01 |
| F-002 | probe.example.com | 信息泄露 | /js/app.js | 建议-低 | req#2 sha256:987654321abc | 已验证 | H-01 |

## 未证实候选

| 候选 | 目标 | 观测 | 未证实原因 |
| --- | --- | --- | --- |
| C-01 | /admin/*Export | 404 与 canary 同响应 | 网关统一兜底，无凭证无法判定 |
"""


def _mk(fixture_dir):
    shutil.rmtree(fixture_dir, ignore_errors=True)
    os.makedirs(fixture_dir)
    io = lambda n, t: open(os.path.join(fixture_dir, n), "w", encoding="utf-8").write(t)
    io("资产待办清单.md", TODO_MD)
    io("coverage.md", COV_MD)
    io("逻辑漏洞预判.md", PRED_MD)
    io("findings.md", FND_MD)
    io("evidence_export.txt",
       'curl "https://probe.example.com/admin/userList" → 200 req#1 reqhash:abcdef123456\n'
       'curl "https://probe.example.com/js/app.js" → 200 req#2 reqhash:987654321abc\n')
    return fixture_dir


CASES = []


def case(name, fn):
    CASES.append((name, fn))


def _lg(tmp):
    """读回迁移器产出的 ledger.json。"""
    return json.loads(open(os.path.join(tmp, L.LEDGER_FILE), encoding="utf-8").read())


def _asset(lg, host):
    return next(a for a in lg["assets"] if a["host"] == host)


# ---------------- A. 保真 ----------------

def t01_type_label(tmp):
    """清单「类型」列原文与段头 `[type]` 是两处不同原文，各存各的字段。

    实测坑：段头归一值覆盖清单列，渲染时清单「web」变成「mobile_special」。
    """
    lg = _lg(tmp)
    a = _asset(lg, "api.test.example.com")
    return a["type"] == "mobile_special" and a["type_label"] == "mobile_special" \
        and _asset(lg, "probe.example.com")["type_label"] == "web"


def t02_note_fields(tmp):
    """清单「备注」列 → note；段头括号注 → section_note（互不覆盖）。"""
    a = _asset(_lg(tmp), "probe.example.com")
    return a["note"] == "管理后台·静态托管" and a["section_note"] == "管理后台·openresty 边缘"


def t03_cell_keeps_paren(tmp):
    """状态格保留括号注（`blocked(需凭证)` 的括号内是原因载体，不可摘）。"""
    a = _asset(_lg(tmp), "probe.example.com")
    row = next(r for r in a["matrix"] if "delete" in r["obj"])
    return row["cells"]["低权"]["state"] == "blocked(需凭证)"


def t04_findings_preamble(tmp):
    """findings 表不得被吸进 preamble（真实坑：H1 后无 H2 直接跟表格 → 渲染表格两次）。"""
    lg = _lg(tmp)
    pre = "\n".join(lg.get("fnd_preamble") or [])
    return "| F-001" not in pre and len(lg.get("findings") or []) == 2


# ---------------- B. 抗畸形 ----------------

def t05_raw_pipe_in_obj(tmp):
    """对象列含未转义裸 `|` → 角色列不得被甩偏（须按形态守卫选合回位置）。"""
    a = _asset(_lg(tmp), "probe.example.com")
    row = next(r for r in a["matrix"] if "Portal" in r["obj"])
    states = {r: L.classify_state(row["cells"][r]["state"]) for r in a["roles"]}
    return (row["obj"].endswith("的 XSS")
            and all(st in ("SAFE", "VIOLATED", "not_tested", "blocked",
                           "out_of_scope", "限流暂弃", "未测", "")
                    for st in states.values())
            and states["匿名"] == "SAFE" and states["他人"] == "未测")


def t06_roles_from_header(tmp):
    """角色列取自表头且排除「证据」列。"""
    a = _asset(_lg(tmp), "probe.example.com")
    return a["roles"] == ["匿名", "低权", "自己", "他人", "管理员"] \
        and "证据" not in a["roles"] and "evidence" not in a["roles"]


# ---------------- C. 解析口径 ----------------

def t07_scope_tokens(tmp):
    """授权范围只抽「域/通配域/IP/CIDR」形态 token，中文说明不入 scope。"""
    sc = _lg(tmp)["authorized_scope"]
    return sc == ["probe.example.com", "*.test.example.com"] \
        and all("SRC" not in t and "与" not in t for t in sc)


def t08_class_reason_prefix(tmp):
    """类台账：三段解析 + `reason:` 前缀剥离；tested 的 result 取第三段。"""
    cl = _asset(_lg(tmp), "probe.example.com")["class_ledger"]
    t, n = cl["tested"][0], cl["not_tested"][0]
    return (t["cls"] == "安全响应头" and t["playbook"] == "security-headers"
            and t["result"].startswith("已排除")
            and n["cls"] == "越权/BOLA" and n["playbook"] == "api-authorization-and-bola"
            and n["reason"] == "需有效凭证才能判定")


def t09_unconfirmed_section(tmp):
    """`## 未证实` 段归入 unconfirmed，不与 findings 混。"""
    lg = _lg(tmp)
    return len(lg.get("unconfirmed") or []) == 1 \
        and lg["unconfirmed"][0]["candidate"] == "C-01" \
        and len(lg.get("findings") or []) == 2


def t10_section_tables(tmp):
    """序列 / CP5 / 系统性 / 未测原因 四段各自的表行数正确（表头不变成数据行）。"""
    a = _asset(_lg(tmp), "probe.example.com")
    return (len(a["sequences"]) == 1 and len(a["cp5"]) == 1
            and len(a["systemic"]) == 4 and len(a["untested_reasons"]) == 1
            and a["baseline"][0]["label"].startswith("WAF"))


def t11_revisit_and_abtest(tmp):
    """能力升级轮回访行应被抽取。"""
    return "endpoint_diff" in (_asset(_lg(tmp), "probe.example.com")["revisit"] or "")


def t12_hypotheses_channel(tmp):
    """假设表：通道列归一（B/A）+ 原文各存；来源为「B（业务语义…）」须归 B 不归 A。"""
    a = _asset(_lg(tmp), "probe.example.com")
    hs = a["hypotheses"]
    return (len(hs) == 2 and hs[0]["channel"] == "B"
            and hs[0]["channel_raw"].startswith("B（业务语义")
            and hs[1]["channel"] == "A" and a.get("hyp_note") == "开放面")


# ---------------- D. 闭环 ----------------

def t13_legacy_clean(tmp):
    """import → render → legacy verify_ledger 必须 FAIL 0（不得被自家门禁误伤）。"""
    L.render_and_write(tmp, _lg(tmp))
    r = subprocess.run([sys.executable, os.path.join(HERE, "verify_ledger.py"), tmp],
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    out = r.stdout + r.stderr
    if "Traceback" in out:
        return False, out.splitlines()[-6:]
    bad = [l for l in out.splitlines() if l.strip().startswith("FAIL")]
    return len(bad) == 0, bad[:4]


def t14_roundtrip(tmp):
    """import → render → 再 import：资产/矩阵/假设/finding/系统性 数语义稳定（幂等）。"""
    lg1 = _lg(tmp)
    L.render_and_write(tmp, lg1)
    IL.run(tmp)
    lg2 = _lg(tmp)
    pairs = [
        (len(lg1["assets"]), len(lg2["assets"])),
        (len(lg1["assets"][0]["matrix"]), len(lg2["assets"][0]["matrix"])),
        (len(lg1["assets"][0]["hypotheses"]), len(lg2["assets"][0]["hypotheses"])),
        (len(lg1.get("findings") or []), len(lg2.get("findings") or [])),
        (len(lg1["assets"][0]["systemic"]), len(lg2["assets"][0]["systemic"])),
        # 裸 `|` 往返后仍是字面量 `|`（不因转义而多出反斜杠）
        ([r["obj"] for r in lg1["assets"][0]["matrix"]],
         [r["obj"] for r in lg2["assets"][0]["matrix"]]),
    ]
    return all(a == b for a, b in pairs), pairs


def t15_missing_coverage(tmp):
    """无 coverage.md 时 run 返回 2（不抛异常）。"""
    d = tempfile.mkdtemp(prefix="ill_empty_")
    try:
        return IL.run(d) == 2, IL.run(d)
    finally:
        shutil.rmtree(d, ignore_errors=True)


case("T01 清单「类型」列 vs 段头 [type] 各存各字段", t01_type_label)
case("T02 清单「备注」列 vs 段头 note 各存各字段", t02_note_fields)
case("T03 状态格保留括号注（blocked(需凭证)）", t03_cell_keeps_paren)
case("T04 findings 表不被吸进 preamble", t04_findings_preamble)
case("T05 对象列裸 | 不甩偏角色列（形态守卫）", t05_raw_pipe_in_obj)
case("T06 角色列取自表头且排除证据列", t06_roles_from_header)
case("T07 授权范围只抽域形态 token", t07_scope_tokens)
case("T08 类台账三段解析 + reason: 前缀剥离", t08_class_reason_prefix)
case("T09 `## 未证实` 段 → unconfirmed", t09_unconfirmed_section)
case("T10 序列/CP5/系统性/未测原因四段表解析", t10_section_tables)
case("T11 能力升级轮回访行抽取", t11_revisit_and_abtest)
case("T12 假设通道归一 + 原文各存 + 段头注", t12_hypotheses_channel)
case("T13 import→render→legacy verify_ledger FAIL 0", t13_legacy_clean)
case("T14 往返幂等（import→render→import，含裸 | 不复现转义）", t14_roundtrip)
case("T15 无 coverage.md → run 返回 2", t15_missing_coverage)


def t16_cluster_section(tmp):
    """`## 共享面簇` 是**清单级**段（不属任何资产段）：须整体摘出不落进末尾资产的散文区，
    且前言 / 表体字段 / 行后 `>` note 全保真——否则渲染时「原文回放 + 结构化渲染」双份输出。
    """
    lg = _lg(tmp)
    c = (lg.get("clusters") or [None])[0]
    if not c:
        return False, "clusters 未解析"
    ok = (len(lg["clusters"]) == 1 and c["kind"] == "网关/WAF"
          and c["members"] == ["probe.example.com", "api.test.example.com"]
          and c["conclusion"] == "SAFE"
          and c["note"] == "两站同一边缘层，共享面只测一次。"
          and lg.get("cluster_preamble") == ["> 前言：仅在有跨资产共享面时写本段；无则整段删除。"]
          # 段被摘出 → 不得落进末尾资产段的散文区
          and "共享面簇" not in " ".join(_asset(lg, "api.test.example.com").get("sec_raw", {})
                                        .get("post") or []))
    # 继承标记须落在**资产侧**（成员动作），簇自述不算
    return ok, json.dumps(c, ensure_ascii=False)[:160] + " | tail=" + str(lg.get("coverage_tail"))


def t17_cluster_roundtrip(tmp):
    """含簇段的 coverage.md：渲染 → 回导 → 再渲染必须逐字符一致（S0 漂移守卫前提）。

    实测坑：簇段内**末行的 `>` note** 会被 `_split_coverage_tail` 当文件尾注吞掉
    （簇 note 丢失 + 渲染时跑到文末）——故 import 必须先摘簇段、再切尾注。
    """
    L.render_and_write(tmp, _lg(tmp))
    md1 = open(os.path.join(tmp, "coverage.md"), encoding="utf-8").read()
    IL.run(tmp)
    lg2 = _lg(tmp)
    md2 = L.render_coverage(lg2)
    ok = (md1 == md2 and lg2.get("clusters") and not lg2.get("coverage_tail"))
    if ok:
        return True, ""
    import difflib
    return False, "\n".join(list(difflib.unified_diff(md1.splitlines(), md2.splitlines(),
                                                      lineterm=""))[:8])


case("T16 共享面簇段为清单级：整体摘出 + 字段/note/前言保真", t16_cluster_section)
case("T17 含簇段往返逐字符一致（渲染→回导→再渲染）", t17_cluster_roundtrip)

# ---------------- E. 假设表新列/形态（第 ① ② 条：来源表列 + 脚手架识别 + 表头驱动） ----------------

HOSTS = ["probe.example.com"]


def _pred_dir(name, text):
    d = os.path.join(tempfile.gettempdir(), name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    open(os.path.join(d, "资产待办清单.md"), "w", encoding="utf-8").write(
        "| 资产 | 类型 | 级别 | 状态 | 备注 |\n|---|---|---|---|---|\n"
        "| probe.example.com | web | 标准 | [x] | 注入 |\n")
    open(os.path.join(d, "逻辑漏洞预判.md"), "w", encoding="utf-8").write(text)
    return d


def t18_hyp_8col_and_scaffold(tmp):
    """8 列假设表：`来源表`/`轮次` 两新列落进 source/round；脚手架行（`L-XX` 占位 +
    类型/URL/理由全「待定」）被跳过——否则 S19 拿「待验证」当 open 条目、E9 拿它充
    零校验门禁的 total。"""
    d = _pred_dir("ill_pred8", """# 逻辑漏洞预判

## probe.example.com（开放面）

| 假设编号 | 类型 | URL | 理由 | 通道(A/B) | 来源表 | 状态 | 轮次 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| H-01 | 越权 | /admin/userList | 若管理接口仅靠前端隐藏则直接请求可读全量用户 | B | 形态表 | 已排除（与 canary 同哈希；req#40） | 1 |
| H-02 | 注入 | /search | 参数像 ID 可直接遍历 | A | 触发表 | 已证实（见 F-001） | 2 |
| L-XX | 待定 | 待定 | 待定 | A | 触发表 | 待验证 | 1 |
""")
    try:
        ph = IL.parse_prediction_file(Path(d) / "逻辑漏洞预判.md", HOSTS)
        hs = ph["per_host"].get("probe.example.com") or []
        ok = (ph["mode"] == "table" and len(hs) == 2
              and hs[0]["source"] == "形态表" and hs[0]["round"] == "1"
              and hs[0]["status"].startswith("已排除")
              and hs[1]["source"] == "触发表" and hs[1]["round"] == "2"
              and hs[0]["channel"] == "B" and hs[1]["channel"] == "A")
        return ok, json.dumps([{k: h.get(k) for k in ("id", "source", "round", "status")}
                               for h in hs], ensure_ascii=False)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def t19_hyp_col_order(tmp):
    """表头驱动取列：`状态` 排在 `通道`/`来源表` 之前也须正确归位（列序写死会让
    import 按位置错读、render 按名称对不上——两处映射必须是同一张表）。"""
    d = _pred_dir("ill_pred_order", """# 逻辑漏洞预判

| 假设编号 | 类型 | URL | 理由 | 状态 | 通道(A/B) | 来源表 |
| --- | --- | --- | --- | --- | --- | --- |
| H-01 | 越权 | /admin/userList | 若管理接口仅靠前端隐藏则直接请求可读全量用户 | 已排除（405） | B | 业务直觉 |
""")
    try:
        ph = IL.parse_prediction_file(Path(d) / "逻辑漏洞预判.md", HOSTS)
        hs = [r for rs in ph["per_host"].values() for r in rs]
        ok = (len(hs) == 1 and hs[0]["status"] == "已排除（405）"
              and hs[0]["channel"] == "B" and hs[0]["source"] == "业务直觉")
        return ok, json.dumps({k: hs[0].get(k) for k in ("status", "channel", "source")},
                              ensure_ascii=False)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def t20_hyp_host_signal(tmp):
    """URL 列的主机信号按**形态**判：`com.x.ExportedActivity`（安卓包名）不是主机
    （无 `scheme://` 前缀、后不跟 `/`）→ 无主机信号；`https://elsewhere.example.com/a`
    是清单外主机 → stray。两者都不得冒充本资产主机。"""
    d = _pred_dir("ill_pred_host", """# 逻辑漏洞预判

| 假设编号 | 类型 | URL | 理由 | 来源(A/B) | 状态 |
| --- | --- | --- | --- | --- | --- |
| M-01 | 越权 | com.x.ExportedActivity | provider 暴露私有目录 | B | 待验证 |
| L-01 | 越权 | https://elsewhere.example.com/a | r | B | 待验证 |
""")
    try:
        ph = IL.parse_prediction_file(Path(d) / "逻辑漏洞预判.md", HOSTS)
        keys = set(ph["per_host"])
        stray = set(ph.get("stray") or {})
        ok = (None in keys and "elsewhere.example.com" in keys
              and "elsewhere.example.com" in stray
              and "com.x.ExportedActivity" not in keys)
        return ok, "per_host keys=%s stray=%s" % (sorted(map(str, keys)), sorted(map(str, stray)))
    finally:
        shutil.rmtree(d, ignore_errors=True)


def t21_hyp_mixed_row_split(tmp):
    """6 列表头 + 7 单元格混排行：溢出被 `_fit_cols` 合进末列后，按来源枚举拆回
    （`已排除（405）|业务直觉` → status + source），不得把来源留在状态里。"""
    d = _pred_dir("ill_pred_mixed", """# 逻辑漏洞预判

| 假设编号 | 类型 | URL | 理由 | 来源(A/B) | 状态 |
| --- | --- | --- | --- | --- | --- |
| H-01 | 越权 | /a | r | B | 已排除（405）|业务直觉 |
""")
    try:
        ph = IL.parse_prediction_file(Path(d) / "逻辑漏洞预判.md", HOSTS)
        hs = [r for rs in ph["per_host"].values() for r in rs]
        ok = (len(hs) == 1 and hs[0]["status"] == "已排除（405）"
              and hs[0]["source"] == "业务直觉")
        return ok, json.dumps({k: hs[0].get(k) for k in ("status", "source")}, ensure_ascii=False)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def t22_hyp_chain_roundtrip(tmp):
    """9 列假设表：新增「链」列须落进 chain 字段（缺此则 import→render 往返静默丢链，S0 漂移）。"""
    d = _pred_dir("ill_pred_chain", """# 逻辑漏洞预判

## probe.example.com（开放面）

| 假设编号 | 类型 | URL | 理由 | 来源(A/B) | 来源表 | 状态 | 轮次 | 链 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| H-01 | 越权 | /admin/userList | 若管理接口仅靠前端隐藏则直接请求可读全量用户 | B | 形态表 | 已排除（405） | 1 | H-02 |
| H-02 | 注入 | /search | 参数像 ID 可直接遍历 | A | 触发表 | 已证实（见 F-001） | 2 |  |
""")
    try:
        ph = IL.parse_prediction_file(Path(d) / "逻辑漏洞预判.md", HOSTS)
        hs = ph["per_host"].get("probe.example.com") or []
        ok = (len(hs) == 2 and hs[0].get("chain") == "H-02" and hs[1].get("chain") == "")
        return ok, json.dumps([h.get("chain") for h in hs], ensure_ascii=False)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def t23_carry_forward_round_mark(tmp):
    """继承预判文件：6 列（无轮次）台账继承后，须补「轮次」列并盖章 `[继承:<old>]`，
    且 import 能读回 round（缺口 H：跨轮命中率拆分的前提）。"""
    import carry_forward as CF                                # 局部导入，避免顶层副作用
    text = ("# 逻辑漏洞预判\n\n"
            "## probe.example.com（开放面）\n\n"
            "| 假设编号 | 类型 | URL | 理由 | 来源(A/B) | 状态 |\n"
            "| --- | --- | --- | --- | --- | --- |\n"
            "| H-01 | 越权 | /admin/userList | 若管理接口仅靠前端隐藏则可读全量用户 | B | 已排除（405） |\n")
    marked = CF._mark_inherited_hyps(text, "2026-10-11")
    lines = marked.splitlines()
    header_ok = any("轮次" in ln for ln in lines if ln.strip().startswith("| 假设编号"))
    data_line = [l for l in lines if l.strip().startswith("| H-01")][0]
    cells = [c.strip() for c in data_line.strip().strip("|").split("|")]
    round_cell = cells[-1]
    d = _pred_dir("ill_pred_inherit", marked)
    try:
        ph = IL.parse_prediction_file(Path(d) / "逻辑漏洞预判.md", HOSTS)
        hs = ph["per_host"].get("probe.example.com") or []
        round_ok = (len(hs) == 1 and hs[0].get("round") == "[继承:2026-10-11]")
        ok = header_ok and round_cell == "[继承:2026-10-11]" and round_ok
        return ok, "header_ok=%s round_cell=%r round_ok=%s" % (header_ok, round_cell, round_ok)
    finally:
        shutil.rmtree(d, ignore_errors=True)


case("T18 8 列假设表：来源表/轮次落字段 + 脚手架行跳过", t18_hyp_8col_and_scaffold)
case("T19 表头驱动取列：状态列前置也正确归位", t19_hyp_col_order)
case("T20 URL 列主机信号按形态判：包名非主机 / 清单外主机为 stray", t20_hyp_host_signal)
case("T21 6 列混排 7 单元格按来源枚举拆回", t21_hyp_mixed_row_split)
case("T22 9 列假设表：新增「链」列落进 chain 字段", t22_hyp_chain_roundtrip)
case("T23 继承预判文件：补轮次列并盖章 [继承:<old>]、import 读回 round", t23_carry_forward_round_mark)


# ---------------- H. asset 方言（行级归属：`资产` 列 + `结论/判定` + `证据/归因`） --------
# 病灶（ysrc 实测）：本轮台账表头 `ID|资产|通道|假设|类|结论|证据/归因` 与
# `编号|资产|通道|假设|判定|依据`，而列映射表没登记这些列名 → 位置兜底把「资产」
# 读成 kind、「通道」读成 url、「结论」读成 source、「证据/归因」读成 status；
# 94 条假设 74 条落 None（归属全丢）、结论态全丢、E9/覆盖反算读数全错。

def t24_asset_dialect_fields(tmp):
    """asset 方言：`结论/判定` → status、`证据/归因/依据` → evidence、「类」→ class；
    「依据」在 legacy 里是 rationale、在 asset 方言里是 evidence——一词两义靠
    **全表头**判方言，不靠单列名。"""
    d = _pred_dir("ill_pred_asset", """# 逻辑漏洞预判

| ID | 资产 | 通道 | 假设 | 类 | 结论 | 证据/归因 |
|---|---|---|---|---|---|---|
| H-01 | probe.example.com | A | 58 条业务端点里存在未鉴权可读接口 | 接口未鉴权 | 已排除 | 58 条逐条请求统一 `code:401`（req#101） |
| H-02 | probe.example.com | B | 注册链路可发生短信轰炸 | 短信轰炸 | not_tested(需自有手机号) | 规则限定只能用本人号码 |

## 第二轮

| 编号 | 资产 | 通道 | 假设 | 判定 | 依据 |
|---|---|---|---|---|---|
| H-03 | probe.example.com | A | Swagger 泄露接口清单 | **已排除** | `/v2/api-docs` 404，无清单泄露 |
""")
    try:
        ph = IL.parse_prediction_file(Path(d) / "逻辑漏洞预判.md", HOSTS)
        hs = {h["id"]: h for rs in ph["per_host"].values() for h in rs}
        ok = (len(hs) == 3
              and hs["H-01"]["status"] == "已排除"
              and "req#101" in hs["H-01"]["evidence"]
              and hs["H-01"]["class"] == "接口未鉴权"
              and hs["H-01"]["kind"] == "" and hs["H-01"]["url"] == ""
              and hs["H-02"]["status"] == "not_tested(需自有手机号)"
              and hs["H-03"]["status"] == "**已排除**"
              and "api-docs" in hs["H-03"]["evidence"]
              and L.classify_hyp_outcome(hs["H-01"]["status"]) == "refuted"
              and L.classify_hyp_outcome(hs["H-02"]["status"]) == "not_tested"
              # 归因/锚点合读两列（asset 方言把归因拆出结论列）
              and L.hyp_has_attribution(L.hyp_status_text(hs["H-02"]))
              and L.hyp_has_action_anchor(L.hyp_status_text(hs["H-01"]))
              and not L.hyp_has_action_anchor(hs["H-01"]["status"]))
        return ok, json.dumps({k: {kk: hh.get(kk) for kk in ("status", "evidence", "class")}
                               for k, hh in sorted(hs.items())}, ensure_ascii=False)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def t25_asset_dialect_host_attribution(tmp):
    """asset 方言的归属**只认「资产」列**，段头（轮次标题）不是归属来源——
    `## 第五轮 · probe.example.com 接口面` 里恰好出现的 host 不得把整轮假设
    错挂上去；反引号短标签（`` `probe` ``）与尾注（`（新）`）须能解析；
    维度/集群行（`全资产(261)` / `50 台 *auth 集群`）归 None。"""
    d = _pred_dir("ill_pred_asset_host", """# 逻辑漏洞预判

## 第二轮 · 全资产扩展

| ID | 资产 | 通道 | 假设 | 类 | 结论 | 证据/归因 |
|---|---|---|---|---|---|---|
| H-01 | probe.example.com | A | 存在未鉴权接口 | 接口未鉴权 | 已排除 | 全 401 |
| H-02 | probe.example.com（新） | A | 尾注归属 | 信息泄露 | 已排除 | 全 404 |
| H-03 | `probe` | B | 短标签归属 | 账号枚举 | 已排除 | 全 404 |
| H-04 | 全资产(261) | A | 维度行不归属单台 | 接口未鉴权 | 已排除 | 261×24 全 401 |
| H-05 | 50 台 `*auth` 集群 | A | 集群行不归属单台 | 接口未鉴权 | 已排除 | 全 404 |

## 第五轮 · probe.example.com 接口面

| 编号 | 资产 | 通道 | 假设 | 判定 | 依据 |
|---|---|---|---|---|---|
| H-06 | `probe` `/openauth/chk` | B | 段头含 host 也不得整体错挂 | 账号枚举 | 8 号码可判别 |
""")
    try:
        ph = IL.parse_prediction_file(Path(d) / "逻辑漏洞预判.md", HOSTS)
        by = {h["id"]: k for k, rs in ph["per_host"].items() for h in rs}
        ok = (ph["layout"] == "flat"
              and by.get("H-01") == "probe.example.com"
              and by.get("H-02") == "probe.example.com"
              and by.get("H-03") == "probe.example.com"
              and by.get("H-06") == "probe.example.com"
              and by.get("H-04") is None and by.get("H-05") is None)
        return ok, json.dumps({k: str(v) for k, v in sorted(by.items())}, ensure_ascii=False)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def t26_ragged_row_warn(tmp):
    """行格数 ≠ 表头列数（`判定` 表头漏了「类」列）→ 溢出被合进末列、结论列读到的
    是别的字段——**必须显式报**，不得静默错位（ysrc H-88~H-94 实测：表头 6 列 /
    行 7 格，`判定` 列读到的是类名、`依据` 列读到的是「已排除 | 证据」）。"""
    d = _pred_dir("ill_pred_ragged", """# 逻辑漏洞预判

| ID | 资产 | 通道 | 假设 | 判定 | 依据 |
|---|---|---|---|---|---|
| H-01 | probe.example.com | A | 存在未鉴权接口 | 接口未鉴权 | 已排除 | 全 401 |
""")
    try:
        import io, contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            ph = IL.parse_prediction_file(Path(d) / "逻辑漏洞预判.md", HOSTS)
        out = buf.getvalue()
        ok = "单元格数与表头列数不符" in out and "H-01" in out
        return ok, out.strip()[:220]
    finally:
        shutil.rmtree(d, ignore_errors=True)


case("T24 asset 方言：结论/判定→status、证据/归因/依据→evidence、类→class", t24_asset_dialect_fields)
case("T25 asset 方言归属只认「资产」列：短标签/尾注解析、维度集群行归 None", t25_asset_dialect_host_attribution)
case("T26 行格数≠表头列数须显式报（不得静默合末列错位）", t26_ragged_row_warn)

print("=" * 78)
fails = []
tmp = _mk(os.path.join(tempfile.gettempdir(), "secwf_import_fx"))
try:
    rc = IL.run(tmp)
    if rc != 0:
        print("MISS  | 迁移器基本信息：run() 返回 %s" % rc)
        fails.append("迁移器基本")
    for name, fn in CASES:
        try:
            res = fn(tmp)
        except Exception as e:                                # noqa: BLE001
            res = (False, "%s: %s" % (type(e).__name__, e))
        ok = res if isinstance(res, bool) else res[0]
        print(("%s  | %s" % ("PASS" if ok else "MISS", name)))
        if not ok:
            fails.append(name)
            if not isinstance(res, bool):
                print("      >> %r" % (res[1],))
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("=" * 78)
total = len(CASES)
print("结果：%d/%d 命中" % (total - len(fails), total))
if fails:
    print("失败用例：", fails)
    sys.exit(1)
print("全部通过 ✅")

# ---- F. CP8 簇级假设导入 + draft_hyps 草稿生成器 + IPv4 主机修复 ----
print("=" * 78)
import re as _re                                                  # noqa: E402
import draft_hyps as IL_draft                                    # noqa: E402


def _cp8_dir(name):
    """含 资产段(H-01) + 簇级假设段(CH-01, 簇名 edge-x) + 清单声明的 edge-x 簇的台账。"""
    d = os.path.join(tempfile.gettempdir(), name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    open(os.path.join(d, "资产待办清单.md"), "w", encoding="utf-8").write(
        "| 资产 | 类型 | 级别 | 状态 | 备注 |\n|---|---|---|---|---|\n"
        "| probe.example.com | web | 标准 | [x] | 注入 |\n")
    open(os.path.join(d, "coverage.md"), "w", encoding="utf-8").write(
        "# 覆盖台账\n\n## 共享面簇（CP8 · 跨资产共享面）\n\n"
        "| 簇 | 种类 | 成员 | 共享面 | 共享指纹 | 结论 |\n"
        "| --- | --- | --- | --- | --- | --- |\n"
        "| edge-x | 网关/WAF | probe.example.com | 未知路径统一 404 | req#1 | SAFE |\n")
    open(os.path.join(d, "逻辑漏洞预判.md"), "w", encoding="utf-8").write(
        "# 逻辑漏洞预判\n\n## probe.example.com（开放面）\n\n"
        "| 假设编号 | 类型 | URL | 假设与推理 | 来源 | 状态 |\n"
        "| --- | --- | --- | --- | --- | --- |\n"
        "| H-01 | 越权 | /a | 业务推理 | B | 已排除（405）|\n\n"
        "## 跨资产共享面假设（CP8 · 簇级预判）\n\n"
        "### edge-x（成员：probe.example.com）\n\n"
        "| 假设编号 | 类型 | URL | 假设与推理 | 来源 | 状态 |\n"
        "| --- | --- | --- | --- | --- | --- |\n"
        "| CH-01 | CORS | /api | 两站同边缘 CORS 配置 | B | 已排除（同哈希）|\n")
    return d


cp8_checks = []

# F1：parse_prediction_file 抽出簇级假设段（name/成员/假设全字段）
_d = _cp8_dir("ill_cp8_parse")
try:
    ph = IL.parse_prediction_file(Path(_d) / "逻辑漏洞预判.md", ["probe.example.com"])
    ch = (ph["cluster_hyps"] or [None])[0]
    _ok = (ch and ch["name"] == "edge-x"
           and ch["members"] == ["probe.example.com"]
           and len(ch["hypotheses"]) == 1 and ch["hypotheses"][0]["id"] == "CH-01"
           and ch["hypotheses"][0]["kind"] == "CORS")
    cp8_checks.append(("F1 簇级假设段被 parse_prediction_file 抽出（name/成员/假设全字段）", _ok))
finally:
    shutil.rmtree(_d, ignore_errors=True)

# F2：run() 把簇级假设合并进**已声明**簇（不静默丢、不建幽灵簇；清单结论不丢）
_d = _cp8_dir("ill_cp8_run")
try:
    IL.run(_d)
    lg = json.loads(open(os.path.join(_d, L.LEDGER_FILE), encoding="utf-8").read())
    cl = next(c for c in lg["clusters"] if c["name"] == "edge-x")
    _ok = (len(cl["hypotheses"]) == 1 and cl["hypotheses"][0]["id"] == "CH-01"
           and cl["conclusion"] == "SAFE" and "members" in cl)
    cp8_checks.append(("F2 run() 将簇级假设合并进已声明簇（清单结论字段不丢）", _ok))
finally:
    shutil.rmtree(_d, ignore_errors=True)

# F3：簇级假设往返幂等（render → 回导 → 再 render 逐字符一致，S0 漂移守卫）
_d = _cp8_dir("ill_cp8_rt")
try:
    IL.run(_d)
    L.render_and_write(_d)
    md1 = open(os.path.join(_d, "逻辑漏洞预判.md"), encoding="utf-8").read()
    IL.run(_d)
    lg2 = json.loads(open(os.path.join(_d, L.LEDGER_FILE), encoding="utf-8").read())
    md2 = L.render_hypotheses(lg2)
    _ok = (md1 == md2 and lg2["clusters"][0]["hypotheses"][0]["id"] == "CH-01")
    cp8_checks.append(("F3 簇级假设 render→回导→再 render 逐字符一致（S0 漂移守卫）", _ok))
finally:
    shutil.rmtree(_d, ignore_errors=True)

# F4：未在清单表声明的簇 → 建档为幽灵簇（kind/conclusion 留空 → S20 FAIL 至补全，不静默丢段）
_d = _cp8_dir("ill_cp8_ghost")
try:
    p = os.path.join(_d, "逻辑漏洞预判.md")
    _txt = open(p, encoding="utf-8").read().replace("edge-x", "ghost-x")
    open(p, "w", encoding="utf-8").write(_txt)
    IL.run(_d)
    lg = json.loads(open(os.path.join(_d, L.LEDGER_FILE), encoding="utf-8").read())
    ghost = next((c for c in lg["clusters"] if c["name"] == "ghost-x"), None)
    _ok = (ghost is not None and ghost.get("conclusion") == ""
           and ghost.get("kind") == "" and len(ghost.get("hypotheses") or []) == 1)
    cp8_checks.append(("F4 未知名簇 → 建档幽灵簇（不静默丢段，S20 将 FAIL 至补全）", _ok))
finally:
    shutil.rmtree(_d, ignore_errors=True)

# F5：裸 IPv4 主机在清单中不得被 _parse_todo 丢弃（修复前正则拒掉无「点+字母」的主机）
_d = os.path.join(tempfile.gettempdir(), "ill_ip_host")
shutil.rmtree(_d, ignore_errors=True)
os.makedirs(_d)
open(os.path.join(_d, "资产待办清单.md"), "w", encoding="utf-8").write(
    "| 资产 | 类型 | 级别 | 状态 | 备注 |\n|---|---|---|---|---|\n"
    "| 127.0.0.1 | web | 标准 | [x] | 本地靶场 |\n")
open(os.path.join(_d, "coverage.md"), "w", encoding="utf-8").write(
    "# 覆盖台账\n\n### 127.0.0.1 授权矩阵 [web] [标准] [本地靶场]\n\n"
    "| 对象\\角色 | 匿名 | 证据 |\n| --- | --- | --- |\n"
    "| `GET /x` | SAFE | %s |\n" % FP1)
try:
    rc = IL.run(_d)
    lg = json.loads(open(os.path.join(_d, L.LEDGER_FILE), encoding="utf-8").read())
    _ok = (rc == 0 and any(a["host"] == "127.0.0.1" for a in lg["assets"]))
    cp8_checks.append(("F5 裸 IPv4 主机不被 _parse_todo 丢弃（127.0.0.1 保留）", _ok))
finally:
    shutil.rmtree(_d, ignore_errors=True)

# F6：draft_hyps 草稿「类型」列取种子别名 → 原样导入即自覆盖（S21 通道①，不假报该有而没写）
_d = _cp8_dir("ill_draft")
try:
    assets = IL_draft._load_assets(Path(_d))
    txt, stats = IL_draft.build_draft(assets)
    alias_set = {IL_draft._seed_kind_label(s) for s in L.load_hyp_seeds()}
    types = [_re.search(r"\| D-\d+ \| ([^|]+) \|", ln).group(1).strip()
             for ln in txt.splitlines()
             if _re.search(r"\| D-\d+ \| ([^|]+) \|", ln)]
    _ok = (stats["assets"] == 1 and stats["rows"] > 0 and bool(types)
           and all(t in alias_set for t in types))
    cp8_checks.append(("F6 draft_hyps「类型」列取种子别名（导入即自覆盖，默认不漏）", _ok))
finally:
    shutil.rmtree(_d, ignore_errors=True)

for label, ok in cp8_checks:
    print(("%s  | %s" % ("PASS" if ok else "MISS", label)))
    if not ok:
        fails.append(label)

# ---------------------------------------------------------------------------
# G. 骨架全链往返（init → import → render）与新 findings 列
#
# 病灶：`init_ledger` 模板里的示例行是**脚手架**，导入时被有意剔除、渲染时不会回放；
# 模板尾注（`> 说明`）在 `_table_after` 之后无人接。两者叠加使 `init→import→render`
# 往返必不一致（S0 报漂移，而表本身对得上，看不出差在哪）。这条链此前没有任何测试。
# ---------------------------------------------------------------------------
e2e_checks = []
_d = tempfile.mkdtemp(prefix="il_e2e_")
try:
    import init_ledger as IL_init                                        # noqa: E402
    IL_init.gen(_d, ["probe.example.com"])
    IL.run(_d)
    lg = _lg(_d)
    pairs = [("coverage.md", L.render_coverage), ("资产待办清单.md", L.render_todo),
             ("逻辑漏洞预判.md", L.render_hypotheses), ("findings.md", L.render_findings)]
    # 与 S0 同一归一（`_norm_cov`）：S0 的判据不是逐字节，测试若更严会报 S0 不认的差异
    import verify_ledger as VL                                           # noqa: E402
    drift = [fn for fn, rd in pairs
             if VL._norm_cov(Path(_d, fn).read_text(encoding="utf-8")) != VL._norm_cov(rd(lg))]
    e2e_checks.append(("G1 init→import→render 四份制品逐字符一致（骨架往返无漂移，S0 可过）",
                       not drift))
    if drift:
        print("      漂移文件：", drift)

    # G2：findings 的 CWE / CVSS向量 / 复测 三列，导入读进字段、渲染原样回放
    fm = Path(_d, "findings.md")
    t = fm.read_text(encoding="utf-8")
    row = ("| F-001 | probe.example.com | 缺 HSTS | / | 中 | req#1 reqhash:abcd1234abcd1234 "
           "| 已验证 | L-01 | CWE-319 | CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N "
           "| 未复测 |")
    lines = t.splitlines()
    head = next(i for i, ln in enumerate(lines) if ln.startswith("| 编号 |"))
    lines.insert(head + 2, row)
    fm.write_text("\n".join(lines) + "\n", encoding="utf-8")
    IL.run(_d)
    lg = _lg(_d)
    f0 = (lg.get("findings") or [{}])[0]
    e2e_checks.append(("G2 findings 11 列：CWE/CVSS向量/复测 落字段",
                       f0.get("cwe") == "CWE-319"
                       and str(f0.get("cvss") or "").startswith("CVSS:3.1/")
                       and f0.get("retest") == "未复测"))
    e2e_checks.append(("G2 findings 渲染回放与原文逐字符一致（新列不丢、不错位）",
                       Path(_d, "findings.md").read_text(encoding="utf-8").strip()
                       == L.render_findings(lg).strip()))
finally:
    shutil.rmtree(_d, ignore_errors=True)

for label, ok in e2e_checks:
    print(("%s  | %s" % ("PASS" if ok else "MISS", label)))
    if not ok:
        fails.append(label)

print("=" * 78)
if fails:
    print("失败用例：", fails)
    sys.exit(1)
print("全部通过 ✅（含 CP8/草稿/IP 子套）")
