#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""结构化台账（ledgerlib）注入测试

双向用例：违规必报（S 不变量该 FAIL/WARN 就报）+ 合法必放行（合规台账 FAIL 0）。
以及渲染往返（ledger → coverage.md → 重新导入 → 语义稳定）与
**渲染保真度**（渲染出的 coverage.md 喂给 legacy `verify_ledger.py` 必须 FAIL 0）。

用法：python test_ledgerlib.py
"""
import copy
import datetime
import io
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import ledgerlib as L                                        # noqa: E402

OK_CELL = {"state": "SAFE", "evidence": None}
FP = 'curl "https://probe.example.com/x" → 200 sha256:abcdef123456'


def _safe_row(obj):
    """一行「匿名已判定 + 其余空」——空角色格不计入 S5 承接，但计入 S9 覆盖率。"""
    return {"obj": obj, "decl": None,
            "cells": {"匿名": {"state": "SAFE", "evidence": None},
                      "他人": {"state": "", "evidence": None}},
            "evidence": FP}


BASE = {
    "schema": L.LEDGER_SCHEMA,
    "title": "覆盖台账（测试）",
    # 新建模板的假设表列（含 S27 第三支要的「类」列）——合规夹具必须带全，
    # 否则「无类列 → 链路不可机检」的 WARN 会被当成保真回归。
    "hyp_cols": list(L.DEFAULT_HYP_COLS),
    "authorized_scope": ["probe.example.com"],
    "todo_preamble": ["> 授权范围（红线 #1 越界守卫 · E16）：probe.example.com"],
    "assets": [{
        "host": "probe.example.com", "type": "web", "tier": "标准", "priority": "P2",
        "status": "[x]", "note": "注入样例", "section_note": "注入样例",
        "roles": ["匿名", "他人"],
        # 5 行 × 2 列 = 10 格，5 格已判定 → 未测 50%，不超 1/2（S8 上限）
        "matrix": [_safe_row(f"`GET /safe{i}`") for i in range(5)],
        "baseline": [{"label": "WAF 形态", "value": "无"},
                     {"label": "限流阈值", "value": "无"},
                     {"label": "错误页", "value": "默认"},
                     {"label": "登录门控", "value": "无"},
                     {"label": "两路基线", "value": "一致"}],
        "sequences": [{"name": "同 token 两次", "steps": "①取②重放", "observation": "第二次仍成功"}],
        "cp5": [{"obj": "订单导出", "source": "业务直觉", "hypothesis": "可遍历",
                 "chain": "若导出接口未校验归属，遍历 orderId 可批量导出他人订单", "status": "已排除"}],
        "hypotheses": [{"id": "H-01", "kind": "越权", "url": "/api/order",
                        "rationale": "若导出接口未校验归属，则可遍历导出他人订单",
                        "channel": "B", "channel_raw": "B（业务语义：订单导出）",
                        "source": "业务直觉",
                        # 「类」列（S27 第三支）指向类台账已测条目——合规台账必须能对上的那一条
                        "class": "安全响应头",
                        "status": "已排除（与不存在路径 canary 同响应体哈希；req#40）"}],
        "untested_reasons": [],
        "class_ledger": {"tested": [{"cls": "安全响应头", "playbook": "security-headers",
                                     "result": "已排除（CSP/HSTS/XCTO 齐全；req#40）"}],
                         "not_tested": []},
        "systemic": [{"cls": "CORS", "target": "/api", "conclusion": "not_tested", "evidence": "-"},
                     {"cls": "SSRF", "target": "-", "conclusion": "not_tested", "evidence": "-"},
                     {"cls": "越权读配置", "target": "-", "conclusion": "not_tested", "evidence": "-"},
                     {"cls": "批量枚举", "target": "-", "conclusion": "not_tested", "evidence": "-"}],
        "revisit": "endpoint_diff 无新增",
    }],
}


def _codes(ledger, ctx=None):
    return {(x["code"], x["level"]) for x in L.validate(ledger, ctx)}


def _recon_time(days_ago):
    """recon 清单的扫描时间（N 天前）——**动态生成**：写死日期会让用例在 30 天后
    自己变红（时效判据的阈值就是 30 天），那时红的是夹具不是被测逻辑。"""
    return (datetime.datetime.now()
            - datetime.timedelta(days=days_ago)).strftime("%Y-%m-%d %H:%M:%S")


CASES = []


def case(name, mutate, expect):
    CASES.append((name, mutate, expect))


def m_ok(_lg):
    pass


def m_tool_candidate(lg):
    """类台账出现工具产出的候选（sqlmap 命中）——段内无浏览器取证 req# → S25 FAIL。

    **替换**而非追加：S25 的判据是「类台账段内有没有 req#」，段里只要有别处合法
    条目的锚点，「工具阳性未复验」就会被伪装成「已复验」（夹具必须让该信号唯一）。
    """
    lg["assets"][0]["class_ledger"]["tested"] = [
        {"cls": "SQL注入", "playbook": "sqli-sql-injection",
         "result": "sqlmap 初筛命中 id 可注入（工具阳性）"}]


def m_tool_candidate_rechecked(lg):
    """工具候选 + 段内有浏览器取证 req# → S25 放行。"""
    lg["assets"][0]["class_ledger"]["tested"] = [
        {"cls": "SQL注入", "playbook": "sqli-sql-injection",
         "result": "sqlmap 初筛命中 id 可注入，浏览器 req#42 复验确认"}]


def m_tool_negated(lg):
    """「未跑 sqlmap」= 工具没用上 → 不算候选 → S25 放行。"""
    lg["assets"][0]["class_ledger"]["tested"] = [
        {"cls": "SQL注入", "playbook": "sqli-sql-injection",
         "result": "未跑 sqlmap（无此需求）"}]


def m_tool_result_negative(lg):
    """「sqlmap 未发现注入点」= 否定结果 → 不算候选 → S25 放行。"""
    lg["assets"][0]["class_ledger"]["tested"] = [
        {"cls": "SQL注入", "playbook": "sqli-sql-injection",
         "result": "sqlmap 未发现注入点"}]


# ---- S8 类维度豁免（与 E15 同判据同边界）----
def _mk_class_ledger(lg, not_tested_reasons, tested_extra=()):
    """重建类台账：清空后按给定形态填充（reason 列表即各未测类的归因原文）。"""
    cl = lg["assets"][0]["class_ledger"]
    cl["tested"] = list(cl.get("tested") or []) + [
        {"cls": "SQL注入", "playbook": "sqli-sql-injection", "result": "已排除"} for _ in tested_extra]
    cl["not_tested"] = [
        {"cls": "类%d" % (i + 1), "playbook": "idor-broken-object-authorization",
         "reason": r}
        for i, r in enumerate(not_tested_reasons)]


def m_class_structural(lg):
    """未测条目**全部带实质归因** + 至少一已测类 → S8 类维度免比例判定。"""
    lg["assets"][0]["status"] = "[~]"
    _mk_class_ledger(lg, ["需登录态构造他人对象标识", "SPA bundle 未解析",
                          "后端网关统一兜底，需有效凭证才能判定功能级授权"])


def m_class_shell_reason(lg):
    """**空壳归因不豁免**：`reason:需凭证`（4 字）不算实质归因 → S8 仍报超限。"""
    lg["assets"][0]["status"] = "[~]"
    _mk_class_ledger(lg, ["需凭证", "需凭证", "需凭证"])


def m_class_zero_tested(lg):
    """**零已测类不豁免**：未开工 ≠ 结构性不可达 → S8 仍报超限。

    资产状态取 `[x]`——`[x]` 是「测透」完成态声明，样本不足（universe<4）时
    按 E15 同口径发显式提示（而非静默免检）。非 `[x]` 资产的「样本不足」
    与「进行中尚未触达」不可区分，故不提示（避免误伤进度）。
    """
    lg["assets"][0]["status"] = "[x]"
    cl = lg["assets"][0]["class_ledger"]
    cl["tested"] = []
    cl["not_tested"] = [
        {"cls": "类1", "playbook": "idor-broken-object-authorization",
         "reason": "需登录态构造他人对象标识"},
        {"cls": "类2", "playbook": "idor-broken-object-authorization",
         "reason": "SPA bundle 未解析"},
        {"cls": "类3", "playbook": "idor-broken-object-authorization",
         "reason": "后端网关统一兜底，需有效凭证才能判定功能级授权"}]


def m_bad_state(lg):
    lg["assets"][0]["matrix"][0]["cells"]["匿名"] = {"state": "已验证安全", "evidence": None}


def m_safe_no_fp(lg):
    lg["assets"][0]["matrix"][0]["evidence"] = ""


def m_write_no_other(lg):
    lg["assets"][0]["matrix"].append(
        {"obj": "`POST /user/delete`", "decl": None,
         "cells": {"匿名": {"state": "SAFE", "evidence": None},
                   "他人": {"state": "未测", "evidence": None}},
         "evidence": FP})


def m_write_other_bare_not_tested(lg):
    """写端点「他人」列写**裸** `not_tested`（无归因）→ S4 FAIL。

    病灶：S4 原判据只认中文字面 `{"未测",""}`，而真实未测态是 `not_tested(...)`
    → `classify_state` 返回 "not_tested"，不匹配 ⇒ 裸未测被静默漏掉
    （判据的比对域 ≠ 状态词的规范形态）。真实台账实形见 pikachu39。
    """
    lg["assets"][0]["matrix"].append(
        {"obj": "`POST /user/delete`", "decl": None,
         "cells": {"匿名": {"state": "SAFE", "evidence": None},
                   "他人": {"state": "not_tested", "evidence": None}},
         "evidence": FP})


def m_write_other_attributed(lg):
    """写端点「他人」列 `not_tested(红线内不落盘)` → S4 不报。

    实质归因豁免，与 S8/E15 同口径（已交代「为什么没测」不重复报）——
    pikachu39 的 unsafeupload 三行即此实形，豁免后 5 份真实台账输出零漂移。
    """
    lg["assets"][0]["matrix"].append(
        {"obj": "`POST /user/delete`", "decl": None,
         "cells": {"匿名": {"state": "SAFE", "evidence": None},
                   "他人": {"state": "not_tested(红线内不落盘)", "evidence": None}},
         "evidence": FP})


def m_decl_no_fp(lg):
    lg["assets"][0]["matrix"].append(
        {"obj": "无写端点（结构性不存在）", "decl": "no_surface",
         "cells": {"匿名": {"state": "无写端点（结构性不存在）", "evidence": None}},
         "evidence": ""})


def m_matrix_all_empty(lg):
    """对象行列了但一格不填 —— S1 只查「矩阵为空」，这是它的盲区（S34 补）。"""
    for r in lg["assets"][0]["matrix"]:
        for c in r["cells"].values():
            c["state"] = ""


def m_matrix_decl_only(lg):
    """矩阵只剩声明行 —— 「整片没有对象面」被当成「对象都测完了」。"""
    lg["assets"][0]["matrix"] = [
        {"obj": "无对象（结构性不存在）", "decl": "no_surface",
         "cells": {"匿名": {"state": "无对象（结构性不存在）", "evidence": None}},
         "evidence": ""}]


def m_matrix_partial_empty(lg):
    """多行里有一行整行未填 → S34 WARN 逐条列出（不是「其余有结论就全体放行」）。"""
    lg["assets"][0]["status"] = "[~]"
    lg["assets"][0]["matrix"].append(
        {"obj": "`GET /unfilled`", "decl": None,
         "cells": {"匿名": {"state": "", "evidence": None},
                   "他人": {"state": "", "evidence": None}},
         "evidence": ""})


def m_matrix_inv_typo(lg):
    """矩阵行挂了不存在的不变量 id（拼错）→ S34 FAIL。"""
    lg["assets"][0]["matrix"][0]["inv"] = ["I-no-such-invariant"]


def m_matrix_inv_ok(lg):
    """矩阵行标注真实不变量 id 且已有结论 → S34 PASS（不误报）。"""
    lg["assets"][0]["matrix"][0]["inv"] = ["I1", "I4"]


def m_orphan_untested(lg):
    lg["assets"][0]["matrix"].append(
        {"obj": "`GET /hidden`", "decl": None,
         "cells": {"匿名": {"state": "not_tested(端点不可见)", "evidence": None}},
         "evidence": ""})


def m_reason_bad_state(lg):
    lg["assets"][0]["untested_reasons"].append(
        {"endpoint": "`GET /hidden`", "state": "SAFE", "why": "x"})


def m_blocked_no_why(lg):
    lg["assets"][0]["untested_reasons"].append(
        {"endpoint": "`POST /x`", "state": "blocked(需凭证)", "why": ""})


def m_bad_playbook(lg):
    lg["assets"][0]["class_ledger"]["tested"].append(
        {"cls": "注入", "playbook": "sqli-typo-not-exist", "result": "已排除"})


def m_out_of_scope(lg):
    lg["assets"][0]["host"] = "evil.example.org"
    lg["assets"][0]["matrix"] = []


def m_no_baseline(lg):
    lg["assets"][0]["baseline"] = []


def m_short_systemic(lg):
    lg["assets"][0]["systemic"] = lg["assets"][0]["systemic"][:2]


def m_no_sequence(lg):
    lg["assets"][0]["tier"] = "高价值"
    lg["assets"][0]["sequences"] = []


def m_cap_exceed(lg):
    lg["assets"][0]["matrix"] = [
        {"obj": f"`GET /n{i}`", "decl": None,
         "cells": {"匿名": {"state": "not_tested(端点不可见)", "evidence": None}},
         "evidence": ""} for i in range(6)]


def m_no_hyp_b(lg):
    """高价值资产但只有通道 A 假设（『参数像 ID 可直接遍历』是 A 式特征匹配）。"""
    lg["assets"][0]["tier"] = "高价值"
    lg["assets"][0]["hypotheses"] = [
        {"id": "H-01", "kind": "注入", "url": "/a", "rationale": "参数像 ID 可直接遍历",
         "channel": "A", "channel_raw": "A", "status": "未测"}]


def m_no_cp5(lg):
    lg["assets"][0]["cp5"] = []


def m_cp5_placeholder(lg):
    lg["assets"][0]["cp5"][0]["chain"] = "待验证"


def m_no_revisit(lg):
    lg["assets"][0]["revisit"] = ""


def m_viol_no_findings(lg):
    """findings 表**已落地**（`fnd_present=True`）却零条目 → 空壳，必 FAIL。

    与「本轮根本没建 findings.md」（下一条 T26）是两回事：前者是写了空壳，
    后者是快照未落盘。`fnd_present` 就是承载这个区分的字段（由 import_ledger
    依 `findings.md` 是否存在写入；手写 ledger.json 时须显式给）。
    """
    lg["assets"][0]["matrix"][0]["cells"]["他人"] = {"state": "VIOLATED", "evidence": FP}
    lg["fnd_present"] = True
    lg["findings"] = []


def m_viol_no_snapshot(lg):
    """有 VIOLATED 格但 findings 快照整份未落盘（无 `fnd_present`/无 findings）→ WARN。

    缺这一分支会把「本轮没建 findings.md」判成 FAIL，与 legacy E20 口径冲突
    （E20：缺 findings.md → WARN「结论跨轮易丢」）。WARN 而非静默：结论未落盘
    跨会话必丢，仍须提示。
    """
    lg["assets"][0]["matrix"][0]["cells"]["他人"] = {"state": "VIOLATED", "evidence": FP}
    lg.pop("findings", None)
    lg["fnd_present"] = False


def m_finding_orphan(lg):
    """finding 引用 req#99，而台账只引 req#7 → 结论挂到未入账证据。"""
    lg["assets"][0]["matrix"][0]["evidence"] = FP + " req#7"
    lg["findings"] = [{"id": "F-01", "host": "probe.example.com", "kind": "注入",
                       "endpoint": "/x", "severity": "建议-低",
                       "fingerprint": "req#99 sha256:deadbeef1234", "status": "已验证",
                       "hypotheses": "H-01"}]


def m_write_no_method(lg):
    lg["assets"][0]["matrix"].append(
        {"obj": "`POST /user/update`", "decl": None,
         "cells": {"匿名": {"state": "SAFE", "evidence": None},
                   "他人": {"state": "blocked(需凭证)", "evidence": None}},
         "evidence": FP})


def m_write_ro_only(lg):
    """写端点结论只由**只读方法**支撑（`方法:GET`）→ S17 WARN。

    与 `m_write_no_method`（完全不声明方法）是 E19 的两个分支：原 S17 只实现了前者，
    `verify_parity` 在 pika39 上报出「E19(WARN) → S17 未同强度覆盖」2 条——E 段退役
    就会静默丢掉这条纪律。此用例把第二个分支钉死。
    """
    lg["assets"][0]["matrix"].append(
        {"obj": "`GET /user/delete`", "decl": None,
         "cells": {"匿名": {"state": "SAFE", "evidence": None},
                   "他人": {"state": "SAFE", "evidence": None}},
         "evidence": FP + " 方法:GET"})


def m_baseline_partial(lg):
    """基线存在但缺「两路基线」要素 → S9 FAIL（条目齐全性，不是「有没有基线」）。"""
    lg["assets"][0]["baseline"] = [e for e in lg["assets"][0]["baseline"]
                                   if e["label"] != "两路基线"]


def m_mobile_type_web_baseline(lg):
    """安卓流资产却填网页流基线与系统性面 → S9 FAIL / S10 WARN（类型分派生效）。

    「两条流同等地位」曾只是声明：E14/E17 只查网页五要素，安卓资产填
    「WAF 形态=未测」这类无意义样板也算过。S9/S10 按 `is_mobile_type` 分派后，
    安卓资产缺 Root/明文/组件暴露/存储 四要素即报——本用例即该分派的反向验证。
    """
    lg["assets"][0]["type"] = "mobile_special"
    lg["assets"][0]["baseline"] = [{"label": "WAF 形态", "value": "无"},
                                   {"label": "限流阈值", "value": "无"},
                                   {"label": "错误页", "value": "默认"},
                                   {"label": "登录门控", "value": "无"},
                                   {"label": "两路基线", "value": "一致"}]


def m_systemic_not_covered(lg):
    """系统性类 4 条齐但类名全部换称 → S10 仅 WARN（不得 FAIL）。

    条数下限是硬门禁（漏一类=漏一个攻击面），关键词覆盖是**软提示**：类名是自由
    措辞（「越权读配置」可写成「配置面暴露」），提到 FAIL 会把措辞差异当漏测误杀。
    与 legacy E17 同强度（`missing` 分支恒 WARN）。
    """
    lg["assets"][0]["systemic"] = [
        {"cls": f"换称类{i}", "target": "-", "conclusion": "not_tested", "evidence": "-"}
        for i in range(4)]


def m_systemic_reason_not_counted(lg):
    """4 类齐、类名规范，但结论是门禁自己要求的 `not_tested(reason:未做 … 探测)` →
    S10 不得报缺。

    根因：`kw_hit` 的跳过型否定句免疫（SKIP_NEG_RE 含「未做/未跑」）会把
    `not_tested(reason:未做 … 探测)` 整行跳过，而 CP6 门禁要求「不适用也记
    not_tested + reason」——照门禁给的写法写反而永远清不掉 WARN（自相矛盾契约；
    实测 pika39 台账 CORS 行恒报缺，而 legacy E17 因用裸子串不报，两器判若两物）。
    修法：结构化行按 cls/target 判「是否交代了该类」，否定句免疫只保留在散文扫描上。
    """
    lg["assets"][0]["systemic"] = [
        {"cls": n, "target": "-", "conclusion": f"not_tested(reason:未做 {n} 专项探测)",
         "evidence": "-"}
        for n in ("CORS 反射凭据", "SSRF", "越权读配置", "批量枚举/导出")]


def m_seq_only_drawn(lg):
    """序列段只画一行状态机、无 req#/curl → S11 WARN「只画未测」。"""
    lg["assets"][0]["tier"] = "高价值"
    lg["assets"][0]["sequences"] = [
        {"name": "状态机（未执行）", "steps": "先删后读", "observation": "待验证"}]


def m_class_no_anchor(lg):
    """类台账 tested 只有理由、无请求锚点（src9/pika39 实形：14/14 条此形）。

    `tested` 是「该类已测」的记账声明，直接计入未测占比分母——无锚点则分母不可
    复核、覆盖率虚高（记账层的「测过=安全」幻觉）。[x] 下 S28 FAIL。
    """
    lg["assets"][0]["class_ledger"]["tested"] = [
        {"cls": "SQL 注入", "playbook": "sqli-sql-injection", "result": "已证实(10/10)"},
        {"cls": "XSS", "playbook": "xss-cross-site-scripting", "result": "已证实(6/6)"}]


def m_class_no_anchor_tilde(lg):
    m_class_no_anchor(lg)
    _tilde(lg)


def m_class_anchored(lg):
    """类台账 tested 带 `req#` 锚点（src6 实形：12/12 条均带 req#+reqhash）→ S28 放行。"""
    lg["assets"][0]["class_ledger"]["tested"] = [
        {"cls": "check_access_key 枚举 oracle",
         "result": "SAFE(三态同页) req#41 reqhash:c42b7b75466ffbf4"},
        {"cls": "匿名列目录/读对象",
         "result": "SAFE(AccessDenied) req#44 reqhash:85101084b90ddeda"}]


def m_reason_unknown_why(lg):
    """未测原因写「同上」——既无法独立复核，也无法归类（本轮 S33）。

    「同上」指代上一行，读者要回翻才知道阻在哪；机器更分不出该去要账号还是查网络。
    这类原因会让报告分档落进「未归类」堆。
    """
    lg["assets"][0]["untested_reasons"] = [
        {"endpoint": "`GET /safe1`", "state": "not_tested(端点不可见)", "why": "同上"}]


def m_reason_classified_why(lg):
    """未测原因写清处境词（需凭证）→ S33 放行并给出原因分布（src6/src7 实形）。"""
    lg["assets"][0]["untested_reasons"] = [
        {"endpoint": "`GET /safe1`", "state": "blocked(需凭证)", "why": "需商家后台账号"}]


def m_reason_unknown_cell(lg):
    """矩阵格状态自造词（`情况复杂`）——分类器归不出原因桶，S33 WARN。

    与 S2「状态枚举」分工：S2 管状态词是否规范，S33 管**原因**能否归类。
    """
    lg["assets"][0]["matrix"][0]["cells"]["他人"] = {"state": "情况复杂", "evidence": None}


def _tilde(lg):
    """非 [x] 资产：占比门禁降级 WARN，且结构性未测可走豁免分支。"""
    lg["assets"][0]["status"] = "[~]"


def m_cap_all_blocked(lg):
    """矩阵未测格全为 blocked(需凭证) + 有已判定格 + 非 [x] → S8 免比例判定。

    roles=[匿名,他人]：/a 行 匿名 SAFE（已判定）；/b 行两列全 blocked（有归因未测）。
    judged 1 + attr 2 → 可判定 3 格、未测 2 格 = 67% 超 1/2，但全为结构性 → 豁免。
    """
    _tilde(lg)
    lg["assets"][0]["matrix"] = [
        {"obj": "`GET /a`", "decl": None,
         "cells": {"匿名": {"state": "SAFE", "evidence": None}}, "evidence": FP},
        {"obj": "`GET /b`", "decl": None,
         "cells": {"匿名": {"state": "blocked(需凭证)", "evidence": None},
                   "他人": {"state": "blocked(需凭证)", "evidence": None}},
         "evidence": FP},
    ]
    lg["assets"][0]["untested_reasons"] = [
        {"endpoint": "`GET /b`", "state": "blocked(需凭证)", "why": "需有效登录态"}]


def m_cap_mixed_bare(lg):
    """混入一格裸「未测」→ 未测不再「全部有归因」→ 恢复比例门禁（S8 WARN）。"""
    m_cap_all_blocked(lg)
    lg["assets"][0]["matrix"][1]["cells"]["他人"] = {"state": "未测", "evidence": None}


def m_cap_class_not_exempt(lg):
    """矩阵维度豁免 + 类维度未测全带实质归因 → 两维度**同口径**免比例判定。

    旧语义（类维度永不豁免）已废止：类维度与矩阵维度同属 E15/S8 的覆盖率上限，
    口径必须一致——实测 5 份真实台账 100 条 `not_tested` 全部带归因，旧口径仍
    逐资产报「大量类未真正触达」，产出约 9 条纯结构性噪声淹没真信号。
    """
    m_cap_all_blocked(lg)
    lg["assets"][0]["class_ledger"] = {
        "tested": [{"cls": "安全响应头", "playbook": "security-headers", "result": "已排除"}],
        "not_tested": [{"cls": "越权/BOLA", "playbook": "api-authorization-and-bola",
                        "reason": "需有效凭证才能判定"},
                       {"cls": "IDOR", "playbook": "idor-broken-object-authorization",
                        "reason": "需登录态构造他人对象"},
                       {"cls": "注入类", "playbook": "sqli-sql-injection",
                        "reason": "静态托管无服务端参数入口"}]}


def m_cap_no_judged(lg):
    """全结构性 blocked 但**零已判定格** → 兜底不豁免（防「什么都没测」借归因逃逸）。"""
    m_cap_all_blocked(lg)
    lg["assets"][0]["matrix"][0]["cells"]["匿名"] = {"state": "blocked(需凭证)", "evidence": None}
    lg["assets"][0]["untested_reasons"] = [
        {"endpoint": "`GET /a`", "state": "blocked(需凭证)", "why": "需有效登录态"},
        {"endpoint": "`GET /b`", "state": "blocked(需凭证)", "why": "需有效登录态"}]


def _hyp(**kw):
    h = {"id": "H-01", "kind": "越权", "url": "/api/order",
         "rationale": "若导出接口未校验归属，则可遍历 orderId 导出他人订单",
         "channel": "B", "channel_raw": "B（业务语义：订单导出）", "status": "已证实",
         # 默认「来源表」+「类」都填合规值（BASE 带这两列）：用例只改动它要测的那一项，
         # 免得每条 S19/S27 用例都被「另两列空着」的无关 WARN 带偏。
         "source": "业务直觉", "class": "安全响应头"}
    h.update(kw)
    return h


def m_hyp_confirmed_dangling(lg):
    """命中假设把结论挂在**不存在**的 finding 上 → 假闭环，必 FAIL。"""
    lg["assets"][0]["hypotheses"] = [_hyp(status="已证实（见 F-009）")]


def m_hyp_confirmed_no_finding(lg):
    """命中（已证实）却没有 finding 承接（正向 `F-NNN` 与反向「关联假设」都无）→
    验证了却无结论落地，命中率闭链断开。"""
    lg["assets"][0]["hypotheses"] = [_hyp()]


def m_hyp_confirmed_no_finding_tilde(lg):
    m_hyp_confirmed_no_finding(lg)
    _tilde(lg)


def m_hyp_open_x(lg):
    """「未验证」既无结论也无归因 = open —— 就是「列了假设却不测」。"""
    lg["assets"][0]["hypotheses"] = [_hyp(status="未验证")]


def m_hyp_open(lg):
    m_hyp_open_x(lg)
    _tilde(lg)


def m_hyp_dup_id(lg):
    lg["assets"][0]["hypotheses"] = [_hyp(status="已排除"), _hyp(status="已排除")]


def m_hyp_untestable_no_attr(lg):
    """不可测（端点不可达）但不写哪面阻的 → WARN：untestable **退出命中率分母**
    （hit_rate.terminated 只含 confirmed+partial+refuted），裸关键词即可把
    「没测成」洗成「测过」——src9 四条 untestable 实形全带括号理由。"""
    lg["assets"][0]["hypotheses"] = [_hyp(status="端点不可达")]


def m_hyp_untestable_attr(lg):
    """不可测但写清了哪面阻的（括号理由）→ 不报（同 src9 实形）。"""
    lg["assets"][0]["hypotheses"] = [
        _hyp(id="H-01", status="已排除（网关统一 404 兜底，端点不可达）"),
        _hyp(id="H-02", status="已排除（同 701 兜底，不可达）")]


def m_hyp_refuted_no_attr(lg):
    """裸「已排除」无理由无证据 = 「少测」的合法外衣（src7 `L-01` 实形）→ WARN。"""
    lg["assets"][0]["hypotheses"] = [_hyp(status="已排除")]


def m_hyp_refuted_attr(lg):
    """已排除只带括号理由（`已排除（405）`）——**有理由无锚点**：无法复核是哪次请求
    得出的 405，仍属「少测」外衣（src9 H-09 实形）→ S27 FAIL。"""
    lg["assets"][0]["hypotheses"] = [_hyp(status="已排除（405）")]


def m_hyp_refuted_attr_tilde(lg):
    m_hyp_refuted_attr(lg)
    _tilde(lg)


def m_hyp_refuted_anchor(lg):
    """已排除带 `req#N` 锚点（src8 实形）+ 「类」列指向类台账的已测条目 → 三支全放行。

    这是 S27 三支同时满足的合规形：①`refuted` 带可重放锚点 ②不涉及 not_tested/untestable
    ③「类」= `越权` 在类台账里有 `tested:` 同名条目（假设确实被执行过、且测的就是这一类）。
    """
    a = lg["assets"][0]
    lg["hyp_cols"] = list(L.DEFAULT_HYP_COLS)
    a["class_ledger"]["tested"].append(
        {"cls": "越权", "playbook": "api-authorization-and-bola",
         "result": "已排除（同 701 兜底，req#40）"})
    h = _hyp(status="已排除（服务端先验码并回 `fieldErrors.inputCode`，未触达查库分支；req#58）")
    h["class"] = "越权"
    a["hypotheses"] = [h]


def m_cls_nocol(lg):
    """无「类」列（历史台账形态）但有「已排除」假设 → 链路**不可机检** → WARN，不 FAIL。

    历史台账建表时没有该列，判 FAIL 就是拿明天的契约溯今天的账；但也不能沉默——
    沉默会让读者把「只核了锚点」读成「类也核过了」（第 13 条纪律）。
    """
    m_hyp_refuted_anchor(lg)
    lg.pop("hyp_cols", None)


def m_cls_empty(lg):
    """有「类」列但该行空 → 完成态（[x]）下判 FAIL：不知道它测的是哪一类。"""
    m_hyp_refuted_anchor(lg)
    lg["assets"][0]["hypotheses"][0]["class"] = ""


def m_cls_unknown(lg):
    """「类」= `sqli-blind` 在类台账查无同名条目 → 只 WARN（命名差异是常态，机器不猜）。"""
    m_hyp_refuted_anchor(lg)
    lg["assets"][0]["hypotheses"][0]["class"] = "sqli-blind"


def m_cls_conflict(lg):
    """假设判「已排除」，类台账却把同一类记成 `not_tested` → 同一事实两处矛盾 → FAIL。

    这是 S27 第三支唯一的**强信号**分支：等值匹配成功才判，没有命名差异的误报面，
    只剩「一边说测过排除、一边说没测」这一种可能。
    """
    m_hyp_refuted_anchor(lg)
    cl = lg["assets"][0]["class_ledger"]
    cl["tested"] = [x for x in cl["tested"] if x["cls"] != "越权"]
    cl["not_tested"].append({"cls": "越权", "playbook": "api-authorization-and-bola",
                             "reason": "需有效管理员凭证，登录面未进入"})


def m_hyp_nt_bare(lg):
    """裸「未测」——既不测也不说清阻在哪 → S27 FAIL。"""
    lg["assets"][0]["hypotheses"] = [_hyp(status="未测")]


def m_hyp_nt_reason(lg):
    """`not_tested(需凭证)` = 带归因的显式不测 → 合法终结，S27 放行。"""
    lg["assets"][0]["hypotheses"] = [_hyp(status="not_tested(需有效管理员凭证)")]


def m_hyp_src_bad_enum(lg):
    """来源表列填枚举外的值（`直觉` ≠ `业务直觉`）→ 逐行 WARN——来源维度统计
    （哪张表产出最高命中）要求机检值域，自由措辞会让维度不可聚合。"""
    lg["hyp_cols"] = ["假设编号", "类型", "URL", "理由", "通道(A/B)", "来源表", "状态", "轮次"]
    lg["assets"][0]["hypotheses"] = [_hyp(source="直觉", status="已排除（405）")]


def m_hyp_src_missing(lg):
    """填了「来源表」列的台账却有假设未记 → 聚合 WARN；[x] 资产判 FAIL
    （旧 schema 六列台账无此列，按 hyp_cols 判定，不溯旧账）。"""
    lg["hyp_cols"] = ["假设编号", "类型", "URL", "理由", "通道(A/B)", "来源表", "状态", "轮次"]
    # `_hyp` 默认带 source（合规基线），本条要测的就是「未记」——显式清空。
    lg["assets"][0]["hypotheses"] = [_hyp(status="已排除（405）", source="")]


def m_hyp_src_missing_tilde(lg):
    m_hyp_src_missing(lg)
    _tilde(lg)


def _fnd(**kw):
    """无 req# 的 finding —— 避开 S18 的 req# 子集判定，单测 S19 的假设闭链。"""
    f = {"id": "F-001", "host": "probe.example.com", "kind": "越权", "endpoint": "/api/order",
         "severity": "建议-低", "fingerprint": "curl -s /api/order → 200 sha256:abcdef123456",
         "status": "已验证", "hypotheses": ""}
    f.update(kw)
    return f


def m_finding_no_hyp(lg):
    _tilde(lg)
    lg["findings"] = [_fnd()]


def m_finding_broken_hyp(lg):
    _tilde(lg)
    lg["findings"] = [_fnd(hypotheses="L-XX")]


def m_hyp_prose(lg):
    """散文式预判：无「状态」列 → 命中率不可计算，只发一条 ledger 级提示。"""
    _tilde(lg)
    lg["assets"][0]["hypotheses"] = []
    lg["hyp_mode"] = "prose"
    lg["hyp_prose"] = [{"head": "## probe.example.com", "lines": ["- 假设 X1：留言板可存储 XSS"]}]


case("T1 [合法] 最小合规台账 → FAIL 0", m_ok, set())
case("T2 非规范状态词「已验证安全」→ S2 FAIL", m_bad_state, {("S2", "FAIL")})
case("T3 SAFE 格无可重放指纹 → S3 FAIL", m_safe_no_fp, {("S3", "FAIL")})
case("T4 写端点「他人」列未测无结论 → S4 FAIL", m_write_no_other, {("S4", "FAIL")})
case("T5 无写面声明行无指纹 → S4 FAIL", m_decl_no_fp, {("S4", "FAIL")})
case("T4b 写端点「他人」列裸 `not_tested`（无归因）→ S4 FAIL"
     "（规范未测态不被中文字面漏判）",
     m_write_other_bare_not_tested, {("S4", "FAIL")})
case("T4c 写端点「他人」列 `not_tested(红线内不落盘)` → S4 不报"
     "（实质归因豁免，与 S8/E15 同口径）",
     m_write_other_attributed, {("S4", "!WARN"), ("S4", "!FAIL")})
case("T6 未测格无「未测原因」条目 → S5 FAIL", m_orphan_untested, {("S5", "FAIL")})
case("T7 未测原因态写成 SAFE → S5 WARN", m_reason_bad_state, {("S5", "WARN")})
case("T8 blocked 未写缺哪种凭证 → S5 FAIL", m_blocked_no_why, {("S5", "FAIL")})
case("T9 类台账 playbook 拼错 → S6 WARN", m_bad_playbook, {("S6", "WARN")})
case("T10 host 越出授权范围 → S7 FAIL", m_out_of_scope, {("S7", "FAIL")})
case("T11 矩阵未测格超 1/2 → S8 FAIL", m_cap_exceed, {("S8", "FAIL")})
case("T12 缺靶子行为基线 → S9 FAIL", m_no_baseline, {("S9", "FAIL")})
case("T13 系统性横向类 <4 → S10 FAIL", m_short_systemic, {("S10", "FAIL")})
case("T14 高价值资产缺序列段 → S11 FAIL", m_no_sequence, {("S11", "FAIL")})
case("T15 CP5 表外段为空 → S12 FAIL", m_no_cp5, {("S12", "FAIL")})
case("T16 表外推理链占位「待验证」→ S12 FAIL", m_cp5_placeholder, {("S12", "FAIL")})
case("T17 通道 B 假设不足（仅 A 式）→ S13 FAIL", m_no_hyp_b, {("S13", "FAIL")})
case("T18 [x] 缺能力升级轮回访 → S14 WARN", m_no_revisit, {("S14", "WARN")})
case("T19 有 VIOLATED 但 findings 表空壳 → S18 FAIL", m_viol_no_findings, {("S18", "FAIL")})
case("T20 finding 引用未入账 req# → S18 FAIL", m_finding_orphan, {("S18", "FAIL")})
case("T21 写端点结论未声明方法 → S17 WARN", m_write_no_method, {("S17", "WARN")})
case("T22 [~] 矩阵未测全为结构性 blocked → S8 免比例判定(须 S8 PASS 且无 S8 WARN)",
     m_cap_all_blocked, {("S8", "PASS"), ("S8", "!WARN"), ("S8", "!FAIL")})
case("T23 混入裸「未测」→ 不再豁免(S8 WARN)",
     m_cap_mixed_bare, {("S8", "WARN")})
case("T24 矩阵+类维度均带实质归因 → 两维度同口径免比例判定(S8 PASS)",
     m_cap_class_not_exempt, {("S8", "PASS"), ("S8", "!WARN")})
case("T25 全结构性 blocked 但零已判定格 → 兜底不豁免(S8 WARN)",
     m_cap_no_judged, {("S8", "WARN")})
case("T26 有 VIOLATED 但 findings 快照未落盘 → S18 WARN（不得误判为 FAIL）",
     m_viol_no_snapshot, {("S18", "WARN"), ("S18", "!FAIL")})
case("T27 基线缺「两路基线」要素 → S9 FAIL", m_baseline_partial, {("S9", "FAIL")})
case("T28 安卓流资产填网页流基线与系统性面 → S9 FAIL + S10 WARN（类型分派）",
     m_mobile_type_web_baseline, {("S9", "FAIL"), ("S10", "WARN")})
case("T29 系统性类 4 条齐但全换称 → S10 仅 WARN（不误杀措辞）",
     m_systemic_not_covered, {("S10", "WARN"), ("S10", "!FAIL")})
case("T30 序列段只画一行无指纹 → S11 WARN（只画未测）",
     m_seq_only_drawn, {("S11", "WARN")})
case("T31 系统性类齐且结论为门禁要求的 not_tested(reason:未做…) → S10 不报缺"
     "（否定句免疫不得吞掉合规写法）",
     m_systemic_reason_not_counted, {("S10", "!WARN"), ("S10", "!FAIL")})
case("T32 命中假设引用不存在的 finding → S19 FAIL（假闭环）",
     m_hyp_confirmed_dangling, {("S19", "FAIL")})
case("T33 [x] 命中假设无 finding 承接 → S19 FAIL（验证了却无结论落地）",
     m_hyp_confirmed_no_finding, {("S19", "FAIL")})
case("T34 [~] 命中假设无 finding 承接 → S19 仅 WARN（非 [x] 不判死）",
     m_hyp_confirmed_no_finding_tilde, {("S19", "WARN"), ("S19", "!FAIL")})
case("T35 [x] 假设结论态未终结（裸「未验证」）→ S19 FAIL",
     m_hyp_open_x, {("S19", "FAIL")})
case("T36 [~] 假设结论态未终结（裸「未验证」）→ S19 WARN",
     m_hyp_open, {("S19", "WARN")})
case("T37 假设编号重复 → S19 WARN（命中率会重复计入）",
     m_hyp_dup_id, {("S19", "WARN")})
case("T42 不可测未写归因（裸「端点不可达」）→ S27 FAIL（[x] 下没测成不得洗成结论）",
     m_hyp_untestable_no_attr, {("S27", "FAIL")})
case("T43 不可测带括号理由（src9 实形）→ S27 不报",
     m_hyp_untestable_attr, {("S27", "!WARN"), ("S27", "!FAIL")})
case("T44 裸「已排除」无锚点 → S27 FAIL（少测的合法外衣，src7 L-01 实形）",
     m_hyp_refuted_no_attr, {("S27", "FAIL")})
case("T45 已排除只带括号理由（`已排除（405）`）无 req# → S27 FAIL"
     "（理由可凭空写、锚点不能；src9 4/4 实形）",
     m_hyp_refuted_attr, {("S27", "FAIL")})
case("T45b 已排除带 req# 锚点 → S27 不报（src8 实形：`已排除（…；req#40）`）",
     m_hyp_refuted_anchor, {("S27", "!WARN"), ("S27", "!FAIL")})
case("T45c 裸「未测」无归因 → S27 FAIL（「少测」与「不适用」在台账上不可区分）",
     m_hyp_nt_bare, {("S27", "FAIL")})
case("T45d `not_tested(需凭证)` 带归因 → S27 不报（带归因的显式不测是合法终结）",
     m_hyp_nt_reason, {("S27", "!WARN"), ("S27", "!FAIL")})
case("T46 类台账 tested 无锚点（只有「已证实(10/10)」）→ S28 FAIL"
     "（未测占比分母不可复核，pika39 实形 14/14）",
     m_class_no_anchor, {("S28", "FAIL")})
case("T46b 类台账 tested 带 req#+reqhash → S28 不报（src6 实形 12/12）",
     m_class_anchored, {("S28", "!WARN"), ("S28", "!FAIL")})
case("T46c [~] 类台账 tested 无锚点 → S28 仅 WARN（非 [x] 不判死，src9 实形）",
     m_class_no_anchor_tilde, {("S28", "WARN"), ("S28", "!FAIL")})
case("T47 未测原因写「同上」→ S33 WARN（无法归类，报告分档会落「未归类」）",
     m_reason_unknown_why, {("S33", "WARN")})
case("T47b 未测原因写清处境词 → S33 不报，并给出原因分布",
     m_reason_classified_why, {("S33", "!WARN"), ("S33", "PASS")})
case("T47c 矩阵格自造状态词 → S33 WARN（原因不可归类）",
     m_reason_unknown_cell, {("S33", "WARN")})
case("T48 矩阵有对象行但全格为空 → S34 FAIL（S1 只查 matrix 为空，这是其盲区）",
     m_matrix_all_empty, {("S34", "FAIL")})
case("T48b 矩阵只剩声明行 → S34 报「零真实对象行」",
     m_matrix_decl_only, {("S34", "FAIL")})
case("T48c 部分对象行整行未填、其余行有结论 → S34 WARN 逐条列出",
     m_matrix_partial_empty, {("S34", "WARN")})
case("T48d 矩阵行标了不存在的不变量 id → S34 FAIL（挂了没人认的标签）",
     m_matrix_inv_typo, {("S34", "FAIL")})
case("T48e 矩阵行标注真实不变量 id 且已有结论 → S34 PASS（不误报）",
     m_matrix_inv_ok, {("S34", "!WARN"), ("S34", "PASS")})
case("T45e [~] 已排除无锚点 → S27 仅 WARN（非 [x] 不判死）",
     m_hyp_refuted_attr_tilde, {("S27", "WARN"), ("S27", "!FAIL")})
case("T45f 无「类」列（历史台账形态）但有已排除假设 → S27 WARN「链路不可机检」"
     "（不溯旧账，但也不沉默）",
     m_cls_nocol, {("S27", "WARN"), ("S27", "!FAIL")})
case("T45g 有「类」列但该行空（[x]）→ S27 FAIL（不知道它测的是哪一类）",
     m_cls_empty, {("S27", "FAIL")})
case("T45h 「类」在类台账查无同名条目 → S27 仅 WARN（命名差异是常态，不做族归类）",
     m_cls_unknown, {("S27", "WARN"), ("S27", "!FAIL")})
case("T45i 假设「已排除」而类台账同类记 not_tested → S27 FAIL"
     "（同一事实两处矛盾：一边说测过排除、一边说没测）",
     m_cls_conflict, {("S27", "FAIL")})
case("T46 来源表填枚举外值 → S19 WARN（机检值域）",
     m_hyp_src_bad_enum, {("S19", "WARN")})
case("T47 [x] 填了来源表列却有假设未记 → S19 FAIL（来源维度不可计算）",
     m_hyp_src_missing, {("S19", "FAIL")})
case("T48 [~] 填了来源表列却有假设未记 → S19 仅 WARN（非 [x] 不判死）",
     m_hyp_src_missing_tilde, {("S19", "WARN"), ("S19", "!FAIL")})
case("T38 finding 未标注关联假设（空）→ S19 WARN（命中未归因）",
     m_finding_no_hyp, {("S19", "WARN")})
case("T39 finding 关联假设列是占位符 `L-XX` → S19 WARN（未被纳入闭链）",
     m_finding_broken_hyp, {("S19", "WARN")})
case("T40 散文式预判（无「状态」列）→ S19 WARN（命中率不可计算，且不得逐资产刷屏）",
     m_hyp_prose, {("S19", "WARN")})
case("T41 写端点结论仅由只读方法支撑（`方法:GET`）→ S17 WARN（E19 第二分支，"
     "原 S17 漏实现致 parity 缺口）", m_write_ro_only, {("S17", "WARN")})


# ---- 缺口 E/F/G + 缺口 J：假设 URL/去重/理由门禁 + 链式整链终结 ----
def _h(**kw):
    """构造一条已终结（not_tested 带归因，不触发 S19）的假设，便于隔离门禁信号。"""
    h = {"id": "H-01", "kind": "越权", "url": "/api/order",
         "rationale": "若导出接口未校验归属，则可遍历 orderId 导出他人订单",
         "channel": "B", "channel_raw": "B（业务语义：订单导出）",
         "source": "业务直觉", "status": "未测（需凭证，未构造）"}
    h.update(kw)
    return h


def m_s22_foreign_host(lg):
    """假设 URL 主机不在台账资产也不在授权范围 → S22 WARN（疑似 CP1 漏枚举资产）。"""
    lg["assets"][0]["hypotheses"] = [_h(url="https://foreign.example.com/api/order")]


def m_s23_dup(lg):
    """同主机 + 同形态 + 同路径的两条假设 → S23 WARN（疑似拆两行充数）。"""
    lg["assets"][0]["hypotheses"] = [
        _h(id="H-01", url="https://probe.example.com/api/order"),
        _h(id="H-02", url="https://probe.example.com/api/order"),
    ]


def m_s24_short_rationale(lg):
    """理由过短（<10 字）→ S24 WARN（逼出因果链）。"""
    lg["assets"][0]["hypotheses"] = [_h(rationale="越权")]


def m_chain_open(lg):
    """链式假设任一环节 open → 整链当 open（S19 FAIL，[x] 资产）。"""
    lg["assets"][0]["hypotheses"] = [
        _h(id="H-01", status="未验证", chain="H-02"),
        _h(id="H-02", status="已排除（网关 404 兜底，端点不可达）"),
    ]


def m_chain_closed_ok(lg):
    """链式假设整链终结（均终结）→ 不报链式 WARN。"""
    lg["assets"][0]["hypotheses"] = [
        _h(id="H-01", status="已排除（网关 404 兜底，端点不可达）", chain="H-02"),
        _h(id="H-02", status="已排除（网关 404 兜底，端点不可达）"),
    ]


case("T53 假设 URL 主机越出台账与授权域 → S22 WARN（CP1 漏枚举）",
     m_s22_foreign_host, {("S22", "WARN")})
case("T54 同主机+同形态+同路径两条假设 → S23 WARN（近重复充数）",
     m_s23_dup, {("S23", "WARN")})
case("T55 假设理由 <10 字 → S24 WARN（逼因果链）",
     m_s24_short_rationale, {("S24", "WARN")})
case("T56 链式假设环节 open → S19 FAIL（整链未终结，防拆链充数）",
     m_chain_open, {("S19", "FAIL")})
case("T57 链式假设整链终结 → S19 不报链式 WARN",
     m_chain_closed_ok, {("S19", "!WARN"), ("S19", "!FAIL")})


# ---- S35 部分证实的未闭合子面（partial = 全链唯一无下游兜底的结论态）----
def m_s35_bare_partial(lg):
    """裸「部分证实」——只说了一半、没说剩什么 → S35 FAIL（[x] 资产）。

    这就是「少测的合法外衣」：S19 放行 partial、S27 只管 refuted/not_tested、
    §5.1 四态没有它的槽位、复测不继承——整条链上没有一处要求它交代剩余面。
    """
    lg["assets"][0]["hypotheses"] = [_h(status="部分证实（oracle 存在，见 F-001）")]


def m_s35_facet_ok(lg):
    """写清剩余面且已归因（限流）→ S35 放行（src9 H-08 的真实形态）。"""
    lg["assets"][0]["hypotheses"] = [
        _h(status="部分证实（oracle 存在，见 F-001）；**限流未测 → 可利用性未证实**")]


def m_s35_no_reason(lg):
    """剩余面写了但没归因（「未证实可利用」）→ S35 WARN（少测与业务不适用不可区分）。"""
    lg["assets"][0]["hypotheses"] = [
        _h(status="部分证实（差异存在，见 F-001）；未证实可利用")]


def m_s35_multi_outcome(lg):
    """同时含 partial 与 refuted 两个结论性态 → S35 WARN（优先级静默吞掉一个）。"""
    lg["assets"][0]["hypotheses"] = [
        _h(status="部分证实（差异存在）；限流未测（rate_limited）；残留面已排除")]


case("T58 裸「部分证实」未写剩余面 → S35 FAIL（[x] 资产 · 已知缺口留在台账里）",
     m_s35_bare_partial, {("S35", "FAIL")})
case("T59 [合法] 部分证实 + 子面「限流未测」+ 已归因 → S35 放行（不误伤真实台账）",
     m_s35_facet_ok, {("S35", "!FAIL"), ("S35", "!WARN")})
case("T60 剩余面「未证实可利用」无归因 → S35 WARN（要求写清阻在哪）",
     m_s35_no_reason, {("S35", "WARN")})
case("T61 一句话含 partial 与 refuted 两个结论态 → S35 WARN（优先级吞掉一个）",
     m_s35_multi_outcome, {("S35", "WARN")})


# ---- S20 共享面簇（第 ③ 条重构）声明侧——进 CASES 以便 C13 计数守卫 ----
def _CL(members=("probe.example.com", "probe2.example.com"), conclusion="SAFE",
        fingerprint='req#7 reqhash:55f7d9e99b8e', note="", **kw):
    c = {"name": "edge-x", "kind": "网关/WAF", "members": list(members),
         "surface": "未知路径统一 404 页", "fingerprint": fingerprint,
         "conclusion": conclusion, "note": note}
    c.update(kw)
    return c


def m_cluster_ghost_member(lg):
    lg["clusters"] = [_CL(members=["probe.example.com", "ghost.example.com"])]


def m_cluster_no_conclusion(lg):
    lg["clusters"] = [_CL(conclusion="")]


def m_cluster_safe_no_fp(lg):
    lg["clusters"] = [_CL(fingerprint="")]


def m_cluster_one_member(lg):
    lg["clusters"] = [_CL(members=["probe.example.com"])]


def m_cluster_no_inherit(lg):
    lg["clusters"] = [_CL()]                    # 已判定 SAFE，但无成员标 inherit


case("T42 簇成员不在资产清单 → S20 FAIL（簇必须由真实资产组成，否则是凭空检测面）",
     m_cluster_ghost_member, {("S20", "FAIL")})
case("T43 簇无 conclusion → S20 FAIL（簇级结论必须给）",
     m_cluster_no_conclusion, {("S20", "FAIL")})
case("T44 簇结论 SAFE 但无严格指纹 → S20 FAIL（簇级结论同样要可重放）",
     m_cluster_safe_no_fp, {("S20", "FAIL")})
case("T45 簇只有 1 个成员 → S20 WARN（单主机不成共享面，应写进该资产段）",
     m_cluster_one_member, {("S20", "WARN")})
case("T46 簇已判定但无成员标 inherit → S20 WARN（簇级测一次即可，未继承＝同一面重复测）",
     m_cluster_no_inherit, {("S20", "WARN")})


# ---- S20 前置：备注用散文声明「同簇」而 clusters 未登记（不依赖证据导出的检测面）----
# 判据 ④ 的反推靠响应体哈希，只导 txt / 未抓两侧同路径时完全不触发；而「作者自己在备注里
# 写过同簇」是最硬的促声明信号，此前无人读取（实测 src9 备注写「同簇」、clusters 为 None，
# S20 零输出）。三条用例锁定新分支：会报 / 否定表述不报 / 已登记不报。
def m_share_note_undeclared(lg):
    lg["assets"][0]["note"] = "与 probe2 同为 AliyunOSS + 同应用（同簇）"
    lg["clusters"] = []


def m_share_note_negated(lg):
    lg["assets"][0]["note"] = "与 probe2 非同一后端，独立部署（不是同簇）"
    lg["clusters"] = []


def m_share_note_declared(lg):
    # 跨资产簇至少 2 个真实成员：复制一份同构资产（成员不在授权清单会另报 FAIL，与本用例无关）
    b = copy.deepcopy(lg["assets"][0])
    b["host"] = "probe2.example.com"
    lg["assets"].append(b)
    lg["authorized_scope"] = ["probe.example.com", "probe2.example.com"]
    lg["assets"][0]["note"] = "与 probe2 同簇"
    # 继承标记只认**资产侧矩阵行**（簇自述不算，见 cluster_inherit_refs），故写进行证据
    for a in lg["assets"]:
        row = (a.get("matrix") or [{}])[0]
        row["evidence"] = (str(row.get("evidence") or "") + " 共享面 inherit:edge-x").strip()
    lg["clusters"] = [_CL(members=["probe.example.com", "probe2.example.com"])]


case("T62 备注声明「同簇」但 clusters 为空 → S20 WARN（散文声明须落成结构化簇）",
     m_share_note_undeclared, {("S20", "WARN")})
case("T63 [合法] 备注写「非同一后端/不是同簇」→ S20 不报（否定表述不是声明信号）",
     m_share_note_negated, {("S20", "!WARN")})
case("T64 [合法] 备注声明同簇且 clusters 已登记该成员 → S20 不报（已落结构化）",
     m_share_note_declared, {("S20", "!WARN")})
# ---- S25 工具产出的候选须回浏览器复验（§3.1 双轨分工的机器防线）----
# 结构化路径与 E23 **同判据**（判据原语共用，本段只把资产还原成行）——
# 故此处既验「违规必报」也验「否定形态不误报」，与 E 段用例一一对应。
case("S25-1 工具阳性直接落库（段内无浏览器取证 req#）→ S25 FAIL",
     m_tool_candidate, {("S25", "FAIL")})
case("S25-2 [合法] 工具候选 + 段内有 req# 取证 → S25 不报",
     m_tool_candidate_rechecked, {("S25", "!FAIL")})
case("S25-3 [合法] 「未跑 sqlmap」不算工具候选 → S25 不报",
     m_tool_negated, {("S25", "!FAIL")})
case("S25-4 [合法] 「sqlmap 未发现注入点」是否定结果 → S25 不报",
     m_tool_result_negative, {("S25", "!FAIL")})

# ---- S8 类维度豁免（与 E15 同判据）----
case("S8-1 [合法] 类维度未测全带实质归因 → S8 类维度免比例判定(不报超限)",
     m_class_structural, {("S8", "!FAIL")})
case("S8-2 空壳归因(reason:需凭证)不豁免 → S8 仍报类维度超限",
     m_class_shell_reason, {("S8", "WARN")})
case("S8-3 零已测类不豁免(未开工≠结构性不可达) → S8 仍报类维度超限",
     m_class_zero_tested, {("S8", "WARN")})

# ---- S29 finding 分类坐标（CWE / CVSS 向量）----
CVSS_OK = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"
FND_COLS_10 = ["编号", "资产", "类型", "端点", "严重度(初判)",
               "证据指纹(req#/curl)", "状态", "关联假设", "CWE", "CVSS向量"]


def _mk_finding(lg, **kw):
    f = {"id": "F-001", "host": "probe.example.com", "kind": "缺 HSTS",
         "endpoint": "/api/order", "severity": "中",
         "fingerprint": "req#40 reqhash:abcd1234abcd1234", "status": "已验证",
         "hypotheses": "H-01", "cwe": "CWE-319", "cvss": CVSS_OK}
    f.update(kw)
    lg["fnd_cols"] = list(FND_COLS_10)
    lg["findings"] = [f]


case("S29-1 [合法] CWE 编号 + 完整 CVSS 向量 → S29 不报",
     lambda lg: _mk_finding(lg), {("S29", "!FAIL"), ("S29", "!WARN")})
case("S29-2 CVSS 写裸分数 → S29 FAIL（分数依赖环境、不可审计）",
     lambda lg: _mk_finding(lg, cvss="7.5"), {("S29", "FAIL")})
case("S29-3 CVSS 向量缺基指标（漏 PR）→ S29 FAIL（不完整向量算不出确定分值）",
     lambda lg: _mk_finding(lg, cvss="CVSS:3.1/AV:N/AC:H/UI:N/S:U/C:H/I:N/A:N"),
     {("S29", "FAIL")})
case("S29-4 CWE 写成非编号形态 → S29 FAIL",
     lambda lg: _mk_finding(lg, cwe="CWE-ABC"), {("S29", "FAIL")})
case("S29-5 CWE 留空（未声明无对应类）→ S29 WARN（留空 ≠ 声明）",
     lambda lg: _mk_finding(lg, cwe=""), {("S29", "WARN"), ("S29", "!FAIL")})
case("S29-6 [合法] CWE/CVSS 都写 `—` 显式声明 → S29 不报",
     lambda lg: _mk_finding(lg, cwe="—", cvss="—"), {("S29", "!WARN"), ("S29", "!FAIL")})
case("S29-7 无 CWE 列但「类型」列里写了 CWE → S29 WARN（机器不可消费）",
     lambda lg: (_mk_finding(lg, kind="未捕获异常（CWE-209）"),
                 lg.__setitem__("fnd_cols", FND_COLS_10[:8])),
     {("S29", "WARN")})

# S29 第二层：坐标**语义**（形态合法 ≠ 坐标正确）
case("S29-8 类型是 XSS、CWE 写 CWE-89（SQL 注入）→ S29 WARN（不属同一漏洞族）",
     lambda lg: _mk_finding(lg, kind="反射型 XSS", cwe="CWE-89", severity="低"),
     {("S29", "WARN"), ("S29", "!FAIL")})
case("S29-9 向量算 9.8（严重）但初判「低」→ S29 WARN（跨两档，向量与档位不能各说一套）",
     lambda lg: _mk_finding(lg, severity="低",
                            cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
     {("S29", "WARN"), ("S29", "!FAIL")})
case("S29-10 [合法] 向量算 9.8 且初判「严重」→ S29 不报（分值与档位自洽）",
     lambda lg: _mk_finding(lg, severity="严重",
                            cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
     {("S29", "!WARN"), ("S29", "!FAIL")})
case("S29-11 [合法] 初判「中低」+ 向量 5.9（中）→ 不报（半档写法属合理误差，不追杀一档差）",
     lambda lg: _mk_finding(lg, severity="中低"), {("S29", "!WARN"), ("S29", "!FAIL")})

# ---- S30 复测态（五态不可混 + 声称复测须有锚点）----
def _mk_retest(lg, val):
    """复测态只在**表里有「复测」列**时才判（复测轮加的列）——夹具必须带列。"""
    _mk_finding(lg, retest=val)
    lg["fnd_cols"] = list(FND_COLS_10) + ["复测"]


case("S30-1 [合法] 复测「已修复」带 req#+hash 锚点 → S30 不报",
     lambda lg: _mk_retest(lg, "已修复（req#40 reqhash:abcd1234abcd1234）"),
     {("S30", "!FAIL")})
case("S30-2 复测「已修复」无锚点 → S30 FAIL（修没修不可复核）",
     lambda lg: _mk_retest(lg, "已修复"), {("S30", "FAIL")})
case("S30-3 复测态写值域外的词 → S30 FAIL（五态不可混，不静默归入最近一档）",
     lambda lg: _mk_retest(lg, "大概修了吧"), {("S30", "FAIL")})
case("S30-4 复测「已复现」未指向旧轮 → S30 WARN（复现须说明是哪一轮的修复被推翻）",
     lambda lg: _mk_retest(lg, "已复现（req#40 reqhash:abcd1234abcd1234）"),
     {("S30", "WARN"), ("S30", "!FAIL")})
case("S30-5 [合法] 复测「未复测」→ S30 不报（未声称复测就不索要锚点）",
     lambda lg: _mk_retest(lg, "未复测"), {("S30", "!FAIL"), ("S30", "!WARN")})
case("S30-6 无「复测」列但状态列写「已修复」→ S30 WARN（复测结论塞进自由文本，不可机检）",
     lambda lg: _mk_finding(lg, status="已修复"), {("S30", "WARN"), ("S30", "!FAIL")})
case("S30-7 [合法] 无「复测」列且状态只有「已验证」→ S30 不报（首轮无复测语义，零噪声）",
     lambda lg: _mk_finding(lg), {("S30", "!FAIL"), ("S30", "!WARN")})

# ---- S31 ASVS 章节覆盖 ----
case("S31-1 类台账只覆盖 V14，其余章零覆盖且无交代 → S31 WARN",
     m_ok, {("S31", "WARN")})


def m_asvs_unmapped(lg):
    """未登记映射的 playbook → 章节覆盖率不可算 → S31 WARN。"""
    lg["assets"][0]["class_ledger"]["tested"] = [
        {"cls": "自造类", "playbook": "zz-unknown-playbook", "result": "已排除（req#40）"}]


case("S31-2 playbook 未登记 ASVS 章 → S31 WARN（覆盖率不可算）",
     m_asvs_unmapped, {("S31", "WARN")})


def m_asvs_explained(lg):
    """把零覆盖章逐个用 not_tested 交代 → 缺口清零，只剩黑盒结构性豁免。"""
    cl = lg["assets"][0]["class_ledger"]
    cl["not_tested"] = [
        {"cls": "会话管理", "playbook": "cookie-attributes", "reason": "无登录态可构造"},
        {"cls": "认证", "playbook": "authbypass-authentication-flaws", "reason": "无凭证且不测爆破"},
        {"cls": "访问控制", "playbook": "idor-broken-object-authorization", "reason": "无第二身份"},
        {"cls": "注入", "playbook": "sqli-sql-injection", "reason": "无参数入口"},
        {"cls": "错误处理", "playbook": "crlf-injection", "reason": "无日志入口"},
        {"cls": "数据保护", "playbook": "privacy-pii-disclosure", "reason": "仅被动观察"},
        {"cls": "通信", "playbook": "security-headers", "reason": "TLS 由网关层负责，不在授权面"},
        {"cls": "业务逻辑", "playbook": "business-logic-vulnerabilities", "reason": "无业务事务可操作"},
        {"cls": "文件资源", "playbook": "file-access-vuln", "reason": "无文件参数"},
        {"cls": "API", "playbook": "graphql-and-hidden-parameters", "reason": "无 GraphQL 端点"},
    ]


case("S31-3 [合法] 零覆盖章全部以 not_tested 交代 → S31 不再报缺口",
     m_asvs_explained, {("S31", "!WARN")})

# ---- S32 WSTG 类目覆盖（与 S31 同一套机制，换一根标准轴）----
def m_wstg_all(lg):
    """12 个 WSTG 类目全部有 tested playbook 落点 → 无缺口。"""
    pbs = [("信息收集", "spa-readonly-recon"), ("配置", "security-headers"),
           ("身份", "insecure-source-code-management"),
           ("认证", "authbypass-authentication-flaws"),
           ("授权", "api-authorization-and-bola"),
           ("会话", "jwt-oauth-token-attacks"), ("注入", "open-redirect"),
           ("错误处理", "privacy-pii-disclosure"), ("密码学", "insecure-source-code-management"),
           ("业务逻辑", "business-logic-vulnerabilities"), ("客户端", "open-redirect"),
           ("API", "api-authorization-and-bola")]
    lg["assets"][0]["class_ledger"]["tested"] = [
        {"cls": c, "playbook": p, "result": "已排除（req#40 reqhash:abcd1234abcd1234）"}
        for c, p in pbs]


def m_wstg_no_pb(lg):
    """类台账有条目但没有一条带 playbook 名 → 覆盖率不可算（不许静默当「全绿」）。"""
    lg["assets"][0]["class_ledger"]["tested"] = [
        {"cls": "会话码有效后功能面", "playbook": "", "result": "已排除（req#40）"}]


case("S32-1 类台账只测过安全响应头 → WSTG 其余类目零覆盖 → S32 WARN",
     m_ok, {("S32", "WARN")})
case("S32-2 [合法] 12 个 WSTG 类目均有 tested 落点 → S32 不报缺口",
     m_wstg_all, {("S32", "!WARN")})
case("S32-3 类台账有条目但无 playbook 名 → S32 WARN（覆盖率不可算，不等于全绿）",
     m_wstg_no_pb, {("S32", "WARN"), ("S32", "!FAIL")})


# ---- S1 台账骨架（schema 版本 / 资产非空）----
def m_schema_wrong(lg):
    """schema 版本不匹配 → S1 FAIL。

    判据是按 `LEDGER_SCHEMA` 这一版解释字段的：版本对不上时，下游每条判据都
    在读一份它不认识的字段集合，「全绿」只证明没有一项认出问题。
    """
    lg["schema"] = "ledger/v0.1"


def m_assets_empty(lg):
    """assets 为空 → S1 FAIL（空集全绿不是覆盖充分）。"""
    lg["assets"] = []


case("S1-1 ledger.schema 版本不匹配 → S1 FAIL（字段按版本解释，版本错则下游全误判）",
     m_schema_wrong, {("S1", "FAIL")})
case("S1-2 assets 为空 → S1 FAIL（空集全绿不等于覆盖充分）",
     m_assets_empty, {("S1", "FAIL")})


# ---- S16 第二身份证据（CP7：匿名 403 ≠ 他人态安全）----
def m_second_identity_missing(lg):
    """「他人」列有 VIOLATED 结论，但段内无 abTest / 双账号痕迹 → S16 FAIL。

    匿名会话拿到的拒绝与「他人态」拿到的拒绝不是同一件事——越权结论必须能
    指名两个身份，否则「403 所以安全」是未验证假设。
    """
    lg["assets"][0]["matrix"][0]["cells"]["他人"] = {"state": "VIOLATED", "evidence": FP}


def m_second_identity_ok(lg):
    """同上但段内有 abTest 双身份对照 → S16 放行（判据是「有没有第二身份」，不是「有没有 VIOLATED」）。"""
    lg["assets"][0]["matrix"][0]["cells"]["他人"] = {"state": "VIOLATED", "evidence": FP}
    lg["assets"][0]["ab_test"] = "abTest：会话A(匿名) 与 会话B(低权) 双会话对照"


case("S16-1 「他人」列 VIOLATED 但无第二身份证据 → S16 FAIL（403≠他人态安全）",
     m_second_identity_missing, {("S16", "FAIL")})
case("S16-2 [合法] 段内有 abTest 双会话对照 → S16 不报且给 PASS（合规须可见）",
     m_second_identity_ok, {("S16", "!FAIL"), ("S16", "PASS")})


# ---- S10/S16 的「被动出口」：中间态合规 / 整列留空（此前两者都零输出）----
# 与 legacy E17/E18 同源缺陷、须同口径：S10 缺 else 分支（段齐时三支全不命中）、
# S16 缺「整列留空」出口（与「正确标 blocked」同出口）。三条用例锁住新分支。
def m_soft_status(lg):
    lg["assets"][0]["status"] = "[~]"          # 中间态但系统性面已四类齐 → 该有 PASS


def m_other_col_blank(lg):
    # 真实台账是「匿名/低权/自己/他人/管理员」五列；BASE 只有两列，夹具须补出「自己」列，
    # 否则「该行做过登录态实测吗」无从判断（判据的前置数据缺失时不许静默——这里补数据）。
    a = lg["assets"][0]
    if "自己" not in a["roles"]:
        a["roles"].insert(2, "自己")
    for row in a["matrix"]:
        row["cells"]["他人"] = {"state": "", "evidence": None}
        row["cells"]["自己"] = {"state": "", "evidence": None}
    a["matrix"][0]["cells"]["自己"] = {"state": "SAFE", "evidence": FP}


def m_other_col_blocked(lg):
    for row in lg["assets"][0]["matrix"]:
        row["cells"]["他人"] = {"state": "blocked(需凭证)", "evidence": "缺第二账号会话"}


case("T65 [~] 资产系统性类四类全覆盖 → S10 PASS（此前三支全不命中、零输出）",
     m_soft_status, {("S10", "PASS"), ("S10", "!WARN"), ("S10", "!FAIL")})
case("T66 「自己」列有实测结论而「他人」列留空 → S16 WARN（此前与标 blocked 同出口）",
     m_other_col_blank, {("S16", "WARN")})
case("T67 [合法] 「他人」列全部 blocked(需凭证) → S16 PASS（合规做法须可见）",
     m_other_col_blocked, {("S16", "PASS"), ("S16", "!WARN")})


# ---- S36 资产可追溯（CP0「资产准入」的唯一机检承担者）----
# 判据挡的是「自造猜词表补 host」——此前只有文字纪律，而台账里多写一个 host 与
# 真实枚举来的在结构上完全同形，任何单账判据都看不出来。四个出口各一条用例。
def m_recon_unknown(lg):
    """资产 host 不在 recon 清单、note 也无来源声明 → S36 WARN 点名。"""
    lg["assets"][0]["host"] = "guessed.example.com"
    lg["authorized_scope"] = ["guessed.example.com"]
    lg["todo_preamble"] = ["> 授权范围（红线 #1 越界守卫 · E16）：guessed.example.com"]


def m_recon_exempt(lg):
    """同上但 note 显式声明 recon 外补充枚举 → S36 PASS（豁免须可见）。"""
    m_recon_unknown(lg)
    lg["assets"][0]["note"] = "recon 外补充枚举：业务方提供的测试域名，清单里没有"


def m_recon_private(lg):
    """全私网资产 → S36 PASS（外部 recon 枚举不适用，不是「跳过」）。"""
    lg["assets"][0]["host"] = "127.0.0.1"
    lg["authorized_scope"] = ["127.0.0.1"]
    lg["todo_preamble"] = ["> 授权范围（红线 #1 越界守卫 · E16）：127.0.0.1"]


case("T68 [合法] 资产 host 命中 sec-recon 清单 → S36 PASS",
     m_ok, {("S36", "PASS"), ("S36", "!WARN")})
case("T69 资产 host 不在 recon 清单且无来源声明 → S36 WARN（与自造猜词表不可区分）",
     m_recon_unknown, {("S36", "WARN"), ("S36", "!PASS")})
case("T70 [合法] recon 外补充枚举已显式声明 → S36 PASS（豁免须可见）",
     m_recon_exempt, {("S36", "PASS"), ("S36", "!WARN")})
case("T71 [合法] 全私网资产 → S36 PASS（外部 recon 不适用，非跳过）",
     m_recon_private, {("S36", "PASS"), ("S36", "!WARN")})


# ---- S26 CP5「已证实」须可追溯（E24 的结构化路径）----
def m_cp5_hit_untraceable(lg):
    """表外条目结论「已证实」但无 F-NNN / 假设 / req# / 指纹 → S26 FAIL。

    判据只判**可追溯性**不判「是不是漏洞」：加固项（版本泄露、token 存 localStorage）
    本就不该产 finding，但仍须能被第三方复核。
    """
    lg["assets"][0]["cp5"][0]["status"] = "已证实"


def m_cp5_hit_traceable(lg):
    """同上但带可重放 req# → S26 放行。"""
    lg["assets"][0]["cp5"][0]["status"] = "已证实（req#40）"


case("S26-1 表外条目「已证实」但无可追溯落点 → S26 FAIL（不可复核、无法回流路线图）",
     m_cp5_hit_untraceable, {("S26", "FAIL")})
case("S26-2 [合法] 「已证实」带 req# 可重放锚点 → S26 不报",
     m_cp5_hit_traceable, {("S26", "!FAIL")})

fails = []
print("=" * 78)
for name, mutate, expect in CASES:
    lg = copy.deepcopy(BASE)
    mutate(lg)
    # v20 S15 分级后默认夹具自带合法导出（按台账实际 req# 动态生成）——合法样例
    # 本就该有可对账证据（[x] + 有 req# 引用 + 无导出 = S15 FAIL 是设计内门禁）。
    # S15 三态分级用例（s15_checks）自行控制 items，不走此默认。
    _ctx = {"evidence_items": [{"reqId": rid,
                                "fpLine": 'curl "https://probe.example.com/a" → 200 '
                                          'req#%d reqhash:abcd1234abcd1234' % rid}
                               for rid in sorted(L._ledger_req_ids(lg))],
            # S36：合法夹具的 host 本就该来自 sec-recon 清单 → 注入一份含它的最小
            # 清单（不落盘，避免把测试绑死在某次真实枚举上）。日期取 3 天前。
            "recon": ({"probe.example.com"}, _recon_time(3), [])}
    got = _codes(lg, _ctx)
    nfail = sum(1 for x in L.validate(lg, _ctx) if x["level"] == "FAIL")
    pos = {c for c in expect if not c[1].startswith("!")}
    neg = {(c[0], c[1][1:]) for c in expect if c[1].startswith("!")}
    if not expect:
        ok = nfail == 0
        bad = "合法样例却有 %d 个 FAIL：%s" % (
            nfail, [x for x in L.validate(lg) if x["level"] == "FAIL"][:2])
    else:
        ok = pos <= got and not (neg & got)
        bad = "期望 %s 未报出 或 禁项 %s 出现；实际 %s" % (
            sorted(pos), sorted(neg), sorted(c for c in got if c[1] != "PASS"))
    print(("%s  | %s" % ("PASS" if ok else "MISS", name)))
    if not ok:
        fails.append(name)
        print("      >> " + bad)

# ---- S36 边界出口：没清单 / 清单过期 / 清单无日期戳 ----
# 这三支的断言形态与「会报红」相反：验的是**有输出**。它们的失败模式不是误报，而是
# 静默——「没判」与「判过没问题」在输出上完全相同，而 S36 的前提（recon 产出）恰好
# 不在标准台账目录里，静默退化的概率极高。
print("=" * 78)


def _s36(ctx_extra):
    ctx = dict(ctx_extra)
    return [(x["level"], x["msg"]) for x in L.validate(copy.deepcopy(BASE), ctx)
            if x["code"] == "S36"]


for _label, _ctx36, _needle in [
    ("S36-a 无 recon 产出 → WARN「不可算」（不是 PASS，也不是沉默）",
     {"dir": None}, "未找到 sec-recon 产出"),
    ("S36-b recon 清单超 30 天 → WARN 时效（过期地图不行军）",
     {"recon": ({"probe.example.com"}, _recon_time(40), [])}, "阈值 30 天"),
    ("S36-c recon 清单无日期戳 → WARN 时效不可算（§5.5 视为过期）",
     {"recon": ({"probe.example.com"}, None, [])}, "无日期戳"),
]:
    _got = _s36(_ctx36)
    _ok = any(lv == "WARN" and _needle in msg for lv, msg in _got)
    print(("%s  | %s" % ("PASS" if _ok else "MISS", _label)))
    if not _ok:
        fails.append(_label)
        print("      >> 期望 WARN 含 %r，实际 %s" % (_needle, [lv for lv, _ in _got] or "无任何输出"))

# ---- S20 共享面簇（第 ③ 条重构：跨资产共享面从结构性不可见变可见）----
# 声明侧 + 反推侧，且反推侧必须验「两类伪等价被挡住」（这是本段的实质价值）。
print("=" * 78)


import import_ledger as IL                                    # noqa: E402


def _two_asset():
    """两个真实资产的台账——跨资产簇至少需要 2 个成员。

    两台资产的 note 都带**CP8 核查结论**（非同簇）：否则「2 资产 + 无 clusters +
    无核查痕迹」会触发 S20 的「CP8 未判」出口，与本组用例要测的**反推判据**
    混在一起（一个夹具里两个信号，报红时看不出是哪条判据失守）。
    """
    lg = copy.deepcopy(BASE)
    b = copy.deepcopy(BASE["assets"][0])
    b["host"] = "probe2.example.com"
    b["note"] = "已核查与 probe.example.com 非同簇：响应体哈希与证书签发者均不同"
    lg["assets"].append(b)
    lg["assets"][0]["note"] = "已核查与 probe2.example.com 非同簇：响应体哈希与证书签发者均不同"
    lg["authorized_scope"] = ["probe.example.com", "probe2.example.com"]
    lg["todo_preamble"] = ["> 授权范围（红线 #1 越界守卫 · E16）：probe.example.com、probe2.example.com"]
    return lg


def _s20(lg, items=None):
    ctx = {"evidence_items": items} if items is not None else None
    return {(x["code"], x["level"]) for x in L.validate(lg, ctx)}


SHA_REAL = "aa" * 32
EV_SHARED = [
    {"respSha256": SHA_REAL,
     "fpLine": 'curl "https://probe.example.com/api/health" → 200 req#11 reqhash:111111'},
    {"respSha256": SHA_REAL,
     "fpLine": 'curl "https://probe2.example.com/api/health" → 200 req#12 reqhash:222222'},
]
s20_checks = []


def _s20_case(label, lg, want_pos, want_neg=()):
    got = _s20(lg[0], lg[1])
    bad = sorted(c for c in got if c[0] == "S20")
    ok = set(want_pos) <= got and not (set(want_neg) & got)
    s20_checks.append((label, ok))
    if not ok:
        s20_checks.append((f"   >> 期望 {sorted(want_pos)} 禁 {sorted(want_neg)}，实际 S20={bad}", False))


lg2 = _two_asset()
# 合法声明：2 成员 / 结论 SAFE 带严格指纹 / 成员已标 inherit → S20 静默（合法必放行）
lg2["clusters"] = [_CL()]
lg2["assets"][0]["matrix"][0]["evidence"] = FP + " inherit:edge-x"
_s20_case("S20-1 合规共享面簇（2 成员 · SAFE 带严格指纹 · 成员已 inherit）→ S20 零报",
          (lg2, None), ())

lg2c = _two_asset()
_s20_case("S20-2 反推正例：两主机**同路径**同哈希且该哈希在各方只对该路径出现 → S20 WARN"
          "（真正的共享后端层）", (lg2c, EV_SHARED), [("S20", "WARN")])

lg2d = _two_asset()
_ev_catchall = EV_SHARED + [
    {"respSha256": SHA_REAL,
     "fpLine": 'curl "https://probe.example.com/nonexistent-canary.txt" → 404 req#13 reqhash:333333'}]
_s20_case("S20-3 反推负例 A：同哈希在同一主机命中 ≥2 条不同路径（**兜底页**）→ S20 不报"
          "（openresty/nginx 同款默认页逐字节相同是伪等价）",
          (lg2d, _ev_catchall), (), [("S20", "WARN")])

lg2e = _two_asset()
_ev_empty = [
    {"respSha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
     "failed": True, "fpLine": 'curl "https://probe.example.com/a" → 302 req#21 reqhash:444444'},
    {"respSha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
     "failed": True, "fpLine": 'curl "https://probe2.example.com/a" → 302 req#22 reqhash:555555'},
]
_s20_case("S20-4 反推负例 B：**空响应体哈希**（未采到响应体，sha256(空)=e3b0c442…）跨主机同值"
          "→ S20 不报（退化哈希不是共享层证据）",
          (lg2e, _ev_empty), (), [("S20", "WARN")])

# 状态码排除：网关对多主机齐刷同一个 502，响应体逐字节相同是**网关自己的错误页**，
# 不是「这些资产共享后端」。failed 只标「有没有拿到响应」，502 也算拿到了。
lg2f = _two_asset()
SHA_502 = "bb" * 32
_ev_502 = [
    {"respSha256": SHA_502, "status": 502, "failed": False,
     "fpLine": 'curl "https://probe.example.com/api/health" → 502 req#31 reqhash:aaaa1111'},
    {"respSha256": SHA_502, "status": 502, "failed": False,
     "fpLine": 'curl "https://probe2.example.com/api/health" → 502 req#32 reqhash:bbbb2222'},
    {"respSha256": SHA_502, "status": 502, "failed": False,
     "fpLine": 'curl "https://probe3.example.com/api/health" → 502 req#33 reqhash:cccc3333'},
]
_s20_case("S20-11 反推负例 C：三主机同路径同哈希且状态全 502 → S20 不报"
          "（同一网关的错误页是公共组件，不是共享后端层）",
          (lg2f, _ev_502), (), [("S20", "WARN")])

# 同一个哈希改成 200 → 必须照判（排除只针对非成功状态，不许把真共享面一起放过）
_ev_200 = [dict(it, status=200) for it in _ev_502]
lg2g = _two_asset()
_s20_case("S20-12 同 S20-11 但状态改 200 → S20 WARN 照报（排除项不得把真共享面一起放过）",
          (lg2g, _ev_200), [("S20", "WARN")])

# 302：登录页跳根是通用跳转页，同框架站点必然同字节（pikachu39 的真实误报形态）
_ev_302 = [dict(it, status=302) for it in _ev_502]
lg2h = _two_asset()
_s20_case("S20-13 反推负例 D：同哈希状态全 302（登录页跳根等通用跳转页）→ S20 不报"
          "（3xx 不是共享后端证据）",
          (lg2h, _ev_302), (), [("S20", "WARN")])

# ---- S20 出口：CP8「未判」与「判过、无共享面」必须可辨 ----
# 这条出口存在的理由：S20 此前只有三个入口（有 `clusters` / note 写了同簇 / 证据里
# 跨主机同路径同哈希）。三者都不成立时零输出——于是「已核查、确实无共享面」与
# 「压根没做 CP8」输出完全等价（零 S20 行 + 结论 FAIL 0）。实测 src6（8 资产）/
# src7（3）/ src8（6）的 `clusters` 全空、note 无共享面表述、S20 零输出，其中
# src8 的 `ipgkms` 根 302 → `ipgpassport` 的 CAS 是白盒可见的 SSO 共享面。
# 四个分支必须互相可分：错一个，就有两种情形重新变成不可辨。
def _s20_msgs(lg, items=None):
    ctx = {"evidence_items": items} if items is not None else None
    return [x for x in L.validate(lg, ctx) if x["code"] == "S20"]


def _no_cp8(lg):
    """擦掉 `_two_asset` 预置的核查痕迹——模拟「压根没走 CP8 这一步」。"""
    for a in lg["assets"]:
        a["note"] = "匿名面已测（req#11）"


lg3a = _two_asset()
_no_cp8(lg3a)
_m3a = _s20_msgs(lg3a)
s20_checks += [
    ("S20-14 [出口] 2 个公网资产、无 clusters、无核查记录 → WARN 且措辞是「未判」"
     "（不是「无共享面」——两者不可辨正是这条出口要消灭的）",
     any(m["level"] == "WARN" and "未判" in m["msg"] for m in _m3a)),
    ("S20-15 [出口] 该 WARN 给出两种可执行收尾（声明 clusters / note 写非同簇）"
     "——只说「未判」等于把问题原样退回给执行者",
     any("clusters" in m["msg"] and "非同簇" in m["msg"] for m in _m3a)),
]

lg3b = _two_asset()
_m3b = _s20_msgs(lg3b)
s20_checks += [
    ("S20-16 [出口] note 写了「非同簇」→ PASS 已核查（否定表述是**核查结论**，"
     "不是「未做」；原实现把它当噪声丢弃）",
     any(m["level"] == "PASS" and "非同簇" in m["msg"] for m in _m3b)),
]

lg3c = _two_asset()
lg3c["clusters"] = [_CL()]
for _a in lg3c["assets"]:
    _row = (_a.get("matrix") or [{}])[0]
    _row["evidence"] = (str(_row.get("evidence") or "") + " 共享面 inherit:edge-x").strip()
_m3c = _s20_msgs(lg3c)
s20_checks += [
    ("S20-17 [出口] 有 clusters → PASS 已逐簇校验（合规也给输出，不静默）",
     any(m["level"] == "PASS" and "逐簇校验" in m["msg"] for m in _m3c)),
]

lg3d = copy.deepcopy(BASE)                       # 单资产
_m3d = _s20_msgs(lg3d)
s20_checks += [
    ("S20-18 [出口] 单资产 → PASS 不适用（单主机不成跨资产共享面，不是跳过）",
     any(m["level"] == "PASS" and "不适用" in m["msg"] for m in _m3d)),
]

# unwrap_evidence：JSON-RPC 信封 + BOM 的导出必须被解析（原实现只认顶层 items → 静默空集）
_ev_dir = Path(tempfile.mkdtemp(prefix="ledgerlib_ev_"))
try:
    import evidence_recheck as EVR                               # noqa: E402
    _inner = {"jsonrpc": "2.0", "id": 1,
              "result": {"count": 1, "items": [{"reqId": 5, "respSha256": SHA_REAL,
                                                "fpLine": 'curl "https://probe.example.com/x" → 200'}]}}
    (_ev_dir / "evidence_x.json").write_text("\ufeff" + json.dumps(_inner, ensure_ascii=False),
                                             encoding="utf-8")
    # v20：txt 形态导出（secbrowser fp/curl 导出即此形；src6/src7 真实导出为 txt）
    (_ev_dir / "evidence_x.txt").write_text(
        'curl "https://probe.example.com/x" → 200 req#5 reqhash:abcd1234abcd1234\n',
        encoding="utf-8")
    _got_items = L.find_evidence_items(_ev_dir)
    s20_checks += [
        ("S20-5 JSON-RPC 信封导出（items 嵌在 result 里）能被 find_evidence_items 解出"
         "（原实现只认顶层 items → src6/src7 全程静默空集）",
         any(isinstance(x, dict) and x.get("reqId") == 5 for x in _got_items)),
        ("S20-6 导出文件带 UTF-8 BOM 仍可解析（`utf-8` 直读会让 json.loads 抛错被 except 吞掉）",
         bool(_got_items) and _got_items[0].get("reqId") == 5),
        ("S20-7 解包真相源单一：evidence_recheck._unwrap_export 与 ledgerlib.unwrap_evidence 同判",
         EVR._unwrap_export(_inner)[0] == L.unwrap_evidence(_inner)[0]),
        # v20：find_evidence_items 须认 txt 导出（原只扫 .json → 纯 txt 台账在 S15
        # 判「无导出」而 E13 能对账，E⊆S 对等裂口；src6/src7 真形即 txt）
        ("S20-8 find_evidence_items 识别 txt 导出（fpLine 行）——纯 txt 台账 S15 可对账",
         sorted(x["reqId"] for x in L.find_evidence_items(_ev_dir) if isinstance(x.get("reqId"), int)) == [5]),
    ]
finally:
    shutil.rmtree(_ev_dir, ignore_errors=True)

# 簇段三态往返保真：渲染 → 回导 → 再渲染必须**逐字符**一致（S0 漂移守卫的前提）
_cl = Path(tempfile.mkdtemp(prefix="ledgerlib_cl_"))
try:
    _lg = _two_asset()
    _lg["clusters"] = [_CL(note="两站同一边缘层，已一次测透")]
    _lg["cluster_preamble"] = ["本段仅在有跨资产共享面时写；无则整段删除。"]
    (_cl / "ledger.json").write_text(json.dumps(_lg, ensure_ascii=False, indent=2),
                                     encoding="utf-8")
    _lg["coverage_tail"] = []
    L.render_and_write(_cl, _lg)
    _md1 = (_cl / "coverage.md").read_text(encoding="utf-8")
    IL.run(str(_cl))
    _back = json.loads((_cl / "ledger.json").read_text(encoding="utf-8"))
    s20_checks += [
        ("S20-8 簇段回导：名称/种类/成员/结论/note 全字段还原",
         _back["clusters"][0]["name"] == "edge-x"
         and _back["clusters"][0]["members"] == ["probe.example.com", "probe2.example.com"]
         and _back["clusters"][0]["note"] == "两站同一边缘层，已一次测透"),
        ("S20-9 簇 note（段内 `>` 行）不得被切尾注吞掉：coverage_tail 保持空",
         not _back.get("coverage_tail")),
        ("S20-10 簇段渲染→回导→再渲染逐字符一致（S0 漂移守卫前提）",
         L.render_coverage(_back) == _md1),
    ]
finally:
    shutil.rmtree(_cl, ignore_errors=True)

for label, ok in s20_checks:
    print(("%s  | %s" % ("PASS" if ok else "MISS", label)))
    if not ok:
        fails.append(label)

# ---- v20：S15 无证据导出时的状态分级（与 E13 对等；治上游 #54「path 不落盘」暴露的
# 「无门禁检查被引用证据文件是否存在」盲区——带着零对账证据即可标 [x]）----
print("=" * 78)
s15_checks = []


def _s15_case(label, lg, items, want_pos=(), want_neg=(("S15", "FAIL"),)):
    ctx = {"evidence_items": items} if items is not None else None
    got = {(x["code"], x["level"]) for x in L.validate(lg, ctx)}
    bad = sorted(c for c in got if c[0] == "S15")
    ok = set(want_pos) <= got and not (set(want_neg) & got)
    s15_checks.append((label, ok))
    if not ok:
        s15_checks.append((f"   >> 期望 {sorted(want_pos)} 禁 {sorted(want_neg)}，实际 S15={bad}", False))


# S15-1：[x] + req# 引用 + 无导出 → FAIL（完成态声明必须指纹可对账）
lg_s1 = copy.deepcopy(BASE)
_s15_case("S15-1 [x] 引用 req# 但无证据导出 → S15 FAIL（完成态声明必须指纹可对账）",
          lg_s1, [], [("S15", "FAIL")], ())

# S15-2：非 [x] + req# + 无导出 → WARN 不 FAIL（进行中资产尚未落盘属预期）
lg_s2 = copy.deepcopy(BASE)
lg_s2["assets"][0]["status"] = "[~]"
_s15_case("S15-2 [~] 引用 req# 但无导出 → S15 WARN 不 FAIL（进行中尚未落盘属预期）",
          lg_s2, [], [("S15", "WARN")], (("S15", "FAIL"),))

# S15-3：[x] + 零 req# 引用 + 无导出 → 不凭空索要（matrix evidence 与假设 status 双清）
lg_s3 = copy.deepcopy(BASE)
for _row in lg_s3["assets"][0]["matrix"]:
    _row["evidence"] = ""
lg_s3["assets"][0]["hypotheses"][0]["status"] = "已排除（与不存在路径 canary 同响应体哈希）"
lg_s3["assets"][0]["class_ledger"]["tested"][0]["result"] = "已排除（CSP/HSTS/XCTO 齐全）"
_s15_case("S15-3 [x] 零 req# 引用且无导出 → S15 不报（不凭空索要）",
          lg_s3, [], (), (("S15", "FAIL"), ("S15", "WARN")))

for label, ok in s15_checks:
    print(("%s  | %s" % ("PASS" if ok else "MISS", label)))
    if not ok:
        fails.append(label)

# ---- S37 四个出口：执行侧域一致性（混入本地目标 / 仅公网第三方 / 无 URL / 无导出）----
# 断言形态与「会报红」相反的那几条：验的是**有输出且结论正确**——「不判」与「判过没问题」
# 在输出上必须可分，否则越界守卫会静默失效（它就是靠这种静默活下来的）。
print("=" * 78)
s37_checks = []


def _s37_case(label, lg, items, want_pos, want_neg=()):
    ctx = {"evidence_items": items,
           "recon": ({"probe.example.com"}, _recon_time(3), [])}
    got = {(x["code"], x["level"]) for x in L.validate(lg, ctx)}
    ok = set(want_pos) <= got and not (set(want_neg) & got)
    s37_checks.append((label, ok))
    if not ok:
        s37_checks.append((f"   >> 期望 {sorted(want_pos)} 禁 {sorted(want_neg)}，"
                           f"实际 S37={sorted(c for c in got if c[0] == 'S37')}", False))


def _ev(*urls):
    """按 URL 生成证据 items（fpLine 走 curl 形态——真实导出的主流形态）。"""
    return [{"reqId": i + 1,
             "fpLine": 'curl "%s" → 200 req#%d reqhash:abcd1234abcd1234' % (u, i + 1)}
            for i, u in enumerate(urls)]


_lgs37 = copy.deepcopy(BASE)
_s37_case("S37-1 证据混入本地靶场 host（授权域为公网）→ WARN 点名目标混用",
          _lgs37, _ev("https://probe.example.com/a", "http://127.0.0.1/lab/index.php"),
          [("S37", "WARN")])
_s37_case("S37-2 越界 host 全是公网第三方（CDN/字体）→ PASS 且不报（零误报区）",
          _lgs37, _ev("https://probe.example.com/a", "https://cdn.example.test/f.css"),
          [("S37", "PASS")], (("S37", "WARN"),))
_s37_case("S37-3 有导出但一条 URL 都没有（只有 req# 摘要）→ WARN「不可算」",
          _lgs37, [{"reqId": 1, "fpLine": "req#1"}], [("S37", "WARN")])
_s37_case("S37-4 无证据导出 → PASS 说明不适用（导出缺失归 S15 判，不在这里重复报）",
          _lgs37, [], [("S37", "PASS")], (("S37", "WARN"),))
_s37_case("S37-5 全部 host 落在授权域内 → PASS",
          _lgs37, _ev("https://probe.example.com/a", "https://probe.example.com/b"),
          [("S37", "PASS")], (("S37", "WARN"),))
for label, ok in s37_checks:
    print(("%s  | %s" % ("PASS" if ok else "MISS", label)))
    if not ok:
        fails.append(label)

# ---- S38 族扫冒充逐台深测（与 E26 同判据，须 ctx["dir"] 落盘探针导出）----
# 断言形态与 s37 同：会报 / 处置说清 / 合法形态不报 / 无导出「未判 ≠ 通过」。
# S38 与 S20 互补：S20 管「同簇须声明+成员继承」，S38 管「批量探针不得冒充单台 [x]」。
print("=" * 78)
s38_checks = []
_tmp38 = Path(tempfile.mkdtemp(prefix="s38_"))
try:
    _FAM = ["probe.example.com", "a.example.com", "b.example.com",
            "c.example.com", "d.example.com", "e.example.com"]
    _PATHS = ["/", "/api/a", "/api/b"]
    (_tmp38 / "probe").mkdir()
    (_tmp38 / "probe" / "fam.json").write_text(json.dumps(
        [{"host": h, "recs": [{"path": p, "status": 404, "reqId": i}
                              for i, p in enumerate(_PATHS)]} for h in _FAM],
        ensure_ascii=False), encoding="utf-8")

    def _s38_case(label, lg, want_pos, want_neg=(), probe=True, tmp=None):
        t = tmp or _tmp38
        if not probe and (t / "probe").exists():
            shutil.rmtree(t / "probe")
        got = {(x["code"], x["level"]) for x in L.validate(lg, {"dir": t})}
        ok = set(want_pos) <= got and not (set(want_neg) & got)
        s38_checks.append((label, ok))
        if not ok:
            print("      got 含 S38 的项：", [x for x in L.validate(lg, {"dir": t})
                                              if x["code"] == "S38"])

    _lg_x = copy.deepcopy(BASE)
    _lg_x["assets"][0]["host"] = "probe.example.com"
    _lg_x["assets"][0]["status"] = "[x]"
    _lg_x["clusters"] = []
    _s38_case("S38-1 单台 [x] 落在 6 台×3 路径族扫簇内且未挂簇 → S38 FAIL",
              _lg_x, {("S38", "FAIL")}, ())
    _msg = [x["msg"] for x in L.validate(copy.deepcopy(_lg_x), {"dir": _tmp38})
            if x["code"] == "S38"]
    s38_checks.append(("S38-2 FAIL 点名单台 host 与路径数，并给处置（落簇/本机指纹）",
                       bool(_msg) and "probe.example.com" in _msg[0]
                       and "3 条" in _msg[0] and "簇" in _msg[0] and "指纹" in _msg[0]))

    _lg_cl = copy.deepcopy(_lg_x)
    _lg_cl["clusters"] = [{"name": "openapi 族", "kind": "网关", "members": _FAM,
                           "surface": "3 路径批量探针", "fingerprint": "",
                           "conclusion": "not_tested(批量族扫)", "note": ""}]
    _s38_case("S38-3 族扫成员挂在结构化簇下（成员继承）→ 不判冒充",
              _lg_cl, set(), {("S38", "FAIL")})

    _lg_no = copy.deepcopy(_lg_x)
    _t_no = Path(tempfile.mkdtemp(prefix="s38_no_"))   # 干净目录：无任何探针导出
    _s38_case("S38-4 无探针导出 → WARN「未判 ≠ 通过」（不凭空 FAIL）",
              _lg_no, {("S38", "WARN")}, {("S38", "FAIL")}, tmp=_t_no)
    shutil.rmtree(_t_no, ignore_errors=True)

    _lg_out = copy.deepcopy(_lg_x)
    _lg_out["assets"][0]["host"] = "z.example.com"     # 不在簇内
    _s38_case("S38-5 [x] host 不在族扫簇内 → 不判", _lg_out, set(), {("S38", "FAIL")})
finally:
    shutil.rmtree(_tmp38, ignore_errors=True)
for label, ok in s38_checks:
    print(("%s  | %s" % ("PASS" if ok else "MISS", label)))
    if not ok:
        fails.append(label)

# ---- S39 最强模式四维落盘（不计成本模式的可判性）----
# 断言形态：合规四维放行 / 缺维报 / 自造维度报 / done 无落点报 /
# 非 done 无归因报 / [x] 与 not_tested 互斥报 / 重复维度报。
# 判据的意义：常规门禁只守「账写对了吗」，没有一条守「投入够不够深」——
# 「不计成本」若不可判，它就只是一句口头承诺。
print("=" * 78)
s39_checks = []


def _s39_case(label, lg, want_pos, want_neg=()):
    got = {(x["code"], x["level"]) for x in L.validate(lg)}
    ok = set(want_pos) <= got and not (set(want_neg) & got)
    s39_checks.append((label, ok))
    if not ok:
        s39_checks.append((f"   >> 期望 {sorted(want_pos)} 禁 {sorted(want_neg)}，"
                           f"实际 S39={sorted(c for c in got if c[0] == 'S39')}", False))


# 四维各自的**合法落点**：每维指向它真正产出的那类实体（S39 的维度专属判据）。
# 注意四者互不相同——若四维都写同一个 `req#40`，新判据会判「共用落点」，
# 那正是本判据要抓的形式主义（见 `_strong_dim_check` 的对照表）。
_STRONG_EVIDENCE = {
    "多视角独立假设": "H-01、H-02 四视角各出（业务语义/参数特征/序列状态/证伪审计）",
    "全量端点台账": "req#40 reqhash:abcdef123456",
    "模式扩散": "F-001 已扩散至同类 delete 端点",
    "多轮对抗证伪": "第 2 轮反例复审推翻 H-03（req#61）",
}


def _strong_lg(status="[x]", dims=None):
    """声明最强模式的台账；`dims` 缺省给四维全 done + 各自的合法落点（合规基线）。

    夹具必须让四维落点**各指向不同类型的实体**，否则「合规基线」本身就是形式主义的
    样本——旧夹具四维同写 `req#40`，新判据一上线就把自己的基线判红了（那是对的）。
    """
    lg = copy.deepcopy(BASE)
    a = lg["assets"][0]
    a["status"] = status
    a["mode"] = "strongest"
    # 「多视角独立假设」要求 ≥2 个**真实存在**的假设编号；「对抗证伪」要求引用
    # `refuted` 的假设——基线补两条假设与一条 finding，让四维落点都有实体可挂。
    a["hypotheses"] = [
        {"id": "H-01", "kind": "越权", "url": "/api/order",
         "rationale": "若导出接口未校验归属，则可遍历导出他人订单",
         "channel": "B", "channel_raw": "B（业务语义：订单导出）",
         "source": "业务直觉", "class": "安全响应头",
         "status": "已排除（与不存在路径 canary 同响应体哈希；req#40）"},
        {"id": "H-02", "kind": "越权", "url": "/api/order/9",
         "rationale": "若写端点不校验归属，则改他人订单归属可越权",
         "channel": "B", "channel_raw": "B（业务语义：订单归属）",
         "source": "业务直觉", "class": "安全响应头",
         "status": "已证实（见 F-001）"},
        {"id": "H-03", "kind": "越权", "url": "/api/order/9",
         "rationale": "若删除端点不校验归属，则可删他人订单",
         "channel": "B", "channel_raw": "B（业务语义：删除归属）",
         "source": "业务直觉", "class": "安全响应头",
         "status": "已排除（第二身份对比同响应；req#41）"},
    ]
    lg["findings"] = [{"id": "F-001", "host": "probe.example.com", "kind": "越权写",
                       "endpoint": "/api/order/9", "severity": "中",
                       "fingerprint": "req#41 reqhash:abcdef123456",
                       "status": "已验证", "hypotheses": "H-02",
                       "cwe": "CWE-639", "cvss": "—", "retest": "未复测"}]
    a["strongest"] = dims if dims is not None else [
        {"dim": d, "scope": "全资产", "state": "done",
         "evidence": _STRONG_EVIDENCE[d]} for d in L.STRONG_DIM_KEYS]
    return lg


_s39_case("S39-1 四维全 done 且带严格指纹 → 零报（合法必放行）",
          _strong_lg(), set(), {("S39", "FAIL"), ("S39", "WARN")})

_s39_case("S39-2 缺一维（模式扩散未落盘）→ FAIL（四维是兑现清单，缺维即名不副实）",
          _strong_lg(dims=[{"dim": d, "scope": "-", "state": "done",
                            "evidence": _STRONG_EVIDENCE[d]}
                           for d in L.STRONG_DIM_KEYS[:3]]),
          {("S39", "FAIL")})

_s39_case("S39-3 自造维度（不在四维枚举）→ WARN 且不当作已覆盖",
          _strong_lg(dims=[{"dim": "多测五十遍", "scope": "-", "state": "done",
                            "evidence": "req#40 reqhash:abcdef123456"}]),
          {("S39", "WARN"), ("S39", "FAIL")})

_s39_case("S39-4 done 但无可复核落点（只写「做了」）→ FAIL（做了与没做不可分辨）",
          _strong_lg(dims=[{"dim": d, "scope": "全资产", "state": "done",
                            "evidence": "已做"} for d in L.STRONG_DIM_KEYS]),
          {("S39", "FAIL")})

_s39_case("S39-5 not_tested 未写阻在哪 → WARN（不适用要说明，否则与漏做同形）",
          _strong_lg(status="[~]", dims=[
              {"dim": d, "scope": "-", "state": "not_tested" if i == 0 else "done",
               "evidence": "" if i == 0 else _STRONG_EVIDENCE[d]}
              for i, d in enumerate(L.STRONG_DIM_KEYS)]),
          {("S39", "WARN")})

_s39_case("S39-6 标 [x] 却有维度 not_tested → FAIL（未做与已测透互斥）",
          _strong_lg(dims=[
              {"dim": d, "scope": "-", "state": "not_tested" if i == 0 else "done",
               "evidence": "不适用：本资产无同类端点" if i == 0
               else _STRONG_EVIDENCE[d]}
              for i, d in enumerate(L.STRONG_DIM_KEYS)]),
          {("S39", "FAIL")})

_s39_case("S39-7 同一维度重复两行 → WARN（哪行是结论不可判）",
          _strong_lg(dims=[{"dim": d, "scope": "-", "state": "done",
                            "evidence": _STRONG_EVIDENCE[d]}
                           for d in L.STRONG_DIM_KEYS] + [
              {"dim": L.STRONG_DIM_KEYS[0], "scope": "-", "state": "done",
               "evidence": _STRONG_EVIDENCE[L.STRONG_DIM_KEYS[0]]}]),
          {("S39", "WARN")})

_s39_case("S39-8 未声明最强模式的资产不判（常规模式零成本）",
          copy.deepcopy(BASE), set(), {("S39", "FAIL"), ("S39", "WARN")})

# ---- S39 第二层：落点必须指向**该维度真正产出的那类实体** ----
# 第一层（`strong_has_anchor`）只问「有没有可指实体」，形态一合规就放行。于是同一个
# `req#40` 能同时充当四维的证明——四维门禁退化成一次填表。以下五条守第二层。
def _dim_ev(dim, ev):
    """把某一维的落点换成 `ev`，其余三维保持合法。"""
    return [{"dim": d, "scope": "-", "state": "done",
             "evidence": ev if d == dim else _STRONG_EVIDENCE[d]}
            for d in L.STRONG_DIM_KEYS]


_s39_case("S39-9 多视角维度只引用 1 条假设 → FAIL（一条假设反复写不算多视角）",
          _strong_lg(dims=_dim_ev("多视角独立假设", "H-01 一个视角出的")),
          {("S39", "FAIL")})

_s39_case("S39-10 多视角维度引用了不存在的假设编号 → FAIL（结论挂在空气上）",
          _strong_lg(dims=_dim_ev("多视角独立假设", "H-01、H-99 两视角")),
          {("S39", "FAIL")})

_s39_case("S39-11 全量端点维度引用台账内不存在的 req# → FAIL（证据不属本台账）",
          _strong_lg(dims=_dim_ev("全量端点台账", "req#9999 reqhash:abcdef123456")),
          {("S39", "FAIL")})

_s39_case("S39-12 模式扩散维度只写「已扩散」不指对象 → FAIL（没写扩散到哪）",
          _strong_lg(dims=_dim_ev("模式扩散", "已扩散到同类端点")),
          {("S39", "FAIL")})

_s39_case("S39-13 对抗证伪维度引用未推翻的假设 → FAIL（反例须是 refuted 的）",
          _strong_lg(dims=_dim_ev("多轮对抗证伪", "第 2 轮复审 H-02")),
          {("S39", "FAIL")})

_s39_case("S39-14 三维系共用同一落点 → WARN（为过门禁而填，不是真分四步）",
          _strong_lg(dims=[
              {"dim": d, "scope": "-", "state": "done",
               "evidence": ("req#40 reqhash:abcdef123456" if i < 3
                            else _STRONG_EVIDENCE[d])}
              for i, d in enumerate(L.STRONG_DIM_KEYS)]),
          {("S39", "WARN")})

# ---- S39 轮次递进：时间投入兑现为「每轮新产出」 ----
def _ladder_lg(round_spec, target=0, extra_host=None):
    """`round_spec` = [(轮次标签, {维度: 落点})]，未给的维度用基线合法落点。

    `extra_host` 用于「模式扩散落到另一台 host」的场景——判据要求那台 host
    **在台账里真实存在**，夹具缺它就等于测不到该分支。
    """
    lg = _strong_lg()
    if extra_host:
        lg["assets"].append({
            "host": extra_host, "type": "web", "tier": "标准", "priority": "P2",
            "status": "[ ]", "roles": ["匿名"],
            "matrix": [_safe_row(f"`GET /x{i}`") for i in range(2)],
        })
    a = lg["assets"][0]
    rows = []
    for r, ev in round_spec:
        for d in L.STRONG_DIM_KEYS:
            rows.append({"round": r, "dim": d, "scope": "-", "state": "done",
                         "evidence": ev.get(d, _STRONG_EVIDENCE[d])})
    a["strongest"] = rows
    if target:
        a["strongest_target_rounds"] = target
    return lg


_R2_NEW = {"全量端点台账": "req#40 reqhash:fedcba987654"}

_s39_case("S39-15 两轮四维齐全且 R2 带新落点 → 无 FAIL",
          _ladder_lg([("R1", {}), ("R2", _R2_NEW)]), set(), {("S39", "FAIL")})

_s39_case("S39-16 轮次跳号 R1→R3 → FAIL（声明投入与落盘不符）",
          _ladder_lg([("R1", {}), ("R3", _R2_NEW)]), {("S39", "FAIL")})

_s39_case("S39-17 R2 复用 R1 全部落点 → FAIL（复写证据不算一轮）",
          _ladder_lg([("R1", {}), ("R2", {})]), {("S39", "FAIL")})

_s39_case("S39-18 声明目标 8 轮只落 2 轮 → FAIL（时间预算未兑现）",
          _ladder_lg([("R1", {}), ("R2", _R2_NEW)], target=8), {("S39", "FAIL")})

_s39_case("S39-19 单轮不触发轮间判据（旧台账零成本）",
          _ladder_lg([("R1", {})]), set(), {("S39", "FAIL")})

_dup_lg = _ladder_lg([("R1", {}), ("R2", _R2_NEW)])
_dup_lg["assets"][0]["strongest"].append(
    {"round": "R2", "dim": L.STRONG_DIM_KEYS[0], "scope": "-", "state": "done",
     "evidence": _STRONG_EVIDENCE[L.STRONG_DIM_KEYS[0]]})
_s39_case("S39-20 同一轮内维度重复 → WARN（每轮每维只一行）",
          _dup_lg, {("S39", "WARN")})

# ---- S39 轮间分级：复写 FAIL / 无新增 WARN / 收敛 PASS ----
# 这三条守的是「门禁不能把诚实判红、把造假判绿」。静态判据分不开「诚实收敛」与
# 「敷衍复述」，故只有**逐字复写**判 FAIL，其余给 WARN 并留收敛出口。
_WRAP_R2 = dict(_STRONG_EVIDENCE)
# 措辞变了但仍只引用前轮已有的 H-03（refuted）——维度判据会放行，轮间判据应给 WARN
_WRAP_R2["多轮对抗证伪"] = "第 2 轮反例复审：H-03 复核后仍被推翻"

_s39_case("S39-21 R2 文本逐字复写 R1 → FAIL（这一轮没做任何事）",
          _ladder_lg([("R1", {}), ("R2", {})]), {("S39", "FAIL")})

_s39_case("S39-22 R2 文本有变但无可指新实体 → WARN 不 FAIL（须人工复核，不逼造假）",
          _ladder_lg([("R1", {}), ("R2", _WRAP_R2)]),
          {("S39", "WARN")}, {("S39", "FAIL")})

_s39_case("S39-23 R2 写明收敛 → PASS（测到饱和是合法结局）",
          _ladder_lg([("R1", {}), ("R2", {k: v + "；本轮已收敛，无新可指实体"
                                      for k, v in _STRONG_EVIDENCE.items()})]),
          {("S39", "PASS")}, {("S39", "FAIL"), ("S39", "WARN")})

_s39_case("S39-24 目标未达标但声明收敛 → 不 FAIL（提前饱和合法）",
          _ladder_lg([("R1", {}), ("R2", {k: v + "；已收敛"
                                          for k, v in _STRONG_EVIDENCE.items()})],
                     target=8),
          set(), {("S39", "FAIL")})

_s39_case("S39-25 模式扩散落点用裸主机 → 不误判（`other.example.com` 合法写法）",
          _ladder_lg([("R1", {}),
                      ("R2", {"模式扩散": "已扩散至 other.example.com 同类 delete"})],
                     extra_host="other.example.com"),
          set(), {("S39", "FAIL")})

for label, ok in s39_checks:
    print(("%s  | %s" % ("PASS" if ok else "MISS", label)))
    if not ok:
        fails.append(label)


# ---- S40 类级归因门禁（探索性命中的类级上界）----
s40_checks = []


def _s40_case(label, lg, want_pos, want_neg=()):
    got = {(x["code"], x["level"]) for x in L.validate(lg)}
    ok = set(want_pos) <= got and not (set(want_neg) & got)
    s40_checks.append((label, ok))
    if not ok:
        s40_checks.append((f"   >> 期望 {sorted(want_pos)} 禁 {sorted(want_neg)}，"
                           f"实际 S40={sorted(c for c in got if c[0] == 'S40')}", False))


def _s40_lg(kinds, hyps=None, mode=None):
    """`kinds` 是 (kind, hypotheses) 列表；缺省保留 BASE 的 H-01 假设表。"""
    lg = copy.deepcopy(BASE)
    a = lg["assets"][0]
    if hyps is not None:
        a["hypotheses"] = hyps
    if mode:
        a["mode"] = mode
    lg["findings"] = [
        _fnd(id=f"F-{i:03d}", kind=k, hypotheses=h,
             endpoint=f"/api/p{i}", fingerprint=f"curl -s /api/p{i} → 200 sha256:abcdef123456")
        for i, (k, h) in enumerate(kinds, 1)]
    return lg


_S40_NEG = {("S40", "WARN"), ("S40", "FAIL")}

_s40_case("S40-1 整类 2 条全写 `—` → WARN（枚举扫出后补账）",
          _s40_lg([("爆破", "—"), ("爆破", "—")]), {("S40", "WARN")})

_s40_case("S40-2 最强模式整类未归因 → FAIL（承诺全量假设覆盖）",
          _s40_lg([("爆破", "—"), ("爆破", "表外")], mode="strongest"),
          {("S40", "FAIL")})

_s40_case("S40-3 同类 2 条有 1 条归因 → 不报（该类有人猜过）",
          _s40_lg([("爆破", "H-01"), ("爆破", "—")]), set(), _S40_NEG)

_s40_case("S40-4 单条未归因 → 不报（探索性命中合法）",
          _s40_lg([("爆破", "—")]), set(), _S40_NEG)

_s40_case("S40-5 分散在 5 类各 1 条 → WARN 配比（类级不报但整体假设失效）",
          _s40_lg([(k, "—") for k in ("爆破", "csrf", "ssrf", "文件上传", "命令注入")]),
          {("S40", "WARN")})

_s40_case("S40-6 无假设表 → 不判（S19 已提示，不重复噪声）",
          _s40_lg([("爆破", "—"), ("爆破", "—")], hyps=[]), set(), _S40_NEG)

_s40_case("S40-7 中文别名与英文同类归一（`SQL 注入`/`sqli` 合并计数）",
          _s40_lg([("SQL 注入", "—"), ("sqli", "表外")]), {("S40", "WARN")})

_s40_case("S40-8 四种未归因形态（—/表外/空/非规范 id）都计入",
          _s40_lg([("爆破", "—"), ("爆破", "表外"), ("爆破", ""), ("爆破", "L-XX")]),
          {("S40", "WARN")})

for label, ok in s40_checks:
    print(("%s  | %s" % ("PASS" if ok else "MISS", label)))
    if not ok:
        fails.append(label)

# ---- S21 种子包「该有而没写」门禁 + 簇级假设（第 ③/⑤/⑧ 条：假设生产从空白页→审阅）----
print("=" * 78)


def _one_asset(host="probe.example.com", type_="web", tier="标准", label="web",
               hyps=None, **kw):
    """单资产台账（默认给一条合规通道 B 假设，避免 S13/S19 噪音干扰 S21 断言）。"""
    lg = copy.deepcopy(BASE)
    a = lg["assets"][0]
    a["host"] = host
    a["type"] = type_
    a["tier"] = tier
    a["type_label"] = label
    a["section_note"] = label
    a["revisit"] = "endpoint_diff 无新增"
    a["hypotheses"] = hyps if hyps is not None else [_hyp(channel="B", channel_raw="B",
                                                          status="已排除（405）")]
    for k, v in kw.items():
        lg[k] = v
    return lg


def _cover_all(lg):
    """为路由到的每个 S21 种子补一条 kind 命中的假设 → 全覆盖（通道①）。"""
    a = lg["assets"][0]
    rows = list(a["hypotheses"])
    seen = set()
    for s in L.s21_routed_seeds(a):
        alias = (s.get("kinds") or [None])[0]
        if not alias or alias in seen:
            continue
        seen.add(alias)
        rows.append({"id": "CH-%s" % s["id"], "kind": alias, "url": "/x",
                     "rationale": "覆盖种子 %s" % s["id"], "channel": "B",
                     "channel_raw": "B", "source": "形态表",
                     "status": "已排除（覆盖测试）"})
    a["hypotheses"] = rows
    return lg


s21_checks = []


def _s21_case(label, lg, want_pos, want_neg=()):
    got = {(x["code"], x["level"]) for x in L.validate(lg)}
    ok = set(want_pos) <= got and not (set(want_neg) & got)
    s21_checks.append((label, ok))
    if not ok:
        s21_checks.append((f"   >> 期望 {sorted(want_pos)} 禁 {sorted(want_neg)}，"
                           f"实际 S21={sorted(c for c in got if c[0] == 'S21')}", False))


# 合法资产（web/标准）但只覆盖 W-01/W-02（kind=越权）→ 其余 8 个种子该有而没写
s21_checks.append(("S21-1 路由种子未覆盖 → S21 WARN（该有而没写）",
                   ("S21", "WARN") in {(x["code"], x["level"])
                                       for x in L.validate(_one_asset())}))
# prose 模式：S21 按设计跳过（不逼历史台账）
_s21_case("S21-2 prose 模式 → S21 静默", _one_asset(hyp_mode="prose"),
          (), [("S21", "WARN"), ("S21", "FAIL")])
# 级别不在 {高价值,标准} → 无种子路由 → S21 静默
_s21_case("S21-3 级别不触发门禁（tier=低）→ S21 静默", _one_asset(tier="低"),
          (), [("S21", "WARN"), ("S21", "FAIL")])
# 全覆盖 → S21 静默（种子是联想起点不是清单，覆盖即不报）
_s21_case("S21-4 路由种子全部覆盖 → S21 静默", _cover_all(_one_asset()),
          (), [("S21", "WARN"), ("S21", "FAIL")])


def _s21_unit(label, cond):
    s21_checks.append((label, bool(cond)))


# 形态守卫：先剥括号注再拆组件（修复前 `写端点越权（delete/update…）` 被撕成碎组件）
_s21_unit("S21-5 kind_components 先剥括号注再拆：`写端点越权（delete/update/remove）` → ['写端点越权']",
          L.kind_components("写端点越权（delete/update/remove 归属校验）") == ["写端点越权"])
_s21_unit("S21-6 kind_components 多形态：`路径穿越 / 目录列举` → 两组件",
          L.kind_components("路径穿越 / 目录列举") == ["路径穿越", "目录列举"])
_s21_unit("S21-7 norm_kind 剥括号注：`越权读配置（假阳性风险）` → '越权读配置'",
          L.norm_kind("越权读配置（假阳性风险）") == "越权读配置")
# 组件全等而非子串：`sqli` 不得命中 `sqli-blind`
_s21_unit("S21-8 seed_covered 形态守卫：kind=sqli 不覆盖别名 sqli-blind（禁子串）",
          not L.seed_covered([{"kind": "sqli", "status": "已排除"}],
                            {"kinds": ["sqli-blind", "盲注"], "id": "X"}))
_s21_unit("S21-9 seed_covered kind=sqli 覆盖别名 sqli",
          L.seed_covered([{"kind": "sqli", "status": "已排除"}],
                         {"kinds": ["sqli"], "id": "X"}))
# 通道② honest 覆盖：状态文点名形态别名 + 结论为 not_tested
_I02 = next(s for s in L.load_hyp_seeds() if s["id"] == "I-02")
_s21_unit("S21-10 seed_covered 显式声明覆盖：`not_tested(镜像仓库需凭证)` 覆盖 I-02（对象存储）",
          L.seed_covered([{"kind": "未授权访问", "status": "not_tested(镜像仓库需凭证)"}],
                         _I02))
# 簇级假设按成员可见：成员读到、非成员读不到
_lg_cl = {"clusters": [{"name": "edge-x", "members": ["probe.example.com"],
                       "hypotheses": [{"id": "CH-01", "kind": "CORS", "status": "SAFE"}]}]}
_s21_unit("S21-11 asset_cluster_hyps 成员读到簇级假设 / 非成员读不到",
          L.asset_cluster_hyps(_lg_cl, "probe.example.com") == [{"id": "CH-01", "kind": "CORS",
                                                                  "status": "SAFE"}]
          and L.asset_cluster_hyps(_lg_cl, "other.example.com") == [])
# 草稿口径是门禁口径的超集：有意不门禁的种子（s21=[] 但仍适用）也要进草稿。
# 差集按种子库动态推导，不硬编码 id 全集——种子增减时判据不再漂移；原始 6 条
# 作硬下限保住本用例初衷，且差集每条必须确为库中的 s21=[] 种子（防孤儿 id 蒙混）。
_a_web = {"host": "probe.example.com", "type": "web", "tier": "标准", "type_label": "web"}
_draft_ids = {s["id"] for s in L.draft_routed_seeds(_a_web)}
_gate_ids = {s["id"] for s in L.s21_routed_seeds(_a_web)}
_extra = _draft_ids - _gate_ids
_by_id = {s["id"]: s for s in L.load_hyp_seeds()}
_base_extra = {"W-11", "W-13", "W-17", "W-19", "W-21", "W-22"}
_s21_unit("S21-12 draft_routed_seeds ⊇ s21_routed_seeds（s21=[] 的种子仍进草稿）",
          _draft_ids >= _gate_ids
          and _base_extra <= _extra
          and all(sid in _by_id and not _by_id[sid].get("s21") for sid in _extra))

for label, ok in s21_checks:
    print(("%s  | %s" % ("PASS" if ok else "MISS", label)))
    if not ok:
        fails.append(label)

# ---- 枚举字面值通道（§5.1「写出来的直接可归类」的兑现守卫）----
# 病灶：§5.1 把 9 个 snake_case 枚举值列为**推荐写法**并承诺「写出来的直接可归类」，
# 但分类器只按中文语义词表匹配——9 个字面值里 8 个落 `unknown`。后果是 agent
# 严格照文档写标准 reason 值 → S33 判「无法归类」→ 门禁把**照文档做**判成违规，
# 而写自然语言反而能过。文档承诺与代码实现必须同源。
enum_checks = []


def _enum_unit(label, cond):
    enum_checks.append((label, bool(cond)))


# ① schema 的每个推荐字面值都必须能归类（不得 unknown），且与映射表一致。
# **逐条静态写**（不写 for 循环）：C13 按 AST 数 `_enum_unit` 调用节点，
# 循环内的调用只算 1 个节点而实跑 N 次 → 声明数与实跑数必然漂移。
# 静态展开同时保住「9 个值各自独立可定位」的粒度。
_schema = json.loads((Path(__file__).resolve().parent.parent
                       / "references" / "ledger_schema.json").read_text(encoding="utf-8"))
_ENUM = _schema["untested_reasons"]["reason_enum"]
_enum_unit("枚举 redline_readonly 写出来即可归类（不得 unknown）",
           L.classify_untested_reason("redline_readonly") == "redline")
_enum_unit("枚举 not_automated 写出来即可归类（不得 unknown）",
           L.classify_untested_reason("not_automated") == "deferred")
_enum_unit("枚举 no_tooling 写出来即可归类（不得 unknown）",
           L.classify_untested_reason("no_tooling") == "deferred")
_enum_unit("枚举 platform_mismatch 写出来即可归类（不得 unknown）",
           L.classify_untested_reason("platform_mismatch") == "deferred")
_enum_unit("枚举 skipped_unreachable 写出来即可归类（不得 unknown）",
           L.classify_untested_reason("skipped_unreachable") == "unreachable")
_enum_unit("枚举 out_of_scope 写出来即可归类（不得 unknown）",
           L.classify_untested_reason("out_of_scope") == "out_of_scope")
_enum_unit("枚举 need_credential 写出来即可归类（不得 unknown）",
           L.classify_untested_reason("need_credential") == "need_credential")
_enum_unit("枚举 waf_blocked 写出来即可归类（不得 unknown）",
           L.classify_untested_reason("waf_blocked") == "waf")
_enum_unit("枚举 rate_limited 写出来即可归类（不得 unknown）",
           L.classify_untested_reason("rate_limited") == "rate_limited")
# ② 整词边界：自造串不得被当成合法枚举（枚举值是契约，边界模糊＝契约失效）
_enum_unit("边界：need_credential_x 不命中枚举通道（整词边界）",
           L.classify_untested_reason("need_credential_x") == "unknown")
_enum_unit("边界：xneed_credential 不命中枚举通道（整词边界）",
           L.classify_untested_reason("xneed_credential") == "unknown")
_enum_unit("边界：pre_waf_blocked 不命中枚举通道（整词边界）",
           L.classify_untested_reason("pre_waf_blocked") == "unknown")
_enum_unit("边界：rate_limited2 不命中枚举通道（整词边界）",
           L.classify_untested_reason("rate_limited2") == "unknown")
_enum_unit("边界：_out_of_scope 不命中枚举通道（整词边界）",
           L.classify_untested_reason("_out_of_scope") == "unknown")
# ③ 字面值写在括号注里也要命中（reason 常写成 `need_credential（缺账号）`）
_enum_unit("枚举写在括号注里仍命中：`need_credential（缺登录态）`",
           L.classify_untested_reason("need_credential（缺登录态）") == "need_credential")
_enum_unit("枚举写在括号注里仍命中：`blocked(need_credential)`",
           L.classify_untested_reason("blocked(need_credential)") == "need_credential")
# ④ 枚举通道优先于词表：not_automated 含「未执行」会被 deferred 抢走，
#    但契约定义它是「工具未集成」——两者对复测的指令不同
_enum_unit("枚举通道优先于词表：`not_automated` 不被 deferred 抢走",
           L.classify_untested_reason("not_automated") == "deferred"
           and L.classify_untested_reason("not_automated（工具未集成）") == "deferred")
# ⑤ 集合契约：schema 的枚举集合与映射表的键集合必须完全一致（不多不少）
_enum_unit("schema reason_enum 集合 == REASON_ENUM_BUCKET 键集合",
           set(_ENUM) == set(L.REASON_ENUM_BUCKET.keys()))
# ⑥ 映射的桶必须都是合法桶（不落 unknown/blank 等非桶值）
_enum_unit("REASON_ENUM_BUCKET 的目标桶全是合法原因桶",
           all(b in L.UNTESTED_REASON_BUCKETS for b in L.REASON_ENUM_BUCKET.values()))

for label, ok in enum_checks:
    print(("%s  | %s" % ("PASS" if ok else "MISS", label)))
    if not ok:
        fails.append(label)

# ---- 渲染往返 + 与 legacy 校验器的保真度 ----
print("=" * 78)
tmp = Path(tempfile.mkdtemp(prefix="ledgerlib_t_"))
try:
    lg = copy.deepcopy(BASE)
    (tmp / "ledger.json").write_text(json.dumps(lg, ensure_ascii=False, indent=2), encoding="utf-8")
    L.render_and_write(tmp)
    rendered = (tmp / "coverage.md").read_text(encoding="utf-8")
    checks = [
        ("渲染含资产段标题", "### probe.example.com 授权矩阵" in rendered),
        ("渲染含靶子行为基线", "靶子行为基线（E14）" in rendered),
        ("渲染含类台账行", "tested:安全响应头|security-headers|已排除" in rendered),
        ("渲染含系统性横向类 4 行", rendered.count("not_tested") >= 4),
    ]
    # 假设结论态原语（第 ⑤ 条命中率闭环）——**形态守卫优先于词表顺序**：
    # 否定式与前缀词互相包含（`未验证`⊃`验证`、`未命中`⊃`命中`、`部分证实`⊃`证实`），
    # 且阻断词与排除词互相包含（`已排除（网关 404 兜底）` 同时含「已排除」与「兜底」），
    # 故按 partial > not_tested(声明) > untestable > refuted > confirmed >
    # not_tested(归因词) > open 判定，逐条钉死。
    checks += [
        ("结论态分类：`已证实（见 F-001）` → confirmed",
         L.classify_hyp_outcome("已证实（见 F-001）") == "confirmed"),
        # 同串含「已证实」与「未验证」：以**主旨**为准（局部子面未验证不推翻整体命中）
        ("结论态分类：`已证实（…；是否绑 referer 白名单未验证…）` → confirmed（否定不得翻主旨）",
         L.classify_hyp_outcome("已证实（Key 明文出现在前端 bundle；是否绑 referer 白名单未验证"
                                "——记低危加固项）") == "confirmed"),
        ("结论态分类：`已验证` → confirmed",
         L.classify_hyp_outcome("已验证") == "confirmed"),
        # 同串含「部分证实」「未测」「未证实」：`部分` 优先于否定态（partial 不是 open）
        ("结论态分类：`部分证实（…）；限流未测 → 可利用性未证实` → partial（部分优先于否定态）",
         L.classify_hyp_outcome("部分证实（oracle 存在，见 F-003）；**限流未测 → 可利用性未证实**")
         == "partial"),
        # 环境阻断（网关兜底/端点不可达）→ **untestable**（没测成，不是「测了没找到」）：
        # 与 refuted 的分野是 untestable 退出命中率分母（hit_rate.terminated 只含
        # confirmed+partial+refuted）——实测 src9 八条「已排除」里七条是环境性阻断，
        # 混入 refuted 会把「测不了」当「测得不准」，命中率分母被虚夸。
        ("结论态分类：`已排除（网关统一 404 兜底，端点不可达）` → untestable（环境阻断）",
         L.classify_hyp_outcome("已排除（网关统一 404 兜底，端点不可达）") == "untestable"),
        ("结论态分类：`已排除（均 404 NoSuchKey）` → refuted（测了，被证据排除）",
         L.classify_hyp_outcome("已排除（均 404 NoSuchKey）") == "refuted"),
        ("结论态分类：`not_tested(端点不可见)` → not_tested（显式声明优先于阻断词）",
         L.classify_hyp_outcome("not_tested(端点不可见)（未逐条主动探测管理面，保守）")
         == "not_tested"),
        ("结论态分类：`未命中（两侧逐字节同哈希）` → refuted（含「命中」≠ confirmed）",
         L.classify_hyp_outcome("未命中（两侧逐字节同哈希）") == "refuted"),
        ("结论态分类：`not_tested(需凭证…)` → not_tested",
         L.classify_hyp_outcome("not_tested(需凭证——需真实登录取得 ST)") == "not_tested"),
        ("结论态分类：`未测（需有效 key，不构造）` → not_tested（有归因）",
         L.classify_hyp_outcome("未测（需有效 key，不构造）") == "not_tested"),
        ("结论态分类：`未验证` → open（既无结论也无归因）",
         L.classify_hyp_outcome("未验证") == "open"),
        ("结论态分类：空串 → open", L.classify_hyp_outcome("") == "open"),
        # 归因判据（S27「没测」族）：括号理由/冒号/≥8 字/证据指纹四者有一即过
        ("归因判据：`已排除`（裸）→ 无归因", not L.hyp_has_attribution("已排除")),
        ("归因判据：`已排除（405）` → 括号理由", L.hyp_has_attribution("已排除（405）")),
        ("归因判据：`untestable: 网关 404 兜底` → 冒号归因",
         L.hyp_has_attribution("untestable: 网关 404 兜底")),
        ("归因判据：`需凭证`（3 字裸词）→ 无归因", not L.hyp_has_attribution("需凭证")),
        ("归因判据：`已排除 req#40 与基线同` → 证据指纹",
         L.hyp_has_attribution("已排除 req#40 与基线同")),
        # 锚点判据（S27「测过」族）：**理由不是锚点**——只写响应码无法复核是哪次请求
        # （src9 4/4 条 refuted 实形），裸哈希不可追溯（手编假 hash 曾穿过全链）。
        ("锚点判据：`已排除（405）` → 无锚点（理由/响应码都不算测试动作痕）",
         not L.hyp_has_action_anchor("已排除（405）")),
        ("锚点判据：`已排除（…未触达查库分支；req#58）` → 有锚点（src8 实形）",
         L.hyp_has_action_anchor("已排除（服务端先验码并回 fieldErrors，未触达查库分支；req#58）")),
        ("锚点判据：裸响应体哈希 `0b24fe522724` → 无锚点（无 req# 不可追溯）",
         not L.hyp_has_action_anchor("已排除（与 canary 同哈希 0b24fe522724）")),
        ("锚点判据：`req#32-33` 区间 → 展开为可重放号",
         L.hyp_has_action_anchor("已排除（req#32-33 均 404）")),
        ("锚点判据：curl 命令块 → 严格指纹形态（与 E4 同口径）",
         L.hyp_has_action_anchor('curl "https://probe.example.com/x" -o /dev/null → 405')),
        # 类台账「已测」锚点（S28/E25 共用原语）：`tested` 计入未测占比分母，
        # 无锚点则分母不可复核 → 覆盖率虚高。条目形态走 `parse_class_entry`
        # 单次解析，2 段行与 3 段行混存不靠段位猜测。
        ("类台账锚点：`安全响应头|security-headers|已排除` → 无锚点（src9 实形）",
         L.class_tested_unanchored([("tested", ["安全响应头", "security-headers", "已排除"], False)])
         == ["安全响应头"]),
        ("类台账锚点：`枚举 oracle|SAFE(三态同页) req#41 reqhash:c42b…` → 有锚点（src6 实形）",
         L.class_tested_unanchored([("tested", ["枚举 oracle",
                                                "SAFE(三态同页) req#41 reqhash:c42b7b75466ffbf4"],
                                     False)]) == []),
        ("类台账锚点：`SQL 注入|sqli-sql-injection|已证实(10/10)` → 无锚点（pika39 实形）",
         L.class_tested_unanchored([("tested", ["SQL 注入", "sqli-sql-injection", "已证实(10/10)"],
                                     False)]) == ["SQL 注入"]),
        ("类台账锚点：`not_tested` 条目不参与（归因由 S6 的 reason 管）",
         L.class_tested_unanchored([("not_tested", ["IDOR", "reason:需登录态"], False)]) == []),
        ("关联假设 `H-07/H-08` → 抽出两个 id",
         L.finding_hyp_refs({"hypotheses": "H-07/H-08"}) == {"H-07", "H-08"}),
        ("关联假设 `—` → 形态 explicit_none（显式声明非假设驱动，不算未归因）",
         L.finding_hyp_cell_kind({"hypotheses": "—"}) == "explicit_none"),
        ("关联假设 `L-XX` → 形态 broken（占位符未被纳入闭链）",
         L.finding_hyp_cell_kind({"hypotheses": "L-XX"}) == "broken"),
        ("命中率：2 命中 / 1 排除 / 1 未测 → 66.7%（未测不入分母）",
         abs((L.hit_rate([{"status": "已证实"}, {"status": "已证实"},
                          {"status": "已排除"}, {"status": "未测（需凭证）"}])["hit"] or 0)
             - 2 / 3) < 1e-9),
        # untestable（没测成）同样不入分母：src9 八条「已排除」里七条是环境性阻断，
        # 混进分母会把「测不了」当「测得不准」，命中率被虚夸。
        ("命中率：untestable 不入分母（1 命中/1 排除/1 不可测 → 50%）",
         (lambda hr: hr["terminated"] == 2 and hr["untestable"] == 1
          and abs((hr["hit"] or 0) - 0.5) < 1e-9)(
             L.hit_rate([{"status": "已证实"}, {"status": "已排除"},
                         {"status": "端点不可达"}]))),
        ("命中率：untestable_ratio = 不可测/总数",
         abs((L.hit_rate([{"status": "已证实"}, {"status": "端点不可达"}])
              ["untestable_ratio"] or 0) - 0.5) < 1e-9),
        # 链式维度（缺口 J）：半链命中不算命中——headline 命中率仍计半链，但
        # chain_hit_rate 不计（整链全环节命中才算），给审阅者「该链是否真闭环」信号。
        ("链式：半链命中（H-01 命中、H-02 open）→ chain_closed=0/chain_hit=0",
         (lambda hr: hr["chain_n"] == 1 and hr["chain_closed"] == 0
          and hr["chain_hit"] == 0 and hr["hit"] is not None)(
             L.hit_rate([{"id": "H-01", "status": "已证实"},
                         {"id": "H-02", "status": "未验证", "chain": "H-01"}]))),
        ("链式：整链命中（H-01/H-02 均命中）→ chain_hit_rate=100%",
         (lambda hr: hr["chain_n"] == 1 and hr["chain_closed"] == 1 and hr["chain_hit"] == 1
          and abs((hr["chain_hit_rate"] or 0) - 1.0) < 1e-9)(
             L.hit_rate([{"id": "H-01", "status": "已证实"},
                         {"id": "H-02", "status": "已证实", "chain": "H-01"}]))),
        ("链式：无 chain 字段的假设自成单点分量（chain_n=2 不连）",
         (lambda hr: hr["chain_n"] == 2)(
             L.hit_rate([{"id": "H-01", "status": "已证实"},
                         {"id": "H-02", "status": "已证实"}]))),
    ]
    # 往返：渲染 → 重新导入 → 语义稳定（资产数/矩阵行数/类台账条数）
    sys.path.insert(0, str(HERE))
    import import_ledger as IL                                # noqa: E402
    (tmp / "资产待办清单.md").write_text(L.render_todo(lg), encoding="utf-8")
    IL.run(str(tmp))
    back = json.loads((tmp / "ledger.json").read_text(encoding="utf-8"))
    a0, b0 = lg["assets"][0], back["assets"][0]
    checks += [
        ("往返：矩阵行数一致", len(a0["matrix"]) == len(b0["matrix"])),
        ("往返：授权范围一致", lg["authorized_scope"] == back["authorized_scope"]),
        ("往返：类台账 tested 数一致",
         len(a0["class_ledger"]["tested"]) == len(b0["class_ledger"]["tested"])),
        ("往返：假设条数一致", len(a0.get("hypotheses") or []) == len(b0.get("hypotheses") or [])),
    ]
    # 保真度：legacy verify_ledger 对渲染出的**四份派生制品**不报 FAIL（ledger.json 在场，
    # 故同时跑 E 段与 S 段 + S0 四文件漂移守卫）
    L.render_and_write(tmp, lg)
    # v20 E13/S15 分级：保真台账是 [x] 且台账子树引用 req# → 须有证据导出文件，
    # 否则「完成态声明必须指纹可对账」门禁按设计 FAIL（不是保真回归）。
    # 取数用 `_ledger_req_ids(lg)` 与 S15 判据**同源**（渲染文本口径会漏掉只进
    # 预判文件的假设段指纹——hypotheses.status 的 req#40 不渲染进 coverage.md）。
    _reqs_r = sorted(L._ledger_req_ids(lg))
    if _reqs_r:
        (tmp / "evidence_export.txt").write_text(
            "\n".join('curl "https://probe.example.com/a" → 200 req#%d reqhash:abcd1234abcd1234'
                      % r for r in _reqs_r) + "\n", encoding="utf-8")
    checks.append(("渲染产出预判文件", (tmp / "逻辑漏洞预判.md").exists()))
    r = subprocess.run([sys.executable, str(HERE / "verify_ledger.py"), str(tmp)],
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    out = r.stdout + r.stderr
    if not ("FAIL 0" in out and "Traceback" not in out):
        print("---- legacy verify_ledger 输出（保真失败诊断）----")
        print(out[-3000:])
    checks.append(("保真：legacy verify_ledger 对渲染结果 FAIL 0",
                   "FAIL 0" in out and "Traceback" not in out))
    for label, ok in checks:
        print(("%s  | %s" % ("PASS" if ok else "MISS", label)))
        if not ok:
            fails.append(label)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("=" * 78)
total = (len(CASES) + len(checks) + len(s15_checks) + len(enum_checks)
         + len(s37_checks) + len(s20_checks) + len(s39_checks) + len(s40_checks))
print("结果：%d/%d 命中" % (total - len(fails), total))
if fails:
    print("失败用例：", fails)
    sys.exit(1)
print("全部通过 ✅")
