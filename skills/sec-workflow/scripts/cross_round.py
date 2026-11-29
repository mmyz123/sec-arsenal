#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cross_round.py — 跨轮结论一致性：同一资产在先后两轮台账里的结论互斥。

病灶：台账按日期目录快照，单账门禁（E/S 段）只看本轮。于是同一端点在两轮里得出
**相反结论**时无人发现——旧轮 `SAFE(无枚举 oracle) req#41`、新轮 `VIOLATED`，
两边都带合法指纹、都能过 E4/S3，报告却可能引用错的那一侧。真实病例见
`sec_todo/2026-10-13/src6` 与 `2026-10-15/src9` 的 `crdt.example.com`
`/check_access_key`：旧轮用「两个**无效**输入（错格式码 / 缺参）响应相同」否定了
枚举 oracle，新轮用「invalid 分支 404 与前端 JS 定义的 valid 分支共存」确认了它。
旧轮判据不充分，但单账门禁无法知道它不充分——只有跨轮对照才暴露。

四类信号（编号 `CR*`，与单账的 E/S 两段正交，不占 E/S 号段）：
  CR1 对象级结论互斥：`host` + **URL 路径** 对齐，两轮 SAFE ⇄ VIOLATED
  CR2 类级结论互斥：`host` + **playbook** 对齐，两轮 `已排除` ⇄ `已证实/部分证实`
  CR3 上轮未测项静默消失：`host` + playbook，上轮 `not_tested`、本轮既非 tested
      也无 not_tested —— 未测被遗忘（不是「测掉了」，是「不再提」）
  CR4 假「无历史基线」声明：本轮自称首测/无历史基线，但存在更早的同 host 台账

对齐键的选择是**实测校准**的结果（三条更直觉的对齐方式都被真实数据否决）：
  · `obj` 全文归一 —— 同一端点两轮命名不同（`/check_access_key?key=111-111-111`
    vs `access key 校验端点 /check_access_key`），零命中；
  · 类名 `cls` 归一 —— `会话码有效后功能面` 改名成 `会话管理`，报出的是改名不是漏测；
  · 假设 `URL` 列 —— 常带通配/占位（`/api/*`、`{a,b,c}`），与矩阵 `obj` 无从配对。
URL 路径与 playbook 名是两轮之间**唯一稳定**的标识，故只用这两个。

形态守卫（每一条都是「不报」的出口，宁漏不误）：
  · 路径须具体：含通配/占位（`*` `{` `}` `%`）的路径跳过（`/portal/*` 不能与
    `/portal/frm` 配对）；过短路径（`/api`）跳过（会把两个不同对象配到一起）。
  · 一轮内自相矛盾不判跨轮：同轮聚合后同时含 SAFE 与 VIOLATED 的路径跳过
    （那是 S2/S3 的活，不是跨轮问题）。
  · 一轮没判不判矛盾：某轮全为未测态/空白 → 那是「上轮没测出来」，本轮测出是
    进步而非矛盾。
  · 改名不可判：类台账条目无 playbook 名时跳过（只有中文类名的条目无法跨轮对齐）。
  · 已说明即豁免：本轮存在**单个文本单元**（一条矩阵行 / 一条 revisit / 一条类台账
    条目 / 一条假设）同时含「指向旧轮的词」与该路径或 playbook，视为已交代翻转。

用法:
    python scripts/cross_round.py <sec_todo/日期/轮次>              # 自动取最近前轮
    python scripts/cross_round.py <cur> --prev <prev1> --prev <prev2>
    python scripts/cross_round.py <cur> --no-auto-prev              # 只跑显式 --prev
    python scripts/cross_round.py <cur> --json

退出码：0 = 无 FAIL；1 = 有 FAIL。
"""
import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import ledgerlib as L  # noqa: E402  类台账/状态分类的单一实现

LEDGER = "ledger.json"
# 编号不设常量元组：C14 的注册表守卫取「代码里出现的编号字面量」为真相源，
# 一份未使用的常量清单会让它抽到「声明」而非「实际报出」，删掉某项报告也查不出来。

# 「已交代翻转」的形态：须明确指向**旧轮/旧结论**，不能只是「本轮」类措辞。
# `首测` 刻意不在表内——那是 CR4 的信号（自称首测），不是翻转说明。
FLIP_NOTE_RE = re.compile(
    r"上轮|上一轮|前轮|此前|原来|原判|旧结论|旧判|复判|复核旧|修正|纠正|翻转|"
    r"推翻|改判|前次|上次")
# 陈述「无历史基线」的说法（CR4）。必须与「更早同 host 台账确实存在」同现才报。
NO_BASELINE_RE = re.compile(
    r"无历史基线|无历史台账|资产首测|资产首次|首次测试该资产|首轮测试该资产")

class Report:
    """与 `verify_ledger.Report` 同形的最小实现（避免反向依赖，跨轮是独立入口）。"""

    def __init__(self):
        self.items = []

    def add(self, eid, level, msg):
        self.items.append({"id": eid, "level": level, "msg": msg})

    def fail(self, eid, msg):
        self.add(eid, "FAIL", msg)

    def warn(self, eid, msg):
        self.add(eid, "WARN", msg)

    def ok(self, eid, msg):
        self.add(eid, "PASS", msg)


def obj_paths(text):
    """转发 `ledgerlib.obj_paths`（跨轮对齐与 SARIF 去重共用同一份路径归一）。"""
    return L.obj_paths(text)


def asset_path_states(a):
    """资产 → `{path: {状态桶}}`（只保留 SAFE/VIOLATED，其余态不构成跨轮矛盾）。"""
    m = {}
    for row in (a or {}).get("matrix") or []:
        ps = obj_paths(row.get("obj"))
        if not ps:
            continue
        for r in (a.get("roles") or []):
            st = L.classify_state(L._cell(row, r)["state"])   # noqa: SLF001 与 S3 同口径
            if st in ("SAFE", "VIOLATED"):
                for p in ps:
                    m.setdefault(p, set()).add(st)
    return m


def asset_playbook_outcomes(a):
    """资产 → `{playbook: {结论态}}`（类台账条目，键取 playbook 名）。"""
    known = L.known_playbooks()
    m = {}
    for _kind, parts, _arr in L.class_entries((a or {}).get("class_ledger")):
        pb = ""
        for seg in parts[:-1]:                          # 末段是结论/原因，不是标识
            t = seg.strip()
            if t and t.lower() in known and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]+", t):
                pb = t.lower()
                break
        if not pb:
            continue                                    # 只有中文类名 → 改名不可判，跳过
        m.setdefault(pb, set()).add(L.classify_hyp_outcome(parts[-1]))
    return m


def asset_text_units(a):
    """资产文本 → **单元**列表（翻转说明须落在同一单元内才算交代）。

    不合并成全资产一个大文本：那样「资产里任何一处写了『上轮』」都会豁免掉所有
    路径的矛盾，等于门禁整体失效（实测口径宽一分就静默归零）。
    """
    a = a or {}
    units = []
    for row in a.get("matrix") or []:
        cells = " ".join(str((c or {}).get("state") or "")
                         for c in (row.get("cells") or {}).values()
                         if isinstance(c, dict))
        units.append(f"{row.get('obj') or ''} {cells} {row.get('evidence') or ''}")
    if a.get("revisit"):
        units.append(str(a["revisit"]))
    if a.get("note"):
        units.append(str(a["note"]))
    for e in a.get("cp5") or []:
        units.append(" ".join(str(e.get(k) or "") for k in
                              ("obj", "source", "hypothesis", "chain", "status")))
    for s in a.get("sequences") or []:
        units.append(" ".join(str(s.get(k) or "") for k in
                              ("name", "steps", "observation")))
    for e in a.get("systemic") or []:
        units.append(" ".join(str(e.get(k) or "") for k in
                              ("cls", "target", "conclusion", "evidence")))
    for e in a.get("untested_reasons") or []:
        units.append(" ".join(str(e.get(k) or "") for k in
                              ("endpoint", "state", "why")))
    for kind, parts, _arr in L.class_entries(a.get("class_ledger")):
        units.append(f"{kind} " + " ".join(parts))
    for h in a.get("hypotheses") or []:
        units.append(" ".join(str(h.get(k) or "") for k in
                              ("id", "kind", "url", "rationale", "status")))
    return [u for u in units if u.strip()]


def flip_explained(a, key):
    """本轮是否**在某个单元内**交代了 `key` 的结论翻转（`key` 为路径或 playbook 名）。"""
    k = (key or "").lower()
    if not k:
        return False
    for u in asset_text_units(a):
        ul = u.lower()
        if k in ul and FLIP_NOTE_RE.search(u):
            return True
    return False


def _norm_kind(s):
    """finding「类型」列归一：去空白/标点/大小写（只用于两轮**严格全等**比较）。"""
    return re.sub(r"[^\w\u4e00-\u9fff]", "", str(s or "").lower())[:40]


def finding_keys(ledger):
    """台账 → `{键: [finding…]}`（CR5 的跨轮对齐键）。

    键 = `host` + URL 路径 + **稳定类标**：有 CWE 用 CWE 编号集合（受控词表），无 CWE
    才退化为「类型」列严格归一全等。不做关键词族归类——「技术栈泄露」与「版本泄露」
    谁是同一个洞需要人判，机器猜一次就误报一次（跨轮对齐只能靠稳定标识）。
    无路径信号的 finding（端点写「前端 bundle」等）不作键，宁可漏判。
    """
    m = {}
    for f in (ledger or {}).get("findings") or []:
        host = str(f.get("host") or "").strip().lower()
        if not host:
            continue
        cwe = tuple(L.parse_cwe(f.get("cwe")).get("ids") or ())
        kind = _norm_kind(f.get("kind"))
        if not cwe and not kind:
            continue
        tag = cwe or ("kind:" + kind,)
        for p in obj_paths(f.get("endpoint")) or set():
            m.setdefault((host, p, tag), []).append(f)
    return m


def _key_label(key):
    host, path, tag = key
    return f"{host}{path} [{'/'.join(tag)}]"


def compare_findings(prev_lg, cur_lg, prev_name, cur_name, shared):
    """CR5 finding 跨轮重复/回归（修复闭环的跨轮视角）。

    「同一 finding 在相邻两轮都出现」= 修复流程未闭环；若上轮已记为 `已修复/部分修复`
    而本轮又出现、本轮却没写 `已复现`，则是**记账错误**（旧洞活过审计）→ FAIL。
    其余重复只 WARN 并给重复率（重复键 / 本轮 finding 总数）——这是管理指标，不该阻断。
    """
    rep = Report()
    pk, ck = finding_keys(prev_lg), finding_keys(cur_lg)
    cur_n = sum(len(v) for v in ck.values())
    if not cur_n:
        return []
    shared = {h.lower() for h in shared}
    dup = [k for k in sorted(set(pk) & set(ck)) if k[0] in shared]
    if not dup:
        rep.ok("CR5", f"finding 跨轮无重复（本轮 {cur_n} 条 finding 均未见于 {prev_name}）")
        return rep.items
    regress, repeat, unjudge = [], [], []
    for key in dup:
        prev_raw = {str(f.get("retest") or "").strip() for f in pk[key]}
        cur_states = {L.classify_retest(f.get("retest")) for f in ck[key]}
        if not any(prev_raw):
            # 上轮**没有复测态可读**（无 `复测` 列 / 该列为空）：回归判据的前提不存在。
            # 若不单独报，读者看到「跨轮重复」WARN 会以为回归已判过（静默降级）——
            # `prev_states & {"已修复"…}` 此时恒为空集，判据**不可达**而非「判过没问题」。
            unjudge.append(_key_label(key))
            continue
        prev_states = {L.classify_retest(x) for x in prev_raw}
        if prev_states & {"已修复", "部分修复"} and not (cur_states & {"已复现"}):
            regress.append(_key_label(key))
        else:
            repeat.append(_key_label(key))
    if unjudge:
        rep.warn("CR5", f"{len(unjudge)} 个 finding 跨轮重复（占本轮 {cur_n} 条 finding 的 "
                        f"{100.0 * len(unjudge) / cur_n:.0f}%），但 {prev_name} 未记复测态"
                        f"（无 `复测` 列或该列为空）：{'；'.join(unjudge[:3])}"
                        f"{f'（共 {len(unjudge)} 个）' if len(unjudge) > 3 else ''}"
                        f"——回归判据**不可用**（本次只判重复、未判回归）；"
                        f"上轮补 `复测` 列后即可判「已修复又出现」类记账错误")
    if regress:
        rep.fail("CR5", f"{len(regress)} 个 finding 上轮记为已修复/部分修复、本轮又出现但未记"
                        f"「已复现」：{'；'.join(regress[:3])}"
                        f"{f'（共 {len(regress)} 个）' if len(regress) > 3 else ''}"
                        f"——回归未被记账，旧洞会活过审计")
    if repeat:
        rate = 100.0 * len(repeat) / max(len(dup), 1)
        rep.warn("CR5", f"{len(repeat)} 个 finding 跨轮重复出现（占本轮 {cur_n} 条 finding 的 "
                        f"{100.0 * len(repeat) / cur_n:.0f}%）：{'；'.join(repeat[:3])}"
                        f"{f'（共 {len(repeat)} 个）' if len(repeat) > 3 else ''}"
                        f"——连续重复 = 修复流程未闭环（重复率是管理指标，非单条缺陷）")
    return rep.items


def untested_units(ledger):
    """台账 → `{键: 状态原文}`（CR6 的比对单元 = **矩阵格** + 类台账未测项）。

    为何按**格**而不是按行：补测的粒度就是格（上轮「他人」列未测、本轮测了，是
    实打实的补齐；而同一行「匿名」列早测过），按行判会让任何一格测过就把整行
    记为「已补齐」，补齐率系统性虚高。

    **行对象一律归一到 URL 路径**（与 CR1 同一套 `obj_paths`）：实测 src6→src9
    同一个校验端点在两轮里写成 `/check_access_key?access_key_pretty=111-111-111`
    与 `access key 校验端点 /check_access_key`——按对象原文对齐会报 21 条
    「未测项消失」全是假信号。**没有路径信号的对象（散文式行名）不作单元**：
    改名不可判，宁可漏（与 CR5「无路径信号的 finding 不作键」同一条取舍）。
    """
    out = {}
    for a in (ledger or {}).get("assets") or []:
        host = str(a.get("host") or "").strip().lower()
        if not host:
            continue
        for row in a.get("matrix") or []:
            if not isinstance(row, dict):
                continue
            paths = sorted(L.obj_paths(row.get("obj")))
            if not paths:
                continue
            key_obj = paths[0]
            for role, cell in (row.get("cells") or {}).items():
                st = cell.get("state") if isinstance(cell, dict) else cell
                out[("row", host, key_obj, str(role))] = str(st or "").strip()
        for kind, parts, _arr in L.class_entries(a.get("class_ledger")):
            if kind != "not_tested":
                continue
            pb = ""
            for seg in parts[:-1]:
                t = seg.strip().lower()
                if t in L.known_playbooks():
                    pb = t
                    break
            if pb:
                out[("class", host, pb)] = "not_tested"
    return out


def compare_untested(prev_lg, cur_lg, prev_name, cur_name, shared):
    """CR6 未测项**补齐率**：上轮 N 个未测项，本轮补了 M 个。

    CR3 只判「上轮未测的类是否静默消失」（在场性），CR5 只判 finding 重复（闭环性），
    两者之间缺一个管理读数：**未测台账在减少吗**。没有这个数，「复测轮一直测新资产、
    老缺口原样留着」与「逐轮把缺口填平」在报告上长得一模一样。
    """
    rep = Report()
    shared = {h.lower() for h in shared}
    pv, cv = untested_units(prev_lg), untested_units(cur_lg)
    prev_unt = {k for k, st in pv.items() if k[1] in shared and L.classify_state(st) in L.UNTESTED_FOR_CAP}
    if not prev_unt:
        return []
    resolved, still, gone = 0, 0, 0
    gone_rows = []
    for k in sorted(prev_unt):
        cur = cv.get(k)
        if cur is None:
            gone += 1
            if k[0] == "row":
                gone_rows.append(f"{k[1]}{k[2]}@{k[3]}")
            continue
        if L.classify_state(cur) in L.UNTESTED_FOR_CAP:
            still += 1
        else:
            resolved += 1
    rate = 100.0 * resolved / len(prev_unt)
    tail = (f"（{prev_name} → {cur_name}：补齐率 {rate:.0f}%，"
            f"本轮补 {resolved} 个、仍未测 {still} 个、本轮不再出现 {gone} 个）")
    if gone:
        rep.warn("CR6", f"上轮 {gone} 个未测项在本轮台账里不再出现："
                        f"{'、'.join(gone_rows[:4])}"
                        f"{f'（共 {gone} 个）' if gone > 4 else ''}"
                        f"——未测项不能靠「不提」消失（补测成 SAFE/VIOLATED，或继续记"
                        f"not_tested + 原因）{tail}")
    else:
        # 补齐率是**读数**不是判据：0% 常常有正当理由（需凭证的格在无登录授权下永远
        # 补不上），把它做成 WARN 会变成一条永远修不掉的结构性噪声——本项目已被
        # 「13 条固定噪声」教过一次。只有「消失」是可执行的缺口，其余只报数不出红黄。
        rep.ok("CR6", f"未测项读数{tail}")
    return rep.items


def _grade(a):
    """分级：已交付资产（[x]）互斥即 FAIL；未完成资产 WARN（还来得及改）。"""
    return "FAIL" if (a or {}).get("status") == "[x]" else "WARN"


def compare(prev_lg, cur_lg, prev_name, cur_name):
    """两轮台账 → (items, 对照资产数)。资产按 host 配对，日志按 host 聚合一条。"""
    rep = Report()
    pa = {a.get("host"): a for a in (prev_lg or {}).get("assets") or [] if a.get("host")}
    ca = {a.get("host"): a for a in (cur_lg or {}).get("assets") or [] if a.get("host")}
    shared = [h for h in ca if h in pa]
    if not shared:
        # 无共同资产 → 静默：自动模式会扫到历史全部日期目录，无交集是常态，
        # 逐个报「不适用」会把真正有交集的轮次淹没掉。
        return [], 0

    for h in shared:
        p, c = pa[h], ca[h]
        grade = _grade(c)

        # ---- CR1 对象级结论互斥 ----
        pst, cst = asset_path_states(p), asset_path_states(c)
        conflicts = []
        for path in sorted(set(pst) & set(cst)):
            so, sn = pst[path], cst[path]
            if len(so) > 1 or len(sn) > 1:
                continue                                # 同轮自相矛盾 → S2/S3 的活
            if so == sn:
                continue
            if flip_explained(c, path):
                continue                                # 已交代翻转
            conflicts.append((path, sorted(so)[0], sorted(sn)[0]))
        if conflicts:
            if len(conflicts) == 1:
                p0, o0, n0 = conflicts[0]
                rep.add("CR1", grade,
                        f"{h}: 跨轮结论互斥 `{p0}` — {prev_name} 判 {o0}、{cur_name} 判 {n0}，"
                        f"本轮无翻转说明（须在 revisit/该行证据里写明为何改判：旧轮判据"
                        f"为何不成立，或新证据推翻了什么）")
            else:
                items = "；".join(f"`{x}` {o}→{n}" for x, o, n in conflicts)
                rep.add("CR1", grade,
                        f"{h}: {len(conflicts)} 个对象跨轮结论互斥（{prev_name} → {cur_name}）："
                        f"{items} —— 本轮均无翻转说明")
        else:
            rep.ok("CR1", f"{h}: 跨轮对象级结论一致（{len(set(pst) & set(cst))} 个共同路径）")

        # ---- CR2 类级结论互斥 ----
        ppo, cpo = asset_playbook_outcomes(p), asset_playbook_outcomes(c)
        # 互斥只看「测过没找到」⇄「找到了」：refuted 与 confirmed/partial 相反；
        # not_tested/untestable/open 是「没测」，与任何态都不构成矛盾。
        cls_conf = []
        for pb in sorted(set(ppo) & set(cpo)):
            so, sn = ppo[pb], cpo[pb]
            if len(so) > 1 or len(sn) > 1:
                continue
            o, n = next(iter(so)), next(iter(sn))
            if o == n:
                continue
            if {o, n} & {"not_tested", "untestable", "open"}:
                continue
            if flip_explained(c, pb):
                continue
            cls_conf.append((pb, o, n))
        if cls_conf:
            items = "；".join(f"`{pb}` {o}→{n}" for pb, o, n in cls_conf)
            rep.add("CR2", grade,
                    f"{h}: 类级结论跨轮互斥（{prev_name} → {cur_name}）：{items} —— "
                    f"同一 playbook 上轮「测过排除」本轮「证实」，本轮未交代改判依据")
        elif set(ppo) & set(cpo):
            rep.ok("CR2", f"{h}: 跨轮类级结论一致（{len(set(ppo) & set(cpo))} 个共同 playbook）")

        # ---- CR3 上轮未测项静默消失 ----
        prev_nt = set()
        for kind, parts, _arr in L.class_entries(p.get("class_ledger")):
            if kind != "not_tested":
                continue
            for seg in parts[:-1]:
                t = seg.strip().lower()
                if t in L.known_playbooks():
                    prev_nt.add(t)
                    break
        cur_pb = set()
        for kind, parts, _arr in L.class_entries(c.get("class_ledger")):
            for seg in parts[:-1]:
                t = seg.strip().lower()
                if t in L.known_playbooks():
                    cur_pb.add(t)
                    break
        gone = sorted(prev_nt - cur_pb)
        if gone:
            rep.warn("CR3", f"{h}: 上轮未测的类在本轮台账里消失：{'、'.join(gone)}"
                            f"—— 未测项须承接（本轮给 tested 落点，或继续记 not_tested+"
                            f"reason）；凭空不提等于遗忘，复测待办会漏项")
        elif prev_nt:
            rep.ok("CR3", f"{h}: 上轮 {len(prev_nt)} 个未测类均已承接")

        # ---- CR4 假「无历史基线」声明 ----
        txt = "\n".join(asset_text_units(c))
        m = NO_BASELINE_RE.search(txt)
        if m:
            rep.warn("CR4", f"{h}: 本轮自称「{m.group(0)}」，但 {prev_name} 已有该资产台账"
                            f"（假设/类台账/矩阵可继承）—— 假首测声明会让复测待办从零"
                            f"重建，实际可承接的历史结论被丢弃")
        else:
            rep.ok("CR4", f"{h}: 无假首测声明")
    # ---- CR5 finding 跨轮重复 / 回归（台账级，不按资产循环）----
    rep.items += compare_findings(prev_lg, cur_lg, prev_name, cur_name, shared)
    # ---- CR6 未测项补齐率（台账级）----
    rep.items += compare_untested(prev_lg, cur_lg, prev_name, cur_name, shared)
    return rep.items, len(shared)


def _sec_todo_root(cur_dir):
    """向上定位 `sec_todo` 根（真实台账是 `sec_todo/<日期>/<轮次>/ledger.json` 两层，
    只在同级找前轮会漏掉跨日期的历史——`crdt.example.com` 的旧结论就在两天前的另一
    日期目录里）。找不到同名根时退回本轮父目录。"""
    cur_dir = Path(cur_dir)
    for p in list(cur_dir.parents)[:4]:
        if p.name == "sec_todo":
            return p
    return cur_dir.parent


def find_prev_dirs(cur_dir):
    """`sec_todo` 根下**所有早于本轮**的台账目录（字典序即时间序：YYYY-MM-DD/轮次）。

    返回全部而非只取最近一轮：最近一轮常与当前轮无共同资产（每轮换一批资产），
    真正可对照的历史在更早的日期目录里——只比最近一轮等于让跨轮检查空转。
    """
    cur_dir = Path(cur_dir).resolve()
    root = _sec_todo_root(cur_dir).resolve()
    try:
        cur_rel = str(cur_dir.relative_to(root))
    except ValueError:
        return []
    out = []
    try:
        for lg in root.rglob(LEDGER):
            d = lg.parent.resolve()
            if d == cur_dir:
                continue
            try:
                rel = str(d.relative_to(root))
            except ValueError:
                continue
            if rel < cur_rel:
                out.append(d)
    except OSError:
        return []
    return sorted(out, key=lambda d: str(d.relative_to(root)))



def run(cur_dir, prev_dirs=None, auto=True):
    """跨轮检查入口（`verify_ledger --prev-dir/--auto-prev` 也走这里）。"""
    cur_dir = Path(cur_dir)
    try:
        cur_lg = L.load_ledger(cur_dir)
    except Exception as e:                                  # noqa: BLE001
        rep = Report()
        rep.warn("CR1", f"本轮 ledger.json 解析失败，跨轮检查跳过：{e}")
        return rep.items, 0, []
    if cur_lg is None:
        rep = Report()
        rep.ok("CR1", "本轮无 ledger.json（Markdown 兼容台账），跨轮检查不适用")
        return rep.items, 0, []

    used = [Path(p) for p in (prev_dirs or [])]
    if not used and auto:
        used = find_prev_dirs(cur_dir)
    if not used:
        rep = Report()
        rep.ok("CR1", "未找到更早的同级台账目录，跨轮检查不适用（非首轮的轮次须用 "
                      "--prev 显式指定前轮）")
        return rep.items, 0, []

    items = []
    total = 0
    names = []
    scanned = 0
    for pdir in used:
        try:
            plg = L.load_ledger(pdir)
        except Exception as e:                              # noqa: BLE001
            rep = Report()
            rep.warn("CR1", f"前轮 {pdir.name} 的 ledger.json 解析失败：{e}")
            items += rep.items
            continue
        if plg is None:
            continue
        scanned += 1
        its, n = compare(plg, cur_lg, pdir.name, cur_dir.name)
        if not n:
            continue                                        # 无共同资产，不计入对照
        items += its
        total += n
        names.append(pdir.name)
    if not names:
        rep = Report()
        rep.ok("CR1", f"扫描 {scanned} 份更早台账，无共同 host 资产——跨轮检查不适用"
                      f"（首测或资产全换批次）")
        return rep.items, 0, []
    return items, total, names


def main():
    ap = argparse.ArgumentParser(description="跨轮结论一致性检查")
    ap.add_argument("dir", help="本轮 sec_todo 目录（含 ledger.json）")
    ap.add_argument("--prev", action="append", default=[],
                    help="显式指定前轮目录（可多次）；不给则自动取同级最近更早一轮")
    ap.add_argument("--no-auto-prev", action="store_true",
                    help="不自动找前轮，只用 --prev（用于断言「首轮」）")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    d = Path(args.dir)
    if not d.is_dir():
        print(f"[FATAL] 不是目录: {d}", file=sys.stderr)
        return 2
    items, total, names = run(d, args.prev, auto=not args.no_auto_prev)
    if args.json:
        print(json.dumps({"dir": str(d), "prev": names, "items": items},
                         ensure_ascii=False, indent=2))
    else:
        cur = None
        for it in items:
            if it["id"] != cur:
                cur = it["id"]
                print(f"\n[{cur}]")
            print(f"  {it['level']:4s} {it['msg']}")
        f = sum(1 for i in items if i["level"] == "FAIL")
        w = sum(1 for i in items if i["level"] == "WARN")
        p = sum(1 for i in items if i["level"] == "PASS")
        if names:
            print(f"\n对照轮次：{' / '.join(names)}（共同资产 {total} 个）")
        print(f"\n{'='*60}\n结论: {'FAIL' if f else ('WARN' if w else 'PASS')}  "
              f"(FAIL {f} / WARN {w} / PASS {p})")
    return 1 if any(i["level"] == "FAIL" for i in items) else 0


if __name__ == "__main__":
    sys.exit(main())
