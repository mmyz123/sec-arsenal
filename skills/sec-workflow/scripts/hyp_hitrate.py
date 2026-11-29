#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""假设命中率：从「覆盖率」换到「效果度量」（第 ⑤ 条重构的读数器）。

**为什么需要它**：工作流长期用「覆盖率」当质量指标，而覆盖率对**登录门控目标**是结构性
上限——src9 七资产实测测透率 10–15%，`E15/S8` 的占比 WARN 永远降不下来（类 1/3、矩阵 1/2
都是目标不可达的属性，不是自查懈怠）。真正能回答「测试有没有效」的是**假设命中率**：
写下 N 条假设，终结了几条、命中几条、命中里有多少条根本没写进假设表。

四个读数（都可证伪、逐条可查）：

  1. **命中率** = confirmed / 已终结假设（`refuted` 也算终结——排除也是有效结论）；
     `partial` 单列（部分证实，计入 loose 口径）。分母**不含** `not_tested`/`open`/
     `untestable`——没测的假设不构成「测过没找到」的证据，混进分母会把「少测」当
     「测得准」；`untestable`（网关兜底/需凭证/被封）是「没测成」，单列占比读数
     （占比高 = 战略信号：先攻阻断面，不是放弃假设）。
  2. **假设覆盖缺口**：findings 里「关联假设」为空或写 `—`（显式声明非假设驱动）的条数
     —— 这是**漏检归因入口**：命中越多而假设承接越少，说明假设表覆盖越不足，
     即「哪条假设该有而没写」。
  3. **类别维度**（`--range` 有真值表时）：真值表每类是否**有假设过**——没假设过的类
     靠 playbook 枚举也能命中，但一旦漏检就无从归因（连假设都没写，谈不上验证）。
  4. **来源表维度**：每条假设记的「来源表」（哪张联想表产出）→ 哪张表产出最高命中；
     空来源记 `(未记)`——其体量即来源记录的缺口。

`--merge-stats` 把每次读数累积进 `references/roadmap_hitrate.json`（按类别/来源表累计
命中/部分/排除/不可测），这是**路线图自我演进**的数据源：以前靠人肉复盘调路线图，现在据
「哪类/哪张表写得多却命中少」调。

用法:
  python hyp_hitrate.py <sec_todo_dir> [--range references/range_pikachu.json]
  python hyp_hitrate.py <dir> --json                    # 机器可读
  python hyp_hitrate.py <dir> --merge-stats [路径]       # 累积到路线图统计（自我演进）

判据纪律：本器只**测量**，不定级（与 score_range 一致——定级权在报告人）。
"""
import argparse
import json
import os
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import ledgerlib as L                                              # noqa: E402

ROOT = HERE.parent
DEFAULT_STATS = ROOT / "references" / "roadmap_hitrate.json"

# 真值表类别 ↔ 假设 `kind` 的等价别名（**只为已知靶场与已出现的中文族登记**，不猜）——
# 假设的 kind 是自由措辞（「越权/IDOR」「信息泄露」），类别名是规范英文。
# 未登记的类只能靠规范化后全等匹配（`norm_class`），**不做子串匹配**：
# 子串会把 `sqli` 命中到 `sqli-blind`、把 `csrf_post_login` 命中到 `post_login`
# ——本项目已第 4 次踩「子串当等价」（见 ledgerlib 形态守卫注释）。
#
# 登记纪律（治「同族分裂」）：只登记**确属同族**的词，且**只登记真实出现过的中文措辞**
# （不是"可能会怎么写"的想象）。同一族写成两个键会让"哪类写得多却命中少"这个唯一
# 有效读数失真——实测出现过 `越权读配置（假阳性风险）` / `信息泄露（源码级堆栈）`
# 这类**括号备注**把同族拆成两键（括号已由 `norm_class` 剥离）。
CLASS_ALIASES = {
    "broken-access-control": {"越权", "idor", "bola", "brole", "权限绕过", "水平越权",
                              "纵向越权", "越权bola", "越权删除", "越权改"},
    "info-disclosure": {"信息泄露", "信息泄漏", "配置暴露", "源码泄露", "堆栈泄露",
                        "未捕获异常信息泄露", "配置漂移信息泄露", "oauth配置暴露"},
    "brute-force": {"爆破", "暴力破解", "口令爆破", "验证码", "风控", "业务风控绕过爆破"},
    "open-redirect": {"开放重定向", "任意跳转", "重定向", "开放重定向票据外泄"},
    "file-inclusion": {"文件包含", "lfi", "rfi"},
    "dir-traversal": {"目录遍历", "路径遍历", "路径穿越目录列举"},
    "path-traversal": {"任意文件下载", "路径遍历", "文件下载", "路径穿越目录列举"},
    "code-injection": {"代码执行", "代码注入", "rce"},
    "command-injection": {"命令注入", "命令执行", "rce"},
    "deserialization": {"反序列化", "反序列化漏洞"},
    "file-upload": {"文件上传", "上传"},
    "ssrf": {"ssrf", "服务端请求伪造"},
    "sqli": {"sql注入", "注入", "sqli", "sql"},
    "xss": {"xss", "跨站脚本"},
    "csrf": {"csrf", "跨站请求伪造"},
}

# 括号注剥离：`越权读配置（假阳性风险）` / `信息泄露（源码级堆栈）` 里的括号是**备注**，
# 不是类别名的一部分——不剥会把同一族拆成两个键。与 E21（两段式类台账首段既可能是
# playbook 也可能是中文类名）同源：**先剥离修饰，再判等值**。
# 归一实现已下沉 ledgerlib（单一真相源：S21 种子匹配与 by_class 共用同一条判据），
# 此处只委托，不再各写一遍。

# 最小样本阈值：已终结假设 < 此数时不出百分比——1 条终结的 100%/0% 没有统计意义，
# 混在一起会让「路线图历史命中率」被低样本键淹没（实测 22 个键里 19 个 terminated ≤ 2）。
MIN_SAMPLE = 3


def norm_class(s):
    """类别名规范化（委托 `ledgerlib.norm_kind`——同一条判定不许两处各写一遍）。"""
    return L.norm_kind(s)


def _is_inherited(h):
    """假设是否继承轮（缺口 H）：`round` 字段含「继承」标记（carry_forward 盖章）。"""
    r = str(h.get("round") or "")
    return "继承" in r or "inherit" in r.lower()


def _split_by_round(hyps):
    """按轮次拆「本轮 / 继承」两套命中率（缺口 H）。

    返回 `{current, inherited}` 各为 `hit_rate` 读数；空集返回 n=0 的稳定读数。
    继承条目在 S19 终止门禁下仍须有结论（标记不豁免质量校验），此处仅把命中率
    读数拆开，让跨轮复测能单独看「本轮新增假设命中多少」。
    """
    cur, inh = [], []
    for h in hyps:
        (inh if _is_inherited(h) else cur).append(h)
    return {"current": L.hit_rate(cur), "inherited": L.hit_rate(inh)}


def class_of_kind(kind):
    """假设 `kind` → 真值表类别（命中别名表则归一，否则原样规范化）。"""
    n = norm_class(kind)
    if not n:
        return ""
    for cls, aliases in CLASS_ALIASES.items():
        if n == norm_class(cls) or n in {norm_class(a) for a in aliases}:
            return cls
    return n


def analyse(dir_path, range_path=None):
    """返回读数 dict（不打印、不落盘）。"""
    lg = L.load_ledger(dir_path)
    if lg is None:
        return {"dir": str(dir_path), "hyp_mode": None, "per_asset": [], "by_class": {},
                "total": L.hit_rate([]), "findings": {"n": 0, "linked": 0,
                                                      "explicit_none": 0, "broken": [], "empty": [],
                                                      "unattributed": 0},
                "confirmed_wo_finding": [], "range": None}
    assets, findings = lg.get("assets") or [], lg.get("findings") or []
    per_asset, all_hyps = [], []
    for a in assets:
        hyps = L.asset_hypotheses(lg, a)
        all_hyps += hyps
        h = L.hit_rate(hyps)
        h["host"] = a.get("host") or "?"
        h["status"] = a.get("status") or ""
        per_asset.append(h)

    # 簇级假设（第 ⑤ 条）进**合计只计一次**、按资产读数不含（防 N 成员簇把同一条
    # 假设计 N 遍——`per_asset` 上方只读 `asset_hypotheses`，此处按 id 去重后并入
    # `all_hyps`：by_class/by_source/total 都看得到它，但不重复）。
    seen_cluster_ids = set()
    for c in lg.get("clusters") or []:
        for h in c.get("hypotheses") or []:
            hid = str(h.get("id") or "").strip()
            if hid and hid in seen_cluster_ids:
                continue
            if hid:
                seen_cluster_ids.add(hid)
            all_hyps.append(h)

    # 假设 ↔ finding 双向闭链
    fnd_hyps = set()
    for f in findings:
        fnd_hyps |= L.finding_hyp_refs(f)
    linked, explicit_none, broken, empty = [], [], [], []
    for f in findings:
        k = L.finding_hyp_cell_kind(f)
        {"linked": linked, "explicit_none": explicit_none,
         "broken": broken, "empty": empty}[k].append(str(f.get("id") or "?"))
    confirmed_wo_finding = []
    for h in all_hyps:                      # 含簇级（合计口径只计一次，见上）
        hid = str(h.get("id") or "").strip()
        if L.hyp_outcome(h) in ("confirmed", "partial") and not L.hyp_finding_refs(h) \
                and hid not in fnd_hyps:
            confirmed_wo_finding.append(hid or "?")

    # 类别维度的命中累计（路线图自我演进的数据源）：只累计**已终结**假设；
    # `untestable` 单列（没测成不进命中率，但要看得见——某类全被网关挡了是战略信号）
    by_class = {}
    for h in all_hyps:
        oc = L.hyp_outcome(h)
        if oc not in ("confirmed", "partial", "refuted", "untestable"):
            continue
        c = class_of_kind(h.get("kind"))
        if not c:
            continue
        slot = by_class.setdefault(c, {"confirmed": 0, "partial": 0, "refuted": 0,
                                       "untestable": 0})
        slot[oc] += 1

    # 来源表维度：哪张联想表产出的假设命中多（`--merge-stats` 的路线图演进依据之一）。
    # 空来源记 `(未记)`—— honest 读数：五份历史台账零记录，正好量化这个缺口。
    by_source = {}
    for h in all_hyps:
        s = (h.get("source") or "").strip() or "(未记)"
        slot = by_source.setdefault(s, {k: 0 for k in L.HYP_OUTCOMES})
        slot[L.hyp_outcome(h)] += 1

    tot = L.hit_rate(all_hyps)
    res = {
        "dir": str(dir_path),
        "by_class": by_class,
        "by_source": by_source,
        "hyp_mode": lg.get("hyp_mode"),
        "per_asset": per_asset,
        "total": tot,
        # 轮次拆分（缺口 H）：`round` 含「继承」标记 = 继承轮假设，其余 = 本轮新增
        # ——跨轮复测时两套命中率分列，避免历史债稀释本轮新增假设的读数。
        "round_split": _split_by_round(all_hyps),
        "findings": {
            "n": len(findings), "linked": len(linked), "explicit_none": len(explicit_none),
            "broken": broken, "empty": empty,
            "unattributed": len(explicit_none) + len(broken) + len(empty),
        },
        "confirmed_wo_finding": confirmed_wo_finding,
        "range": None,
    }

    # ---- 类别维度（有真值表时）：哪一类「连假设都没写过」 ----
    if range_path and os.path.exists(range_path):
        gt = json.loads(Path(range_path).read_text(encoding="utf-8"))
        classes = sorted({m["class"] for m in gt.get("modules") or []})
        hyp_classes = {class_of_kind(h.get("kind")) for h in all_hyps}
        by_class = []
        for c in classes:
            n_mod = sum(1 for m in gt["modules"] if m["class"] == c)
            by_class.append({"class": c, "modules": n_mod,
                             "hypothesised": c in hyp_classes})
        res["range"] = {
            "name": gt.get("name"), "classes": by_class,
            "classes_without_hypothesis": [r["class"] for r in by_class
                                           if not r["hypothesised"]],
        }
    return res


def merge_stats(res, stats_path):
    """把本轮读数累积进路线图统计（自我演进：各类别的历史命中率）。

    纪律：命中率只累积**已终结且真测过**的假设（confirmed/partial/refuted）——
    未测/open/不可测不构成命中率证据；`untestable` 单独累计（阻断面信号）。
    """
    p = Path(stats_path)
    data = {}
    if p.exists():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception:                                          # noqa: BLE001
            data = {}
    data["_desc"] = ("假设命中率自我演进台账：每次实测后由 `hyp_hitrate.py --merge-stats` 累积。"
                     "命中率只累计**已终结且真测过**的假设（confirmed/partial/refuted）；"
                     "`untestable`（网关兜底/需凭证/被封）单独累计——没测成不是测得不准；"
                     "路线图（logic_vuln/mobile_logic_vuln/non-web）据它标注「历史命中率」，"
                     "把「人肉复盘调路线图」换成数据驱动。")
    data["updatedAt"] = __import__("datetime").date.today().isoformat()
    runs = data.setdefault("runs", [])
    runs.append({"dir": res["dir"], "n": res["total"]["n"],
                 "terminated": res["total"]["terminated"],
                 "confirmed": res["total"]["confirmed"], "partial": res["total"]["partial"],
                 "refuted": res["total"]["refuted"],
                 "untestable": res["total"].get("untestable", 0),
                 "hit": res["total"]["hit"]})
    data["totals"] = {
        k: sum(r.get(k) or 0 for r in runs)
        for k in ("n", "terminated", "confirmed", "partial", "refuted", "untestable")
    }
    term = data["totals"]["terminated"]
    data["totals"]["hit"] = (data["totals"]["confirmed"] / term) if term else None
    # 类别累计（路线图演进依据）：哪些类写得多、命中多、排除多、被阻断多少
    bcls = data.setdefault("by_class", {})
    for c, slot in (res.get("by_class") or {}).items():
        acc = bcls.setdefault(c, {"confirmed": 0, "partial": 0, "refuted": 0,
                                  "untestable": 0})
        for k, v in slot.items():
            acc[k] = acc.get(k, 0) + v
    for c, acc in bcls.items():
        t = acc["confirmed"] + acc["partial"] + acc["refuted"]
        acc["terminated"] = t
        acc["low_sample"] = t < MIN_SAMPLE
        # 低样本不出百分比——1 条终结的 100%/0% 无统计意义，会让真信号淹没在噪声里
        acc["hit"] = round(acc["confirmed"] / t, 4) if t >= MIN_SAMPLE else None
    # 来源表累计：哪张联想表产出最高命中（假设生成侧的路线图演进）
    bsrc = data.setdefault("by_source", {})
    for s, slot in (res.get("by_source") or {}).items():
        acc = bsrc.setdefault(s, {k: 0 for k in L.HYP_OUTCOMES})
        for k, v in slot.items():
            acc[k] = acc.get(k, 0) + v
    for s, acc in bsrc.items():
        t = acc["confirmed"] + acc["partial"] + acc["refuted"]
        acc["terminated"] = t
        acc["hit"] = round(acc["confirmed"] / t, 4) if t >= MIN_SAMPLE else None
    p.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return p


def fmt_rate(v):
    return "—" if v is None else f"{v:.1%}"


def print_stats(path):
    """打印累积统计的类别维度——**低样本键不出百分比**（只报计数）。

    这是「路线图自我演进」的读数面：以前 merge 完只有文件、没有消费方，等于
    「人肉复盘调路线图」换了个存储位置。现在按类别给出「写得多 / 命中少」排序，
    样本不足的（终结 < MIN_SAMPLE）折叠成一行，避免 100%/0% 的伪读数占屏。
    """
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:                                         # noqa: BLE001
        return
    bcls = data.get("by_class") or {}
    if not bcls:
        return
    enough = [(c, a) for c, a in bcls.items() if (a.get("terminated") or 0) >= MIN_SAMPLE]
    low = [(c, a) for c, a in bcls.items() if (a.get("terminated") or 0) < MIN_SAMPLE]
    print(f"\n路线图累积（类别维度；仅终结 ≥{MIN_SAMPLE} 出命中率）：")
    for c, a in sorted(enough, key=lambda x: -(x[1].get("terminated") or 0)):
        print(f"  - {c}: 终结 {a['terminated']} · 命中 {a['confirmed']} · "
              f"部分 {a['partial']} · 排除 {a['refuted']} · "
              f"不可测 {a.get('untestable', 0)} · 命中率 {fmt_rate(a.get('hit'))}")
    if low:
        top = sorted(low, key=lambda x: -(x[1].get("terminated") or 0))[:12]
        print(f"  低样本（终结 <{MIN_SAMPLE}，不出百分比）共 {len(low)} 个键："
              + "、".join(f"{c}({a.get('terminated') or 0})" for c, a in top)
              + (" …" if len(low) > 12 else ""))
    print(f"  合计：终结 {data.get('totals', {}).get('terminated', 0)} · "
          f"不可测 {data.get('totals', {}).get('untestable', 0)} · "
          f"命中率 {fmt_rate(data.get('totals', {}).get('hit'))}")
    # 来源表维度：哪张联想表产出最高命中（`(未记)` 的体量 = 来源记录的缺口大小）
    bsrc = data.get("by_source") or {}
    if bsrc:
        print(f"\n路线图累积（来源表维度；仅终结 ≥{MIN_SAMPLE} 出命中率）：")
        rows = sorted(bsrc.items(), key=lambda x: -(x[1].get("terminated") or 0))
        for s, a in rows:
            if (a.get("terminated") or 0) >= MIN_SAMPLE:
                print(f"  - {s}: 终结 {a['terminated']} · 命中 {a['confirmed']} · "
                      f"排除 {a['refuted']} · 命中率 {fmt_rate(a.get('hit'))}")
        low_s = [(s, a) for s, a in rows if (a.get("terminated") or 0) < MIN_SAMPLE]
        if low_s:
            print(f"  低样本/无记录（终结 <{MIN_SAMPLE}）："
                  + "、".join(f"{s}({a.get('terminated') or 0})" for s, a in low_s[:12])
                  + (" …" if len(low_s) > 12 else ""))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target", help="sec_todo 目录（含 ledger.json）")
    ap.add_argument("--range", default=None,
                    help="真值表 json（**按靶场显式指定**，如 references/range_pikachu.json）"
                         "——不给则不做类别维度：真值表只对该靶场成立，拿它去判别的目标等于"
                         "用别人的答案批改自己的卷子")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--merge-stats", nargs="?", const=str(DEFAULT_STATS), default=None,
                    help="累积到路线图统计（自我演进）")
    a = ap.parse_args()

    if not (Path(a.target) / L.LEDGER_FILE).exists():
        print(f"[FATAL] 无 {L.LEDGER_FILE}（本器读结构化真相源；旧 Markdown 台账先跑 "
              f"import_ledger.py）：{a.target}", file=sys.stderr)
        return 2
    res = analyse(a.target, a.range)

    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        t = res["total"]
        print(f"目录: {res['dir']}")
        print(f"预判形态: {res['hyp_mode']}")
        print("\n按资产（假设数 / 已终结 / 命中 / 部分 / 排除 / 未测 / 不可测 / 未终结 / 命中率）：")
        print("  资产 | n | 终结 | conf | part | refut | n/t | 不可测 | open | hit")
        for h in res["per_asset"]:
            if not h["n"]:
                continue
            print(f"  {h['host']} | {h['n']} | {h['terminated']} | {h['confirmed']} | "
                  f"{h['partial']} | {h['refuted']} | {h['not_tested']} | "
                  f"{h.get('untestable', 0)} | {h['open']} | "
                  f"{fmt_rate(h['hit'])}")
        print(f"\n合计: 假设 {t['n']} 条 · 已终结 {t['terminated']} · "
              f"命中 {t['confirmed']} · 部分 {t['partial']} · 排除 {t['refuted']} · "
              f"未测 {t['not_tested']} · 不可测 {t.get('untestable', 0)} · 未终结 {t['open']}")
        if t.get("untestable"):
            print(f"  不可测占比 {fmt_rate(t.get('untestable_ratio'))}——请求没到达被测逻辑"
                  f"（网关兜底/需凭证/被封）。占比高是**战略信号**：先攻阻断面，不是放弃假设；"
                  f"这些条目不进命中率分母（没测成 ≠ 测得不准）")
        print(f"  假设命中率: {fmt_rate(t['hit'])}（严格=conf/终结）"
              f" · {fmt_rate(t['hit_loose'])}（含部分证实）")
        # 链式维度（缺口 J）：半链命中不算命中——整链全环节命中才计入
        ch = t.get("chain_hit_rate")
        if t.get("chain_n"):
            print(f"  链式命中率: {fmt_rate(ch)}（整链全环节命中才算；"
                  f"{t['chain_hit']}/{t['chain_closed']} 条链闭环，共 {t['chain_n']} 条链）")
        # 轮次拆分（缺口 H）：跨轮复测分列「本轮新增 / 继承」
        rs = res.get("round_split") or {}
        rc, ri = rs.get("current", {}), rs.get("inherited", {})
        if rc.get("n"):
            print(f"  本轮新增假设命中率: {fmt_rate(rc.get('hit'))}"
                  f"（{rc['n']} 条 · 命中 {rc.get('confirmed', 0)} ·"
                  f" 部分 {rc.get('partial', 0)}）")
        if ri.get("n"):
            print(f"  继承轮假设命中率: {fmt_rate(ri.get('hit'))}"
                  f"（{ri['n']} 条 · 命中 {ri.get('confirmed', 0)} ·"
                  f" 部分 {ri.get('partial', 0)}）")
        bsrc = res.get("by_source") or {}
        if bsrc:
            print("\n来源表维度（哪张联想表产出的假设）：")
            for s, agg in sorted(bsrc.items(), key=lambda x: -sum(x[1].values())):
                tt = agg["confirmed"] + agg["partial"] + agg["refuted"]
                print(f"  - {s}: 共 {sum(agg.values())} 条 · 终结 {tt} · "
                      f"命中 {agg['confirmed']} · 排除 {agg['refuted']} · "
                      f"命中率 {fmt_rate(agg['confirmed'] / tt) if tt >= MIN_SAMPLE else '—'}"
                      f"{'（样本不足）' if 0 < tt < MIN_SAMPLE else ''}")
        f = res["findings"]
        print(f"\n命中归因: findings {f['n']} 条 → 有假设承接 {f['linked']} · "
              f"显式非假设驱动(—/表外) {f['explicit_none']} · "
              f"非规范 id {len(f['broken'])} · 空 {len(f['empty'])}")
        if f["unattributed"]:
            print(f"  ⚠️ 未归因命中 {f['unattributed']} 条：这些命中不在假设表覆盖内"
                  f"（不是漏检，但**漏检时无从归因**——「哪条假设该有而没写」的入口）")
            if f["empty"]:
                print(f"     空列（须填假设 id 或显式 `—`）：{f['empty'][:8]}"
                      f"{' …' if len(f['empty']) > 8 else ''}")
            if f["broken"]:
                print(f"     非规范 id（占位符未替换？）：{f['broken'][:8]}")
        if res["confirmed_wo_finding"]:
            print(f"  ⚠️ 命中但无 finding 承接的假设 {len(res['confirmed_wo_finding'])} 条："
                  f"{res['confirmed_wo_finding'][:8]}")
        if res["range"]:
            r = res["range"]
            print(f"\n类别维度（真值表 {r['name']}）：")
            for row in r["classes"]:
                print(f"  - {row['class']}: 模块 {row['modules']} · "
                      f"假设 {'有' if row['hypothesised'] else '**无**'}")
            miss = r["classes_without_hypothesis"]
            if miss:
                print(f"  漏检归因入口：{'、'.join(miss)} 连假设都没写过——"
                      f"该类靠 playbook 枚举命中，一旦漏检无法归因到「验证过哪条猜测」")

    if a.merge_stats:
        p = merge_stats(res, a.merge_stats)
        print(f"\n已累积路线图统计 → {p}", file=sys.stderr)
        print_stats(p)
    return 0


if __name__ == "__main__":
    sys.exit(main())
