#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""E 段 ↔ S 段覆盖对等证明（台账反转 ② 的退役前置判据）

**要证明什么**：台账反转的终态是「E 段（Markdown 正则族）退役、S 段（结构化不变量）接手」。
退役的红线是**不许留门禁真空**——若某条 E 判定在 S 段没有等价判据，退役后该纪律就从
「被误报」变成「完全不设防」（静默降级比误报危险）。故退役前必须证明：

    同一台账上，**每条 E 段判定都被 S 段至少同强度地覆盖**（E ⊆ S）。

判据口径（可证伪，逐条可查）：
  1. 对每个 E 段报出的 FAIL/WARN，按 `PARITY_MAP` 找其应在的 S 编号；
  2. 同**资产主体**（msg 首个域形态 token）上，该 S 编号须报出**等级不低于**它的判定；
  3. 「结构性消失」的 E 编号（`None`）不要求 S 覆盖——但必须在条目里确认它们在
     **有 ledger.json 时确实不再触发**（否则说明消失是猜测而非事实）。
  4. `PARITY_MAP` 的键集合须与 `verify_ledger.py` 源码里实际报出的 E 编号集合**相等**
     ——新增 E 检查却忘了登记对等映射时，本工具直接报错（防「悄悄多一条无对等判据」）。

退出码：0 = 对等成立（`verify_ledger` 据此在结构化台账在场时收起 E 段判定）；1 = 存在缺口/未登记。

用法：python verify_parity.py <sec_todo 目录> [更多目录...] [--json]
"""
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify_ledger as V                                     # noqa: E402

# E 编号 → 承担它的 S 编号；`None` = 结构化后**结构性消失**（无 Markdown 结构可错）。
PARITY_MAP = {
    "E0": None,     # 标题层级 —— 结构化台账无 Markdown 结构可错
    "E1": "S1",     # 文件/结构存在性
    "E2": None,     # 清单↔段一对一 —— 清单与段源于同一 assets 列表
    "E3": "S4",     # 写端点「他人」列须给结论
    "E3b": "S4",    # 写面三态声明行须附指纹
    "E4": "S3",     # 已判定格须带严格指纹
    "E5": "S2",     # 状态枚举白名单
    "E6": "S5",     # 未测原因承接（格↔因）
    "E7": "S12",    # CP5 表外条目质量
    "E8": "S6",     # not_tested 须有 reason
    "E9": "S13",    # 预判凭证（通道 B 计数 + 语义启发）
    "E10": "S3",    # 指纹形态
    "E11": "S11",   # 序列/状态机段
    "E12": "S14",   # 能力升级轮回访
    "E13": "S15",   # 证据交叉核验（含导出 hash 一致性）
    "E14": "S9",    # 靶子行为基线五要素
    "E15": "S8",    # 覆盖率上限（类 + 矩阵维度）
    "E16": "S7",    # 授权范围守卫
    "E17": "S10",   # CP6 系统性横向类
    "E18": "S16",   # CP7 第二身份证据
    "E19": "S17",   # 写端点方法标记 + 指纹复用
    "E20": "S18",   # findings 结论闭环
    "E21": "S6",    # 类台账 playbook 名
    "E22": None,    # 清单级别 ↔ 段头 tier —— 级别只有一个字段
    "E23": "S25",   # 工具产出的候选须回浏览器复验（§3.1 双轨分工的机器防线）
    "E24": "S26",   # CP5「已证实」须带可追溯落点（结论可被第三方复核）
    "E25": "S28",   # 类台账「已测」须带可复核锚点（未测占比分母不可自述）
    "E26": "S38",   # 族扫冒充逐台深测（探针元数据反算族扫簇，单台 [x] 不得落簇内）
}

SEV = {"PASS": 0, "WARN": 1, "FAIL": 2}
HOST_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9.\-]*\.[A-Za-z]{2,}):?")


def _host_of(msg):
    m = HOST_RE.match((msg or "").strip())
    return m.group(1) if m else ""


def _registered_e_codes():
    """从 `verify_ledger.py` 源码抽真实报出的 E 编号（与 C12 同法：真相源=代码字面量）。"""
    src = (HERE / "verify_ledger.py").read_text(encoding="utf-8")
    return set(re.findall(r'"(E\d+[a-z]?)"', src))


def check_dir(d, pmap=None):
    """返回 (结果 dict, 是否有缺口)。`pmap` 可注入（供 --selftest 做对抗验证）。"""
    pmap = PARITY_MAP if pmap is None else pmap
    rep, _summaries = V.run_checks(d, quick=False)
    items = rep.items
    has_ledger = (Path(d) / "ledger.json").exists()
    e_items = [i for i in items if i["id"].startswith("E")]
    s_items = [i for i in items if i["id"].startswith("S")]

    rows, gaps = [], []
    for code in sorted(pmap, key=lambda c: (c[0], int(re.sub(r"\D", "", c) or 0), c)):
        mapped = pmap[code]
        e_hits = [i for i in e_items if i["id"] == code and SEV[i["level"]] >= 1]
        if mapped is None:
            rows.append({"e": code, "s": "（结构性消失）", "e_n": len(e_hits),
                         "s_n": 0, "gap": 0,
                         "note": "有 ledger.json 时不应再触发" if has_ledger else "—"})
            if has_ledger and e_hits:
                gaps.append(f"{code} 声明结构性消失，但有 ledger.json 时仍报出 "
                            f"{len(e_hits)} 条：{e_hits[0]['msg'][:60]}")
            continue
        s_hits = [i for i in s_items if i["id"] == mapped and SEV[i["level"]] >= 1]
        gap = 0
        for e in e_hits:
            eh = _host_of(e["msg"])
            covered = any(SEV[s["level"]] >= SEV[e["level"]]
                          and (not eh or _host_of(s["msg"]) in ("", eh))
                          for s in s_hits)
            if not covered:
                gap += 1
                gaps.append(f"{code}({e['level']}) → {mapped} 未同强度覆盖"
                            f"{(' @' + eh) if eh else ''}：{e['msg'][:70]}")
        rows.append({"e": code, "s": mapped, "e_n": len(e_hits), "s_n": len(s_hits),
                     "gap": gap, "note": "—"})

    # 未登记的 E 编号（新增检查忘了登记对等映射）
    unregistered = sorted(_registered_e_codes() - set(PARITY_MAP))
    for c in unregistered:
        gaps.append(f"{c} 在 verify_ledger.py 中报出但未登记 PARITY_MAP——"
                    f"退役前必须为它指定承担者 S 编号（或声明结构性消失）")

    # S 段多出的判定（S 比 E 严 / E 没有的维度）——不算缺口，仅列出以证「S ⊇ E」之外还有增量
    extra_s = sorted({i["id"] for i in s_items if SEV[i["level"]] >= 1} - set(
        m for m in pmap.values() if m))

    return {"dir": str(d), "has_ledger": has_ledger,
            "e_total": len(e_items), "s_total": len(s_items),
            "rows": rows, "gaps": gaps, "s_only": extra_s}, bool(gaps)


def selftest(d):
    """对抗验证：故意把有 E 判定的编号指向不存在的 S 编号 → 工具**必须**报出缺口。

    只证明「工具能抓到缺口」不够——还要证明它不是在**任何**输入下都输出「对等成立」
    （恒定真结论 = 没在判定）。故取一个真出处，把承担者改坏，看它是否变红。
    """
    base, _ = check_dir(d)
    rows = [r for r in base["rows"] if r["e_n"] > 0 and r["s"] not in ("（结构性消失）", "—")]
    if not rows:
        print("[selftest] 该目录无 E 段判定，无法构造反例（换一个有 E 判定的目录）")
        return 2
    victim = max(rows, key=lambda r: r["e_n"])["e"]
    broken = dict(PARITY_MAP)
    broken[victim] = "S99"                        # 不存在的承担者
    res, gap = check_dir(d, pmap=broken)
    print(f"[selftest] 把 E 编号 {victim}（真出处 E {max(rows, key=lambda r: r['e_n'])['e_n']} 条）"
          f"的承担者改成不存在的 S99：缺口 {len(res['gaps'])} 条 → "
          f"{'✅ 工具确实在判定（变红）' if gap else '❌ 工具恒定输出对等成立'}")
    for g in res["gaps"][:3]:
        print("   - " + g)
    return 0 if gap else 1


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    as_json = "--json" in sys.argv
    if not args:
        print(__doc__)
        sys.exit(2)
    if "--selftest" in sys.argv:
        rc = 0
        for a in args:
            rc = max(rc, selftest(Path(a)))
        return rc
    results, any_gap = [], False
    for a in args:
        d = Path(a)
        if not d.is_dir():
            print(f"[FATAL] 不是目录: {d}", file=sys.stderr)
            sys.exit(2)
        r, g = check_dir(d)
        results.append(r)
        any_gap = any_gap or g

    if as_json:
        print(json.dumps({"results": results, "gap": any_gap}, ensure_ascii=False, indent=2))
        return 1 if any_gap else 0

    for r in results:
        print("=" * 78)
        print(f"目录 {r['dir']}")
        print(f"  ledger.json {'有' if r['has_ledger'] else '无（S 段未运行 → 对等证明不成立）'}"
              f" | E 段条目 {r['e_total']} | S 段条目 {r['s_total']}")
        print("  E 编号 | S 承担 | E(≥WARN) | S(≥WARN) | 缺口 | 说明")
        for row in r["rows"]:
            print(f"  {row['e']:6s} | {str(row['s']):10s} | {row['e_n']:8d} | "
                  f"{row['s_n']:8d} | {row['gap']:4d} | {row['note']}")
        if r["s_only"]:
            print(f"  S 段独有维度（E 无对应，属增量）：{'、'.join(r['s_only'])}")
        if r["gaps"]:
            print(f"  ❌ 覆盖缺口 {len(r['gaps'])} 条：")
            for g in r["gaps"][:12]:
                print(f"     - {g}")
        elif not r["has_ledger"]:
            print("  ⚠️ 无 ledger.json：请先 `import_ledger.py` 迁移后再跑本工具")
        else:
            print("  ✅ 对等成立：E 段每条判定都被 S 段同强度覆盖（E ⊆ S）")

    print("=" * 78)
    if any_gap:
        print("结论: 对等**未成立**——E 段不得退役（退役即门禁真空）")
        return 1
    print("结论: 覆盖对等成立（E ⊆ S，含结构性消失项确认）——`verify_ledger` 据此收起 E 段判定（`--legacy-e` 展回）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
