#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""carry_forward.py — 增量复测：把上一轮台账继承到新一轮目录，并生成复测待办。

痛点：台账按日期目录快照，拿到凭证/新授权后补测 blocked 项＝新目录从零建，
历史证据不继承、复测项靠人工挑。

用法:
    python scripts/carry_forward.py <old_dir> <new_dir> [--note "补测说明"]
    python scripts/carry_forward.py --diff <old_dir> <new_dir>   # 只对比两轮结论分布，不继承

行为:
    1. 资产待办清单.md → 逐行继承（备注列追加「继承自 <old>」），状态保留原判
    2. coverage.md     → 原样继承（矩阵+证据指纹+序列+模板外+未测原因+类台账全保留）
    3. 逻辑漏洞预判.md → 原样继承（假设与结论跨轮持久；安卓流 移动端漏洞预判.md 同样继承）
    4. 复测待办.md     → 新生成：blocked/not_tested 矩阵格 + 类台账搁置/未测项
                         + 未测原因段条目，逐条列复测条件——新一轮测试从这份清单开工
    5. --diff          → 不写任何文件，逐资产对比两轮 coverage.md 矩阵五态分布
                         （SAFE/VIOLATED/搁置/格子 的旧→新变化），并对「结论分布零变化」
                         资产发出未真正复测的提醒——用于复测轮收尾自检
继承 ≠ 免测：SAFE/VIOLATED 结论是否仍成立由执行者复判（配置可能变更），
复测待办.md 顶部固定提示此纪律。
"""
import argparse
import re
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import ledgerlib as L  # noqa: E402  # HYP_COL_FIELDS 列名→字段映射（与 render 同口径）
from evidence_recheck import EVIDENCE_NAME_RE  # noqa: E402  # 单一实现见 evidence_recheck
from verify_ledger import (  # noqa: E402
    NO_SURFACE_DECL, _looks_like_evidence, cell_state,
    find_blocks, norm_state, split_md_row, UNTESTED_STATES,
)

HEAD = """# 复测待办（继承自 `{old}`，生成于 {date}）

{note}

> **复判纪律**：继承的 SAFE/排除 结论不自动可信——目标配置可能已变更，
> 复测时先以最小探针复核旧结论（对照旧证据指纹的 fpLine 重放），再开展新测试。
> 每完成一项回写本清单状态，并在新 coverage.md 对应格更新证据。
"""


def collect_retest(old: Path):
    """从旧 coverage.md 收集全部未测/搁置项 → [ (host, 类别, 条目, 复测条件) ]

    三来源（矩阵格 / 未测原因段 / 类台账）会重复收录同一未测项——原实现不去重，
    复测待办出现重复行，复测轮从虚高的清单开工。现按 (host, 条目关键段) 去重，
    保留首次出现（未测原因段优先，它是最权威的未测声明源）。
    """
    items = []
    seen = set()

    def _add(host, cat, item, cond):
        key = (host, re.split(r"[|｜\[（(]", item)[0].strip()[:40])
        if key in seen:
            return
        seen.add(key)
        items.append((host, cat, item, cond))

    cov = old / "coverage.md"
    if not cov.exists():
        return items
    for name, lines in find_blocks(cov.read_text(encoding="utf-8")):
        host = name.split()[0] if name.split() else name
        blob = "\n".join(lines)
        # 1. 未测原因段逐条
        in_sub = False
        for line in lines:
            s = line.strip()
            if s.startswith("### "):
                in_sub = s[4:].strip().startswith("未测原因")
                continue
            if not in_sub:
                continue
            cells, is_tb = split_md_row(line)
            if is_tb and len(cells) >= 3 and cells[0].strip() not in ("端点", "endpoint", "") \
                    and not set(cells[0].strip()) <= {"-", " "}:
                _add(host, "未测原因段", f"{cells[0].strip()} [{cells[1].strip()}]",
                     cells[2].strip())
        # 2. 类台账搁置/未测项
        from verify_ledger import parse_class_entries, classify_verdict
        for kind, parts, _arrow in parse_class_entries(blob):
            if kind == "not_tested" and parts:
                _add(host, "类台账未测", parts[0], "按原 reason 判复测条件")
            elif kind == "tested" and len(parts) >= 2:
                # 第九轮 #10：原词桶只认「证实/已验证/排除」——旧专家示例用过的
                # 「CLEAN/无命中/无漏洞」落进搁置桶 → 类测透率虚低 + 复测待办虚高。
                # 与 coverage_summary/gen_report 统一走 classify_verdict。
                if classify_verdict(parts[-1]) == "搁置":
                    _add(host, "类台账搁置", parts[0], "原搁置原因可能已解除")
        # 3. 矩阵 blocked/not_tested 格
        in_mat, header = False, []
        for line in lines:
            s = line.strip()
            if in_mat and s.startswith("### "):
                break
            cells, is_tb = split_md_row(line)
            if not is_tb:
                continue
            if not in_mat and "匿名" in cells and any(k in " ".join(cells) for k in ("证据", "hash", "curl", "指纹")):
                in_mat, header = True, cells
                continue
            if in_mat and cells and not set(cells[0].strip()) <= {"-", " "}:
                for i, c in enumerate(cells[1:], start=1):
                    st, _ = cell_state(c)
                    ns = norm_state(st) or (st if st in UNTESTED_STATES or st == "未测" else None)
                    if ns and ns != "SAFE":
                        role = header[i].strip() if i < len(header) else f"列{i}"
                        _add(host, f"矩阵格[{role}]", cells[0].strip(),
                             f"态={c.strip()[:40]}")
    return items


def collect_partial_facets(old: Path):
    """从旧台账 `ledger.json` 提取「部分证实」的未闭合子面 → (items, 有无 ledger)。

    **为什么必须单独继承**：`partial` 不属于 §5.1 的未测四态，矩阵格与类台账都不承载
    它，`collect_retest` 读 `coverage.md` 时根本看不到——于是「部分证实…；限流未测」
    这类**已知缺口在复测轮静默消失**（S35 就是为堵这个：partial 是全链唯一没有下游
    兜底的结论态）。它只存在于假设条目的 `status` 原文里，故必须回结构化真相源取。

    返回 `(items, bool)`；`bool=False` 表示旧目录没有 `ledger.json`（历史 Markdown
    台账），调用方须显式提示「跑 import_ledger 后才能继承」，不许静默当作「没有缺口」。
    """
    lg = L.load_ledger(old)
    if not lg:
        return [], False
    items = []
    for a in lg.get("assets") or []:
        host = a.get("host") or "?"
        for h in L.asset_hypotheses(lg, a):
            for f in L.hyp_open_facets(h.get("status")):
                items.append((host, str(h.get("id") or "?"), f["facet"],
                              f["reason"] or "未归因（本轮须补 ≤5 字原因）"))
    return items, True


def _host_counts(d: Path):
    """逐资产统计矩阵格五态分布 -> {host: {SAFE, VIOLATED, 搁置, 格子}}"""
    out = {}
    cov = d / "coverage.md"
    if not cov.exists():
        return out
    for name, lines in find_blocks(cov.read_text(encoding="utf-8")):
        host = name.split()[0] if name.split() else name
        c = {"SAFE": 0, "VIOLATED": 0, "搁置": 0, "格子": 0}
        in_mat, header = False, []
        for line in lines:
            s = line.strip()
            if in_mat and s.startswith("### "):
                break
            cells, is_tb = split_md_row(line)
            if not is_tb:
                continue
            if not in_mat and "匿名" in cells and any(
                    k in " ".join(cells) for k in ("证据", "hash", "curl", "指纹")):
                in_mat, header = True, cells
                continue
            if in_mat and cells and not set(cells[0].strip()) <= {"-", " "}:
                # 第九轮对齐 verify_ledger.matrix_five_counts 口径：① 无写面声明行
                # 不是测试格，跳过；② 只数角色列——原实现遍历 cells[1:] 把证据列
                # （req#1 sha256:…）也当成格子，diff 表的「格子」数被证据列灌水。
                obj = cells[0].strip()
                if any(dd in obj for dd in NO_SURFACE_DECL):
                    continue
                role_cols = [i for i, h in enumerate(header)
                             if any(r in h for r in ("匿名", "低权", "自己", "他人", "管理员"))
                             and i >= 1]
                for i in role_cols:
                    if i >= len(cells):
                        continue
                    st, _ = cell_state(cells[i])
                    if st == "未测" and not cells[i].strip():
                        continue              # 真空格不计数（占位符由 DASHES 归一）
                    c["格子"] += 1
                    if st == "SAFE":
                        c["SAFE"] += 1
                    elif st == "VIOLATED":
                        c["VIOLATED"] += 1
                    elif norm_state(st) or st in UNTESTED_STATES or st == "未测":
                        c["搁置"] += 1
        out[host] = c
    return out


def diff_conclusions(old: Path, new: Path):
    """--diff：两轮台账逐资产五态分布对比（复测收尾的质量信号）。"""
    o, n = _host_counts(old), _host_counts(new)
    hosts = sorted(set(o) | set(n))
    print(f"结论分布对比：{old.name} -> {new.name}")
    print(f"{'资产':<28} {'SAFE':>14} {'VIOLATED':>10} {'搁置':>10} {'格子':>8}")
    suspicious, digested = [], []
    for h in hosts:
        a, b = o.get(h), n.get(h)
        if a is None:
            print(f"{h:<28} {'（新资产）':>14} {b['VIOLATED']:>10} {b['搁置']:>10} {b['格子']:>8}")
            continue
        if b is None:
            print(f"{h:<28} {'（本轮移除）':>14}")
            continue
        def cell(k):
            d = b[k] - a[k]
            return f"{a[k]}→{b[k]}" + (f"({d:+d})" if d else "")
        print(f"{h:<28} {cell('SAFE'):>14} {cell('VIOLATED'):>10} {cell('搁置'):>10} {cell('格子'):>8}")
        # 质量信号1：复测轮结论分布零变化 = 要么真稳定，要么没真复测——提示复核
        if a == b and (a["SAFE"] or a["搁置"]):
            suspicious.append(h)
        # 质量信号2：搁置被消化（减少）但 SAFE/VIOLATED 没对应增加 = 只补测了
        # blocked、旧的 SAFE/排除结论从未复判的假复测轮（原只报警"四态全同"，
        # 这种"单边消化"静默过关）
        elif (a["搁置"] - b["搁置"]) >= 1 and b["SAFE"] == a["SAFE"] \
                and b["VIOLATED"] == a["VIOLATED"]:
            digested.append(h)
    if suspicious:
        print("\n⚠️ 以下资产两轮结论分布完全一致：确认是真稳定还是未真正复测"
              f"（继承的 SAFE/搁置结论须以最小探针复判）：{', '.join(suspicious)}")
    if digested:
        print("\n⚠️ 以下资产搁置项被消化但 SAFE/VIOLATED 无对应增加：疑似只补测了 "
              f"blocked、旧结论从未复判的假复测轮：{', '.join(digested)}")
    if not suspicious and not digested:
        print("\n各资产结论分布均有变化或无常驻结论。")


def _split_md_cells(line):
    r"""Markdown 表行 → 单元格（尊重 `\|` 转义，与 render/_md_row 同口径往返）。"""
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    parts = re.split(r"(?<!\\)\|", s)
    return [p.strip().replace("\\|", "|") for p in parts]


def _join_md_cells(cells):
    """单元格 → Markdown 表行（格内 `|` 转义，与 render/_md_row 一致）。"""
    return "| " + " | ".join(c.replace("|", "\\|") for c in cells) + " |"


def _mark_inherited_hyps(t: str, old_name: str) -> str:
    r"""继承预判文件时，给每条假设在「轮次」列加盖 `[继承:<old>]` 标记（缺口 H）。

    标记后 `hyp_hitrate` 可按轮次拆分「本轮/继承」两套命中率——否则继承条目与本轮
    条目在命中率里混为一谈，跨轮复测的「本轮新增假设命中多少」被历史债稀释，无法读数。
    S19 终止门禁对继承条目仍生效（标记不豁免任何结论质量校验）。

    列结构自适应：目标台账可能是 6 列（无轮次）/ 8 列（有轮次）/ 9 列（轮次+链）。
    若缺「轮次」列则补一列（表头 + 分隔行 + 每行末格），再统一盖章——加列不改变
    假设事实，只是把「继承轮次」显式化，import→render 往返稳定（S0 不漂移，因为
    本器与 render 共用 `\|` 转义口径）。已盖章（再次继承）的行会被覆盖为新轮次标记。
    """
    marker = f"[继承:{old_name}]"
    lines = t.splitlines()
    out, in_hyp_table, header_cells, round_idx = [], False, [], None
    for line in lines:
        s = line.strip()
        if not s.startswith("|"):
            in_hyp_table = False
            out.append(line)
            continue
        cells = _split_md_cells(line)
        first = cells[0] if cells else ""
        if first in ("假设编号", "编号", "ID", "id"):       # 假设表头
            round_idx = None
            for i, c in enumerate(cells):
                if L.HYP_COL_FIELDS.get(c.strip()) == "round" or "轮次" in c:
                    round_idx = i
                    break
            if round_idx is None:                            # 缺轮次列 → 补一列
                cells.append("轮次")
                round_idx = len(cells) - 1
            out.append(_join_md_cells(cells))
            in_hyp_table, header_cells = True, cells
            continue
        if set(first) <= set("- ") and all(set(c) <= set("- ") for c in cells):  # 分隔行
            if in_hyp_table and round_idx is not None and len(cells) <= round_idx:
                cells.append("---")
                out.append(_join_md_cells(cells))
            else:
                out.append(line)
            continue
        # 数据行：首格是假设 id（H-/L-/M-…）
        if in_hyp_table and re.match(r"^[A-Za-z]-\d+", first):
            while len(cells) <= round_idx:
                cells.append("")
            cells[round_idx] = marker
            out.append(_join_md_cells(cells))
            continue
        out.append(line)                                     # 其他行原样
    return "\n".join(out) + ("\n" if t.endswith("\n") else "")


def _append_inherit(t: str, old_name: str) -> str:
    """资产待办清单继承标注：对每个数据行在最后一格追加「继承自 <old>」。

    原实现硬编码「恰好 5 列」的表头正则——用「未登录」等合规变体表头、6 列清单、
    空 note 格的行被**静默跳过** → 复测待办漏项，复测轮从假清单开工。
    现按「数据行」判定（首格非表头/分隔行），与列数、表头用词无关；
    追加方式为行尾补格（不重切内部竖线，格内 `状态|证据` 不会被错切）。
    第九轮补：**无尾竖线行**（`| a | b`  markdown 合法简写）原被判非表格行
    静默跳过——继承标注漏掉整行；现统一补齐尾竖线后再标注。
    """
    out = []
    for line in t.splitlines():
        s = line.strip()
        if not s.startswith("|"):
            out.append(line)
            continue
        first = s.strip("|").split("|")[0].strip()
        if first in {"资产", "host", "资产名"} or not first or set(first) <= set("- "):
            out.append(line)
            continue
        body = s.rstrip()
        if not body.endswith("|"):
            body = body + " |"
        out.append(body[:-1].rstrip() + f" 继承自`{old_name}` |")
    return "\n".join(out) + ("\n" if t.endswith("\n") else "")


def main():
    ap = argparse.ArgumentParser(description="增量复测：继承旧台账到新目录并生成复测待办")
    ap.add_argument("old", help="旧 sec_todo 目录（如 sec_todo/2026-10-11）")
    ap.add_argument("new", help="新 sec_todo 目录（须不存在或为空；--diff 时须已存在）")
    ap.add_argument("--note", default="", help="本轮复测说明（如：已获双账号授权）")
    ap.add_argument("--diff", action="store_true",
                    help="只对比两轮 coverage.md 结论分布，不执行继承")
    args = ap.parse_args()

    old, new = Path(args.old), Path(args.new)
    if not old.is_dir():
        print(f"[FATAL] 旧目录不存在: {old}", file=sys.stderr)
        sys.exit(2)
    if args.diff:
        if not new.is_dir():
            print(f"[FATAL] --diff 需要新目录已存在: {new}", file=sys.stderr)
            sys.exit(2)
        diff_conclusions(old, new)
        return
    if new.exists() and any(new.iterdir()):
        print(f"[FATAL] 新目录非空: {new}", file=sys.stderr)
        sys.exit(2)
    new.mkdir(parents=True, exist_ok=True)

    import datetime
    # 1-3. 三文件继承（预判文件网页/安卓各一份，存在才继承）
    for fname, transform in (
        ("资产待办清单.md", lambda t: _append_inherit(t, old.name)),
        ("coverage.md", lambda t: t),
        ("逻辑漏洞预判.md", lambda t: _mark_inherited_hyps(t, old.name)),
        ("移动端漏洞预判.md", lambda t: _mark_inherited_hyps(t, old.name)),
    ):
        src = old / fname
        if src.exists():
            (new / fname).write_text(transform(src.read_text(encoding="utf-8")), encoding="utf-8")
            print(f"继承: {fname}")
        else:
            print(f"跳过（旧目录无）: {fname}")

    # 3b. 证据导出 + finding 快照继承：指纹文本继承了但证据文件不继承 → 新目录跑
    # E13/D1 必报孤儿（req# 对不上新会话导出），对账链断在继承环节。
    ev_copied = 0
    for f in sorted(old.glob("*")):
        if not f.is_file():
            continue
        if EVIDENCE_NAME_RE.search(f.name) or _looks_like_evidence(f):
            shutil.copy2(f, new / f.name)
            ev_copied += 1
    if ev_copied:
        print(f"继承证据导出: {ev_copied} 个文件（E13/D1 对账 join 键不断链）")
    for extra in ("findings.md",):
        if (old / extra).exists():
            shutil.copy2(old / extra, new / extra)
            print(f"继承: {extra}（finding 快照，跨轮不丢）")

    # 4. 复测待办
    items = collect_retest(old)
    facets, has_ledger = collect_partial_facets(old)
    parts = [HEAD.format(old=old, date=datetime.date.today().isoformat(),
                         note=f"> 本轮说明：{args.note or '（无）'}")]
    if items:
        parts.append("| 资产 | 类别 | 条目 | 复测条件/原因 | 本轮状态 |")
        parts.append("| --- | --- | --- | --- | --- |")
        for host, cat, item, cond in items:
            parts.append(f"| {host} | {cat} | {item} | {cond} | [ ] |")
        by_host = {}
        for host, *_ in items:
            by_host[host] = by_host.get(host, 0) + 1
        parts.append(f"\n共 {len(items)} 项待复测（" +
                     "，".join(f"{h}: {n}" for h, n in by_host.items()) + "）。")
    else:
        parts.append("> 旧台账无未测/搁置项。")

    # 5. 部分证实的未闭合子面（S35 的继承出口）
    if facets:
        parts.append("\n## 部分证实未闭合面（继承自上一轮 · S35）\n")
        parts.append("> 这些假设上一轮判了 `partial`：已知缺口，不是结论。"
                     "本轮须逐条收口——补测后改判 confirmed / 确认够不着改 `not_tested(reason)`，"
                     "**不许原样再挂一轮**。")
        parts.append("")
        parts.append("| 资产 | 假设 | 未闭合子面 | 原因枚举 | 本轮状态 |")
        parts.append("| --- | --- | --- | --- | --- |")
        for host, hid, facet, reason in facets:
            parts.append(f"| {host} | {hid} | {facet} | {reason} | [ ] |")
        parts.append(f"\n共 {len(facets)} 个未闭合子面。")
    elif not has_ledger:
        parts.append("\n> **部分证实的子面未继承**：旧目录无 `ledger.json`（历史 Markdown 台账），"
                     "`partial` 的未闭合面无从机读——跑 `import_ledger.py` 后可继承。")
    (new / "复测待办.md").write_text("\n".join(parts) + "\n", encoding="utf-8")
    print(f"复测待办已生成: {new / '复测待办.md'}（{len(items)} 项 + {len(facets)} 个部分证实子面）")
    print("下一步：新轮测试以 复测待办.md 开工；完成后照常跑 verify_ledger 校验新目录。")


if __name__ == "__main__":
    main()
