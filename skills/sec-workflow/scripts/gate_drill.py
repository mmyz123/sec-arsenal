#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gate_drill.py — 门禁故障注入演练：往真实台账副本里注入已知缺陷，确认对应检查**真能报 FAIL**。

为什么需要：五份真实台账的 `verify_ledger` 读数长期是 `FAIL 0`。测试套件虽覆盖了 FAIL
分支，但**真实数据从未触发过任何一条 FAIL**——「从来没拦过东西的门禁」与「没有门禁」在
外部审计眼里无法区分（测试里构造的夹具只能证明判据按我设想的方式跑，不能证明它在真实
数据结构上也会触发）。本脚本用真实台账做**活体探针**：只改一处，看该报的那一项有没有报。

与测试的分工：`test_*.py` 保证判据逻辑正确（输入→判定）；本脚本保证**判据在真实数据形态
上接线正确**（真实台账 + 单点缺陷 → 对应编号 FAIL）。两者都不能替代对方。

用法:
    python scripts/gate_drill.py <真实台账目录>              # 逐项注入并核对
    python scripts/gate_drill.py <dir> --only D1,D4          # 只跑指定项
    python scripts/gate_drill.py <dir> --keep /tmp/drill     # 保留工作副本便于人工查看
    python scripts/gate_drill.py <dir> --json

退出码：0 = 全部注入项都报出了预期 FAIL；1 = 有注入未被检出（门禁失效）；2 = 用法错误。

判据口径（**每条都先过基线**）：
  1. 基线（未注入）跑一遍，得到基线 FAIL 集合——注入项若本来就 FAIL，说明该判据在
     无缺陷时也报，本次注入证明不了任何事，记为 `UNPROVEN`（不是 PASS）。
  2. 注入后必须出现「基线里没有的」预期编号 FAIL。
  3. 注入点找不到（该台账没有这类数据）→ `SKIP`，不算失败也不能算通过——如实报。
"""
import argparse
import json
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import ledgerlib as L                       # noqa: E402
import verify_ledger as V                   # noqa: E402  run_checks 与单跑同一实现


# ---------------------------------------------------------------------------
# 注入器：每个函数拿到「已载入的 ledger dict」与目录，返回 True=注入成功 / False=目标不存在
# 约定：只改**一处**、只改 ledger.json（随后 render 同步派生制品，避免 S0 噪声掩盖目标项）
# ---------------------------------------------------------------------------
def _first(seq, pred):
    for x in seq or []:
        if pred(x):
            return x
    return None


def d1_class_anchor(lg, d):
    """D1 删掉一条 `tested` 类台账条目的证据锚点（期望 E25/S28：类台账已测须可复核）。

    **必须同时改 `segs`**：`class_entries` 优先读渲染原文 `segs`（`result` 是派生字段），
    只改 `result` 判据看不到——这类「改了派生字段却没改原文」的注入会伪装成门禁失效。
    """
    for a in lg.get("assets") or []:
        cl = a.get("class_ledger") or {}
        for e in cl.get("tested") or []:
            segs = list(e.get("segs") or [])
            res = str(e.get("result") or (segs[-1] if segs else ""))
            if not L.hyp_has_action_anchor(res):
                continue
            e["result"] = "已排除（无问题）"             # 去掉 req#/指纹，只留结论词
            if segs:
                segs[-1] = e["result"]
                e["segs"] = segs
            return True
    return False


def d2_cp5_trace(lg, d):
    """D2 抹掉一条 CP5「已证实」的可追溯落点（期望 E24/S26）。

    **只破坏本来合格者**：先要求该条目当前**有**落点（anchors 非空）再抹掉——
    对本来就零落点的条目做注入，证明不了门禁会拦（它没报只是判据口径本就如此）。
    """
    idx = L.findings_index(lg)
    for a in lg.get("assets") or []:
        for e in a.get("cp5") or []:
            st = str(e.get("status") or "")
            if L.classify_hyp_outcome(st) not in ("confirmed", "partial"):
                continue
            anchors, _bound = L.cp5_trace_anchors(e, idx)
            if not anchors:
                continue                                # 本就没落点，破坏它无意义
            e["status"] = "已证实（加固项）"
            e["hypothesis"] = ""
            return True
    return False


def d3_hyp_anchor(lg, d):
    """D3 把一条 `已排除` 假设的锚点抹掉（期望 S27：声称测过须有可重放锚点）。"""
    for a in lg.get("assets") or []:
        for h in a.get("hypotheses") or []:
            st = str(h.get("status") or "")
            if L.classify_hyp_outcome(st) == "refuted" and L.hyp_has_action_anchor(st):
                h["status"] = "已排除（无差异）"
                return True
    return False


def d4_matrix_evidence(lg, d):
    """D4 删掉一条 VIOLATED 格的指纹（期望 E4/S3：结论须带证据锚点）。

    只挑「当前带严格指纹」的格子——对本来就空的格子注入，与 D2 同理无意义。
    """
    for a in lg.get("assets") or []:
        for row in a.get("matrix") or []:
            for r in a.get("roles") or []:
                cell = L._cell(row, r)                  # noqa: SLF001 与 S3 同口径
                st = str(cell.get("state") or "")
                if L.classify_state(st) != "VIOLATED":
                    continue
                if not L.hyp_has_action_anchor(st):
                    continue
                cell["state"] = "VIOLATED"
                return True
    return False


def d5_render_drift(lg, d):
    """D5 手改派生制品一个字符（期望 S0：渲染漂移守卫）。"""
    p = Path(d) / "coverage.md"
    if not p.exists():
        return False
    t = p.read_text(encoding="utf-8")
    p.write_text(t.replace("|", "| ", 1), encoding="utf-8")
    return True


def d6_orphan_req(lg, d):
    """D6 让一条假设引用证据导出里不存在的 req#（期望 E13/S15：孤儿指纹）。"""
    for a in lg.get("assets") or []:
        for h in a.get("hypotheses") or []:
            st = str(h.get("status") or "")
            if L.hyp_has_action_anchor(st):
                h["status"] = st + " req#999999"
                return True
    return False


def d7_finding_dangling_hyp(lg, d):
    """D7 finding 指向不存在的假设编号（期望 S19：假闭链）。

    只挑**原本引用真实假设**的 finding——对本来就 dangling 的条目注入，信号条数不变，
    会伪装成「判据没生效」。
    """
    known = {str(h.get("id") or "").strip()
             for a in lg.get("assets") or [] for h in a.get("hypotheses") or []}
    for c in lg.get("clusters") or []:
        known |= {str(h.get("id") or "").strip() for h in c.get("hypotheses") or []}
    known.discard("")
    for f in lg.get("findings") or []:
        if not set(L.finding_hyp_refs(f)) & known:
            continue
        f["hypotheses"] = "H-999"
        return True
    return False


def d8_violated_without_finding(lg, d):
    """D8 清空 findings 但保留 VIOLATED 格（期望 S18：结论快照空壳）。"""
    if not lg.get("findings") or not lg.get("fnd_present"):
        return False
    has_viol = any(L.classify_state(L._cell(row, r)["state"]) == "VIOLATED"   # noqa: SLF001
                   for a in lg.get("assets") or []
                   for row in a.get("matrix") or []
                   for r in (a.get("roles") or []))
    if not has_viol:
        return False                                # 无 VIOLATED 时清空 findings 是合法的
    lg["findings"] = []
    return True


def _ensure_fnd_col(lg, name, field):
    """确保 `fnd_cols` 含某列（新台账形态）；返回是否**新补**了该列。

    历史台账的 findings 表是 8 列。练 D9–D11 要验证的是「S29/S30 判据在真实 finding
    数据上是不是真的接线了」，不是「历史台账该不该有这列」，故允许补列后注入，
    结果里注明「补列」，读的人不会把补列当成原始缺陷。
    """
    cols = list(lg.get("fnd_cols") or [])
    if any(L.FND_COL_FIELDS.get((c or "").strip()) == field for c in cols):
        return False
    cols.append(name)
    lg["fnd_cols"] = cols
    return True


def d9_cwe_malformed(lg, d):
    """D9 把 CWE 列写成非法形态（期望 S29：编号形态校验）。缺列则补列后注入。"""
    if not lg.get("findings"):
        return False
    _ensure_fnd_col(lg, "CWE", "cwe")
    lg["findings"][0]["cwe"] = "CWE-ABC"
    return True


def d10_cvss_bare_score(lg, d):
    """D10 把 CVSS 写成裸分数（期望 S29：分数不可审计，须向量）。缺列则补列后注入。"""
    if not lg.get("findings"):
        return False
    _ensure_fnd_col(lg, "CVSS向量", "cvss")
    lg["findings"][0]["cvss"] = "7.5"
    return True


def d11_retest_bad_state(lg, d):
    """D11 复测态写值域外的词（期望 S30：五态不可混）。缺列则补列后注入。"""
    if not lg.get("findings"):
        return False
    _ensure_fnd_col(lg, "复测", "retest")
    lg["findings"][0]["retest"] = "大概修了吧"
    return True


DRILLS = [
    ("D1", "删掉 tested 类台账条目锚点", d1_class_anchor, ("E25", "S28")),
    ("D2", "抹掉 CP5「已证实」落点", d2_cp5_trace, ("E24", "S26")),
    ("D3", "抹掉「已排除」假设锚点", d3_hyp_anchor, ("S27",)),
    ("D4", "删掉 VIOLATED 格指纹", d4_matrix_evidence, ("E4", "S3")),
    ("D5", "手改 coverage.md 一个字符", d5_render_drift, ("S0",)),
    ("D6", "假设引用不存在的 req#", d6_orphan_req, ("E13", "S15")),
    ("D7", "finding 指向不存在假设", d7_finding_dangling_hyp, ("S19",)),
    ("D8", "清空 findings 保留 VIOLATED", d8_violated_without_finding, ("S18",)),
    ("D9", "CWE 写成非法形态", d9_cwe_malformed, ("S29",)),
    ("D10", "CVSS 写成裸分数", d10_cvss_bare_score, ("S29",)),
    ("D11", "复测态写值域外词", d11_retest_bad_state, ("S30",)),
]


def signal_map(d):
    """跑一遍门禁 → `{编号: {级别: {消息全文}}}`（只收 FAIL/WARN，PASS 不算信号）。

    两层判据都要：
      · **只比 FAIL 不够**——多数判据对未完成资产（非 `[x]`）按 WARN 报；
      · **只比条数也不够**——多条检查按资产/台账**聚合一条**（如 S28「N 个已测条目无
        锚点」），注入后条数不变、只是聚合里的数字变了。所以按**消息全文集合**比。
    """
    rep, _summaries = V.run_checks(Path(d))
    out = {}
    for it in rep.items:
        lv = it.get("level")
        if lv in ("FAIL", "WARN"):
            out.setdefault(it.get("id"), {}).setdefault(lv, set()).add(it.get("msg") or "")
    return out


def _sig_msgs(sig, ids, level=None):
    """指定编号集合下的消息全集（可按级别过滤）。"""
    out = set()
    for i in ids:
        for lv, msgs in (sig.get(i) or {}).items():
            if level is None or lv == level:
                out |= msgs
    return out


def _sig_count(sig, ids):
    return sum(len(m) for i in ids for m in (sig.get(i) or {}).values())


def run_drill(src, workdir, only=None):
    """在 workdir 里逐项复制 → 注入 → 核对；返回结果列表。"""
    src = Path(src)
    work = Path(workdir)
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)

    base = work / "_baseline"
    shutil.copytree(src, base)
    base_sig = signal_map(base)

    rows = []
    for did, desc, fn, expect in DRILLS:
        if only and did not in only:
            continue
        d = work / did
        shutil.copytree(base, d)
        lg = L.load_ledger(d)
        if lg is None:
            rows.append({"id": did, "desc": desc, "expect": expect, "result": "SKIP",
                         "detail": "台账不可载入"})
            continue
        if not fn(lg, d):
            rows.append({"id": did, "desc": desc, "expect": expect, "result": "SKIP",
                         "detail": "该台账无「原本合格」的条目可破坏（无法注入）"})
            shutil.rmtree(d, ignore_errors=True)
            continue
        # 除 D5（专测渲染漂移）外都先落盘再同步派生制品。
        # **必须先 save_ledger**：只改内存 dict 再 render，写出的 Markdown 是新值、
        # 磁盘 ledger.json 还是旧值 → 重新加载后 S0 立刻报漂移，而目标判据看不到注入。
        if did != "D5":
            L.save_ledger(d, lg)
            L.render_and_write(d, lg)
        after = signal_map(d)
        b_n = _sig_count(base_sig, expect)
        a_n = _sig_count(after, expect)
        b_f = len(_sig_msgs(base_sig, expect, "FAIL"))
        a_f = len(_sig_msgs(after, expect, "FAIL"))
        new_msgs = _sig_msgs(after, expect) - _sig_msgs(base_sig, expect)
        if b_f and not a_f:
            res = "UNPROVEN"
            detail = f"{'/'.join(expect)} 基线就已是 FAIL（{b_f} 条）——注入无法证明判据生效"
        elif a_f > b_f:
            res = "PASS"
            detail = f"{'/'.join(expect)} FAIL {b_f} → {a_f} 条（信号 {b_n} → {a_n}）"
        elif new_msgs:
            res = "PASS"
            detail = (f"{'/'.join(expect)} 报出内容已变（{'WARN' if a_f else 'WARN 级'}，"
                      f"信号 {b_n} → {a_n}）：{sorted(new_msgs)[0][:60]}")
        else:
            res = "FAIL"
            others = sorted(set(after) - set(base_sig))
            detail = (f"注入后 {'/'.join(expect)} 既无新消息也未升级（信号 {b_n} → {a_n}）"
                      f"；注入后新出现的检查项：{'/'.join(others) or '无'}")
        rows.append({"id": did, "desc": desc, "expect": expect, "result": res,
                     "detail": detail})
        if res == "PASS":
            shutil.rmtree(d, ignore_errors=True)
    return rows, base_sig


def main():
    ap = argparse.ArgumentParser(description="门禁故障注入演练")
    ap.add_argument("dir", help="真实台账目录（须含 ledger.json；演练在副本上做，不改原目录）")
    ap.add_argument("--only", default="", help="只跑指定项，逗号分隔（如 D1,D4）")
    ap.add_argument("--keep", default=None, help="保留工作目录到该路径（便于人工查看）")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    src = Path(args.dir)
    if not (src / L.LEDGER_FILE).exists():
        print(f"[FATAL] {src} 下没有 {L.LEDGER_FILE}（演练只对结构化台账有效）",
              file=sys.stderr)
        return 2
    only = {x.strip() for x in args.only.split(",") if x.strip()}
    work = Path(args.keep) if args.keep else Path(tempfile.mkdtemp(prefix="gate_drill_"))
    rows, base_sig = run_drill(src, work, only=only)

    if args.json:
        print(json.dumps({"dir": str(src),
                          "baseline_signals": {f"{i}/{lv}": n for (i, lv), n in
                                               sorted(base_sig.items())},
                          "rows": rows}, ensure_ascii=False, indent=2))
    else:
        n_base = sum(len(m) for d_ in base_sig.values() for m in d_.values())
        print(f"[基线] {src.name}: FAIL/WARN 信号 {n_base} 条"
              f"（涉及 {'/'.join(sorted(base_sig)) or '无'}）\n")
        for r in rows:
            print(f"  {r['result']:9} {r['id']:4} {r['desc']}  → 期望 {'/'.join(r['expect'])}")
            print(f"            {r['detail']}")
        n_pass = sum(1 for r in rows if r["result"] == "PASS")
        n_fail = sum(1 for r in rows if r["result"] == "FAIL")
        n_unp = sum(1 for r in rows if r["result"] == "UNPROVEN")
        n_skip = sum(1 for r in rows if r["result"] == "SKIP")
        print(f"\n{'=' * 60}\n结论: {'FAIL' if n_fail else 'PASS'}  "
              f"(检出 {n_pass} / 未检出 {n_fail} / 无法证明 {n_unp} / 跳过 {n_skip})")
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)
    return 1 if any(r["result"] == "FAIL" for r in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
