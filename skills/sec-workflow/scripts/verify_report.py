#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify_report.py — 报告↔台账一致性校验（sec-workflow §6 报告门禁第 7 项的机器化）。

背景：gen_report.py 产出报告后，手改报告数字 / 报告有台账无的 finding /
台账有 VIOLATED 而报告漏报——这类漂移此前无任何校验，"报告↔台账闭环"
只有文字纪律。本工具把闭环变成断言：

  R1 finding 双向核对：报告有、台账无 = 凭空结论（FAIL）；
     台账 VIOLATED/类台账证实有、报告无 = 漏交付（WARN——允许人工定性后
     剔除假阳性，但须显式）
  R2 覆盖率摘要数字一致：报告里的「格子/SAFE/VIOLATED/未测/测透率/类台账」
     与从 coverage.md 重算的结果逐资产比对（FAIL on mismatch——治手改数字）
  R3 五态分档呈现：报告覆盖声明须分五类（端点不可见/需凭证/限流暂弃/超出授权范围/
     已验证安全），禁止把未测揉成一句「已覆盖」（WARN）
  R4 finding 快照核对：findings.md 存在时，快照 finding 数 vs 报告 finding 数（量级 WARN）；
     且对象级第三方核对——快照有而报告无 → WARN（量级一致不代表内容一致：
     中间轮 finding 蒸发/被人工删掉都无信号）
  R5 报告指纹可追溯：报告 finding 引用的 req# 必须存在于 evidence 导出
     （复用 E13 白名单口径；孤儿 = 报告引用了不存在的包）（FAIL）
  R6 标准覆盖已呈现：报告须有「标准覆盖（ASVS/WSTG）」段，且覆盖数与台账重算
     结果一致（FAIL on mismatch）；零覆盖未交代项数随 PASS 行提示
     （门禁侧 S31/S32 算出的覆盖率必须有交付物消费者，否则等于没算）

用法：
    python verify_report.py <sec_todo 目录> [--report 报告.md]
    python verify_report.py <sec_todo 目录>            # 自动找目录内报告

退出码：0 = 无 FAIL；1 = 有 FAIL；2 = 用法错误。WARN 不影响退出码。
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import ledgerlib as L  # noqa: E402
from evidence_recheck import EVIDENCE_NAME_RE  # noqa: E402  # 单一实现见 evidence_recheck
from verify_ledger import (  # noqa: E402
    _looks_like_evidence, coverage_summary, expand_req_ids,
    find_blocks, parse_class_entries, split_md_row,
)

FIVE_STATES = ["端点不可见", "需凭证", "限流", "超出授权范围", "已验证安全"]


class Rep:
    def __init__(self):
        self.items = []

    def add(self, rid, level, msg):
        self.items.append({"id": rid, "level": level, "msg": msg})

    def fail(self, rid, msg):
        self.add(rid, "FAIL", msg)

    def warn(self, rid, msg):
        self.add(rid, "WARN", msg)

    def ok(self, rid, msg):
        self.add(rid, "PASS", msg)


def find_report(d: Path, explicit=None):
    if explicit:
        p = Path(explicit)
        return p if p.exists() else None
    for name in ("报告草稿.md", "sec-report输入.md"):
        if (d / name).exists():
            return d / name
    cands = sorted(d.glob("*报告*.md"), key=lambda p: p.stat().st_mtime, reverse=True)
    return cands[0] if cands else None


def ledger_finding_keys(d: Path):
    """台账侧 finding 键：VIOLATED 矩阵格（host×对象）+ 类台账证实项（host×类名）。

    第九轮 #6/#12：原返回的键本就是对象级（host|对象），但报告侧只抽到 host 级
    →「同资产换个对象的凭空结论」静默过关（报告有、台账无，但 host 有据）。
    现报告侧也抽对象级，两边对齐到 host×对象 粒度。
    """
    keys = set()
    cov = d / "coverage.md"
    if not cov.exists():
        return keys
    for name, lines in find_blocks(cov.read_text(encoding="utf-8")):
        host = name.split()[0] if name.split() else name
        in_mat, started, header = False, False, []
        for line in lines:
            s = line.strip()
            if started and s.startswith("### "):
                break
            cells, is_tb = split_md_row(line)
            if not is_tb:
                continue
            if not started and "匿名" in cells and any(
                    k in " ".join(cells) for k in ("证据", "hash", "curl", "指纹")):
                started, header = True, cells
                continue
            if started and cells and not set(cells[0].strip()) <= {"-", " "}:
                # 只扫角色列（备注列写「见过 VIOLATED」不产生 finding 键）
                for i, h in enumerate(header):
                    if not any(r in h for r in ("匿名", "低权", "自己", "他人", "管理员")):
                        continue
                    if 1 <= i < len(cells) and "VIOLATED" in cells[i].upper():
                        keys.add(f"{host}|{cells[0].strip()}")
                        break
        blob = "\n".join(lines)
        for kind, parts, _a in parse_class_entries(blob):
            if kind == "tested" and len(parts) >= 2 and (
                    "证实" in parts[-1] or "已验证" in parts[-1]
                    or "VIOLATED" in parts[-1].upper()):
                keys.add(f"{host}|{parts[0]}")
    # `findings` 表**本身就是台账的一部分**（结论快照）：报告引用结构化 finding 时，
    # 若台账键只从 coverage.md 推导，R1 会把合规报告判成「凭空结论」——而 gen_report
    # 现在优先输出 `ledger.json` 的 findings（CWE/CVSS/复测只在字段里）。两个来源都收：
    # `ledger.json`（有则用）与 `findings.md`（快照，支持只有 Markdown 的旧台账）。
    try:
        lg = L.load_ledger(d)
    except (OSError, ValueError):
        lg = None
    for f in (lg or {}).get("findings") or []:
        h, o = str(f.get("host") or "").strip(), str(f.get("endpoint") or "").strip()
        if h and o:
            keys.add(f"{h}|{o}")
    fm = d / "findings.md"
    if fm.exists():
        for line in fm.read_text(encoding="utf-8", errors="replace").splitlines():
            cells, is_tb = split_md_row(line)
            if is_tb and len(cells) >= 4 and cells[0].strip().startswith("F-"):
                h, o = cells[1].strip(), cells[3].strip()
                if h and o and not h.startswith("<") and not o.startswith("<"):
                    keys.add(f"{h}|{o}")
    return keys


def ledger_host_objs(d: Path):
    """台账 host → 对象名集合（供报告侧抽对象级 finding 键时匹配）。"""
    out = {}
    cov = d / "coverage.md"
    if not cov.exists():
        return out
    for name, lines in find_blocks(cov.read_text(encoding="utf-8")):
        host = name.split()[0] if name.split() else name
        objs = out.setdefault(host, set())
        started = False
        for line in lines:
            s = line.strip()
            if started and s.startswith("### "):
                break
            cells, is_tb = split_md_row(line)
            if not is_tb:
                continue
            if not started and "匿名" in cells and any(
                    k in " ".join(cells) for k in ("证据", "hash", "curl", "指纹")):
                started = True
                continue
            if started and cells and not set(cells[0].strip()) <= {"-", " "}:
                objs.add(cells[0].strip())
    return out


# 报告侧 finding 行识别（第九轮 #12 扩展）：除 gen_report 的 `## V-NN`/`**候选**`
# 外，还认官方模板（report_template.md）的 `### [V-N]` 段标题与 `**资产/端点**`
# 字段——手写报告照模板写时这两种才是 finding 行，只认前两种等于模板合规报告
# 整体绕过 R1 FAIL 方向。
FINDING_LINE_RES = [
    re.compile(r"^#{2,3}\s*\[?V-\d+"),
    re.compile(r"\*\*候选\*\*"),
    re.compile(r"\*\*资产/端点\*\*"),
    # gen_report 的 5.1「结构化发现」是表格（`| F-001 | host | … |`）：不认表格行会让
    # R4 的对象级核对看不见报告已提及的结构化 finding（快照有、报告「无」→ 假 WARN）。
    re.compile(r"^\|\s*\[?F-\d+"),
]
# 手写报告的 finding 行常带 VIOLATED/已证实 标记（如「1. **host `/x` 匿名可读**
# （VIOLATED·低危）」）；但否定语境（"无 VIOLATED"/"已排除"/"非 VIOLATED"）
# 是基线结论不是 finding 声明，须豁免——否则覆盖声明 prose 吃假 FAIL。
VIOLATED_CLAIM_RE = re.compile(r"VIOLATED|已证实")
NEG_CTX_RE = re.compile(r"(无|未|未见|非|不包含|排除|除外)[^。\n]{0,8}VIOLATED")
# 机器生成的覆盖率摘要行（gen_report 按 §6 要求原样引用 verify_ledger 输出）含字面量
# 「VIOLATED <计数>」与「测透率(...)」——会被 VIOLATED_CLAIM_RE 误当 finding 主张；
# 该行恒带 host 却无矩阵对象名 → 记 (host, None) → 对每个「有摘要行但无 finding」的
# 资产必假 FAIL（实测：lrsc7 三资产全中；去掉摘要行后 R1 键集为空）。摘要行是统计
# 而非结论声明，整体跳过。
COVERAGE_SUMMARY_RE = re.compile(r"授权矩阵.*格子\s*\d+.*测透率")


def report_finding_keys(report_text: str, host_objs):
    """报告侧 finding 键：从 V-xx 段标题/候选行抽 (host, 对象|None) 对。

    第九轮 #12：原实现只记 ("HOST", h)——host 级。同资产换个对象名的
    「凭空结论」（报告有、台账无）只要 host 在台账有据就静默过关。
    现把台账该 host 的对象名拿回来匹配：标题/候选行里出现哪个对象名，
    就记 (host, 对象)；出现 host 但匹配不到任何已知对象 → (host, None)
    （保留原 host 级兜底，不误杀新对象名拼写差异）。

    host_objs 由调用方合并两类名字：矩阵对象名（ledger_host_objs）+
    台账 finding 键的对象名（类台账证实键的类名，见 main()）——后者
    保证 `## V-NN 类名 — host` 行能对上类台账证实，不产假 WARN。
    """
    keys = set()
    for line in report_text.splitlines():
        if COVERAGE_SUMMARY_RE.search(line):
            continue      # 覆盖率摘要（含 VIOLATED 计数）非 finding 声明
        if not any(r.search(line) for r in FINDING_LINE_RES):
            if not (VIOLATED_CLAIM_RE.search(line) and not NEG_CTX_RE.search(line)):
                continue
        for h, objs in host_objs.items():
            if h not in line:
                continue
            hit = [o for o in objs if o and o in line]
            if hit:
                keys.add((h, sorted(hit, key=len)[-1]))   # 最长匹配=最具体对象
            else:
                keys.add((h, None))
    return keys


def findings_snapshot_keys(d: Path):
    """findings.md 快照侧 finding 键：(host, 对象)——R1 第三方核对源（第九轮 #6）。

    原 R4 只对**数量**（快照数 vs 报告数，WARN）——报告 finding 完全可以不在
    findings.md 里而无人发现（中间轮 finding 蒸发/被人工删掉都无信号）。
    现抽 host×对象 做三方核对：快照有而报告无 → WARN（漏交付或快照过期）。

    模板占位行（`<host>`/`<端点>`，init_ledger 骨架原样）不是 finding，
    在本函数契约内剔除——调用方不该各自记挂这一条。
    """
    keys = set()
    f = d / "findings.md"
    if not f.exists():
        return keys
    for line in f.read_text(encoding="utf-8").splitlines():
        cells, is_tb = split_md_row(line)
        if is_tb and len(cells) >= 4 and cells[0].strip().startswith("F-"):
            host, obj = cells[1].strip(), cells[3].strip()
            if not host or host.startswith("<") or obj.startswith("<"):
                continue
            keys.add((host, obj))
    return keys


def summary_numbers(text):
    """从报告文本抽覆盖率摘要行 → {host: dict}。"""
    out = {}
    for m in re.finditer(r"(\S+): 格子 (\d+) \| SAFE (\d+) \| VIOLATED (\d+)", text):
        out[m.group(1)] = {"格子": int(m.group(2)), "SAFE": int(m.group(3)),
                           "VIOLATED": int(m.group(4))}
    return out


def recompute_summary(d: Path):
    """从 coverage.md 重算覆盖率摘要数字（与 verify_ledger 同口径）。"""
    out = {}
    cov = d / "coverage.md"
    if not cov.exists():
        return out
    for name, lines in find_blocks(cov.read_text(encoding="utf-8")):
        host = name.split()[0] if name.split() else name
        matrix, started, buf = {}, False, []
        for l in lines:
            s = l.strip()
            if started and s.startswith("### "):
                break
            cells, is_tb = split_md_row(l)
            if is_tb and "匿名" in cells and any(
                    k in " ".join(cells) for k in ("证据", "hash", "curl", "指纹")):
                started, buf = True, []
                continue
            if started and is_tb:
                buf.append([c.strip() for c in cells])
        if started and buf:
            for row in buf:
                if len(row) >= 2:
                    matrix[row[0]] = row
        if matrix:
            out[host] = coverage_summary(matrix, name, lines)
    return out


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    d = Path(sys.argv[1])
    if not d.is_dir():
        print(f"[FATAL] 不是目录: {d}", file=sys.stderr)
        sys.exit(2)
    explicit = None
    for i, a in enumerate(sys.argv):
        if a == "--report" and i + 1 < len(sys.argv):
            explicit = sys.argv[i + 1]

    rep = Rep()
    rp = find_report(d, explicit)
    if rp is None:
        rep.fail("R0", f"找不到报告文件（{d}/报告草稿.md 或 *报告*.md）——"
                       f"先跑 gen_report.py 生成草稿再校验")
        for it in rep.items:
            print(f"[{it['id']}] {it['level']}: {it['msg']}")
        return 1
    text = rp.read_text(encoding="utf-8", errors="replace")
    print(f"校验报告: {rp}")

    hosts = set()
    cov = d / "coverage.md"
    if cov.exists():
        for name, _lines in find_blocks(cov.read_text(encoding="utf-8")):
            hosts.add(name.split()[0] if name.split() else name)

    # R1 三方核对（报告 ↔ 台账 ↔ findings.md），对象级（第九轮 #6/#12）
    lk = ledger_finding_keys(d)
    host_objs = ledger_host_objs(d)
    # 类台账证实键的对象名（类名）并入报告侧匹配集：gen_report 对类台账证实产出
    # `## V-NN 类名 — host` 行，行里只有类名、没有矩阵对象名——不并入则类台账
    # 证实永远判「报告未提及」，R1 漏交付方向对合规报告系统性假 WARN。
    for k in lk:
        h, _, o = k.partition("|")
        if o:
            host_objs.setdefault(h, set()).add(o)
    rk = report_finding_keys(text, host_objs)
    # ① 报告有、台账无（对象级）→ 凭空结论 FAIL；host 级兜底（匹配不到对象名）维持原行为
    report_only_obj = [f"{h}|{o}" for h, o in rk
                       if o is not None and f"{h}|{o}" not in lk]
    report_only_host = [h for h, o in rk
                        if o is None and not any(k.split("|")[0] == h for k in lk)]
    if report_only_obj or report_only_host:
        rep.fail("R1", "报告提及 finding 但在台账无对应 VIOLATED/类台账证实："
                       + "；".join(report_only_obj + report_only_host)
                       + "——报告有、台账无 = 凭空结论（对象级核对：同资产换对象名也逃不过）")
    else:
        rep.ok("R1", f"报告 finding 均可在台账找到对应（台账 finding 键 {len(lk)} 个，对象级）")
    # ② 台账有、报告无（对象级）→ 漏交付 WARN。
    # 判据放宽到「对象名+host 在报告全文出现过」：报告是人写的，finding 形态
    # 不止结构行（手写 bullet/表格行/模板段都算提及）——本方向只是漏交付提示
    # （WARN），用严格结构行匹配会对手写报告系统性假 WARN（src6 实测：
    # 报告第 29 行 bullet 与第 75 行表格都提及了 openapi.json finding）。
    ledger_missing = []
    for k in sorted(lk):
        h, _, o = k.partition("|")
        if o and o in text and h in text:
            continue
        ledger_missing.append(k)
    if ledger_missing:
        rep.warn("R1", f"台账有 VIOLATED/证实 finding 但报告未提及对应对象：{ledger_missing[:6]}"
                       f"{' 等' if len(ledger_missing) > 6 else ''}"
                       f"——漏交付（若人工定性为假阳性，须在报告显式说明剔除理由）")

    # R2 覆盖率摘要数字一致
    rep_nums = summary_numbers(text)
    rec = recompute_summary(d)
    mism = []
    for host, summary in rec.items():
        m = re.search(r"格子 (\d+) \| SAFE (\d+) \| VIOLATED (\d+)", summary)
        if not m:
            continue
        want = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
        got = rep_nums.get(host)
        if got is None:
            continue                       # 报告没摘要该资产（如只摘了部分）不判漂移
        if (got["格子"], got["SAFE"], got["VIOLATED"]) != want:
            mism.append(f"{host}: 报告(格子{got['格子']}/SAFE{got['SAFE']}/VIOLATED{got['VIOLATED']})"
                        f" ≠ 台账(格子{want[0]}/SAFE{want[1]}/VIOLATED{want[2]})")
    if mism:
        rep.fail("R2", "覆盖率摘要数字与台账不一致（手改报告数字）：" + "；".join(mism[:5]))
    elif rep_nums:
        rep.ok("R2", f"覆盖率摘要 {len(rep_nums)} 个资产数字与台账一致")
    else:
        rep.warn("R2", "报告未检出覆盖率摘要行（§6 要求原样引用 verify_ledger 摘要）")

    # R3 五态分档
    missing_states = [s for s in FIVE_STATES if s not in text]
    if missing_states:
        rep.warn("R3", f"报告覆盖声明缺五态分档段落：{'、'.join(missing_states)}——"
                       f"§6 要求分五类呈现（已验证安全/端点不可见/需凭证/限流/超出授权范围），"
                       f"禁止把未测揉成一句「已覆盖」")
    else:
        rep.ok("R3", "报告含五态分档呈现")

    # R4 findings.md 快照核对：量级 + 对象级第三方（第九轮 #6）
    fsnap = d / "findings.md"
    if fsnap.exists():
        snap_rows = 0
        for line in fsnap.read_text(encoding="utf-8").splitlines():
            cells, is_tb = split_md_row(line)
            if is_tb and len(cells) >= 5 and cells[0].strip().startswith("F-"):
                snap_rows += 1
        n_report = len(re.findall(r"^## V-\d+|^- \*\*候选\*\*|^\| F-\d+", text, re.M))
        if snap_rows and abs(snap_rows - n_report) > max(2, snap_rows // 2):
            rep.warn("R4", f"findings.md 快照 {snap_rows} 条 vs 报告 finding {n_report} 条，"
                           f"差异过大——核对是否漏搬运或快照未更新")
        else:
            rep.ok("R4", f"finding 快照 {snap_rows} 条与报告 {n_report} 条量级一致")
        # 对象级第三方核对：快照有而报告无 → WARN。
        # 量级一致不代表内容一致——报告 finding 完全可以不在 findings.md 里
        # （中间轮 finding 蒸发/被人工删掉都无信号），快照反之亦然。
        # 模板占位行已在 findings_snapshot_keys 契约内剔除。
        snap_only = []
        for h, o in sorted(findings_snapshot_keys(d)):
            covered = any(
                (rh == h or rh in h or h in rh)
                and (ro is None or ro == o or (ro and ro in o) or (o and o in ro))
                for rh, ro in rk)
            if not covered:
                snap_only.append(f"{h}|{o}")
        if snap_only:
            rep.warn("R4", "findings.md 快照有而报告未提及的对象级 finding："
                           + "；".join(snap_only[:6]) + (" 等" if len(snap_only) > 6 else "")
                           + "——中间轮 finding 蒸发/被人工删掉都无信号，"
                             "核对是否漏交付或快照过期（漏交付须补；快照过期须删行）")

    # R5 报告指纹可追溯（复用 E13 证据白名单口径）
    cited = expand_req_ids(text)
    if cited:
        exported = set()
        for f in sorted(list(d.glob("*.txt")) + list(d.glob("*.json"))):
            if not (EVIDENCE_NAME_RE.search(f.name) or _looks_like_evidence(f)):
                continue
            exported |= expand_req_ids(f.read_text(encoding="utf-8-sig", errors="replace"))
        orphan = sorted(cited - exported)
        if exported and orphan:
            rep.fail("R5", f"报告引用了 evidence 导出中不存在的 req#："
                           f"{['#' + str(n) for n in orphan[:8]]}——孤儿指纹进报告 = "
                           f"不可重放结论，须回补或删除")
        elif exported:
            rep.ok("R5", f"报告 {len(cited)} 个 req# 全部命中 evidence 导出")
        else:
            rep.warn("R5", f"报告引用 {len(cited)} 个 req# 但目录无证据导出——无法交叉验证")

    # R6 标准覆盖（ASVS/WSTG）已呈现且数字与台账一致
    #
    # 根因：S31/S32 在门禁侧统计覆盖率，但报告侧此前零消费者——数字只落在校验器
    # 的 PASS 行里，交付物无法回答「按 ASVS 覆盖了哪几章、哪几章零覆盖」，
    # 「零覆盖且无交代」在报告上完全不可见（读者会把「没提」读成「都覆盖了」）。
    lgd = L.load_ledger(d)
    if lgd is None:
        rep.ok("R6", "无 ledger.json（Markdown 兼容路径）——本轮不判标准覆盖")
    else:
        std = {}
        for label, loader in (("ASVS 章节", L.load_asvs_map), ("WSTG 类目", L.load_wstg_map)):
            try:
                mp = loader() or {}
            except Exception:                                 # noqa: BLE001
                continue
            cv = L.std_coverage(lgd, mp)
            if cv["pbs"]:
                std[label] = (len(cv["covered"]), cv["silent_gap"])
        if not std:
            rep.warn("R6", "类台账无 playbook 名——标准覆盖不可算，报告无法交代 "
                           "ASVS 章 / WSTG 类目的覆盖面（类台账条目按"
                           "`<中文类名> | <playbook> | <结论>` 写）")
        elif "标准覆盖" not in text:
            rep.warn("R6", "报告无「标准覆盖」段——S31/S32 的覆盖率读数未进交付物："
                           "读者无法判断 ASVS 章 / WSTG 类目覆盖了哪些、零覆盖的是哪些"
                           "（`gen_report.py` 已产出该段，勿手删）")
        else:
            mism = []
            for label, (n_cov, _gap) in std.items():
                m = re.search(rf"\|\s*{label}\s*\|\s*[^|]*\|\s*(\d+)\s*\|", text)
                if m and int(m.group(1)) != n_cov:
                    mism.append(f"{label} 报 {m.group(1)} / 台账 {n_cov}")
            if mism:
                rep.fail("R6", "标准覆盖数字与台账不符（手改报告数字）：" + "；".join(mism) +
                               "——覆盖数须由 `gen_report.py` 从台账重算，不得手改")
            else:
                gap = sum(len(g) for _n, g in std.values())
                rep.ok("R6", f"标准覆盖段已呈现（覆盖数与台账一致；"
                             f"零覆盖未交代 {gap} 项——报告须逐项给出「为何不适用」或补测结论）")

    f = sum(1 for i in rep.items if i["level"] == "FAIL")
    w = sum(1 for i in rep.items if i["level"] == "WARN")
    p = sum(1 for i in rep.items if i["level"] == "PASS")
    cur = None
    for it in rep.items:
        if it["id"] != cur:
            cur = it["id"]
            print(f"\n[{cur}]")
        print(f"  {it['level']:4s} {it['msg']}")
    print(f"\n{'='*60}\n结论: {'FAIL' if f else ('WARN' if w else 'PASS')}  (FAIL {f} / WARN {w} / PASS {p})")
    return 1 if f else 0


if __name__ == "__main__":
    sys.exit(main())
