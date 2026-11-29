#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gen_report.py — D 阶段报告生成器：从台账三文件聚合 SRC 提交报告草稿（.md）。

用法:
    python scripts/gen_report.py <sec_todo 目录> [-o 报告.md] [--title "报告标题"]

聚合来源（全部来自台账，杜绝凭记忆写报告）:
    资产待办清单.md  → 资产/状态/范围声明
    coverage.md      → 逐资产授权矩阵（证据指纹原样搬运）+ 未测原因段 + 已证实漏洞
    逻辑漏洞预判.md  → 假设清单（含已排除项，展示测过什么）
    verify_ledger.py 的 coverage_summary 被复用 → 覆盖率摘要（诚信透明化）

报告遵循 references/report_template.md 结构；输出仅为**草稿**，提交前须人工
复核证据行与结论（工具不替你对漏洞定性，也不定级——严重度只给建议值）。
"""
import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import ledgerlib as L  # noqa: E402
from verify_ledger import (  # noqa: E402
    cell_state, classify_verdict, coverage_summary, find_blocks,
    parse_class_entries, split_md_row, UNTESTED_STATES,
)

HEADER = """# {title}

- 生成: {date}（gen_report.py 草稿，提交前须人工复核）
- 台账目录: `{ledger}`
- 测试性质: {nature}
"""


def ledger_findings(d: Path):
    """`ledger.json` 的 findings 数组（含 CWE/CVSS向量/复测 等结构化字段）。

    **台账反转后的正确数据源**：CWE/CVSS/复测这些坐标只存在于 `ledger.json` 的字段里，
    Markdown 派生件（coverage.md 的矩阵格、类台账条目）根本没有这两列。此前本脚本只
    解析 Markdown，于是「台账 11 条 finding 带 CWE、报告侧 0 条」——数据源那一环掉了，
    而 `verify_report` 的 R4 只做对象级核对（这条 finding 提没提），不核「坐标搬没搬」，
    缺口完全静默。
    无 `ledger.json` 时返回 `None`（走既有的 Markdown 解析路径，老台账不受影响）。
    """
    try:
        lg = L.load_ledger(d)
    except (OSError, ValueError):
        return None
    if not lg:
        return None
    return lg.get("findings") or []


_REQ_RE = re.compile(r"req#(\d+)")


def _covered_by_finding(fnds, host, obj, evidence=""):
    """该矩阵对象是否已有结构化 finding 承接。

    两条对齐键，都是**稳定标识**（不做语义归类）：
      ① `host` + URL 路径（矩阵对象与 finding 端点都能归一出路径时）；
      ② `host` + **req#**（矩阵格的证据行常是 curl + req#，finding 指纹也带同一个
         req#）——矩阵对象写成散文（「CAS 登录入口（畸形 service）」）时路径归一
         返回空集，只靠①会把同一发现报两遍。
    """
    paths = L.obj_paths(obj)
    reqs = set(_REQ_RE.findall(str(evidence or "")))
    for f in fnds:
        if str(f.get("host") or "").strip().lower() != str(host or "").strip().lower():
            continue
        if paths and (paths & L.obj_paths(f.get("endpoint"))):
            return True
        if reqs and (reqs & set(_REQ_RE.findall(str(f.get("fingerprint") or "")))):
            return True
    return False


def parse_todo(d: Path):
    f = d / "资产待办清单.md"
    rows = []
    if f.exists():
        for line in f.read_text(encoding="utf-8").splitlines():
            cells, is_tb = split_md_row(line)
            if not is_tb or len(cells) < 2:
                continue
            first = cells[0].strip()
            if first in ("资产", "host") or set(first) <= {"-", " "}:
                continue  # 表头/分隔行
            rows.append([c.strip() for c in cells])   # 全列透传（不截断到 5 列）
    return rows


def parse_hypotheses(d: Path):
    """解析预判文件 → (rows, col_map)。

    第九轮 #13：原实现由调用方硬编码 `r[4]`/`r[5]` 取来源/状态列——预判表列序
    一变（如 `编号|类型|URL|理由|来源|状态` 与 `编号|来源|类型|…` 两种都有人写）
    静默读错列：通道全落「未标」→ 度量报「偏向特征匹配」的假结论。
    现按**表头名**定位列（来源/通道/状态/结论），表头缺失才退回契约默认序。

    网页+安卓混部同轮：`逻辑漏洞预判.md` 与 `移动端漏洞预判.md` 两份都聚合
    （只读网页那份会让安卓假设从报告的「假设探索轨迹」段整体消失）。
    """
    rows, src_idx, st_idx = [], None, None
    lines = []
    for f in ("逻辑漏洞预判.md", "移动端漏洞预判.md"):
        fp = d / f
        if fp.exists():
            lines.extend(fp.read_text(encoding="utf-8").splitlines())
    for line in lines:
        cells, is_tb = split_md_row(line)
        if not is_tb or len(cells) < 2:
            continue
        first = cells[0].strip()
        if first in ("假设编号", "编号", "") or set(first) <= {"-", " "}:
            # 表头行：定位来源/状态列（不按写死下标）
            for i, c in enumerate(cells):
                if src_idx is None and ("来源" in c or "通道" in c):
                    src_idx = i
                elif st_idx is None and ("状态" in c or "结论" in c):
                    st_idx = i
            continue
        rows.append([c.strip() for c in cells])
    col_map = {"src": src_idx if src_idx is not None else 4,
               "status": st_idx if st_idx is not None else 5}
    return rows, col_map


def untested_rows(lines):
    rows, in_sub = [], False
    for line in lines:
        s = line.strip()
        if s.startswith("### "):
            in_sub = s[4:].strip().startswith("未测原因")
            continue
        if not in_sub:
            continue
        cells, is_tb = split_md_row(line)
        if is_tb and len(cells) >= 3 and cells[0].strip() not in ("端点", "endpoint", ""):
            rows.append([c.strip() for c in cells])
    return rows


def class_ledger_stats(lines):
    """解析「类台账」tested/not_tested 行 → (证实, 排除, 搁置, 未测) 计数。
    分隔符口径与 verify_ledger.parse_class_entries 一致（竖线契约、箭头容错），
    否则报告里的类级统计会和校验器摘要漂移。verdict 取末段：
    两段式 `类|结论` 与三段式 `类|playbook|结论` 都落在结论段。
    第九轮 #10：verdict 分桶统一走 verify_ledger.classify_verdict——
    原封闭词桶把「CLEAN/无命中/无漏洞」误判成搁置（类测透率虚低）。"""
    blob = "\n".join(lines)
    cls = {"证实": 0, "排除": 0, "搁置": 0, "未测": 0}
    for kind, parts, _arrow in parse_class_entries(blob):
        if kind == "tested" and len(parts) >= 2:
            cls[classify_verdict(parts[-1])] += 1
        elif kind == "not_tested":
            cls["未测"] += 1
    return cls


def hypothesis_metrics(hyps, col_map=None):
    """⑧ 假设质量度量：按来源通道（A 特征/B 业务/表外）与状态分桶。

    无度量则假设质量不可知——B/表外通道占比过低说明挖掘偏向特征匹配。
    通道判定用精确匹配：原实现 `"B" in src` 会把来源串 "A/B" 甚至任何含字母
    B 的文本计成通道 B（度量灌水，B+表外占比虚高）。
    第九轮 #13：列位置由 col_map（表头驱动）给出，不再硬编码 r[4]/r[5]。
    """
    cm = col_map or {"src": 4, "status": 5}
    ch = {"A": 0, "B": 0, "表外": 0, "未标": 0}
    st = {"已证实": 0, "已排除": 0, "待验证": 0, "其他": 0}

    def _channel(src):
        s = (src or "").strip()
        if "表外" in s or "OUT" in s.upper():
            return "表外"
        if s in ("B", "b", "通道B", "通道 B"):
            return "B"
        if s in ("A", "a", "通道A", "通道 A"):
            return "A"
        if re.fullmatch(r"B\d+", s):      # B1/B2 序号变体
            return "B"
        if re.fullmatch(r"A\d+", s):
            return "A"
        return "未标"                      # 含混串（A/B）、描述性标签：不猜

    def _pick(r, idx):
        return r[idx] if idx is not None and idx < len(r) else ""

    for r in hyps:
        ch[_channel(_pick(r, cm["src"]))] += 1
        s = _pick(r, cm["status"])
        if "证实" in s or "已验证" in s or "已确认" in s or "VIOLATED" in s.upper():
            st["已证实"] += 1
        elif "排除" in s or "CLEAN" in s.upper() or "无命中" in s or "SAFE" in s.upper():
            st["已排除"] += 1
        elif "待验证" in s or not s:
            st["待验证"] += 1
        else:
            st["其他"] += 1
    return ch, st


def violated_rows(lines):
    """从矩阵行抓含 VIOLATED 的格子 → 候选发现（对象, 角色, 证据列原文）。

    第九轮 #14：原实现 `ev_idx = len(header_cells) - 1` 假定证据列是最后一列——
    矩阵带备注列时 PoC 抓到备注文本；且 `cells[1:ev_idx]` 会把备注列也当角色扫，
    备注里写「见 VIOLATED 详情」即凭空多一条候选发现。现按表头名定位证据列
    （证据/hash/curl/指纹），只扫五个角色列。
    """
    rows, in_mat = [], False
    header_cells = []
    for line in lines:
        s = line.strip()
        if in_mat and s.startswith("### "):
            break
        cells, is_tb = split_md_row(line)
        if not is_tb:
            continue
        if not in_mat and "匿名" in cells and any(k in " ".join(cells) for k in ("证据", "hash", "curl", "指纹")):
            in_mat, header_cells = True, cells
            continue
        if in_mat and cells and not set(cells[0].strip()) <= {"-", " "}:
            # 证据列按表头名定位（不再假定是最后一列）
            ev_idx = None
            for i, h in enumerate(header_cells):
                if any(k in h for k in ("证据", "hash", "curl", "指纹")):
                    ev_idx = i
                    break
            if ev_idx is None:
                ev_idx = len(header_cells) - 1 if header_cells else len(cells) - 1
            ev = cells[ev_idx] if 0 < ev_idx < len(cells) else ""
            # 只扫角色列（匿名/低权/自己/他人/管理员）——备注/证据列不算角色
            for i, h in enumerate(header_cells):
                if not any(r in h for r in ("匿名", "低权", "自己", "他人", "管理员")):
                    continue
                if i < 1 or i >= len(cells):
                    continue
                if "VIOLATED" in cells[i].upper():
                    rows.append({"obj": cells[0].strip(), "role": h.strip(),
                                 "cell": cells[i].strip(), "evidence": ev.strip()})
                    break
    return rows


def sec_report_findings(d, blocks):
    """③ sec-report 对接：把 VIOLATED 矩阵格 + 类台账证实项 → sec-report §1.1 输入。

    口径统一：**工具链脚本不定级**；sec-report 可依其评级矩阵出**建议值**，
    但终级锚定属报告人权。本函数只产出其输入契约要求的字段，severity/cvss/
    severity_reason 留空标「待定级（建议值见草稿）」——不替人定级。
    """
    import datetime
    hyps, _hyp_cols = parse_hypotheses(d)

    def hyps_for(block_name):
        """按资产段标题里的全部域名（含判定依据中的后端域）与首标签匹配假设行。"""
        hosts = re.findall(r"[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}", block_name)
        labels = {h.split(".")[0] for h in hosts if len(h.split(".")[0]) > 2}
        hits = []
        for r in hyps:
            blob = " ".join(r[:6])
            if any(h in blob for h in hosts) or any(l in blob for l in labels):
                hits.append(" | ".join(r[:6]))
        return hits

    out = ["# sec-report 输入（由 gen_report.py 从台账聚合，提交 sec-report 成稿；定级留人）",
           f"- 生成: {datetime.date.today().isoformat()} | 台账: `{d}`",
           "- 每条 finding 已带 PoC/证据指纹；`severity`/`cvss`/`severity_reason` 留空——"
           "工具链不定级，只由报告人按 SRC 评级矩阵定（初步建议值见报告草稿第五节）。",
           ""]
    n = 0
    # 结构化 findings 优先（`ledger.json` 是唯一真相源）：CWE/CVSS 向量/复测态只存在于
    # 字段里，Markdown 派生件没有这两列——先出这批，矩阵候选只补「未成文」的缺口。
    fnds = ledger_findings(d) or []
    for f in fnds:
        n += 1
        out += [f"## {f.get('id') or f'V-{n:02d}'} {str(f.get('kind') or '').strip()} — "
                f"{f.get('host') or ''}",
                f"- `title`: {str(f.get('kind') or '').strip()}（{f.get('host') or ''}"
                f"{'，' + str(f.get('endpoint')) if f.get('endpoint') else ''}）",
                f"- `type`: {str(f.get('kind') or '').strip()}",
                f"- `endpoint`: {f.get('endpoint') or ''}",
                f"- `cwe`: {f.get('cwe') or ''}",
                f"- `cvss`: {f.get('cvss') or ''}",
                f"- `retest`: {f.get('retest') or ''}",
                f"- `mining_process`: 见台账 coverage.md 与 逻辑漏洞预判.md 对应假设",
                f"- `reproduction`/`poc`: {f.get('fingerprint') or '见 findings.md 证据指纹'}",
                f"- `severity`: 待定级（建议值见草稿，工具不定级） | `status`: "
                f"{f.get('status') or 'confirmed'}",
                f"- 关联假设: {f.get('hypotheses') or '—'}",
                ""]
    for name, lines in blocks:
        host = name.split()[0] if name.split() else name
        for v in violated_rows(lines):
            if fnds and _covered_by_finding(fnds, host, v["obj"],
                                     f"{v.get('cell') or ''} {v.get('evidence') or ''}"):
                continue
            n += 1
            fid = f"V-{n:02d}"
            out += [f"## {fid} {v['obj']}（{v['role']}）越权/异常 — {host}",
                    f"- `title`: {v['obj']} 在 {v['role']} 视角出现异常响应（{host}）",
                    f"- `type`: 待定性（候选：BOLA/IDOR/越权，按 playbook 口径核对）",
                    f"- `endpoint`: {v['obj']}",
                    f"- `mining_process`: 见台账 coverage.md 授权矩阵与逻辑漏洞预判.md 对应假设",
                    f"- `reproduction`/`poc`: {v['evidence'] or '见 coverage.md 证据列（含 fpLine）'}",
                    f"- `复现结果`: 矩阵格={v['cell']}",
                    f"- `severity`: 待定级（建议值见草稿，工具不定级） | `status`: confirmed",
                    f"- 关联假设: {'；'.join(hyps_for(name)[:2]) or '（预判文件未见该资产假设）'}",
                    ""]
        cls = class_ledger_stats(lines)
        if cls["证实"]:
            for kind, parts, _arrow in parse_class_entries("\n".join(lines)):
                if kind != "tested" or len(parts) < 2:
                    continue
                verdict = parts[-1]
                if classify_verdict(verdict) == "证实":
                    n += 1
                    cls_name = parts[0]
                    out += [f"## V-{n:02d} {cls_name.strip()} — {host}",
                            f"- `title`: {cls_name.strip()}（{host}）",
                            f"- `type`: 待定性（类台账已证实项）",
                            f"- `mining_process`: 见 coverage.md「类台账」及对应 playbook",
                            f"- `reproduction`/`poc`: {verdict.strip()}（证据指纹见 coverage.md）",
                            f"- `severity`: 待定级（建议值见草稿，工具不定级） | `status`: confirmed",
                            ""]
    if not n:
        out.append("> 台账无 VIOLATED 格与已证实类，无 finding 输入。")
    return out, n


def five_state_counts(blocks):
    """分档计数（§6 报告门禁第 6 项）：矩阵格按**未测原因**分桶，不只按状态词。

    草稿若不带分档，sec-report 成稿时「没测/测不了」会被揉进一句「已覆盖」——
    报告里"没测"必须和"安全"一样显眼（§6 anti_false_safety）。

    三处已修的分档错误（同一病根：按状态词精确匹配枚举串，括号注——也就是**原因**
    ——被丢掉）：
      · `not_tested(需凭证)` 算成「端点不可见」，缺账号被读成"端点看不见"；
      · `blocked(网络不可达)` 算成「需凭证」，复测交接清单于是让人去要账号；
      · `无此攻击面(结构性不存在)` / 自定义括号注一律掉进「未标注（空白格）」，
        把「已声明不存在」与「漏填」混成一桶。
    现统一走 `ledgerlib.count_reason_buckets`（与 `verify_ledger.coverage_summary`
    同一入口），分档与摘要不可能再说两套话。

    只数**角色列**：证据列（`req#1 sha256:…`）不是测试格，混进来会让未测数虚高。
    """
    texts = []
    for _name, lines in blocks:
        started, buf, header = False, [], []
        for l in lines:
            s = l.strip()
            if started and s.startswith("### "):
                break
            cells, is_tb = split_md_row(l)
            if is_tb and "匿名" in cells and any(
                    k in " ".join(cells) for k in ("证据", "hash", "curl", "指纹")):
                started, buf, header = True, [], cells
                continue
            if started and is_tb:
                buf.append([c.strip() for c in cells])
        role_cols = [i for i, h in enumerate(header)
                     if any(r in h for r in ("匿名", "低权", "自己", "他人", "管理员"))
                     and i >= 1]
        for row in buf:
            for i in role_cols:
                if i >= len(row):
                    continue
                # 传原文给分类器（`—`=显式不适用、空=漏填，cell_state 会把前者归一成空）
                texts.append((row[i] or "").strip().replace("**", ""))
    return L.count_reason_buckets(texts)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("ledger", help="sec_todo 台账目录")
    ap.add_argument("-o", "--out", default=None, help="输出报告路径（默认 <dir>/报告草稿.md）")
    ap.add_argument("--title", default="安全测试报告")
    ap.add_argument("--nature", default="无登录授权渗透测试（限授权范围）")
    ap.add_argument("--sec-report", action="store_true",
                    help="同时产出 sec-report 输入文件 <dir>/sec-report输入.md（§1.1 字段，severity 留空待报告人定级）")
    args = ap.parse_args()

    d = Path(args.ledger)
    if not d.is_dir():
        print(f"[FATAL] 不是目录: {d}", file=sys.stderr)
        sys.exit(2)

    import datetime
    out_path = Path(args.out) if args.out else d / "报告草稿.md"
    parts = [HEADER.format(title=args.title, date=datetime.date.today().isoformat(),
                           ledger=d, nature=args.nature)]

    # 1. 范围与资产状态
    parts.append("\n## 一、范围与资产状态\n")
    todos = parse_todo(d)
    if todos:
        ncol = max(len(r) for r in todos)
        head = ["资产", "类型", "级别", "状态", "备注"] + [f"列{i}" for i in range(6, ncol + 1)]
        parts.append("| " + " | ".join(head[:ncol]) + " |")
        parts.append("|" + "---|" * ncol)
        for r in todos:
            parts.append("| " + " | ".join(r[:ncol]) + " |")
    else:
        parts.append("> 资产待办清单为空或格式不符。")

    # 2. 覆盖率摘要（复用 verify_ledger 的口径）
    parts.append("\n## 二、覆盖率摘要（诚信透明化：搁置≠测透）\n")
    cov = d / "coverage.md"
    n_sum = 0
    all_blocks = []
    if cov.exists():
        all_blocks = find_blocks(cov.read_text(encoding="utf-8"))
        # 直接重算矩阵（不走校验器 FAIL 逻辑，只做统计）
        for name, lines in all_blocks:
            matrix, role_idx = {}, {}
            buf, started, header = None, False, []
            for l in lines:
                s = l.strip()
                if started and s.startswith("### "):
                    break
                cells, is_tb = split_md_row(l)
                if is_tb and "匿名" in cells and any(k in " ".join(cells) for k in ("证据", "hash", "curl", "指纹")):
                    started, buf, header = True, [], cells
                    # 角色列索引（与 verify_ledger.check_matrix 同口径：
                    # coverage_summary 只数角色列，证据列/备注列不是测试格）
                    for r in ("匿名", "低权", "自己", "他人", "管理员"):
                        if r in header:
                            role_idx[r] = header.index(r)
                    continue
                if started and is_tb:
                    buf.append([c.strip() for c in cells])
            if started and buf:
                for row in buf:
                    if len(row) >= 2:
                        matrix[row[0]] = row
            if matrix:
                parts.append(f"- {coverage_summary(matrix, name, lines, role_idx)}")
                n_sum += 1
    if not n_sum:
        parts.append("> 未解析到授权矩阵。")

    # 2b. 五态分档（§6 报告门禁第 6 项：没测/测不了必须和安全一样显眼）
    parts.append("\n## 二之二、五态分档（防虚假安全感）\n")
    if all_blocks:
        buckets = five_state_counts(all_blocks)
        parts.append("| 分档 | 格数 | 硬要求 |")
        parts.append("| --- | --- | --- |")
        parts.append(f"| 已验证安全 | {buckets['SAFE']} | 均附证据指纹，可聚合计数 |")
        if buckets["VIOLATED"]:
            parts.append(f"| 已证实漏洞 | {buckets['VIOLATED']} | VIOLATED 格——与「已验证安全」严格分账，不得混桶 |")
        # 未测族按**原因**分档（`ledgerlib.REASON_LABELS` 单一措辞表）：同是"未测"，
        # 复测动作完全不同——要账号 / 要网络 / 要新枚举来源 / 就是不做，混成一桶等于没分。
        for b, req in (
            ("need_credential", "须逐条列端点 + 缺什么凭证（复测交接依据）"),
            ("endpoint_invisible", "须逐条列端点（见第三节）"),
            ("no_source", "须写缺哪种来源（枚举词表/页面引用/JS 线索）——无来源不等于不用测"),
            ("redline", "须写触的是哪条红线（§0.2），「没时间测」不得记此项"),
            ("unreachable", "须附网络层证据（req#/timeout/SYN 无应答）+ 复测前置条件"),
            ("waf", "须写拦截形态（状态码/页面特征）与退避结论——WAF 拦截≠无漏洞"),
            ("rate_limited", "须写卡点与重试条件"),
            ("out_of_scope", "须写明边界位置（第三方域/非授权资产）+ 建议移交对象"),
            ("structural", "该面不存在（声明行/结构性不适用）——不计未测，但须附枚举证据"),
        ):
            n = buckets.get(b, 0)
            if n:
                parts.append(f"| {L.REASON_LABELS[b]} | {n} | {req} |")
        if buckets.get("blank"):
            parts.append(f"| 空白格 | {buckets['blank']} | 空白写格 = 未测，须补标四态之一 |")
        if buckets.get("unknown"):
            parts.append(f"| 未归类 | {buckets['unknown']} | 原因无法归类 → 本表分档不可信，须补原因关键词 |")
        parts.append("\n> 未测/搁置是「已分类的搁置」而非「测透安全」——禁止把未测揉成一句「已覆盖」。"
                     "同一行数不得在报告别处按「已覆盖」重复计入。")

    # 2c. 标准覆盖（ASVS 章 / WSTG 类目）：S31/S32 的读数必须进交付物
    #
    # 根因：S31/S32 在门禁里统计覆盖，但报告侧零消费者——覆盖率只出现在校验器的
    # PASS 行里，交付物无法回答「按 ASVS 覆盖了哪几章、哪几章零覆盖」。门禁算完
    # 没人看的数字，与没算等价（且「V7/CRYP/ERRH 恒沉默」这类缺口永远不可见）。
    parts.append("\n## 二之三、标准覆盖（ASVS 章节 / WSTG 类目）\n")
    lgd = L.load_ledger(d)
    if lgd is None:
        parts.append("> 无 `ledger.json`（Markdown 兼容路径）——标准覆盖无法机算，"
                     "须人工按 ASVS/WSTG 清点并在报告注明「未做标准覆盖核算」。")
    else:
        std_rows = []
        for label, loader in (("ASVS 章节", L.load_asvs_map), ("WSTG 类目", L.load_wstg_map)):
            try:
                mp = loader() or {}
            except Exception as e:                            # noqa: BLE001
                std_rows.append(f"| {label} | — | — | 映射表加载失败：{e} |")
                continue
            cv = L.std_coverage(lgd, mp)
            total = len(cv["chapters"])
            if not cv["pbs"]:
                std_rows.append(f"| {label} | {total} | 不可算 | 类台账 "
                                f"{cv['n_entries']} 条但无 playbook 名 |")
                continue
            detail = []
            if cv["silent_gap"]:
                detail.append(f"**零覆盖且无交代 {len(cv['silent_gap'])} 项**："
                              + "、".join(cv["silent_gap"]))
            else:
                detail.append("零覆盖项均已交代")
            if cv["silent_na"]:
                detail.append(f"黑盒结构性不可测 {len(cv['silent_na'])} 项（"
                              + "、".join(sorted(cv["silent_na"])) + "）")
            if cv["unmapped"]:
                detail.append(f"{len(cv['unmapped'])} 个 playbook 未登记映射（覆盖率不可算）")
            std_rows.append(f"| {label} | {total} | {len(cv['covered'])} | "
                            + "；".join(detail) + " |")
        parts.append("| 标准 | 章/类目总数 | 已覆盖 | 零覆盖与交代 |")
        parts.append("| --- | --- | --- | --- |")
        parts += std_rows
        parts.append("\n> 覆盖按 playbook→章映射统计（S31/S32）。**零覆盖 ≠ 不适用**——"
                     "每一项零覆盖须给出「为何不适用」或补测结论；黑盒结构性不可测项"
                     "（架构设计/存储加密/恶意代码）单列，不得计入「已覆盖」。"
                     "映射未登记的 playbook 会使覆盖数偏低，先在 `references/"
                     "asvs_map.json` / `wstg_map.json` 补齐。\n")

    # 3. 未覆盖面清单（未测原因逐条搬运）
    parts.append("\n## 三、未覆盖面清单（复测交接依据）\n")
    any_untested = False
    if cov.exists():
        for name, lines in find_blocks(cov.read_text(encoding="utf-8")):
            rows = untested_rows(lines)
            if rows:
                any_untested = True
                parts.append(f"\n**{name}**\n")
                parts.append("| 端点/对象 | 状态 | 原因 |")
                parts.append("| --- | --- | --- |")
                for r in rows:
                    parts.append("| " + " | ".join(r[:3]) + " |")
    if not any_untested:
        parts.append("> 台账未列未测项（若与实际不符，回补 coverage.md 未测原因段）。")

    # 4. 假设与已排除项 + ⑧ 假设质量度量
    parts.append("\n## 四、假设清单（含已排除，证明测过什么）\n")
    hyps, hyp_cols = parse_hypotheses(d)
    if hyps:
        for r in hyps:
            parts.append("- " + " | ".join(r[:6]))
        ch, st = hypothesis_metrics(hyps, hyp_cols)
        total_h = sum(ch.values())
        parts.append(f"""
**假设质量度量**（共 {total_h} 条）：通道 A 特征匹配 {ch['A']} | 通道 B 业务推理 {ch['B']} | 表外发散 {ch['表外']} | 未标通道 {ch['未标']}；
状态：已证实 {st['已证实']} | 已排除 {st['已排除']} | 待验证 {st['待验证']} | 其他 {st['其他']}。
> B+表外占比 {(ch['B'] + ch['表外']) * 100 // total_h if total_h else 0}%——低于 50% 说明挖掘偏向特征匹配，业务语义假设不足（§2 双通道门禁要求每高价值资产 ≥1 条 B 通道）。
""")
    else:
        parts.append("> 预判文件为空或格式不符。")

    # 5. 发现与证据（结构化 findings 优先，矩阵候选补充；定性仍留人工）
    #
    # 台账反转的最后一个消费者：CWE/CVSS/复测这些坐标只存在于 `ledger.json` 的字段里，
    # 只解析 Markdown 会让「台账 11 条带 CWE、报告 0 条」静默发生。故先出结构化表，
    # 再出「未成文为 finding 的矩阵候选」——后者恰恰是「测出来了但没落 finding」的缺口读数。
    fnds = ledger_findings(d)
    parts.append("""
## 五、发现与证据（须人工复核定性）

> 下方条目由工具聚合，含证据指纹；**工具不替你定性**——逐条补：漏洞名/等级/影响面/修复建议，
> 模板见 `references/report_template.md` §发现条目。
""")
    if fnds:
        parts.append("\n### 5.1 结构化发现（`ledger.json` findings，含分类坐标）\n")
        parts.append("| 编号 | 资产 | 类型 | 端点 | 严重度 | CWE | CVSS | 复测 | 状态 | 证据指纹 | 关联假设 |")
        parts.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
        for f in fnds:
            row = [str(f.get(k) or "") for k in ("id", "host", "kind", "endpoint", "severity",
                                                "cwe", "cvss", "retest", "status",
                                                "fingerprint", "hypotheses")]
            parts.append("| " + " | ".join(c.replace("|", "／") for c in row) + " |")
        parts.append("\n> CWE 编号与 CVSS **向量**取自台账结构化字段（S29），复测态取自独立"
                     "「复测」列（S30）——报告引用须与此处逐字一致；`—` 是台账的显式声明"
                     "（无对应类 / 不打分），不是缺失。\n")

    n_cand, n_dup = 0, 0
    cand_lines, cls_lines = [], []
    if all_blocks:
        for name, lines in all_blocks:
            host = name.split()[0] if name.split() else name
            for v in violated_rows(lines):
                if fnds and _covered_by_finding(fnds, host, v["obj"],
                                 f"{v.get('cell') or ''} {v.get('evidence') or ''}"):
                    n_dup += 1
                    continue
                n_cand += 1
                cand_lines.append(f"- **候选** {host}｜{v['obj']}｜{v['role']} 列 {v['cell']}"
                                  f"｜证据: {v['evidence'] or '见 coverage.md 证据列'}")
            cls = class_ledger_stats(lines)
            if cls["证实"]:
                # 逐条点名（不只报计数）：报告门禁 R1 的对象级核对靠「类名出现在报告里」
                # 判定是否提及，只写「1 项」会让每条类台账证实都变成「漏交付」假 WARN。
                for kind, cparts, _arr in parse_class_entries("\n".join(lines)):
                    if kind != "tested" or len(cparts) < 2:
                        continue
                    if classify_verdict(cparts[-1]) != "证实":
                        continue
                    cls_lines.append(f"- **类台账证实** {host}｜{cparts[0].strip()}"
                                     f"｜{cparts[-1].strip()}（证据见 coverage.md 类台账）")
    if cand_lines or cls_lines:
        parts.append("\n### 5.2 覆盖矩阵候选（尚未成文为 finding 的 VIOLATED 格 / 类台账证实项）\n")
        parts += cand_lines + cls_lines
        if fnds and n_dup:
            parts.append(f"\n> 已省略 {n_dup} 个已由 5.1 结构化 finding 承接的矩阵格（避免同一发现报两遍）。")
    elif not fnds:
        parts.append("> 无 VIOLATED 候选（本轮无已证实发现，或证据待回填）。")
    if fnds or cand_lines:
        parts.append(f"\n> 核对：结构化 finding {len(fnds or [])} 条 · 矩阵 VIOLATED 未成文候选 "
                     f"{n_cand} 个 · 类台账证实条目 {len(cls_lines)} 项。"
                     f"未成文候选应回补 `findings.md`（结论快照），否则跨会话必丢。")


    out_path.write_text("\n".join(parts) + "\n", encoding="utf-8")
    print(f"报告草稿已生成: {out_path}")
    print("提交前必做：人工复核第五节（发现定性）+ 引用 verify_ledger 输出的覆盖率摘要核对。")

    # ③ sec-report 对接：产出 sec-report 输入文件
    if args.sec_report:
        sr_path = d / "sec-report输入.md"
        sr_parts, n_f = sec_report_findings(d, all_blocks)
        sr_path.write_text("\n".join(sr_parts) + "\n", encoding="utf-8")
        print(f"sec-report 输入已生成: {sr_path}（{n_f} 条 finding，severity 留空待报告人定级）")


if __name__ == "__main__":
    main()
