#!/usr/bin/env python3
# verify_references.py - secbrowser-agent skill 引用完整性检查（D1 配套）
#
# 背景：SKILL.md 瘦身 / 重构后，最怕的是「指针悬空」——文件链接失效、
# known-issues 编号被引但不存在、§x.y 章节引用无对应标题、SKILL.md 教了
# api.md（方法签名单一真相源）里没有的方法。本脚本把这四类断裂机器化。
#
# 检查项：
#   R1 文件链接   ：SKILL.md / api.md / known-issues.md / changelog.md 中全部相对链接可在磁盘解析
#   R2 问题编号   ：SKILL.md / api.md 引用的 #N 均存在于 known-issues 问题清单表
#   R3 章节引用   ：SKILL.md 中 §x[.y] / 附录 X 引用均有对应标题
#   R4 方法真相源 ：SKILL.md 出现的 ns.method（二段令牌）均在 api.md 有记载
#   R5 能力状态   ：api.md 能力索引 F1-F9 均有状态标注；规划中项须在已知边界/限制声明
#   R6 状态对账   ：状态归一化后归入 已了结/待办/已缓解 三态；待办命中探针 = 状态过期（WARN），
#                   状态落在词表外 = FAIL（归不了类说明判据没生效，不许静默放过）。
#
# 用法：python3 scripts/verify_references.py   （在 skill 根目录或任意位置运行均可）
# 退出码：0 = 全部 PASS（R6 的 WARN 不改变退出码，但会在汇总里列出待复核项）；1 = 存在 FAIL。

import os
import re
import sys

SKILL_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SKILL_MD = os.path.join(SKILL_DIR, "SKILL.md")
API_MD = os.path.join(SKILL_DIR, "references", "api.md")
KNOWN_MD = os.path.join(SKILL_DIR, "references", "known-issues.md")
CHANGELOG_MD = os.path.join(SKILL_DIR, "references", "changelog.md")

# R4 命名空间白名单：只检查这些前缀的二段令牌，避免把字段路径/类名/变量名误判为方法
NAMESPACES = [
    "agent", "browser", "packet", "repeater", "intruder", "macro", "sequence",
    "session", "cookie", "storage", "match", "ws", "idr", "codec", "diff",
    "graphql", "handoff", "webhook", "ratelimit", "assert", "task", "source",
    "whitebox", "race", "seed", "recon", "proxy", "cert", "evidence",
]

failures = []
warnings = []


def read(path):
    with open(path, "r", encoding="utf-8-sig") as f:
        return f.read()


def strip_code(text):
    """去掉围栏代码块与行内代码，避免把代码里的 ](...) / §x 当文档引用。"""
    text = re.sub(r"```.*?```", " ", text, flags=re.S)
    text = re.sub(r"`[^`\n]*`", " ", text)
    return text


def check_r1_links():
    """R1: 三个 md 里的相对链接必须能在磁盘解析（http/mailto/纯锚点跳过）。"""
    print("== R1 文件链接 ==")
    link_re = re.compile(r"\]\(([^)\s]+)\)")
    ok = True
    for md in (SKILL_MD, API_MD, KNOWN_MD, CHANGELOG_MD):
        if not os.path.exists(md):
            continue
        text = strip_code(read(md))
        base = os.path.dirname(md)
        for target in link_re.findall(text):
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            path_part = target.split("#", 1)[0]
            if not path_part:
                continue
            resolved = os.path.normpath(os.path.join(base, path_part))
            if not os.path.exists(resolved):
                failures.append(f"R1 断链 {os.path.basename(md)} -> {target}")
                print(f"  [FAIL] {os.path.basename(md)} -> {target}")
                ok = False
    if ok:
        print("  [PASS] 全部相对链接可解析")
    return ok


def check_r2_known_issues():
    """R2: SKILL.md / api.md 引用的 #N 必须存在于 known-issues 表。"""
    print("== R2 known-issues 编号 ==")
    if not os.path.exists(KNOWN_MD):
        failures.append("R2 known-issues.md 缺失")
        print("  [FAIL] known-issues.md 缺失")
        return False
    ki_text = read(KNOWN_MD)
    ids = set()
    for m in re.finditer(r"^\|\s*(\d+)\s*\|", ki_text, re.M):
        ids.add(int(m.group(1)))
    if not ids:
        failures.append("R2 known-issues 表解析为空")
        print("  [FAIL] known-issues 问题清单表解析为空（表格格式变了？）")
        return False
    ok = True
    ref_re = re.compile(r"#(\d+)")
    for md in (SKILL_MD, API_MD):
        if not os.path.exists(md):
            continue
        text = read(md)
        for m in ref_re.finditer(text):
            n = int(m.group(1))
            if n not in ids:
                line_no = text[: m.start()].count("\n") + 1
                failures.append(f"R2 {os.path.basename(md)} L{line_no} 引用 #{n} 不存在")
                print(f"  [FAIL] {os.path.basename(md)} L{line_no} 引用 #{n} 不存在")
                ok = False
    if ok:
        print(f"  [PASS] 引用编号均在 known-issues 表内（表现有 #{min(ids)}-#{max(ids)}）")
    return ok


def check_r3_sections():
    """R3: SKILL.md 的 §x[.y] / 附录 X 引用必须有对应标题。"""
    print("== R3 章节引用 ==")
    text = read(SKILL_MD)
    heads = set()
    for m in re.finditer(r"^##\s+§(\d+)", text, re.M):
        heads.add(m.group(1))
    for m in re.finditer(r"^###\s+(\d+\.\d+[a-h]?)", text, re.M):
        heads.add(m.group(1))
    for m in re.finditer(r"^##\s+附录\s*([A-Z])", text, re.M):
        heads.add("附录" + m.group(1))
    ok = True
    for m in re.finditer(r"§(\d+(?:\.\d+[a-h]?)?)", text):
        key = m.group(1)
        # "`sec-workflow` §0.2" 之类跨 skill 限定引用不查本地标题
        prefix = text[max(0, m.start() - 30):m.start()]
        if re.search(r"`[\w-]+`\s*$", prefix):
            continue
        # "§2+" 之类后缀不是精确小节引用，只查主干
        if key not in heads:
            line_no = text[: m.start()].count("\n") + 1
            failures.append(f"R3 SKILL.md L{line_no} 引用 §{key} 无对应标题")
            print(f"  [FAIL] SKILL.md L{line_no} 引用 §{key} 无对应标题")
            ok = False
    for m in re.finditer(r"附录\s*([A-Z])\b", text):
        key = "附录" + m.group(1)
        if key not in heads:
            line_no = text[: m.start()].count("\n") + 1
            failures.append(f"R3 SKILL.md L{line_no} 引用 {key} 无对应标题")
            print(f"  [FAIL] SKILL.md L{line_no} 引用 {key} 无对应标题")
            ok = False
    if ok:
        print(f"  [PASS] §/附录 引用全部有标题对应（标题键 {len(heads)} 个）")
    return ok


def check_r4_methods():
    """R4: SKILL.md 出现的 ns.method 二段令牌必须在 api.md 有记载。"""
    print("== R4 方法单一真相源 ==")
    if not os.path.exists(API_MD):
        failures.append("R4 api.md 缺失")
        print("  [FAIL] api.md 缺失")
        return False
    api_text = read(API_MD)
    skill_text = read(SKILL_MD)
    ns_alt = "|".join(NAMESPACES)
    # 只取每条链的前两段；要求命名空间前不是字母/数字/点，避免啃长链中段
    tok_re = re.compile(r"(?<![\w.])(" + ns_alt + r")\.([a-z][A-Za-z0-9]*)")
    seen = {}
    for m in tok_re.finditer(skill_text):
        tok = f"{m.group(1)}.{m.group(2)}"
        seen.setdefault(tok, skill_text[: m.start()].count("\n") + 1)
    missing = []
    for tok, line_no in sorted(seen.items()):
        if tok not in api_text:
            missing.append((tok, line_no))
    for tok, line_no in missing:
        failures.append(f"R4 SKILL.md L{line_no} 方法 {tok} 不在 api.md")
        print(f"  [FAIL] SKILL.md L{line_no} 方法 {tok} 不在 api.md（单一真相源断裂）")
    if not missing:
        print(f"  [PASS] SKILL.md 全部 {len(seen)} 个 ns.method 令牌均在 api.md 有记载")
    return not missing


def check_r5_capability_status():
    """R5: api.md 能力索引 F1-F9 状态标注完整；规划中项须在已知边界/限制声明。"""
    print("== R5 能力索引状态 ==")
    api_text = read(API_MD)
    sec = api_text.split("## 能力索引", 1)
    if len(sec) < 2:
        failures.append("R5 api.md 找不到能力索引节")
        print("  [FAIL] api.md 找不到「能力索引」节")
        return False
    idx_text = sec[1].split("\n## ", 1)[0]
    ok = True
    planned, shipped = [], []
    for n in range(1, 10):
        m = re.search(r"###\s+F%d[^\n]*\n(.*?)(?=###\s+F\d|\Z)" % n, idx_text, re.S)
        if not m:
            failures.append(f"R5 能力索引缺 F{n}")
            print(f"  [FAIL] 能力索引缺 F{n} 小节")
            ok = False
            continue
        body = m.group(1)
        # 状态标注只认标题后第一行非空内容：节尾「运行环境要求」类脚注可能含其他 F 的状态字样
        status_line = ""
        for line in body.splitlines():
            if line.strip():
                status_line = line.strip()
                break
        if "状态：" not in status_line:
            failures.append(f"R5 能力索引 F{n} 缺状态标注（标题后第一行）")
            print(f"  [FAIL] 能力索引 F{n} 标题后第一行无「状态：」标注")
            ok = False
            continue
        if "规划中" in status_line:
            planned.append(n)
        elif "已实装" in status_line:
            shipped.append(n)
        else:
            failures.append(f"R5 能力索引 F{n} 状态标注无法识别")
            print(f"  [FAIL] 能力索引 F{n} 状态标注无法识别（须含 规划中/已实装）")
            ok = False
    # 规划中能力必须与「已知边界（尚未内置）」或「已知限制与绕过」口径一致：
    # 这些节里应能找到对应关键词，否则说明文档内部自相矛盾
    boundary = api_text.split("## 已知边界", 1)[-1].split("## 能力索引", 1)[0]
    for n in planned:
        kw = {1: "白盒", 2: "分布式", 3: "播种", 4: "WS"}.get(n)
        if kw and kw not in boundary:
            failures.append(f"R5 规划中 F{n} 未在已知边界/已知限制声明（关键词 {kw}）")
            print(f"  [FAIL] 规划中 F{n} 未在已知边界/已知限制声明（关键词 {kw}）")
            ok = False
    if ok:
        print(f"  [PASS] F1-F9 状态齐全（规划中 F{planned}，已实装 F{shipped}）")
    return ok


# R6：文档状态 vs 代码现实的探针。
#
# 背景：known-issues 的「状态」列是人写的，代码却会继续演进。结果是两类反向漂移：
#   ① 已修但仍标「待补/未修」→ 下游照着旧缺陷写兜底逻辑（白干，还掩盖真问题）；
#   ② 已修却没人复核 → 下一个人又"修"一遍或以为自己踩到了新 bug。
# 两类都只有靠机器对账才能压住。这里对每条「状态仍是待办」的问题挂一个探针：
# 探针命中 = 代码里已经出现了修复痕迹 → WARN，提示人工复核后改状态。
#
# 设计约束（重要）：
#   - 探针是启发式：**命中**只说明「代码里有痕迹」，要不要改状态由人判断，所以只 WARN。
#   - 反过来，「没探到」/「归不了类」不是通过——那是判据没生效，必须 FAIL。
#     上一版在这里把「词表外状态」降级成 WARN 后 continue，结果 4 条探针一条没跑，
#     汇总却打印「4 条已对账」，构成「什么都没查 → 报告全通过」。
#   - 只提示不改文档：脚本绝不自动改 known-issues，避免把错误结论固化。
#   - 状态归一化后再归类（形态优先）：星号/全角括号是排版，不是状态语义。

# 判据仓库根：可用环境变量 SECBROWSER_REPO 覆盖（默认按脚本位置往上找）。
REPO_ROOT_DEFAULT = r"<USERPROFILE>\Desktop\SecBrowser"

# 状态词表。**唯一真相源是 known-issues.md 顶部的「维护约定」**，这里只是它的机读副本；
# 两处由 check_r6_doc_vs_code() 逐项比对，任何一边单独改动都会 FAIL。
# 分三态而不是两态（两态时第三种写法既不算「已了结」也不算「待办」，只能静默放过）：
#   DONE      —— 了结，不再探；
#   PENDING   —— 仍是隐患，要探；命中探针 = 状态过期；
#   MITIGATED —— 根因没修但已可感知/可规避，仍要探，并额外要求写明剩余风险。
DONE_MARKERS = ("已修复", "已解决", "已关闭", "不修复", "无法复现", "作废")
PENDING_MARKERS = ("待补", "未修", "未落地", "静默无效", "待复核", "规划中", "未实现")
MITIGATED_MARKERS = ("已缓解", "已规避")

# 判定为「已缓解」时，状态单元格必须同时说清「根因没修 / 还剩什么风险」。
# 只写「已缓解」= 下一个人以为问题没了，必然重踩。
RISK_MARKERS = ("根因", "剩余风险")

# issue id -> (说明, 相对基准目录的路径, 正则, 基准目录)
#   正则命中 = 代码里已有该问题的处理痕迹。用于提示「这条可能该更新状态了」。
#   root: "repo" = SecBrowser 仓库；"skill" = 本 skill 目录（#56 的证据在 launch.ps1，不在仓库里）。
PROBES = {
    53: (
        "evidence.export json 条目缺 method 字段",
        r"src/SecBrowser/Core/Agent/Services/PacketService.cs",
        r"method\s*=\s*p\.Method",
        "repo",
    ),
    54: (
        "evidence.export 传 path 不落盘（静默无效）",
        r"src/SecBrowser/Core/Agent/Services/PacketService.cs",
        r"writtenTo\s*=\s*path",
        "repo",
    ),
    55: (
        "req# 跨实例复用（同号指向不同请求）",
        r"src/SecBrowser/Core/Packets/IssueSequence.cs",
        # 修复痕迹必须是「跨进程持久化」本身，不是类名：类存在但只做内存计数时，
        # 「同号撞车」依旧。锚在落盘文件名与最大号字段上。
        r"maxIssuedId|issue-seq\.json",
        "repo",
    ),
    56: (
        "实例随启动命令静默死亡（存活降级不可感知）",
        r"launch.ps1",
        r"DEGRADED_NO_BREAKAWAY",
        "skill",
    ),
}


def find_repo_root():
    """定位 SecBrowser 仓库根：环境变量优先，其次向上找 .git，最后用默认值。"""
    env = os.environ.get("SECBROWSER_REPO")
    if env and os.path.isdir(env):
        return env
    start = SKILL_DIR
    for _ in range(6):
        if os.path.isdir(os.path.join(start, ".git")):
            return start
        parent = os.path.dirname(start)
        if parent == start:
            break
        start = parent
    return REPO_ROOT_DEFAULT


# 状态单元格允许带的日期/版本尾注：'已修复（2026-10-24 复核）' 去掉括号后只剩词表项。
_TAIL_NOTE_RE = re.compile(r"\s*[（(][^（()）]*[)）]\s*$")
# 门禁用的强调记号：** / * / ` 只是排版，不是状态语义。
_EMPHASIS_RE = re.compile(r"[*`]")


def _norm_status(cell):
    """状态单元格归一化：剥 Markdown 强调/行内代码、全角括号、空白、日期尾注。

    形态优先于词表——星号和全角括号是排版符号，不是状态的一部分。不归一化时
    '**已修复（2026-10-24 复核）**' 与 '已修复' 是两个不同的串，词表怎么加都不够。
    """
    s = _EMPHASIS_RE.sub("", cell or "")
    s = s.replace("（", "(").replace("）", ")").replace("\u3000", " ")
    s = s.strip()
    while True:                                   # '已修复(...)...' 可能有多段尾注
        stripped = _TAIL_NOTE_RE.sub("", s)
        if stripped == s:
            break
        s = stripped.strip()
    return s


def _account_status(cell):
    """把一个状态单元格归入 DONE / PENDING / MITIGATED / malformed。

    返回 (kind, reason)。kind='malformed' 时 reason 说明形态哪里不合规——
    这是**形态缺陷（FAIL）**，不是「启发式无法判断（WARN）」。词表外永远有下一个写法，
    所以不能靠继续加词自愈；只有显式声明一个新状态词才算改判据，而改判据要有理由。
    """
    norm = _norm_status(cell)
    if any(norm.startswith(m) for m in DONE_MARKERS):
        return "done", ""
    if any(norm.startswith(m) for m in MITIGATED_MARKERS):
        return "mitigated", ""
    if any(norm.startswith(m) for m in PENDING_MARKERS):
        return "pending", ""
    if not norm:
        return "malformed", "状态列为空"
    return "malformed", norm[:40]


def parse_status_vocabulary(text):
    """从 known-issues.md 顶部的「维护约定」取状态词表（单一真相源）。

    约定行形如：`> 状态词表（唯一真相源，verify_references.py R6 机读同一份）：已修复 / 已解决 / ...`
    取不到返回 None，由调用方 FAIL 并说明——不许静默用脚本内置的一份顶上。
    """
    for line in text.splitlines():
        if "状态词表" not in line or "/" not in line:
            continue
        body = line.split("：", 1)[-1] if "：" in line else line.split(":", 1)[-1]
        body = body.strip().rstrip("|").strip()
        words = [w.strip() for w in re.split(r"[/、]", body) if w.strip()]
        if words:
            return words
    return None


def check_status_vocabulary(doc_text):
    """R6 前置：脚本词表必须与文档词表逐项一致。返回 True 表示一致。"""
    doc_words = parse_status_vocabulary(doc_text)
    if doc_words is None:
        failures.append("R6 known-issues.md 顶部缺「状态词表」行，状态判定无真相源")
        print("  [FAIL] known-issues.md 顶部缺「状态词表」行（词表只能有一份）")
        return False
    script_words = list(DONE_MARKERS) + list(MITIGATED_MARKERS) + list(PENDING_MARKERS)
    only_doc = [w for w in doc_words if w not in script_words]
    only_script = [w for w in script_words if w not in doc_words]
    if only_doc or only_script:
        failures.append(
            "R6 状态词表与脚本不一致：文档独有 %s；脚本独有 %s"
            % (only_doc or "无", only_script or "无"))
        print(f"  [FAIL] 状态词表不一致：文档独有 {only_doc or '无'}；脚本独有 {only_script or '无'}")
        return False
    print(f"  [PASS] 状态词表与文档一致（{len(doc_words)} 项）")
    return True


def parse_known_issue_rows(text):
    """返回 {id: status_cell}。表格行格式：| # | 摘要 | 状态 |"""
    rows = {}
    for line in text.splitlines():
        m = re.match(r"^\|\s*(\d+)\s*\|", line)
        if not m:
            continue
        cells = line.split("|")
        # cells[0] 是首个竖线前的空串；状态是倒数第二个单元格（末尾还有一个空串）
        status = cells[-2].strip() if len(cells) >= 3 else ""
        rows[int(m.group(1))] = status
    return rows


def check_r6_doc_vs_code():
    """R6: 文档状态 vs 代码现实对账。

    对每条挂了探针的问题：按（归一化后的）状态归入 DONE / PENDING / MITIGATED。
      - DONE      不探（已了结）；
      - PENDING   必须探到「代码里还没有处理痕迹」才算对账成功；命中了就是状态过期；
      - MITIGATED 必须探到痕迹（根因已可感知），且状态里写明剩余风险；
      - 归不进三态  = 形态缺陷，FAIL。
    汇总按**实际对账条数**输出；存在「未对账」时绝不打印 PASS 语义。
    """
    print("== R6 文档状态 vs 代码现实 ==")
    if not os.path.exists(KNOWN_MD):
        failures.append("R6 known-issues.md 缺失")
        print("  [FAIL] known-issues.md 缺失")
        return False

    doc = read(KNOWN_MD)
    rows = parse_known_issue_rows(doc)
    if not rows:
        failures.append("R6 known-issues 状态列解析为空")
        print("  [FAIL] known-issues 状态列解析为空（表格格式变了？）")
        return False

    if not check_status_vocabulary(doc):
        return False

    roots = {"repo": find_repo_root(), "skill": SKILL_DIR}
    for name, path in roots.items():
        if not os.path.isdir(path):
            failures.append(f"R6 基准目录 {name} 不存在：{path}")
            print(f"  [FAIL] 基准目录 {name} 不存在：{path}（设 SECBROWSER_REPO 覆盖 repo）")
    if failures:
        return False

    done = pending = mitigated = unaccounted = 0
    stale = []
    for issue_id, (desc, rel_path, pattern, root_name) in sorted(PROBES.items()):
        status = rows.get(issue_id)
        if status is None:
            unaccounted += 1
            print(f"  [FAIL] 探针 #{issue_id} 在表内找不到（编号被改？）")
            failures.append(f"R6 探针 #{issue_id} 不在 known-issues 表内")
            continue

        kind, reason = _account_status(status)
        if kind == "malformed":
            unaccounted += 1
            print(f"  [FAIL] #{issue_id} 状态值不合规：{status[:40]}（{reason}）")
            failures.append(f"R6 #{issue_id} 状态值不合规：{reason}")
            continue
        if kind == "done":
            done += 1
            continue

        base = roots[root_name]
        target = os.path.join(base, rel_path.replace("/", os.sep))
        if not os.path.exists(target):
            unaccounted += 1
            print(f"  [FAIL] #{issue_id} 探针文件不存在：{root_name}:{rel_path}（被移走/改名？）")
            failures.append(f"R6 #{issue_id} 探针文件不存在：{root_name}:{rel_path}")
            continue
        try:
            src = read(target)
        except OSError as exc:
            unaccounted += 1
            print(f"  [FAIL] #{issue_id} 探针文件读不了：{root_name}:{rel_path}（{exc}）")
            failures.append(f"R6 #{issue_id} 探针文件读不了：{rel_path}")
            continue

        hit = re.search(pattern, src) is not None
        if kind == "pending":
            pending += 1
            if hit:
                stale.append(issue_id)
                print(f"  [WARN] #{issue_id} 疑已修复（{desc}）— {root_name}:{rel_path} 已含处理痕迹，请复核状态列")
                warnings.append(f"R6 #{issue_id} 疑已修复（{desc}），请更新状态")
            continue

        # mitigated：根因未修但已可感知。命中才算对账成功，且必须声明剩余风险。
        mitigated += 1
        if not hit:
            print(f"  [WARN] #{issue_id} 标「已缓解」但 {root_name}:{rel_path} 未见缓解证据（{desc}）")
            warnings.append(f"R6 #{issue_id} 已缓解但未见缓解证据：{desc}")
        if not any(m in status for m in RISK_MARKERS):
            print(f"  [FAIL] #{issue_id} 标「已缓解」但未写明剩余风险（{desc}）")
            failures.append(f"R6 #{issue_id} 已缓解但未声明剩余风险（状态须含 根因/剩余风险）")
        if hit:
            print(f"  [INFO] #{issue_id} 已缓解（根因未修）：{desc}")

    accounted = done + pending + mitigated
    if unaccounted:
        print(f"  [FAIL] 对账 {accounted} 条：已了结 {done} / 待办 {pending} / "
              f"已缓解 {mitigated} / 未对账 {unaccounted}")
    else:
        print(f"  [PASS] 对账 {accounted} 条：已了结 {done} / 待办 {pending} / "
              f"已缓解 {mitigated} / 未对账 0")
        if stale:
            print(f"  [WARN] 其中 {len(stale)} 条状态可能过期：{'、'.join('#%d' % i for i in stale)}")
    return not unaccounted


def main():
    print(f"secbrowser-agent 引用完整性检查 @ {SKILL_DIR}\n")
    r6_ok = check_r1_links()
    r6_ok &= check_r2_known_issues()
    r6_ok &= check_r3_sections()
    r6_ok &= check_r4_methods()
    r6_ok &= check_r5_capability_status()
    check_r6_doc_vs_code()
    print("\n== 汇总 ==")
    if warnings:
        print(f"WARN {len(warnings)} 项（不阻断，但请人工复核）：")
        for w in warnings:
            print(f"  - {w}")
        print()
    if failures:
        print(f"FAIL {len(failures)} 项：")
        for f in failures:
            print(f"  - {f}")
        print("\n结论：FAIL（引用存在断裂，先修复再改文档）")
        return 1
    # 有 WARN 时不再声称「全部通过」：WARN 是待复核项，把它说成通过等于假绿。
    if warnings:
        print(f"结论：R1-R5 通过；R6 对账见上（WARN {len(warnings)} 条待复核），引用无断裂。")
    else:
        print("结论：R1-R6 全部通过，引用完整。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
