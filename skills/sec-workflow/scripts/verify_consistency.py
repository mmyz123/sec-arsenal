#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
一致性核验器（consistency checker）· sec-workflow P1-⑧

用途：防止 sec-workflow 自身文档间的引用漂移——这类问题已发生三次
  （v3.2 加了 infra_services.md 却没同步 §1.3② 的子文件列表；
    批量补路由时凭记忆把 authbypass-authentication-flaws 写成 auth-bypass-…；
    已禁用 skill 名 business-logic-vuln 被 28 处当作活路由引用）。
文字纪律挡不住这类漂移，必须机器核验。

用法：
    python verify_consistency.py                 # 在 skill 根目录或任意位置运行
    python verify_consistency.py --json

退出码：0 = 无 FAIL；1 = 有 FAIL。WARN 不影响退出码。

C6：跨文件四环一致性——路由索引(§3.2 E列) ↔ 方法论表(route-triggers.md)
↔ 专家纪律(skill-registry.md) ↔ 报告 schema(ledger_schema.json)。
防止「上游改了路由名、下游未同步」式断点（记忆 § 四环核查教训：首次改造漏了
方法论表与报告 schema 两环）。

C11：reason 枚举单一真相源一致性——schema reason_enum ↔ SKILL.md §5.1 行文。
（原先脚本内还有一份死常量副本，已删；枚举真相源只此一处。）

C12：机检清单自身守卫——文档声明的 `C1–C<N>` 上界 == 本脚本实际报出的最大 C 编号。

C13：测试计数一致——文档声明的用例数 == 脚本自身实际条目数（`test_verify_ledger.py` 的
`CASES` 列表、`test_ledgerlib.py` 的 `case()`+`checks`、`test_import_ledger.py` 的 `case()`）。
（治「SKILL.md 每轮更新、references 里的同一计数漏改」的口径漂移，实测连续 3 轮漏改。）

C15：工件数据一致——数据文件（`references/range_pikachu.json` 等）的**实际条目数**
== 文档声明数（如「39 模块 / 15 类」）。C12/C13/C14 覆盖的都是「**代码 ↔ 文档**」，
本条补的是「**数据文件 ↔ 文档**」——文档里的数据说明正是读者/报告直接引用的事实
（实测真值表实为 15 类而三处文档写 14 类，连续多轮未被任何检查发现）。
"""
import json
import os
import re
import re as _re
import sys
from pathlib import Path

# 路径可覆盖（仅供 test_verify_consistency.py 做隔离注入）：把本 skill 复制到临时目录后，
# ROOT 指向副本（可安全注入故障），而 SKILLS_ROOT 仍指向真实 skills/（否则 C1/C9/C17 拿到
# 空目录集合，全部走「找不到目录→跳过」分支，注入什么都不报——判据会在测试里假装通过）。
# 不设环境变量时行为与原来完全一致。
ROOT = Path(os.environ.get("SEC_WF_ROOT") or Path(__file__).resolve().parent.parent)
SKILLS_ROOT = Path(os.environ.get("SEC_WF_SKILLS_ROOT") or ROOT.parent)
EXPERTS_ROOT = Path(os.environ.get("SEC_WF_EXPERTS_ROOT")
                    or SKILLS_ROOT.parent / "plugins" / "marketplaces" / "my-experts" / "plugins")
# secbrowser 方法签名真相源：C7（能力可用性）与 C8（方法存在性）共用同一路径，
# 两处各算一次「SKILLS_ROOT / secbrowser-agent / references / api.md」必然漂移。
# 可覆盖仅供 test_verify_consistency.py 注入伪造 api.md。
SECBROWSER_API = Path(os.environ.get("SEC_WF_API_MD")
                      or SKILLS_ROOT / "secbrowser-agent" / "references" / "api.md")
PTR_DISABLED = {"injection-checking", "auth-sec", "api-sec", "business-logic-vuln"}
# C6 环2/环3 例外：以下 skill 是**路由目标 / 方法论文档**而非「可测实体」leaf playbook
# ——§3.2 E 列的定义是「本期可测的安全实体」，方法论索引类 skill 本就不在列内，
# 故它们出现在 route-triggers.md「加载」列不算漂移（与 PTR_DISABLED 的语义不同，
# 故单列一组，勿混用）。
NON_LEAF_ROUTES = {"non-web-targets-methodology"}
# C8 校验 secbrowser 方法引用的专家范围：只认与本工作流配套、其 prompt 教
# agent 调 secbrowser 的专家（其他生态专家如 qclaw 技能来自外部集合，不适用）。
C8_EXPERT_DIRS = ("vuln-hunter",)
SUBSECTION_PREFIXES = ("序列", "状态机", "模板外", "未测原因")
# reason 枚举的单一真相源是 references/ledger_schema.json 的 reason_enum
# （C11 机器核验它与 SKILL.md §5.1 一致）——不在脚本内再维护一份副本
# （曾出现过 6 项死常量 REASON_ENUM 与 schema/skill 的 9 项并存）。
# SKILL.md 中「明确指向本 skill 章节」的从属 references 文档（C5 纳入校验；
# 独立 playbook 文档如 logic_vuln.md 有自己的章节体系，不纳入）。
C5_SUBORDINATE = ("route-triggers.md", "skill-registry.md", "ledger_notes.md",
                  "acceptance_checklist.md", "field_findings.md", "asset_onboarding.md",
                  "gate_registry.md")
# 明确指向别家 skill 的章节号（本 skill 无此章节，不算漂移）
XREF = {"0.5": "logic_vuln.md §0.5", "0.8": "sec-report §0.8",
        "0.8.8": "vulbox-report §0.8.8", "0.9": "vulbox-report §0.9",
        "3.5": "non-web-targets-methodology §3.5", "6.1": "sec-report §6.1",
        "0.3": "logic_vuln.md §0.3", "10": "sec-report §10",
        "12": "secbrowser-agent §12", "13": "secbrowser-agent §13",
        "8": "ai-llm-security §8"}


class R:
    def __init__(self):
        self.items = []

    def add(self, cid, level, msg):
        self.items.append({"id": cid, "level": level, "msg": msg})

    def fail(self, c, m):
        self.add(c, "FAIL", m)

    def warn(self, c, m):
        self.add(c, "WARN", m)

    def ok(self, c, m):
        self.add(c, "PASS", m)


# 扫描表：一次运行内每份文件只读一次盘，多条判据共享。
#
# 为什么要有它：C 段多条判据要扫**同一批文档**——C13 对 13 个测试套件各扫一遍全部
# `SKILL.md` + `references/**`（13 × 22 = 286 次），C1/C3/C5/C17 各扫一遍。此前每次
# `read()` 都 `read_text()`，同一份 250KB 反复从盘上读。实测 C13 单独 403ms，其中
# **229ms 是这 13 遍重复读**；6 处 `all_md()` 再各读一遍又 105ms。它们不产生任何
# 判定价值——是缺陷，不是取舍。
#
# 失效判据：键含 `(mtime_ns, size)`，**文件一变即失效重读**。这层不可省——若只按路径
# 缓存，同一进程内「注入故障 → 重跑」会读到旧内容，判据的注入回归会静默失效（那正是
# `SourceGuardsTests` 覆盖率恒零的同族事故：缓存命中与判据正确在输出上无法区分）。
_TEXT_CACHE = {}


def read(p):
    """读文档正文（同一份文件在单次运行内只读一次盘）。

    失效判据＝`(路径, st_mtime_ns, st_size)`。**它有已知边界**：在同一时间戳精度内
    改写「同长度」内容无法区分（实测把 `XXXX` 立即改写成 `YYYY` 会读到旧值——Windows
    上 `st_mtime_ns` 的有效精度比纳秒粗）。因此**不得指望它检测同进程内的文件改动**；
    需要那种用法时先调 `cache_clear()`。

    这条边界在本模块的真实路径里不可达，两处都如此：①校验器是单次运行进程，运行期
    从不写被扫的文件；②C 段回归套件每条用例起**新进程**，缓存不跨进程（它靠 `copy2`
    还原注入，而 `copy2` 会带回旧的 mtime——若改成同进程跑，size 又恰好相同时就会读到
    上一次的注入内容，那正是本注记存在的意义）。
    """
    p = Path(p)
    try:
        st = p.stat()
        key = (str(p.resolve()), st.st_mtime_ns, st.st_size)
    except OSError:
        return ""
    hit = _TEXT_CACHE.get(key)
    if hit is not None:
        return hit
    try:
        txt = p.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return ""
    # 只留当前版本，避免长跑进程内旧键堆积（本脚本单次运行，键数本就有界）
    for k in [k for k in _TEXT_CACHE if k[0] == key[0] and k != key]:
        del _TEXT_CACHE[k]
    _TEXT_CACHE[key] = txt
    return txt


def cache_clear():
    """丢弃扫描表（供同进程内改文件后再读的场景显式调用）。"""
    _TEXT_CACHE.clear()


def all_md():
    yield ROOT / "SKILL.md"
    for p in (ROOT / "references").rglob("*.md"):
        yield p
    for p in (ROOT / "references" / "asset_templates").glob("*.md"):
        yield p


def expert_mds():
    """my-experts 专家的 agents/*.md（C5/C8/C9 共用）。"""
    if not EXPERTS_ROOT.is_dir():
        return []
    return sorted(EXPERTS_ROOT.glob("*/agents/*.md"))


def expert_readmes():
    """my-experts 专家的 README.md（C5 纳入——README 同样写 sec-workflow § 引用）。"""
    if not EXPERTS_ROOT.is_dir():
        return []
    return sorted(EXPERTS_ROOT.glob("*/README.md"))


def rel_of(f):
    """文件相对路径显示（相对 ROOT 或专家根，取其一）。"""
    for base in (ROOT, EXPERTS_ROOT):
        try:
            return f.relative_to(base)
        except ValueError:
            continue
    return f.name


def real_skill_names():
    if not SKILLS_ROOT.is_dir():
        return set()
    return {p.name for p in SKILLS_ROOT.iterdir() if p.is_dir() and (p / "SKILL.md").exists()}


# 明确不是 skill 名的反引号标识符（CSS/HTML 属性、CLI 名、协议头、占位符等）
NOT_SKILL = {
    "no-cors", "no-referrer", "no-referrer-when-downgrade", "unsafe-eval", "unsafe-inline",
    "unsafe-url", "default-src", "frame-ancestors", "max-age", "strict-origin-when-cross-origin",
    "utf-8", "utf-8-sig", "markdown-it", "markdown-it-footnote", "frida-server", "run-as",
    "redis-cli", "pip-audit", "kube-bench", "vps-agent", "playwright-cli", "react-native",
    "memory-manager", "cron-manager", "code-explorer", "team-lead", "auto-base64",
    "butian-safe-testing",  # 历史已并入 §0.2 的旧 skill 名，保留作历史说明
}

# 漏洞类关键词：判定「这个 kebab 串是不是在说 playbook」的唯一口径。
# C1（反引号内）与 C17（代码块内裸写）共用本表——两处各写一份词表必然漂移。
SKILL_KW = _re.compile(r"(sql|injection|xss|csrf|ssrf|xxe|cmdi|ssti|cors|redirect|smuggl|"
                       r"websocket|pollution|juggling|confusion|deserial|expression|xslt|bola|"
                       r"jwt|oauth|saml|idor|auth|privilege|leak|disclosure|headers|"
                       r"attributes|tls|upload|file-access|race|logic|clickjack|crlf|csv|"
                       r"graphql|recon|llm|risk-control|token|broker|brokerage)", _re.I)

# 代码块内裸写、形似 playbook 但确实是概念/字段名的串（C17 专属豁免；
# C1 的 NOT_SKILL 是「反引号内」口径，两者不可混用——同名串在两种语境下判定不同）。
BARE_EXEMPT = {
    # WebSocket 握手「升级时认证」的通用说法，不是可加载的类
    "auth-on-upgrade",
}


def check_skill_name_refs(rep, real):
    """C1: 反引号标识符若是「playbook 式命名」（kebab、含已知漏洞关键词、且不在真实
    skill 目录中）即判拼写错误。

    不用宽松的猜测式过滤——那会把真错误一起放过（实测注入 auth-bypass- 漏检）。
    判据：①kebab 命名②含漏洞类关键词或以 sec-/android-/non-web- 开头
    ③不在真实 skill 目录集合④不在显式豁免表。任一命中即报。
    """
    pat = _re.compile(r"`([a-z][a-z0-9]+(?:-[a-z0-9]+){1,6})`")
    KW = SKILL_KW
    bad = {}
    for f in all_md():
        for i, l in enumerate(read(f).splitlines(), 1):
            for m in pat.findall(l):
                if m in real or m in NOT_SKILL or m in PTR_DISABLED:
                    continue
                if not (KW.search(m) or m.startswith(("sec-", "android-", "non-web-"))):
                    continue
                if len(m) < 10 or m.count("-") < 2:
                    continue
                bad.setdefault(m, []).append(f"{f.relative_to(ROOT)}:{i}")
    if bad:
        for k, v in sorted(bad.items(), key=lambda x: -len(x[1])):
            rep.fail("C1", f"不存在的 skill 名 `{k}`（{len(v)} 处，e.g. {v[0]}）—— "
                            f"agent 照此 `Skill()` 会加载失败")
    else:
        rep.ok("C1", "未发现拼错/不存在的 skill 名")


def check_disabled_refs(rep):
    """C2: 已禁用 skill 只能出现在「说明性」语境（同行含 已禁用/重复/指针），不得作为活路由。"""
    import re as _re
    live = []
    for f in all_md():
        for i, l in enumerate(read(f).splitlines(), 1):
            if not _re.search(r"`business-logic-vuln(?![a-z])", l):
                continue
            if any(k in l for k in ("已禁用", "重复", "指针", "不进台账")):
                continue
            live.append(f"{f.relative_to(ROOT)}:{i}")
    if live:
        for x in live:
            rep.fail("C2", f"已禁用的 business-logic-vuln 被当作活引用：{x}")
    else:
        rep.ok("C2", "无已禁用 skill 的活引用（仅说明性语境）")


def check_subsections(rep):
    """C3: SKILL.md 出现的子文件名必须在 asset_templates/ 真实存在（防加文件漏同步）。"""
    idx = read(ROOT / "references" / "asset_templates" / "_index.md")
    skill = read(ROOT / "SKILL.md")
    real = {p.name for p in (ROOT / "references" / "asset_templates").glob("*.md")}
    named = set(re.findall(r"`(\w+\.md)`", skill)) | set(re.findall(r"`(web|cloud|mobile_special|infra_services|generic)`", skill))
    named = {n if n.endswith(".md") else f"{n}.md" for n in named}
    missing = sorted(n for n in named if n.endswith(".md") and n not in real and n in {
        "web.md", "cloud.md", "mobile_special.md", "infra_services.md", "generic.md"})
    if missing:
        rep.fail("C3", f"SKILL.md 引用了不存在的子文件：{missing}")
    else:
        rep.ok("C3", "SKILL.md 引用的子文件均存在")
    # 反向1：真实存在但映射表未提
    orphan = sorted(n for n in real if n not in {"_index.md"} and n not in idx)
    if orphan:
        rep.warn("C3", f"子文件未在 _index.md 映射/说明中出现：{orphan}")
    # 反向2（关键）：真实存在、且映射表里有它，但 SKILL.md 的指引段落没提到
    # —— 这正是 v3.2 加了 infra_services.md 却忘同步 §1.3② 那一类漏加载 bug
    tmpl_dir = ROOT / "references" / "asset_templates"
    files = sorted(p.name for p in tmpl_dir.glob("*.md") if p.name != "_index.md")
    m = _re.search(r"\*\*② M1[^\n]*", skill)
    guide = m.group(0) if m else ""
    not_mentioned = [f for f in files if f[:-3] not in guide and f not in guide]
    if not_mentioned:
        rep.fail("C3", f"子文件已存在但未在 §1.3② 指引段落列出：{not_mentioned}"
                        f"—— agent 照该指引读取会永远加载不到这类模板")
    else:
        rep.ok("C3", f"§1.3② 指引已列出全部 {len(files)} 个子文件")


def check_file_refs(rep):
    """C3（D21）：SKILL.md 引用的 references/*.md 与 scripts/*.py 必须真实存在。

    C3 前半只查 asset_templates 子文件；本项堵另一半漂移——SKILL.md 手写
    `scripts/verify_xxx.py` / `references/xxx.md` 路径，重命名/漏建时文档静默悬空，
    agent 照表 Read 即扑空。**全文扫描**（原实现只扫「文件表」区域，正文行文里的
    相对路径悬空查不到）：同行含别家 skill 名的路径（secdroid 的 `references/api.md`、
    sec-report 的 `references/rating-matrix.md` 等）不是本家引用，跳过。
    反向：scripts/ 真实辅助脚本（排除 test_*/bak）未在 SKILL.md 提及 → WARN。
    """
    skill = read(ROOT / "SKILL.md")
    pat = _re.compile(r"`((?:references|scripts)/[A-Za-z0-9_\-./]+\.(?:md|py|json))`")
    OTHER_HINT = ("sec-report", "sec-recon", "secdroid", "secbrowser", "xbrowser",
                  "vulbox-report", "non-web-targets", "pentest-findings")
    missing, seen = [], set()
    # 扫描域 = 「会引导 agent 去 Read 的说明性文档」。`gate_registry.md` 的 §4 承载
    # 脚本能力索引（由 SKILL.md 引用表下沉而来），同样是 agent 照读的入口——只扫
    # SKILL.md 会让「下沉出去的那部分」脱离本判据，改名后静默悬空（围栏覆盖面本身
    # 要验：新增文档承载引用时同步纳入）。
    docs = [("SKILL.md", skill)]
    _gate = ROOT / "references" / "gate_registry.md"
    if _gate.exists():
        docs.append(("references/gate_registry.md", read(_gate)))
    for name, text in docs:
        for i, l in enumerate(text.splitlines(), 1):
            if any(h in l for h in OTHER_HINT):
                continue
            for m in pat.findall(l):
                seen.add(m)
                if not (ROOT / m).exists():
                    missing.append(f"{name}:{i} `{m}`")
    if missing:
        for x in missing:
            rep.fail("C3", f"文档引用了不存在的文件：{x}—— agent 照表读取会扑空")
    else:
        rep.ok("C3", f"{'/'.join(n for n, _ in docs)} 引用的 {len(seen)} 个 references/scripts 文件均存在")
    # 反向：真实脚本未被 SKILL.md 提及（不要求反引号——正文以 `python scripts/x.py` 形态出现）
    real_scripts = sorted(p.name for p in (ROOT / "scripts").glob("*.py")
                          if not p.name.startswith("test_") and ".bak-" not in p.name)
    unmentioned = [n for n in real_scripts if f"scripts/{n}" not in skill]
    if unmentioned:
        rep.warn("C3", f"scripts/ 有脚本未在 SKILL.md 说明（若是内部调用可忽略）：{unmentioned}")
    else:
        rep.ok("C3", f"scripts/ {len(real_scripts)} 个辅助脚本均已在 SKILL.md 说明")


def check_counts(rep):
    """C4: 声明数 vs 实际数（E 列可测实体数 / §5 章节连续 / 路由表落空）。

    声明数从 SKILL.md 正文抽，不硬编码——增减 playbook 时若只改 E 列或只改声明，
    这里就会报不一致；声明被删也报（不静默放过）。
    """
    skill = read(ROOT / "SKILL.md")

    m = _re.search(r"\*\*E\. 专项漏洞方法论.*?\n(.*?)\n\*\*F\.", skill, _re.S)
    if m:
        names = set(_re.findall(r"`([a-z0-9][a-z0-9\-\.]{3,})`", m.group(1)))
        leaf = [n for n in names if n not in PTR_DISABLED]
        d = _re.search(r"E 列\s*(\d+)\s*个可测实体", skill)
        declared = int(d.group(1)) if d else None
        if declared is None:
            rep.warn("C4", "SKILL.md 未声明 E 列可测实体数——实际数无从比对")
        elif len(leaf) != declared:
            rep.warn("C4", f"E 列可测实体数 = {len(leaf)}（声明 {declared}）")
        else:
            rep.ok("C4", f"E 列可测实体 {declared} 个，声明一致")

    nums = [int(x) for x in _re.findall(r"^## 5\.(\d)", skill, _re.M)]
    if nums != list(range(min(nums), min(nums) + len(nums))):
        rep.fail("C4", f"§5 子章节不连续：{nums}")
    else:
        rep.ok("C4", f"§5 子章节连续：{nums}")

    idx = read(ROOT / "references" / "asset_templates" / "_index.md")
    rows = [l for l in idx.splitlines() if l.startswith("| I") and l.count("|") >= 4]
    empty = [l for l in rows if "logic_vuln.md" in l and "L 类" in l]
    if empty:
        rep.warn("C4", f"路由表有 {len(empty)} 条落空到「logic_vuln L 类」泛指（应用具名 playbook）")
    else:
        rep.ok("C4", f"路由表 {len(rows)} 条，无泛指落空")


def e_column_leaf_names(skill):
    """从 §3.2 E 列块抽可测实体 leaf 名（复用 check_counts 的口径）。"""
    m = _re.search(r"\*\*E\. 专项漏洞方法论.*?\n(.*?)\n\*\*F\.", skill, _re.S)
    if not m:
        return set()
    names = set(_re.findall(r"`([a-z0-9][a-z0-9\-\.]{3,})`", m.group(1)))
    return {n for n in names if n not in PTR_DISABLED}


def load_column_targets(text):
    """从 `route-triggers.md` 的表格**「加载」列**抽路由目标 → `(集合, 数据行数)`。

    为什么必须按形态而不按反引号全文：本文件里 playbook 名有三种出场方式——
    ① 表格「加载」列（**真路由**）② 消歧表「只认后者，前者已禁用」这类**说明** ③ 正文散文。
    按反引号全文抓取会把 ②③ 当成路由：实测删掉整行「参数拼进 SQL 查询 → sqli」后，
    该名仍在别处出现，旧口径照旧报「44 个可测实体均在 route-triggers.md 有触发条件」
    ——**判据声称「有触发条件」，实际只验了「文件里出现过这个词」**。

    返回的行数为 0 表示表头/表格形态变了（此时「完备性」不可算，调用方须报 WARN，
    不许当成通过——空集与全集在差集上同样是空，这正是这类判据最常见的静默失效）。
    """
    targets, rows = set(), 0
    in_load = False
    for line in text.splitlines():
        s = line.strip()
        if not s.startswith("|"):
            in_load = False
            continue
        cells = [c.strip() for c in s.strip("|").split("|")]
        if len(cells) < 2:
            continue
        if cells[0].startswith("触发条件"):
            in_load = "加载" in cells[-1]
            continue
        if set(cells[0]) <= set("-: "):
            continue
        if not in_load:
            continue                      # 消歧表 / 其他列名的表，不参与
        rows += 1
        targets |= set(_re.findall(r"`([a-z][a-z0-9]*(?:-[a-z0-9]+)*)`", cells[-1]))
    return targets, rows


def check_cross_rings(rep, real):
    """C6：四环一致性（路由索引 ↔ 方法论表 ↔ 专家纪律 ↔ 报告 schema）。

    - 环1 路由索引：§3.2 E 列 leaf（44 个可测实体）
    - 环2 方法论表：references/route-triggers.md 的「加载」列 skill 名
    - 环3 专家纪律：references/skill-registry.md 中出现的（真实）skill 名
    - 环4 报告 schema：references/ledger_schema.json 的文件契约 + sec-report 输入字段

    断点形态：环1 改了路由名但环2 没加触发条件 / 环3 没映射 / 环4 没地方记录。
    """
    skill = read(ROOT / "SKILL.md")
    ring1 = e_column_leaf_names(skill)

    rt = read(ROOT / "references" / "route-triggers.md")
    ring2_raw, load_rows = load_column_targets(rt)
    ring2 = {n for n in ring2_raw
             if n in real and n not in PTR_DISABLED and n not in NON_LEAF_ROUTES}
    if not load_rows:
        rep.warn("C6", "route-triggers.md 未解析到任何「加载」列的表格数据行——"
                       "表格形态变了（表头须为 `| 触发条件 | 加载 |`）？"
                       "环1↔环2「触发条件完备性」**不可算**，不是通过")

    sr = read(ROOT / "references" / "skill-registry.md")
    ring3 = {n for n in _re.findall(r"`([a-z0-9][a-z0-9\-\.]{3,})`", sr)
             if n in real and n not in PTR_DISABLED and n not in NON_LEAF_ROUTES}

    # 环1 ↔ 环2（只在「加载」列解析成功时判；解析失败已报不可算，不能再拿空集去差出 44 条）
    missing_in_rt = sorted(ring1 - ring2) if load_rows else []
    extra_in_rt = sorted(ring2 - ring1)
    if missing_in_rt:
        # 区分「完全没有」与「只在说明/散文里被提及」——后者最容易被误认为已覆盖，
        # 故单独点名，否则人会去 grep 文件、看到名字存在、以为判据误报。
        mentioned = {n for n in missing_in_rt
                     if _re.search(rf"`{_re.escape(n)}`", rt)}
        rep.fail("C6", f"路由索引有但方法论表(route-triggers.md)缺触发条件：{missing_in_rt}"
                       + (f"（其中 {'、'.join(sorted(mentioned))} 在文件里被提及但**不在任何"
                          f"「加载」列**——提及 ≠ 触发条件）" if mentioned else "")
                       + "——这些类在 §3.2 可路由却无「什么时候调」，agent 会漏调")
    if extra_in_rt:
        rep.warn("C6", f"方法论表有但路由索引(§3.2)未列：{extra_in_rt}（须确认是否应进 E 列）")
    if load_rows and not missing_in_rt and not extra_in_rt:
        rep.ok("C6", f"环1↔环2 一致（{len(ring1)} 个可测实体均在 route-triggers.md"
                     f"「加载」列有触发条件，共 {load_rows} 条触发行）")

    # 环1 ↔ 环3（专家纪律须映射全部路由 leaf）
    missing_in_sr = sorted(ring1 - ring3)
    if missing_in_sr:
        rep.fail("C6", f"路由索引有但专家纪律(skill-registry.md)未映射：{missing_in_sr}"
                        f"——协同交接矩阵漏了这些类，跨 skill 协作会断点")
    else:
        rep.ok("C6", f"环1↔环3 一致（{len(ring1)} 个 leaf 均在 skill-registry.md 有映射）")

    # 环4 报告 schema：台账文件契约 + sec-report 输入字段存在性
    schema_path = ROOT / "references" / "ledger_schema.json"
    if schema_path.exists():
        try:
            sc = json.loads(schema_path.read_text(encoding="utf-8"))
            files = set((sc.get("files") or {}).keys())
            need = {"资产待办清单.md", "coverage.md", "逻辑漏洞预判.md", "移动端漏洞预判.md"}
            miss = need - files
            if miss:
                rep.warn("C6", f"报告 schema(ledger_schema.json) 文件契约缺：{miss}（环4 台账文件定义不全）")
            else:
                rep.ok("C6", "环4 报告 schema 文件契约齐全（四文件已定义）")
        except Exception as e:
            rep.warn("C6", f"报告 schema 解析失败：{e}")
    else:
        rep.warn("C6", "报告 schema(ledger_schema.json) 不存在——环4 缺失")


def check_section_refs(rep):
    """C5：§x.y / §x 引用必须在 SKILL.md 有对应章节。

    覆盖四处（原实现只扫 SKILL.md 且只认 §x.y 两级）：
      - SKILL.md 全文（含单级 §7 / §12 等，原两级正则漏掉）
      - sec-workflow 从属 references 文档（C5_SUBORDINATE，其 § 指 SKILL.md）
      - 专家 prompt（agents/*.md）中**明确指向本 skill 的引用**（同行含 sec-workflow）
      - 专家 README.md（同样写 sec-workflow § 引用，曾漏扫致 §3.0 悬空未被抓）
    跨 skill 引用（§3.5→non-web-targets、§13→secbrowser、§8→ai-llm-security）在
    XREF 白名单内，不算漂移；独立 playbook 文档（logic_vuln.md 等）有自己的章节
    体系，不纳入。
    """
    heads = set(_re.findall(r"^#{1,3} §?(\d+(?:\.\d+)?b?)[ ．]",
                            read(ROOT / "SKILL.md"), _re.M))
    bad = []

    def _scan(f, only_sw_line=False, strict=False):
        for i, l in enumerate(read(f).splitlines(), 1):
            if only_sw_line and "sec-workflow" not in l:
                continue
            for r in _re.findall(r"§(\d+(?:\.\d+)?b?)(?![\d.])", l):
                if r in heads:
                    continue
                if not strict and r in XREF:
                    continue
                bad.append(f"{rel_of(f)}:{i} §{r}")

    _scan(ROOT / "SKILL.md")
    for n in C5_SUBORDINATE:
        f = ROOT / "references" / n
        if f.exists():
            _scan(f)
    for f in expert_mds() + expert_readmes():
        # 专家 prompt/README 含 sec-workflow 的行，其 §引用明确指向本 skill → XREF 不适用
        _scan(f, only_sw_line=True, strict=True)
    if bad:
        for x in bad[:15]:
            rep.fail("C5", f"§引用指向不存在的 sec-workflow 章节：{x}——"
                            f"agent 照此跳转即扑空（跨 skill 引用须写清 skill 名）")
    else:
        rep.ok("C5", "§引用均有对应章节（SKILL.md + 从属 references + 专家 prompt/README）")


def check_secbrowser_capability_claims(rep):
    """C7：sec-workflow 不得把 secbrowser 规划中能力写成可用。

    事实源：secbrowser-agent/references/api.md「能力索引」每条标题后第一行状态标注
    （规划中/已实装）。规划中方法当前调用返回 UNKNOWN_METHOD——sec-workflow 若把它们
    当活能力路由（或写"含 F1–F9"），agent 照做即撞墙。两类漂移机器化：
      1. sec-workflow 任意 md 提到规划中方法名，同行无「规划中/UNKNOWN_METHOD/未实装」标注
      2. sec-workflow 写 F 编号或区间（F1–F9）覆盖规划中项，同行无标注
    规划中集合完全由 api.md 状态行动态导出（曾为 F1–F4，2026-10-13 二进制实测后
    已无规划中项——编号不写死，能力回退/新实装都自动跟随）。
    """
    api = SECBROWSER_API
    if not api.exists():
        rep.warn("C7", f"找不到 secbrowser-agent api.md（{api}），跳过能力状态核对")
        return
    sec = read(api).split("## 能力索引", 1)
    if len(sec) < 2:
        rep.warn("C7", "secbrowser api.md 无「能力索引」节，跳过能力状态核对")
        return
    idx = sec[1].split("\n## ", 1)[0]
    planned_fs, planned_methods = [], set()
    for b in re.split(r"(?=### F\d)", idx):
        m = re.match(r"### F(\d)", b)
        if not m:
            continue
        # 状态标注认「标题后第一行非空内容」——api.md 实际写法含粗体（> **状态：规划中**），
        # 与 secbrowser scripts/verify_references.py R5 同口径，勿收紧到无格式形态。
        first = ""
        for line in b.splitlines()[1:]:
            if line.strip():
                first = line.strip()
                break
        if "状态：" not in first or "规划中" not in first:
            continue
        planned_fs.append(int(m.group(1)))
        # 只取「子弹头行首的方法签名」（- `ns.method` params ...）——F 块说明文字里
        # 会提及别的已实装方法（如 F2 写"配合 repeater.send 高并发"），行文提及不算
        # 该能力的定义方法，否则把 repeater.send 误列进规划中集合、满盘误报。
        for line in b.splitlines():
            lm = re.match(r"\s*[-*]\s*`([a-z][a-zA-Z0-9]*\.[a-z][a-zA-Z0-9]*)", line)
            if lm:
                planned_methods.add(lm.group(1))
    if not planned_fs:
        rep.ok("C7", "secbrowser api.md 无规划中能力（F1–F9 均实装或无法解析）")
        return
    MARK = ("规划中", "UNKNOWN_METHOD", "未实装", "未内置", "未交付")
    bad = []
    for f in all_md():
        for i, l in enumerate(read(f).splitlines(), 1):
            if any(k in l for k in MARK):
                continue
            hit_tok = next((t for t in planned_methods if t in l), None)
            if hit_tok:
                bad.append(f"{f.relative_to(ROOT)}:{i} 提及规划中能力 {hit_tok}")
                continue
            ranges = re.findall(r"F(\d)\s*[–\-]\s*F?(\d)", l)
            if any(any(lo <= n <= hi for n in planned_fs)
                   for lo, hi in ((int(a), int(b)) for a, b in ranges)):
                bad.append(f"{f.relative_to(ROOT)}:{i} F 区间覆盖规划中能力（F{planned_fs}）")
                continue
            if any(int(n) in planned_fs for n in re.findall(r"\bF(\d)\b", l)):
                bad.append(f"{f.relative_to(ROOT)}:{i} 引用规划中能力 F{planned_fs}")
    if bad:
        for x in bad[:10]:
            rep.fail("C7", f"sec-workflow 把 secbrowser 规划中能力写成可用：{x}——"
                           f"F{planned_fs} 调用返回 UNKNOWN_METHOD，会误导 agent 路由")
    else:
        rep.ok("C7", f"secbrowser 规划中能力（F{planned_fs}）在 sec-workflow 无未标注可用性声明")


def check_secbrowser_method_refs(rep):
    """C8：sec-workflow 教的 secbrowser 方法签名 ↔ api.md 全集交叉校验。

    C7 只查"规划中能力是否被写成可用"；本项查反方向漂移——SKILL.md 教 agent 调用的
    secbrowser 方法是否真实存在于 api.md。历史事故：`browser.packetSearch` 这个别名
    api.md 从未定义，SKILL.md 却教 agent 调——C7 抓不到（它不是规划中能力，而是
    "根本不存在"）。规则：
      - api.md 方法全集 = 表格行首 `method` + 子弹头 `ns.method` + 自由文本反引号令牌
      - sec-workflow md 中反引号包裹的 `ns.method` 令牌，第一段 ∈ api.md 命名空间集合
        但整体不在全集 → FAIL
      - 第一段不在命名空间集合（api.md/SKILL.md 等文件名形态）→ 跳过，不是方法引用
    规划中方法（定义签名以 api.md 能力索引为准）视为已定义（存在性归本项，可用性归 C7）。
    """
    api = SECBROWSER_API
    if not api.exists():
        rep.warn("C8", f"找不到 secbrowser-agent api.md（{api}），跳过方法引用核对")
        return
    text = read(api)
    sig = set()      # 签名形态（表格行首 + 子弹头）——进 defined 也进命名空间 ns
    for m in re.finditer(r"^\|\s*`([a-z][a-zA-Z0-9]*(?:\.[a-z][a-zA-Z0-9]*)+)`", text, re.M):
        sig.add(m.group(1))
    for m in re.finditer(r"^\s*[-*]\s*`([a-z][a-zA-Z0-9]*(?:\.[a-z][a-zA-Z0-9]*)+)`", text, re.M):
        sig.add(m.group(1))
    defined = set(sig)
    # 自由文本令牌只补 defined（防别名漏收），**不进命名空间集合**——自由文本大量是
    # 字段路径（data.didYouMean[]/data.hint 等错误响应字段），其第一段不是方法命名空间，
    # 混入 ns 会把别处文档的 data.xxx 字段引用误判成"不存在的 secbrowser 方法"。
    for m in re.finditer(r"`([a-z][a-zA-Z0-9]*\.[a-z][a-zA-Z0-9]*(?:\.[a-z][a-zA-Z0-9]*)*)`", text):
        defined.add(m.group(1))
    if not sig:
        rep.warn("C8", "secbrowser api.md 未解析出任何方法签名，跳过")
        return
    ns = {d.split(".")[0] for d in sig}
    bad = []
    # 文件名形态的令牌不是方法调用：`evidence.json` / `capture.ps1` 这类反引号令牌的
    # 第一段恰好与某个真实命名空间同名（api.md 确有 `evidence.*`、`capture.*`），
    # 于是被误判成「教了不存在的方法」。判据是**末段是不是文件扩展名**——真实方法名
    # 不会以 `.json`/`.ps1` 结尾，这条守卫零误报（比维护命名空间黑名单稳：黑名单会随
    # api.md 增删命名空间而漂移）。扩展名清单取本项目实际出现的文件类型。
    FILE_EXT = {"json", "ps1", "py", "md", "txt", "png", "jpg", "jpeg", "yaml", "yml",
                "csv", "log", "sh", "bat", "exe", "dll", "zip", "html", "js", "cs",
                "xml", "pdf", "toml", "ini", "cfg", "conf", "sql", "har", "pcap"}
    # 专家侧只扫与本工作流配套的（其 prompt 教 agent 调 secbrowser）；其他生态的
    # 专家（qclaw 等，技能来自外部集合）不属本工作流，其 browser.* 可能指别的封装。
    experts = [f for f in expert_mds() if f.parent.parent.name in C8_EXPERT_DIRS]
    for f in list(all_md()) + experts:
        rel = rel_of(f)
        for i, l in enumerate(read(f).splitlines(), 1):
            for tok in re.findall(r"`([a-z][a-zA-Z0-9]*(?:\.[a-z][a-zA-Z0-9]*)+)`", l):
                parts = tok.split(".")
                if parts[-1].lower() in FILE_EXT:
                    continue      # 文件名（evidence.json / capture.ps1），不是方法
                if parts[0] not in ns:
                    continue      # 非 secbrowser 命名空间（api.md 等文件名形态）
                # 只校验 ns.method 两级——`ns.method.field` 是返回字段路径（如
                # browser.packetDetail.fpLine），不是方法调用，取前两段验存在性。
                # 但三级命名空间（ws.mitm.*/ws.intercept.*）的 base 是 ns.mitm 形态，
                # 两段必然不在全集——故**先认全 token ∈ defined**，命中即放行。
                base = ".".join(parts[:2])
                if tok in defined or base in defined:
                    continue
                bad.append(f"{rel}:{i} `{base}` 不在 secbrowser api.md 已定义方法中")
    if bad:
        for x in bad[:10]:
            rep.fail("C8", f"sec-workflow 教了 secbrowser 不存在的方法：{x}——"
                           f"agent 照做即 UNKNOWN_METHOD，须改文档或给 api.md 补契约")
    else:
        rep.ok("C8", f"sec-workflow 引用的 secbrowser 方法均在 api.md 有定义（全集 {len(defined)} 个）")


def check_expert_index(rep, real):
    """C9（D23）：my-experts 专家 agents/*.md 引用的 playbook 名必须在全局 skill 目录真实存在。

    C1 只扫 sec-workflow 自己的 md；专家 prompt 同样会写「命中 X 类加载 `xxx-yyy`」，
    拼错/写了已禁用名时 agent 照专家指令 Skill() 即失败。判据复用 C1（kebab + 漏洞
    关键词/前缀 + 不在真实目录 + 不在豁免），扫描范围：
      - EXPERTS_ROOT 下 plugins/*/agents/*.md
      - 另扫专家可能引用的「章节形 skill」：`sec-report §1.2` 等 § 引用不算 skill 名，
        正则天然排除（含空格），无需特别处理。
    """
    if not EXPERTS_ROOT.is_dir():
        rep.warn("C9", f"找不到 my-experts 目录（{EXPERTS_ROOT}），跳过专家索引校验")
        return
    pat = _re.compile(r"`([a-z][a-z0-9]+(?:-[a-z0-9]+){1,6})`")
    KW = _re.compile(r"(sql|injection|xss|csrf|ssrf|xxe|cmdi|ssti|cors|redirect|smuggl|"
                     r"websocket|pollution|juggling|confusion|deserial|expression|xslt|bola|"
                     r"jwt|oauth|saml|idor|auth|privilege|leak|disclosure|headers|"
                     r"attributes|tls|upload|file-access|race|logic|clickjack|crlf|csv|"
                     r"graphql|recon|llm|risk-control|token|broker|brokerage)", _re.I)
    bad = {}
    scanned = 0
    for f in sorted(EXPERTS_ROOT.glob("*/agents/*.md")):
        text = read(f)
        # 外部技能根：专家 prompt 显式声明其技能清单存于别处（如 qclaw 的
        # `~/.qclaw/skills/hack-skills/skills/`）。这类集合不属于本机 skills/，
        # 名字对不上是预期——按外部根核对；根不在本机则 WARN 跳过，不判 FAIL。
        ext_roots = _re.findall(r"`(~/[^`]*skills[^`]*/)`", text)
        ext_roots += _re.findall(r"`([A-Za-z]:/[^`]*skills[^`]*/)`", text)
        ext_names = set()
        ext_missing_root = bool(ext_roots)
        for root in ext_roots:
            rp = Path(root.replace("~", str(Path.home()), 1))
            if rp.is_dir():
                ext_missing_root = False
                ext_names |= {p.name for p in rp.iterdir() if p.is_dir()}
        scanned += 1
        for i, l in enumerate(text.splitlines(), 1):
            for m in pat.findall(l):
                if m in real or m in NOT_SKILL or m in PTR_DISABLED or m in ext_names:
                    continue
                if not (KW.search(m) or m.startswith(("sec-", "android-", "non-web-"))):
                    continue
                if len(m) < 10 or m.count("-") < 2:
                    continue
                if m in ext_names:
                    continue      # 外部集合内的名字（本机已装该集合）
                if ext_missing_root:
                    continue      # 外部集合本机不存在 → 该文件引用无法本地核验
                bad.setdefault(m, []).append(f"{f.relative_to(EXPERTS_ROOT)}:{i}")
        if ext_missing_root:
            rep.warn("C9", f"专家 {f.parent.name} 的技能清单来自外部集合 {ext_roots}，"
                           f"本机不存在——其 playbook 引用无法本地核验（安装该集合后可查）")
    if not scanned:
        rep.warn("C9", "my-experts 下无 agents/*.md 可扫")
        return
    if bad:
        for k, v in sorted(bad.items(), key=lambda x: -len(x[1])):
            rep.fail("C9", f"专家 prompt 引用了不存在的 skill 名 `{k}`"
                           f"（{len(v)} 处，e.g. {v[0]}）—— agent 照专家指令加载会失败")
    else:
        rep.ok("C9", f"{scanned} 个专家 prompt 中的 playbook 引用均真实存在")


def check_field_findings(rep):
    """C10（F30）：field_findings.md 不得停留在空骨架。

    「空文件门禁永不开火」的根治：实战反馈闭环若从未落过条目，D 阶段复盘追加动作
    就是死条款。判据（结构化）：
      - 至少 1 条真实条目：`### <YYYY-MM-DD> ...` 标题 + 5 个必备字段
        （类型/场景/内容/落点/状态）各至少 1 次
      - 字段值不得全是占位（如「内容: 具体描述」模板原文）——按字段模板串检测
    空文件/纯模板 → WARN（不是 FAIL：新 skill 尚未经历实战属预期，但必须可见）。
    """
    p = ROOT / "references" / "field_findings.md"
    if not p.exists():
        rep.warn("C10", "field_findings.md 不存在——实战反馈闭环无载体")
        return
    text = read(p)
    entries = _re.findall(r"^### (\d{4}-\d{2}-\d{2}) \S", text, _re.M)
    fields = {k: len(_re.findall(rf"^- {k}[::]", text, _re.M))
              for k in ("类型", "场景", "内容", "落点", "状态")}
    tmpl = "内容: 具体描述（业务因果链，不是占位）"
    real_content = text.count(tmpl) < max(1, len(entries))
    if len(entries) == 0:
        rep.warn("C10", "field_findings.md 无任何实战条目（仍是模板骨架）——"
                        "D 阶段复盘追加动作尚未激活；首轮实战后必须落第 1 条")
    elif min(fields.values()) == 0:
        miss = [k for k, v in fields.items() if v == 0]
        rep.warn("C10", f"field_findings.md 有 {len(entries)} 条条目但缺字段：{miss}"
                        f"（条目格式须含 类型/场景/内容/落点/状态）")
    elif not real_content:
        rep.warn("C10", "field_findings.md 条目内容仍为模板占位串——"
                        "记的是骨架不是实战，闭环未真正闭环")
    else:
        rep.ok("C10", f"field_findings.md 含 {len(entries)} 条结构化实战条目"
                      f"（字段齐备：{fields}）")


def check_reason_enum(rep):
    """C11：reason 枚举单一真相源一致性（ledger_schema.json ↔ SKILL.md §5.1）。

    台账未测原因 reason 的合法值此前散在三处（脚本死常量 / schema reason_enum /
    SKILL.md §5.1 行文），口径各写各的必漂移（曾出现脚本 6 项、schema 9 项）。
    现以 schema reason_enum 为真相源，与 SKILL.md §5.1 的枚举**书写形态**比对
    ——不一致即 FAIL（台账 reason 值会被其中一份判非法）。

    **锚在形态上，不锚在措辞上**（本轮修复）：此前靠正则 `reason 强制枚举` 定位
    §5.1 的枚举行——那是**文档措辞**锚点，改写行文（把「reason 强制枚举」改成
    「reason 必填且须可归类」）就让守卫失灵：doc 侧取到空集 → schema 的 9 项全判
    「schema 独有」→ 报一个与真实原因无关的 FAIL。守卫被文档的一次正常措辞调整
    打断＝守卫自身成了漂移源。
    现锚在**形态**上：§5.1 段落内形如 `` `token`(说明) `` 的反引号记号即枚举项
    （这是枚举在本 skill 里的唯一书写形态），与 schema 逐项比对。
    形态锚的额外好处：措辞怎么改都不影响比对，只有**枚举集合本身**变了才报。
    """
    sp = ROOT / "references" / "ledger_schema.json"
    if not sp.exists():
        rep.warn("C11", "ledger_schema.json 不存在，跳过 reason 枚举一致性")
        return
    try:
        sc = json.loads(sp.read_text(encoding="utf-8"))
    except Exception as e:
        rep.warn("C11", f"ledger_schema.json 解析失败：{e}")
        return

    def _find_enum(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if k == "reason_enum":
                    return v
                r = _find_enum(v)
                if r:
                    return r
        elif isinstance(o, list):
            for v in o:
                r = _find_enum(v)
                if r:
                    return r
        return None

    enum = set(_find_enum(sc) or [])
    if not enum:
        rep.warn("C11", "ledger_schema.json 无 reason_enum 字段")
        return
    # 形态锚：§5.1 段落内 `` `token`( `` 形态（反引号闭合后紧跟左括号）。
    # 只认这一种形态——反引号内含括号的写法（`not_tested(端点不可见)`）是**状态词**
    # 不是 reason 枚举，混进来会把状态词当枚举项（实测 §5.1 内该形态命中 0 处）。
    sec = _re.search(r"^## 5\.1\b.*?(?=^## |\Z)", read(ROOT / "SKILL.md"), _re.M | _re.S)
    if not sec:
        rep.fail("C11", "SKILL.md 找不到 §5.1 段落——枚举比对无法进行"
                        "（判据锚点失效，须修文档结构而非改枚举）")
        return
    doc = set(_re.findall(r"`([a-z][a-z0-9_]+)`\(", sec.group(0)))
    only_schema = sorted(enum - doc)
    only_doc = sorted(doc - enum)
    if only_schema or only_doc:
        rep.fail("C11", f"reason 枚举漂移：schema 独有 {only_schema} / §5.1 独有 {only_doc}"
                        f"—— 单一真相源须一致（台账 reason 值会被其中一份判非法）")
    else:
        rep.ok("C11", f"reason 枚举一致（{len(enum)} 项，schema ↔ §5.1 形态锚）")


def check_reason_enum_classifiable(rep):
    """C18：schema 推荐的 reason 枚举值**必须真能被分类器归类**（§5.1 的承诺兑现）。

    §5.1 明文写「上列枚举是**推荐写法**（写出来的直接可归类）」——但这条承诺此前
    是假的：`ledgerlib.classify_untested_reason` 只按中文语义词表匹配，9 个推荐
    字面值里 **8 个落 `unknown`**。后果：agent 严格照文档写标准 reason 值 →
    S33 判「无法归类」→ WARN 指向一个**完全正确**的写法；而写自然语言反而能过。
    门禁把「照文档做」判成违规，agent 只会去猜文档想要什么。

    本项核验：schema 的每个 `reason_enum` 值 → `classify_untested_reason` 必须返回
    一个**已知桶**（不得 unknown）。判据本体在 `ledgerlib.REASON_ENUM_BUCKET`
    （字面值 → 桶的映射单点定义），此处核验「映射存在且桶合法」。
    """
    sp = ROOT / "references" / "ledger_schema.json"
    if not sp.exists():
        rep.warn("C18", "ledger_schema.json 不存在，跳过枚举可归类核验")
        return
    try:
        sc = json.loads(sp.read_text(encoding="utf-8"))
    except Exception as e:
        rep.warn("C18", f"ledger_schema.json 解析失败：{e}")
        return
    enum = None
    for k, v in (sc.get("untested_reasons") or {}).items():
        if k == "reason_enum" and isinstance(v, list):
            enum = v
            break
    if not enum:
        rep.warn("C18", "ledger_schema.json 无 reason_enum 字段，跳过")
        return
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        import ledgerlib as _L
    except Exception as e:
        rep.warn("C18", f"ledgerlib 导入失败，跳过：{e}")
        return
    unmapped, unknown = [], []
    for lit in enum:
        if lit not in _L.REASON_ENUM_BUCKET:
            unmapped.append(lit)
            continue
        bucket = _L.REASON_ENUM_BUCKET[lit]
        if bucket not in _L.UNTESTED_REASON_BUCKETS:
            unknown.append(f"{lit}→{bucket}(非法桶)")
        elif _L.classify_untested_reason(lit) != bucket:
            unknown.append(f"{lit}→实际{_L.classify_untested_reason(lit)}(与映射不符)")
    if unmapped or unknown:
        rep.fail("C18", f"推荐的 reason 枚举值写出来无法归类：未映射 {unmapped} / 异常 {unknown}"
                        f"—— §5.1 承诺「写出来的直接可归类」，兑现不了就是文档骗 agent")
    else:
        rep.ok("C18", f"{len(enum)} 个推荐枚举值全部可归类（§5.1 承诺兑现）")


def _registry():
    """C 检查清单的单一真相源 = 本脚本实际报出的 C 编号（不是文档里的手写数字）。

    根因：机检清单此前无任何守卫——实测 SKILL.md:45 写「C1–C10」且枚举漏 C11，
    而同一文件 :695 写「C1–C11」；C4 只查 E 列与 §5 章节连续性，不查 C 计数。
    文档硬编码的数字必然漂移，故真相源改为代码本身：以脚本内 `rep.*("C<n>")`
    实际报出的编号为准（注意编号是**按语义检查项**而非按函数——如 C3 由
    `check_subsections` 与 `check_file_refs` 两个函数共同报出）。
    """
    src = Path(__file__).read_text(encoding="utf-8")
    ids = sorted({int(n) for n in re.findall(r'rep\.(?:fail|warn|ok)\("C(\d+)"', src)})
    return ids


def check_check_registry(rep):
    """C12：机检清单自身守卫（声明的 C 范围 == 实际报出的编号集合）。

    扫描 SKILL.md + 从属 references + 专家 prompt 中出现的 `C1–C<N>` 声明，
    要求所有声明上界一致且等于实际最大编号、且编号连续；不等即 FAIL。
    """
    ids = _registry()
    if len(ids) < 5:
        rep.warn("C12", f"仅解析到 {len(ids)} 个 C 编号，疑似报错文案改写导致清单推导失败")
        return
    # 分发表覆盖性：`--only` 只执行**本表登记**的判据，登记漏一条 = 该判据在单跑模式下
    # 静默不执行（回归套件正是靠单跑压成本，于是漏登记的判据将永远不被回归覆盖）。
    registered = {c for c, _fn, _need in CHECKS}
    missing = [i for i in ids if i not in registered]
    if missing:
        rep.fail("C12", "判据分发表 `CHECKS` 未登记 C" + ",C".join(map(str, missing))
                        + "——`--only` 模式下这些判据会静默不执行（判定逻辑写了但跑不到）")
    n, contiguous = max(ids), ids == list(range(min(ids), max(ids) + 1))
    if not contiguous:
        rep.warn("C12", f"C 编号不连续：{ids}（新增检查项请递增编号，勿跳号）")
    docs = [ROOT / "SKILL.md"] + [ROOT / "references" / f for f in C5_SUBORDINATE]
    docs += list(expert_mds()) + list(expert_readmes())
    bad = []
    for f in docs:
        txt = read(f)
        for m in re.finditer(r"C1\s*[–—\-]\s*C(\d+)", txt):
            if int(m.group(1)) != n:
                bad.append(f"{f.name}:C1–C{m.group(1)}")
    if bad:
        rep.fail("C12", f"声明数与实际不符（应为 C1–C{n}，实际报出 {len(ids)} 项 {ids}）：{bad}"
                        f"——机检清单的真相源是本脚本报出的编号，文档须引用该数字"
                        f"（`python verify_consistency.py --list-checks` 可打印清单）")
    elif not missing:
        # missing 非空时不报 PASS：否则同一判据既 FAIL 又 PASS，读者无从判断这条过没过
        rep.ok("C12", f"机检清单一致（C1–C{n}，{len(ids)} 项；声明处均与注册数相符）")


def check_schema_registry(rep):
    """C14：机检注册表一致（`ledger_schema.json` 的 `machine_checks`/`s_checks` == 代码实际报出的编号）。

    根因：`machine_checks`（E0–E22+E3b）是**手工维护且无守卫**的注册表——新增/改号检查项时
    最容易漏改它，而它正是「改文档契约前先回读脚本实际判定」的入口文件；S 段（S0–S18）
    同样只在代码里有真相源。真相源一律取**代码字面量**（同 C12）：`ledgerlib.py` +
    `verify_ledger.py` 里报出的 E/S 编号。集合不等即 FAIL——文档登记了不存在的检查项，
    或代码新增了未入契约的检查项，两者都是「文档宣称的机检 ≠ 实际机检」。

    第二份登记表：`references/ledger_notes.md` 的编号表是**给人看的 S 段权威表**（唯一一处
    逐条记录 S 编号语义的地方），此前无任何守卫——代码新增 S22/S23/S24 后该表仍停在 S21、
    且正文陈述「编号连续 S1–S21」已与代码不符，按文档理解门禁会漏掉三项正在跑的检查。
    此处一并纳入比对（同一真相源：第三份清单同样不许手工维护而不受检）。
    """
    sp = ROOT / "references" / "ledger_schema.json"
    if not sp.exists():
        rep.warn("C14", "ledger_schema.json 不存在——机检注册表无守卫对象")
        return
    try:
        sch = json.loads(sp.read_text(encoding="utf-8"))
    except Exception as e:                                    # noqa: BLE001
        rep.warn("C14", f"ledger_schema.json 解析失败：{e}")
        return
    code = {"E": set(), "S": set(), "CR": set()}
    for fn in ("ledgerlib.py", "verify_ledger.py", "cross_round.py"):
        p = ROOT / "scripts" / fn
        if not p.exists():
            continue
        src = p.read_text(encoding="utf-8")
        for pre in ("E", "S"):
            code[pre] |= set(re.findall(rf'"{pre}(\d+[a-z]?)"', src))
        code["CR"] |= set(re.findall(r'"CR(\d+)"', src))
    bad = []
    for pre, key in (("E", "machine_checks"), ("S", "s_checks"), ("CR", "cr_checks")):
        sect = sch.get(key)
        if not isinstance(sect, dict):
            bad.append(f"{key} 段缺失或非对象")
            continue
        declared = {k[len(pre):] for k in sect
                    if re.fullmatch(rf"{pre}\d+[a-z]?", k)}
        miss = sorted(code[pre] - declared, key=lambda x: (int(re.sub(r"\D", "", x) or 0), x))
        stale = sorted(declared - code[pre], key=lambda x: (int(re.sub(r"\D", "", x) or 0), x))
        if miss:
            bad.append(f"{key} 未登记代码报出的 {'/'.join(pre + m for m in miss)}")
        if stale:
            bad.append(f"{key} 登记了代码未报出的 {'/'.join(pre + s for s in stale)}")

    # 第二份登记表：ledger_notes.md 的 S 段编号表（唯一逐条记录 S 语义的权威表）
    notes_p = ROOT / "references" / "ledger_notes.md"
    notes_n = 0
    notes_cr = 0
    if not notes_p.exists():
        rep.warn("C14", "ledger_notes.md 不存在——S 段编号权威表无守卫对象")
    else:
        txt = notes_p.read_text(encoding="utf-8")
        notes_declared = set(re.findall(r"^\|\s*S(\d+[a-z]?)\s*\|", txt, re.M))
        notes_n = len(notes_declared)
        miss2 = sorted(code["S"] - notes_declared, key=lambda x: (int(re.sub(r"\D", "", x) or 0), x))
        stale2 = sorted(notes_declared - code["S"], key=lambda x: (int(re.sub(r"\D", "", x) or 0), x))
        if miss2:
            bad.append("ledger_notes.md 编号表未登记代码报出的 " + "/".join("S" + m for m in miss2))
        if stale2:
            bad.append("ledger_notes.md 编号表登记了代码未报出的 " + "/".join("S" + s for s in stale2))
        # 跨轮段（CR）同受一条纪律：代码新增 CR 项而 notes 表未登记，读者会以为跨轮
        # 只有 CR1 一项。两段各一张表（S 表按 S 编号、CR 表按 CR 编号），互不混用。
        cr_declared = set(re.findall(r"^\|\s*CR(\d+)\s*\|", txt, re.M))
        notes_cr = len(cr_declared)
        if code["CR"] - cr_declared:
            bad.append("ledger_notes.md 编号表未登记代码报出的 "
                       + "/".join("CR" + x for x in sorted(code["CR"] - cr_declared)))
        if cr_declared - code["CR"]:
            bad.append("ledger_notes.md 编号表登记了代码未报出的 "
                       + "/".join("CR" + x for x in sorted(cr_declared - code["CR"])))
        # 陈述行口径：表补齐了不代表正文「编号连续 S1–S<n>」跟着改（同 C15 的文档声明守卫）
        m = re.search(r"编号\*\*连续 S1–S(\d+)\*\*", txt)
        if m and notes_declared:
            mx = max(int(re.sub(r"\D", "", x) or 0) for x in notes_declared)
            if int(m.group(1)) != mx:
                bad.append(f"ledger_notes.md 陈述「编号连续 S1–S{m.group(1)}」与表内最大编号 S{mx} 不符")
    if bad:
        rep.fail("C14", "机检注册表与代码不符：" + "；".join(bad) +
                        "——`ledger_schema.json` 的检查项清单与 `ledger_notes.md` 的 S/CR 段"
                        "编号表须与脚本实际报出的编号集合一致（真相源是代码；新增 S 项须同步两处）")
    else:
        rep.ok("C14", f"机检注册表一致（machine_checks {len(code['E'])} 项 · "
                      f"s_checks {len(code['S'])} 项 · cr_checks {len(code['CR'])} 项 · "
                      f"ledger_notes 编号表 S {notes_n} 行 / CR {notes_cr} 行，"
                      f"均与代码报出编号集合相符）")


def check_test_counts(rep):
    """C13：文档声明的用例数 = 脚本内实际条目数（AST 抽取，不执行）。

    治「口径漂移」——SKILL.md 文件表每轮随测试新增而更新，但 references 里的
    同一计数常年漏改（实测连续 3 轮 references/acceptance_checklist、asset_onboarding、
    ledger_notes 还停在 74 项，SKILL.md 已 83 项）。属于「声明数 vs 实际数」族
    （与 C4 同源），故独立成项。真相源 = **脚本自身**（不执行、只 AST 抽取）：

      - `test_verify_ledger.py`：`CASES` 列表字面量的元素个数。
      - `test_ledgerlib.py`：`case(...)` 调用数 + `checks` 列表元素数（`checks = [...]`
        的元素 + `checks += [...]` 的元素 + `checks.append(...)` 调用数）——与脚本末尾
        `len(CASES) + len(checks)` 的口径同源。
    """
    import ast

    def _parse(script):
        try:
            return ast.parse((ROOT / "scripts" / script).read_text(encoding="utf-8"))
        except Exception as e:                                # noqa: BLE001
            rep.warn("C13", f"无法解析 {script}：{e}")
            return None

    def _assign_list_count(tree, name):
        """`<name> = [ ... ]` 列表字面量元素数。"""
        for node in ast.walk(tree):
            if (isinstance(node, ast.Assign) and isinstance(node.value, ast.List)
                    and any(isinstance(t, ast.Name) and t.id == name for t in node.targets)):
                return len(node.value.elts)
        return None

    def _call_count(tree, fname):
        return sum(1 for n in ast.walk(tree)
                   if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                   and n.func.id == fname)

    # 断言桶口径须与该套件末尾 `total = len(CASES) + len(checks) + len(s15_checks)
    # + len(enum_checks)` 完全一致，否则「文档声明数」与「跑出来的 N/N」各说一个数
    # （读者无法判断信谁）。
    #
    # 三类桶，计数方式不同（同一现象：**append 写在辅助函数里**）：
    #   · `checks`：字面量元素（`=`/`+=`）+ 每处 `append` 各算 1（append 都在顶层直写）
    #   · `s15_checks`：append 在 `_s15_case()` 内、一次定义 N 次调用 → 按节点数只数到 2，
    #     实际执行 3 次；故改数以**辅助函数调用次数**为准（曾因此声明 132 / 实跑 135 漂移）
    #   · `enum_checks`：append 在 `_enum_unit()` 内，同上形态 → 按辅助函数调用次数计。
    #     **新增断言桶必须同时登记到这里**，否则 C13 会按旧口径少算——
    #     文档声明数与实跑数于是各说一个数，而「实跑数」还更大，漂移会被误读成
    #     「文档写多了」（方向反了：真问题是守卫漏了新桶）。
    _ACC_BUCKETS = ("checks", "s20_checks", "s39_checks", "s40_checks")
    _HELPER_BUCKETS = {"s15_checks": "_s15_case", "enum_checks": "_enum_unit",
                       "s37_checks": "_s37_case", "s20_checks": "_s20_case",
                       "s39_checks": "_s39_case", "s40_checks": "_s40_case"}

    def _ledgerlib_count(tree):
        """`case(...)` 调用数 + 断言桶元素数（按各桶的真实构造方式计）。

        **只看模块级语句，不递归进函数体**：断言桶有两种写法——模块级
        `s20_checks += [...]` / `s20_checks.append(...)`（每个都实例），以及
        `_s20_case(...)` 辅助函数（每次调用实例 1 条，已由 `_HELPER_BUCKETS`
        的调用计数承担）。若 `ast.walk` 全树，辅助函数**定义体内**的
        `s20_checks.append(...)` 会被当成实例再数一遍——实测多算 2 条
        （221 vs 运行期 219），而这 2 条是模板不是用例。
        """
        n = _call_count(tree, "case")

        def _module_level(root):
            stack = list(root.body)
            while stack:
                node = stack.pop()
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                     ast.ClassDef)):
                    continue          # 函数/类体是模板，实例由调用点产生
                yield node
                stack.extend(ast.iter_child_nodes(node))

        for node in _module_level(tree):
            if (isinstance(node, ast.Assign) and isinstance(node.value, ast.List)
                    and any(isinstance(t, ast.Name) and t.id in _ACC_BUCKETS
                            for t in node.targets)):
                n += len(node.value.elts)
            elif (isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Add)
                    and isinstance(node.target, ast.Name)
                    and node.target.id in _ACC_BUCKETS
                    and isinstance(node.value, ast.List)):
                n += len(node.value.elts)
            elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "append"
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in _ACC_BUCKETS):
                n += 1
        for _bucket, helper in _HELPER_BUCKETS.items():
            n += _call_count(tree, helper)
        return n

    # 真相源一律取**脚本自身**（AST 抽取，不执行）——与脚本末尾的计数表达式同源。
    # 形态分三类：`CASES` 列表字面量 / `case()`+`checks` / `check()` 调用数。
    # **十个套件全部纳入**：此前只核三个，其余六个（carry_forward/gen_report/
    # verify_report/init_ledger/hyp_metrics/evidence_recheck）的「N 项」靠手工维护，
    # 新增用例只改一处就会静默漂移——而声明数是读者判断「这套测试管不管用」的唯一依据。
    specs = [
        ("test_verify_ledger.py", "CASES 列表字面量元素数",
         lambda t: _assign_list_count(t, "CASES")),
        ("test_evidence_recheck.py", "CASES 列表字面量元素数",
         lambda t: _assign_list_count(t, "CASES")),
        ("test_ledgerlib.py", "case() 调用数 + checks 列表元素数",
         lambda t: _ledgerlib_count(t)),
        ("test_import_ledger.py", "case() 调用数", lambda t: _call_count(t, "case")),
        ("test_hyp_metrics.py", "case() 调用数", lambda t: _call_count(t, "case")),
        ("test_carry_forward.py", "check() 调用数", lambda t: _call_count(t, "check")),
        ("test_cross_round.py", "check() 调用数", lambda t: _call_count(t, "check")),
        ("test_export_sarif.py", "check() 调用数", lambda t: _call_count(t, "check")),
        ("test_gen_report.py", "check() 调用数", lambda t: _call_count(t, "check")),
        ("test_verify_report.py", "check() 调用数", lambda t: _call_count(t, "check")),
        ("test_init_ledger.py", "check() 调用数", lambda t: _call_count(t, "check")),
        # C 段回归：17 条判据各一个 @case 注入用例（另有 3 条元判据在 main 里，
        # 不靠数字守卫——它们校验的是「用例是否覆盖全部判据」，比数数更强）。
        ("test_verify_consistency.py", "@case 装饰器数（每个注入用例一条）",
         lambda t: _call_count(t, "case")),
        ("test_anchor_hint.py", "check() 调用数", lambda t: _call_count(t, "check")),
        ("test_render_view.py", "check() 调用数", lambda t: _call_count(t, "check")),
    ]
    # 登记缺口守卫：**盘上有、specs 里没有**的测试脚本，其「N 项」声明无人核对——
    # 新增套件忘登记时，C13 会照常 PASS，漂移从此单向下滑（与 C12「表漏登记＝
    # --only 下静默不执行」同族）。
    declared_scripts = {s for s, _how, _extract in specs}
    on_disk = {p.name for p in (ROOT / "scripts").glob("test_*.py")}
    unregistered_scripts = sorted(on_disk - declared_scripts)
    if unregistered_scripts:
        rep.warn("C13", "这些测试脚本未纳入计数核对（新增套件须登记到 check_test_counts 的 "
                        "specs，否则其「N 项」声明可与实跑数长期漂移而无人发现）："
                        + "、".join(unregistered_scripts))

    # 计数口径守卫：`test_ledgerlib.py` 末尾用 `total = len(CASES) + len(checks) + …` 自算
    # 总数，而抽取器靠 `_ACC_BUCKETS` / `_HELPER_BUCKETS` 白名单——**这是两套口径**。
    # 新增一个断言桶（如 `s37_checks`）而忘了登记，抽取器就静默少算，文档数字照着少写，
    # C13 仍 PASS（与 C12「表漏登记 ⇒ --only 静默不执行」同族）。故从 total 表达式反推
    # 「该数哪些桶」，缺登记即点名。
    #
    # **按 AST 取整个赋值表达式，不用正则单行**：总数公式常被格式化成跨多行（括号续行），
    # `^total\s*=\s*(.+)$` 只吃到第一行物理文本 → `_want` 偏小 → `_gap` 恒空 → 守卫静默
    # 失效（实测：把公式换行写成 `(len(CASES) + … ` 后，漏登的 `s20_checks` 一次都没报）。
    _tl = read(ROOT / "scripts" / "test_ledgerlib.py")
    _want = set()
    try:
        _tl_tree = ast.parse(_tl)
    except SyntaxError:
        _tl_tree = None
    if _tl_tree is not None:
        for _n in ast.walk(_tl_tree):
            if not (isinstance(_n, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == "total" for t in _n.targets)):
                continue
            for _c in ast.walk(_n.value):
                if (isinstance(_c, ast.Call) and isinstance(_c.func, ast.Name)
                        and _c.func.id == "len" and len(_c.args) == 1
                        and isinstance(_c.args[0], ast.Name)):
                    _want.add(_c.args[0].id)
            break
    if _want:
        _have = {"CASES"} | set(_ACC_BUCKETS) | set(_HELPER_BUCKETS)
        _gap = sorted(_want - _have)
        if _gap:
            rep.warn("C13", f"`test_ledgerlib.py` 的总数公式含 {_gap}，但抽取器的桶白名单未登记"
                            f"——该桶的用例不会被计入，文档数字可长期少写而 C13 仍 PASS")

    results = []                                              # [(脚本名, 实际数)]
    for script, _how, extract in specs:
        tree = _parse(script)
        if tree is None:
            continue
        try:
            actual = extract(tree)
        except Exception as e:                                # noqa: BLE001
            rep.warn("C13", f"{script} 计数抽取失败：{e}")
            continue
        if actual is None:
            rep.warn("C13", f"{script} 未找到可计数结构——测试计数无法核对")
        else:
            results.append((script, actual))

    if not results:
        return
    # 文档只读一次（`read()` 走扫描表），且**先按子串预筛再上正则**：13 个套件 × 22 份
    # 文档的 `finditer` 是 71MB 扫描量，而绝大多数文档根本不含该脚本名。
    files = [(f, read(f))
             for f in [ROOT / "SKILL.md"] + sorted((ROOT / "references").glob("*.md"))]
    drift = []
    for script, actual in results:
        for f, txt in files:
            if script not in txt:                             # 子串预筛，无该名直接跳过
                continue
            for m in re.finditer(re.escape(script), txt):
                seg = txt[m.end(): m.end() + 80]
                n = re.search(r"(\d+)\s*项", seg)
                if n and int(n.group(1)) != actual:
                    drift.append(f"{f.name} 声明 {script} {n.group(1)} 项（实际 {actual}）")
    if drift:
        rep.warn("C13", "测试用例数漂移：" + "；".join(drift) + "——文档声明数须与脚本同步")
    else:
        rep.ok("C13", "测试用例数一致（"
                      + "；".join(f"{s} {a} 项" for s, a in results) + "，全部声明处相符）")


def _artifact_units():
    """C15 的工件真相源：数据文件 → [(单位名, 实际数)]。

    登记结构：能直接数出「模块数 / 类数」两个量的 json（真值表 / 清单）。
    新增工件在此登记一行即可，判定逻辑不随工件数量变化。
    """
    out = []
    for rel in ("references/range_pikachu.json",):
        p = ROOT / rel
        if not p.exists():
            continue
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except Exception:                                     # noqa: BLE001
            continue
        mods = d.get("modules") or []
        if mods:
            out.append((p, [("模块", len(mods)),
                            ("类", len({str(m.get("class")) for m in mods}))]))
    return out


def check_artifact_counts(rep):
    """C15：工件数据一致性（数据文件的实际条目数 == 文档声明数）。

    根因：真值表 `range_pikachu.json` 实际 **39 模块 / 15 类**，而 SKILL.md 文件表、
    SKILL.md §7 与 `known_vuln_range.md` 三处都写「**14 类**」——连续多轮未被发现。
    C12/C13/C14 覆盖的是「**代码 ↔ 文档**」（编号、用例数、注册表），没有一条核对
    「**数据文件 ↔ 文档**」；而文档里的数据说明（「39 模块 / N 类」）正是读者与报告
    直接引用的事实。

    真相源取**数据文件本身**（与 C12/C13/C14 同口径：不取文档、不取上一版记忆）。
    """
    specs = _artifact_units()
    if not specs:
        rep.warn("C15", "无可核对的工件数据文件（如 references/range_pikachu.json），跳过")
        return
    pat = re.compile(r"(\d+)\s*个?(?:已知漏洞)?模块\s*[/（(]?\s*(\d+)\s*类")
    files = [ROOT / "SKILL.md"] + sorted((ROOT / "references").glob("*.md"))
    drift, checked = [], 0
    for path, units in specs:
        want = dict(units)
        for f in files:
            if not f.exists():
                continue
            for m in pat.finditer(f.read_text(encoding="utf-8")):
                checked += 1
                if int(m.group(1)) != want["模块"] or int(m.group(2)) != want["类"]:
                    drift.append(f"{f.name}: 「{m.group(1)} 模块 / {m.group(2)} 类」"
                                 f"（实际 {want['模块']} 模块 / {want['类']} 类）")
    if drift:
        rep.warn("C15", "工件数据声明漂移：" + "；".join(drift) +
                        "——文档里的数据说明须与数据文件实际条目数一致"
                        "（真相源是数据文件，不是上一版文档；改数据后须同步全部引用处）")
    elif checked:
        rep.ok("C15", f"工件数据声明一致（{checked} 处声明与数据文件相符："
                      + "；".join(f"{p.name} " + " / ".join(f"{n} {v}" for n, v in u)
                                  for p, u in specs) + "）")
    else:
        rep.warn("C15", "文档中未找到可核对的工件数据声明形态（如「N 模块 / M 类」），跳过")


def check_judgement_coverage(rep):
    """C16：判据可信度——每条注册的判据至少被一个测试夹具断言「它会报」。

    C13 数的是**用例条数**，不数**覆盖了哪些编号**：于是存在一种最安静的盲区——
    判据已进注册表、代码里能跑到、用例总数也在涨，但它从未被任何断言证明过会报。
    在真实台账上「零触发」时更无法区分两种情形：「判据正确而数据干净」与
    「判据写错/前提永不成立」。实测曾出现 S16 同时满足「零测试断言 + 真实数据
    零触发」，其检出能力完全未知。

    判据（形态守卫，不做语义猜测）：
      · 注册全集 = `ledger_schema.json` 的 `machine_checks` / `s_checks` / `cr_checks` 键
        （与 C14 同一真相源，不另建一份清单）；
      · 断言集合 = 全部 `scripts/test_*.py` 中**引号包裹的纯编号字面量**（如 `"S12"`）。
        只认字面量——用例标题里的 `S29-11` 是标签不是断言，不能算覆盖；
      · 差集非空 → WARN 逐项点名（可动作：补一个夹具；故不设 FAIL）。
    """
    schema_p = ROOT / "references" / "ledger_schema.json"
    if not schema_p.exists():
        rep.warn("C16", "ledger_schema.json 不存在——判据覆盖守卫无对象")
        return
    try:
        d = json.loads(schema_p.read_text(encoding="utf-8"))
    except Exception as e:                                   # noqa: BLE001
        rep.warn("C16", f"ledger_schema.json 解析失败：{e}")
        return
    registered = []
    for sec in ("machine_checks", "s_checks", "cr_checks"):
        for k in (d.get(sec) or {}):
            # 只收判据编号键：注册表里还有 `quick_mode`、`_desc` 这类非编号元数据，
            # 它们是配置说明不是判据，不能要求有断言。
            if re.fullmatch(r"(E\d+b?|S\d+|CR\d+)", str(k)):
                registered.append(str(k))
    if not registered:
        rep.warn("C16", "注册表为空——无法判定判据覆盖")
        return
    asserted = set()
    # 证据有两个来源，都算「该判据被证明会报」：
    #   ① `test_*.py` 的断言（夹具 → 期望报出）；
    #   ② `gate_drill.py` 的 DRILLS 期望值（往真实台账副本注入已知缺陷 → 期望报出），
    #      这是更强的一种证明——它跑的是真实台账形态。S0（渲染漂移）只有这一类证据。
    evidence_files = sorted((ROOT / "scripts").glob("test_*.py")) + \
        [ROOT / "scripts" / "gate_drill.py"]
    for p in evidence_files:
        if not p.exists():
            continue
        txt = p.read_text(encoding="utf-8", errors="replace")
        # 纯编号字面量；`"=E1"` 是「精确段头」断言语法（E1 与 E10 前缀冲突时的写法），
        # 同样算覆盖——否则补了断言反而被守卫判成没补。
        asserted |= set(re.findall(r'["\']=?((?:E\d+b?|S\d+|CR\d+))["\']', txt))

    def _k(x):
        m = re.match(r"([A-Z]+)(\d+)", x)
        return (m.group(1), int(m.group(2))) if m else (x, 0)

    missing = sorted(set(registered) - asserted, key=_k)
    if missing:
        rep.warn("C16", f"{len(missing)}/{len(registered)} 条注册判据无任何测试断言："
                        f"{'、'.join(missing)}——「有夹具断言它会报」是判据可信度的唯一证据；"
                        f"C13 只数用例条数，不数覆盖了哪些编号，"
                        f"故这类缺口不会被任何其他守卫发现")
    else:
        rep.ok("C16", f"判据覆盖完整：{len(registered)} 条注册判据（E/S/CR）均被测试断言引用")


def check_bare_playbook_refs(rep, real):
    """C17：代码块内**裸写**的 playbook 名必须真实存在。

    C1 的正则锚在反引号上（`` `xxx-yyy` ``），而资产模板把「不变量 → playbook」
    的映射写在 ``` 代码块里、不带反引号（`I4 … → authbypass-authentication-flaws`）。
    于是整个模板库的 playbook 引用从未被任何判据检验过：实测 5 个模板文件里
    29 处写成 `auth-bypass-…`，而 `_index.md` 路由总表写的是 `authbypass-…`
    ——同一条事实两种写法，agent 照模板 `Skill()` 必然加载失败，失败后极可能
    直接跳过整个类（认证绕过族覆盖 20 个不变量）。

    判据（形态守卫，与 C1 共用 `SKILL_KW` 与真实目录集合，不另建词表）：
      · 只扫 ``` 代码块内的裸写（散文里的反引号反例仍归 C1，避免两套口径打架）；
      · 形态：≥3 段 kebab + 长度 ≥12 + 含漏洞类关键词（真实 playbook 名最短 3 段）；
      · 命中且不在真实 skill 目录、不在 BARE_EXEMPT → FAIL。
        这是硬错误不是提示：照抄必加载失败，且失败是静默的（agent 会自行降级为「该类不适用」）。
    """
    fenced = _re.compile(r"```[^\n]*\n(.*?)```", _re.S)
    tok = _re.compile(r"\b([a-z][a-z0-9]*(?:-[a-z0-9]+){2,})\b")
    bad = {}
    for f in all_md():
        for blk in fenced.findall(read(f)):
            for m in set(tok.findall(blk)):
                if m in real or m in NOT_SKILL or m in BARE_EXEMPT or m in PTR_DISABLED:
                    continue
                if len(m) < 12 or m.count("-") < 2:
                    continue
                if not SKILL_KW.search(m):
                    continue
                bad.setdefault(m, []).append(f"{rel_of(f)}（代码块内裸写）")
    if bad:
        for k, v in sorted(bad.items(), key=lambda x: -len(x[1])):
            rep.fail("C17", f"代码块内裸写的 playbook 名 `{k}` 不存在（{len(v)} 个文件命中："
                            f"{'、'.join(sorted(set(v))[:4])}）——反引号内的同名串由 C1 管，"
                            f"代码块内裸写是 C1 正则的盲区：agent 照模板加载会失败，"
                            f"且失败是静默的（会自行降级为「该类不适用」）")
    else:
        rep.ok("C17", "代码块内裸写的 playbook 名均真实存在")


_RANGE_HIST_RE = re.compile(r"原|曾|此前|长期|历史|迁移|已重排|早期|旧")


def _hist_exempt(line: str, pos: int, window: int = 18) -> bool:
    """仅在**匹配点前 18 字窗口**内找历史标记——整行豁免会被同行的无关词误吞。

    实测：`SKILL.md:62` 有「账本**原**语」、`gate_registry.md:19` 有「**迁移**期不留门禁真空」、
    `field_findings.md:182` 有「**原**、**长期**并跑」——三处都在同一行，但都不是在讲过去的
    编号布局，整行豁免会让真实漂移（S1–S28 / S1–S32 /「S 段 32 项」）静默归零。
    """
    return bool(_RANGE_HIST_RE.search(line[max(0, pos - window):pos]))


def check_range_declarations(rep):
    """C19：文档里的编号范围 / 项数声明 == 注册表实际（E/S/CR 三族同一条纪律）。

    根因：C12 只守 C 族的 `C1–C<n>`，C14 守 schema 键集合 ↔ 代码编号，但**散文里的范围串
    与计数**两不管——C14 比的是键，`S1–S32` 不是键。实测 S 段已跑到 S33，文档仍有 6 处写
    `S1–S32` / `S1–S28` / 「S 段 32 项」。同一条纪律只对一个族生效，另两个族就是静默漏。

    判据（形态同 C12，覆盖三族；真相源 = `ledger_schema.json` 的注册键）：
      ① 范围 `Xa–Xb`：上界须等于该族最大编号（起界不管——`E0–E25` 与 `S1–S33` 都合法，
         S0 是独立渲染守卫，允许不并入区间）；
      ② 计数 `X 段…N 项` 与「范围…共 N 项」：N 须等于该族注册项数（含 E3b 这类带后缀项）。
    历史陈述豁免：匹配点**前 18 字**内含 原/曾/此前/长期/历史/迁移/已重排/早期/旧——那是在讲
    过去的编号布局（「长期只有 E0–E23」「原 S8–S12 已重排为 S7–S11」），不是声称当前全集。
    豁免必须局部（见 `_hist_exempt`）：整行豁免会被同行无关词误吞。
    """
    sp = ROOT / "references" / "ledger_schema.json"
    if not sp.exists():
        rep.warn("C19", "ledger_schema.json 不存在——范围声明无真相源可对")
        return
    try:
        sch = json.loads(sp.read_text(encoding="utf-8"))
    except Exception as e:                                    # noqa: BLE001
        rep.warn("C19", f"ledger_schema.json 解析失败：{e}")
        return
    fam = {}
    for pre, key in (("E", "machine_checks"), ("S", "s_checks"), ("CR", "cr_checks")):
        sect = sch.get(key) or {}
        keys = [k for k in sect if re.fullmatch(rf"{pre}\d+[a-z]?", k)]
        if not keys:
            continue
        fam[pre] = (max(int(re.sub(r"\D", "", k) or 0) for k in keys), len(keys))
    if not fam:
        rep.warn("C19", "ledger_schema.json 无 E/S/CR 注册键，跳过")
        return
    docs = [ROOT / "SKILL.md"] + sorted((ROOT / "references").rglob("*.md")) + list(expert_mds())
    bad = []
    for f in docs:
        if not f.exists():
            continue
        for ln, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            for pre, (mx, cnt) in fam.items():
                for m in re.finditer(rf"{pre}(\d+)[a-z]?\s*[–—\-~]\s*{pre}(\d+)", line):
                    if _hist_exempt(line, m.start()):
                        continue
                    if int(m.group(2)) != mx:
                        bad.append(f"{f.name}:{ln} 「{m.group(0)}」上界应为 {pre}{mx}")
                for m in re.finditer(rf"{pre}\s*段[^。\n]{{0,24}}?(\d+)\s*项", line):
                    if _hist_exempt(line, m.start()):
                        continue
                    if int(m.group(1)) != cnt:
                        bad.append(f"{f.name}:{ln} 「{pre} 段 {m.group(1)} 项」应为 {cnt} 项")
                for m in re.finditer(
                        rf"{pre}\d+[a-z]?\s*[–—\-~]\s*[A-Z]*\d+[a-z]?[^。\n]{{0,14}}?共\s*(\d+)\s*项",
                        line):
                    if _hist_exempt(line, m.start()):
                        continue
                    if int(m.group(1)) != cnt:
                        bad.append(f"{f.name}:{ln} 「{m.group(0)[:24]}…」应为 {cnt} 项")
    bad = list(dict.fromkeys(bad))
    if bad:
        rep.fail("C19", "文档的范围/项数声明与注册表不符：" + "；".join(bad[:12]) +
                        ("…" if len(bad) > 12 else "") +
                        "——真相源是 `ledger_schema.json` 的 machine_checks/s_checks/cr_checks，"
                        "改检查项后须同步所有引用处（同 C12 对 C 族的要求）")
    else:
        rep.ok("C19", "范围/项数声明一致（" + " · ".join(
            f"{pre}≤{mx}({cnt} 项)" for pre, (mx, cnt) in sorted(fam.items())) + "）")


def check_invariant_routes(rep, real):
    """C20：不变量路由表 == 各资产模板的渲染结果（防手改 / 防幽灵路由）。

    根因：`_index.md` 的「不变量 → playbook 路由总表」与五个模板里的不变量定义行是
    **同一批路由的两处手写副本**。实测总表 135 条、模板定义 167 条：43 条模板有而总表
    无（其中 3 条连行内出口都没有），20 条总表有而模板根本不产出（永远不可能命中），
    另有 20 条模板路由落在「logic_vuln.md(L 类)」泛指上——agent 照抄 `Skill()` 会静默
    失败或退化成「不知道测什么」。

    判据（真相源 = 模板定义行，总表只是渲染产物）：
      ① 把模板渲染成表，与 `_index.md` 标记区块逐字比对；不等即 FAIL（= 手改总表，
         或改了模板忘渲染）
      ② 每条不变量必须有路由出口；无出口即 FAIL（该不变量在实战中等于没写）
      ③ 每个路由目标必须是真实 skill 目录（或显式 references/ 文档）；假目标即 FAIL
          （`android-*` 这类通配、已改名 skill、拼写漂移都算）
      ④ 路由落在泛指文档而非具名 playbook → WARN（可执行性差，但不阻断）
    """
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        import render_routes as RR
    except Exception as e:  # pragma: no cover - 环境异常时降级为 WARN
        rep.warn("C20", f"无法加载 render_routes（{e}），跳过不变量路由核验")
        return

    data = RR.collect()
    if not data:
        rep.fail("C20", "五个资产模板里一条不变量定义都没解析到——模板格式变了？"
                        "（定义行须为 `<id> 描述 (CWE-xxx) → playbook`）")
        return

    idx_text = RR.INDEX.read_text(encoding="utf-8")
    if RR.BEGIN not in idx_text or RR.END not in idx_text:
        rep.fail("C20", "`_index.md` 缺少 ROUTES 标记区块，路由总表无法渲染比对")
        return
    cur = idx_text.split(RR.BEGIN, 1)[1].split(RR.END, 1)[0]
    exp = RR.render_block(data).split(RR.BEGIN, 1)[1].split(RR.END, 1)[0]
    drift = cur.strip() != exp.strip()

    no_exit = [i for i, v in data.items() if not v["routes"]]
    bad_tgt = sorted({f"{i}→{t}" for i, v in data.items() for t in v["routes"]
                      if not t.startswith("references/") and not t.endswith(".md")
                      and real and t not in real})
    doc_only = sorted({i for i, v in data.items()
                       if v["routes"] and all(t.startswith("references/") or t.endswith(".md")
                                              for t in v["routes"])})

    msg = (f"{len(data)} 条不变量 · 路由目标 "
           f"{sum(len(v['routes']) for v in data.values())} 处")
    bad = []
    if drift:
        bad.append("路由总表与模板渲染不一致（疑似手改）——真相源是五个资产模板的不变量"
                   "定义行，改完模板跑 `python scripts/render_routes.py --write` 重新渲染")
    if no_exit:
        bad.append("无路由出口：" + "、".join(no_exit[:8]) +
                   "（该不变量在实战中等于没写，agent 不知道加载哪个 playbook）")
    if bad_tgt:
        bad.append("路由目标不存在：" + "、".join(bad_tgt[:8]) +
                   "（照抄 `Skill()` 会静默失败或降级为「不适用」）")
    if bad:
        rep.fail("C20", "不变量路由不完整——" + "；".join(bad))
    else:
        rep.ok("C20", f"不变量路由表与模板一致（{msg}，零幽灵路由）")

    if doc_only:
        rep.warn("C20", "以下不变量的路由落在泛指文档而非具名 playbook（可执行性差）："
                        + "、".join(doc_only[:8]))


def check_std_maps(rep, real):
    """C21：ASVS/WSTG 映射表的键 == 真实 skill 名（否则覆盖率恒低 + 有章恒沉默）。

    根因：`asvs_map.json` / `wstg_map.json` 的 `playbooks` 键写的是**漏洞能力名**
    （`xxe` / `jwt` / `cache-poisoning` / `logic_vuln`），而 `std_coverage` 拿台账里的
    **真实 skill 名**去查表——两套词汇表对不上，导致：①台账按真名记账反被报
    `unmapped`；②仅由死键映射的章（ASVS `V7`、WSTG `WSTG-CRYP`/`WSTG-ERRH`）
    永远统计不到，S31/S32 恒沉默；③连已弃用名 `business-logic-vuln` 都还当活键。

    判据：
      ① 每个 `playbooks` 键都必须是真实 skill 目录名 → FAIL
      ② 每一章/类目都必须至少有一个真实 playbook 映射，或在 `blackbox_na` /
         `uncovered` 里显式声明 → FAIL（恒沉默章）
      ③ `uncovered` 的每一条都要有非空说明（「没有 playbook」必须交代往哪走）→ FAIL
    """
    for fn, label in (("asvs_map.json", "ASVS"), ("wstg_map.json", "WSTG")):
        p = ROOT / "references" / fn
        if not p.exists():
            rep.fail("C21", f"缺 `references/{fn}`——{label} 覆盖率无从算")
            continue
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except Exception as e:
            rep.fail("C21", f"`references/{fn}` 解析失败：{e}")
            continue
        pb = d.get("playbooks") or {}
        chapters = set(d.get("chapters") or {})
        na = set((d.get("blackbox_na") or {}).get("chapters") or ())
        unc = d.get("uncovered") or {}
        unc_items = unc.get("items") or {}
        bad = []
        if real:
            dead = sorted(k for k in pb if k not in real)
            if dead:
                bad.append(f"{len(dead)} 个键不是真实 skill 名（{('、'.join(dead[:8]))}"
                           f"{'…' if len(dead) > 8 else ''}）——键写能力名/别名会让台账按真名"
                           f"记账时报 unmapped，覆盖率恒低")
        live = set()
        for v in pb.values():
            live |= set(v)
        unc_ch = set()
        for v in unc_items.values():
            unc_ch |= set(v)
        orphan = sorted(chapters - live - na - unc_ch)
        if orphan:
            bad.append(f"{len(orphan)} 项恒沉默（无任何真实 playbook 映射、且不在 "
                       f"blackbox_na/uncovered）：{('、'.join(orphan[:8]))}")
        blank = sorted(k for k, v in unc_items.items() if not str(v).strip())
        if blank:
            bad.append(f"uncovered 条目缺说明：{'、'.join(blank[:6])}——「没有 playbook」"
                       f"必须写明该往哪条真实 playbook 归")
        if bad:
            rep.fail("C21", f"{label} 映射表不自洽——" + "；".join(bad))
        else:
            rep.ok("C21", f"{label} 映射表自洽（{len(pb)} 个 playbook 键均为真实 skill 名 · "
                          f"{len(chapters)} 项全部可达 · uncovered {len(unc_items)} 条已交代）")


# 脱敏判定**不在这里实现**——`scripts/redaction.py` 是唯一实现（写入端 `harvest_cp5`
# 与校验端 C22 共用）。此前两侧各写一套正则，已经分叉成「写入端 7 个尾缀 / 校验端 9 个
# 尾缀加边界守卫」：写入端漏换的域名，校验端也扫不出，而两侧都以为自己守住了。
def _redaction():
    if getattr(_redaction, "_m", None) is None:
        sys.path.insert(0, str(ROOT / "scripts"))
        import redaction
        _redaction._m = redaction
    return _redaction._m


# 「某 CP 声明了机检」的书写形态：`机检：E17` / `**机检：S36**` / `**机器校验（E7）**` /
# `机器校验**：`verify_ledger.py` **E11 判 FAIL**`——三种都在用，故锚在「机检|机器校验」
# 这两个词 + 其后 60 字符内**最近**的编号，而不是锚在标点形态（形态会漂，词不会）。
CP_DECL_RE = re.compile(r"(?:机检|机器校验)[^\n]{0,60}?\b([ESC]R?\d+b?)\b")
CP_SK_HEAD_RE = re.compile(r"^\s*-\s*\*\*CP(\d)")
CP_CK_HEAD_RE = re.compile(r"^##\s*CP(\d)")


def _cp_blocks(text, head_re):
    """按段头切块 → `{cp 序号: 该段全文}`（段头到下一个同形态段头为止）。"""
    blocks, cur, buf = {}, None, []
    for ln in text.splitlines():
        m = head_re.match(ln)
        if m:
            if cur is not None:
                blocks[cur] = "\n".join(buf)
            cur, buf = int(m.group(1)), [ln]
        elif cur is not None:
            buf.append(ln)
    if cur is not None:
        blocks[cur] = "\n".join(buf)
    return blocks


def check_cp_gate_coverage(rep):
    """C23：八检查点的「机检」声明必须兑现——**声明的门禁得真的存在**。

    根因：CP0–CP8 是让「想到这个思路」变成强制动作的机制，而机器判据是它唯一无法
    被跳过的部分。但「某个检查点有没有机检」这件事本身无人守：
      · 文档写着 `机检：E17`，而 E17 被改名/删除 → 读者以为有人盯着，实际没有人；
      · 反过来，有人改行文时把「机检：E17」一句删掉 → 该检查点静默退回纯纪律，
        E17 照跑（别的台账也会触发它），于是没有任何输出能暴露这件事。
    本判据只判两件事（都零误报）：
      ① 声明了机检的 CPn，`机检` 后那个编号必须在 `ledger_schema.json` 的注册表里
         （machine_checks / s_checks / cr_checks 的键）——防止文档指向不存在的判据；
      ② 没声明机检的 CPn，必须在 `references/checkpoints.md` 的对应段里写明
         **不可机检**及原因——否则 WARN（防静默退回纯纪律）。
    锚点失效时报「锚点失效」而不是「内容漂移」（两者修法完全不同）。

    不判「判据够不够严」——那是 C16 的活。
    """
    sk_p = ROOT / "SKILL.md"
    ck_p = ROOT / "references" / "checkpoints.md"
    sk, ck = read(sk_p), read(ck_p)
    # 作用域：只取 §1.1b 段（CP 检查点的定义处）。不限定会在 §5 的「CP5 条目…」
    # 一类引用句里抓到另一批 CP 串，把正文引用误当定义。
    m = re.search(r"###\s*1\.1b.*?(?=^##\s)", sk, re.S | re.M)
    if not m:
        rep.warn("C23", "锚点失效：SKILL.md 未找到 `### 1.1b` 段——CP 机检声明无法抽取"
                        "（这是锚点失效，不是内容漂移：改了标题就同步改这里）")
        return
    sk_blocks = _cp_blocks(m.group(0), CP_SK_HEAD_RE)
    if not sk_blocks:
        rep.warn("C23", "锚点失效：`### 1.1b` 段内未抽到任何 `- **CPn` 形式的段头"
                        "（书写形态改了？判据锚在形态上，改形态须同步改 C23）")
        return
    ck_blocks = _cp_blocks(ck, CP_CK_HEAD_RE)

    def _known_codes():
        try:
            d = json.loads(read(ROOT / "references" / "ledger_schema.json"))
        except Exception:                                     # noqa: BLE001
            return None
        out = set()
        for sec in ("machine_checks", "s_checks", "cr_checks"):
            for k in (d.get(sec) or {}):
                if re.fullmatch(r"(E\d+b?|S\d+|CR\d+)", str(k)):
                    out.add(str(k))
        return out

    known = _known_codes()
    if not known:
        rep.warn("C23", "判据注册表为空或不可解析——CP 机检声明无法核对（不许当 PASS）")
        return
    # E→S 对等映射（真相源＝`verify_parity.PARITY_MAP`，不另抄一份）：用于第 ③ 条判定。
    try:
        import verify_parity as _VP
        _pmap = dict(_VP.PARITY_MAP)
    except Exception:                                         # noqa: BLE001
        _pmap = {}
    dangling, no_gate, misplaced = [], [], []
    for n in sorted(sk_blocks):
        # checkpoints.md 的细则段一并看：同一检查点常在 SKILL.md 只留索引、
        # 机检写在 references 里（CP5/CP6 均如此）。
        blob = sk_blocks[n] + "\n" + (ck_blocks.get(n) or "")
        decl = {c for c in CP_DECL_RE.findall(blob)}
        if decl:
            missing = sorted(c for c in decl if c not in known)
            if missing:
                dangling.append((n, missing))
            # ③ 声明的编号若属 **Markdown 兼容路径**（E 段）而该 CP 没同时声明它在 S 段的
            # 对应编号 → 机检挂在**默认不执行**的路径上：有 `ledger.json` 的台账会收起 E 段，
            # 输出里根本不会出现该段，而本判据只核「编号存在」，照样 PASS。
            # 实测（5 份真实台账）：CP2–CP7 六条全挂 E 编号（E3/E4/E5/E11/E7/E17/E18），
            # 六条机检从未在真实数据上执行——与 CP0 曾错挂 E2 是同族，只是面更大。
            for e in decl:
                s = _pmap.get(e)
                if s and s not in decl:
                    misplaced.append((n, e, s))
        elif "不可机检" not in (ck_blocks.get(n) or ""):
            no_gate.append(n)
    if dangling:
        rep.fail("C23", "CP 声明的机检判据在注册表里不存在："
                        + "；".join(f"CP{n} → {'、'.join(c)}" for n, c in dangling)
                        + "——文档承诺「这里有人守着」，实际没有；读者不会去核注册表")
    if misplaced:
        rep.warn("C23", "CP 把机检声明挂在 **Markdown 兼容路径**（E 段）上，而这些编号在"
                        "结构化台账（有 `ledger.json`）下默认收起——真实台账里该检查点的机检"
                        "一次都不会执行，报告却照样写 FAIL 0："
                        + "；".join(f"CP{n}：{e}→应声明 {s}" for n, e, s in misplaced)
                        + "。改法：声明 S 编号（可括注「Markdown 路径为 Exx」）")
    if no_gate:
        rep.warn("C23", f"{len(no_gate)} 个检查点既无机检声明也未记录不可机检原因："
                        f"{'、'.join('CP' + str(n) for n in no_gate)}——"
                        f"该检查点随时可静默退回纯纪律（改行文时删掉一句「机检：X」即可，"
                        f"而 X 照跑、无任何输出暴露）；要么补机检，要么在 "
                        f"`references/checkpoints.md` 对应段写明「不可机检」及原因")
    if not dangling and not no_gate and not misplaced:
        rep.ok("C23", f"{len(sk_blocks)} 个检查点的机检声明均已兑现"
                      f"（声明的编号全部在注册表、且挂在默认路径会执行的段上；"
                      f"未声明的已记录不可机检原因）")


def check_redaction(rep):
    """C22：skill 目录不得沉淀客户资产名。

    根因：`references/roadmap_candidates.md` 由 `harvest_cp5.py` 从各台账 CP5 的
    「形态 @ URL」列自动生成——**每跑一次回流就往 skill 里多写一批客户主机名**。
    这不是笔误而是机制，且直接违反 §0.2 🔴4「禁止私自保留…资产清单」：skill 每次
    被加载，就在扩散客户资产名。

    判据（`references/redaction_policy.json` 为输入）：
      ① 客户根域下的**子域**（`x.corp.example.com`）→ FAIL（附 文件:行号）
      ② 白名单外的**未知公网域名** → WARN（不 FAIL）——新客户首次沉淀时的提示，
         且文档里合法引用的厂商站点不可能被穷举，FAIL 会变成永久噪声
      ③ 根域单独出现（`corp.example.com`）不判——它常是「尾缀不算授权」的反例
      ④ `example.*` / 负例域（`corp.example.com.evil.com`）/ 私网 → 静默通过
      ⑤ policy 文件自身豁免（它必须写出根域清单）
    """
    p = ROOT / "references" / "redaction_policy.json"
    if not p.exists():
        rep.fail("C22", "缺 `references/redaction_policy.json`——脱敏守卫无输入，等于不设防")
        return
    try:
        pol = json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:
        rep.fail("C22", f"`references/redaction_policy.json` 解析失败：{e}")
        return
    roots = [x.lower() for x in (pol.get("client_root_domains") or ())]
    if not roots:
        rep.fail("C22", "`client_root_domains` 为空——守卫会放过一切，形同虚设")
        return
    RD = _redaction()

    files = [ROOT / "SKILL.md"]
    for pat in ("*.md", "*.json"):
        files += sorted((ROOT / "references").glob(pat))
    files += sorted((ROOT / "scripts").glob("*.py"))
    self_path = Path(__file__).resolve()
    leaks, unknown = [], []
    for f in files:
        if not f.exists() or f == p or f.resolve() == self_path:
            continue
        try:
            txt = read(f)
        except Exception:
            continue
        if not txt:
            continue
        # 测试夹具里 `a.com` 这类**假域名占位**是正当的（用来构造反例），不报「未知公网域名」
        # WARN，否则告警位被占满。但跳过只作用于这一档——**客户子域照旧判 FAIL**：
        # 夹具里写客户真实域名同样是泄漏（实测本套件自己的 `redact_hosts` 用例就踩过）。
        is_fixture = f.name.startswith("test_")
        for ln, line in enumerate(txt.splitlines(), 1):
            # `%2F` 是 URL 编码的 `/`：先归一成 `/` 再扫，否则 `%2F%2Fexample.org`
            # 会把编码尾巴拼进域名（实测得到 `2Fexample.org`，白名单全部失效）。
            probe = line.replace("%2F", "/").replace("%2f", "/")
            for m in RD.HOST_RE.finditer(probe):
                h = m.group(0).lower()
                rel = f.relative_to(ROOT).as_posix()
                kind = RD.classify_host(h, pol)
                if kind == "client":
                    leaks.append(f"{rel}:{ln} {h}")
                elif kind == "root" or is_fixture:
                    # 根域单独出现 = 「尾缀不算授权」的反例；测试夹具用假域名是正当的
                    continue
                elif kind in ("public", "negative", "reserved"):
                    continue
                else:
                    unknown.append(f"{rel}:{ln} {h}")

    if leaks:
        rep.fail("C22", f"skill 内沉淀了 {len(leaks)} 处客户资产名（违 🔴4）——"
                        f"写进 skill 的文档会随每次加载扩散：{'；'.join(leaks[:6])}"
                        f"{'…' if len(leaks) > 6 else ''}")
    else:
        rep.ok("C22", f"{len(roots)} 个客户根域零命中（候选清单由 harvest_cp5 写入端脱敏）")
    if unknown:
        rep.warn("C22", f"{len(unknown)} 处非白名单公网域名待确认（可能正常文档引用，也可能是"
                        f"新客户首次沉淀）：{'；'.join(sorted(set(unknown))[:5])}"
                        f"{'…' if len(unknown) > 5 else ''}")


def _e_dep_closure(src):
    """从 verify_ledger.py 源码静态推导「依赖 coverage.md 的 E 判据」集合。

    做法：切出 `run_checks()` 里 `if cov.exists():` 之后的块，收集块内直接出现的
    `E<数字>` 字面量；再对该块调用的每个 `check_*` / `_check_*` 函数做**传递闭包**
    （检查函数常再调 `_check_fp_and_state` 这类二层函数，只扫第一层会漏 E5）。
    只认 E 判据；S/CR 判据的触发条件与 coverage.md 无关。
    """
    lines = src.splitlines()
    funcs, cur, buf = {}, None, []
    for l in lines:
        m = _re.match(r"^def (\w+)\(", l)
        if m:
            if cur:
                funcs[cur] = buf
            cur, buf = m.group(1), [l]
        elif cur is not None:
            buf.append(l)
    if cur:
        funcs[cur] = buf
    seg = funcs.get("run_checks")
    if not seg:
        return None
    start = next((i for i, l in enumerate(seg) if "if cov.exists():" in l), None)
    if start is None:
        return None
    blk = seg[start:]

    ids = set(_re.findall(r"[\"'](E[0-9]{1,2}b?)[\"']", "\n".join(blk)))
    seen, stack = set(), [m.group(1) for l in blk
                          for m in _re.finditer(r"\b(_?check_\w+)\s*\(", l)]
    while stack:
        f = stack.pop()
        if f in seen or f not in funcs:
            continue
        seen.add(f)
        body = "\n".join(funcs[f])
        ids.update(_re.findall(r"[\"'](E[0-9]{1,2}b?)[\"']", body))
        stack.extend(m.group(1) for m in _re.finditer(r"\b(_?check_\w+)\s*\(", body)
                     if m.group(1) not in seen)
    return ids


def check_coverage_skip_list(rep):
    """C24：`COVERAGE_REQUIRED_CHECKS` 须与「实际依赖 coverage.md 的判据」严格相等。

    根因：`run_checks()` 用 `if cov.exists():` 把整段矩阵/序列/指纹检查包起来，台账
    文件名一漂（写过 `资产覆盖矩阵.md` 而非 `coverage.md`），二十余项判定**一条都不
    执行**，输出只剩 `FAIL 1 / PASS 3`——「未执行」和「执行后通过」在计数上不可分，
    覆盖幻觉由此成立。修法是在缺文件时把清单原样打出来；本判据守的是那张清单本身
    别与实际代码脱钩：新增一条 E 判据却忘了登记，缺文件时它仍会静默消失。
    """
    vl = ROOT / "scripts" / "verify_ledger.py"
    if not vl.exists():
        rep.warn("C24", f"找不到 {vl}，跳过（注入隔离环境以真实路径为准）")
        return
    src = vl.read_text(encoding="utf-8")
    m = _re.search(r"COVERAGE_REQUIRED_CHECKS\s*=\s*\((.*?)\)", src, _re.S)
    if not m:
        rep.fail("C24", "verify_ledger.py 缺 `COVERAGE_REQUIRED_CHECKS` 常量——缺 coverage.md 时"
                        "被跳过判据无法枚举，门禁失效会静默")
        return
    declared = set(_re.findall(r"[\"']([A-Za-z0-9]+)[\"']", m.group(1)))

    derived = _e_dep_closure(src)
    if derived is None:
        rep.warn("C24", "未能在 run_checks() 中定位 `if cov.exists():` 块，无法推导依赖判据"
                        "（重命名块内变量时须同步本判据）")
        return
    derived = {d for d in derived if d.upper().startswith("E")}

    # 第三处同源：schema.machine_checks 的 E 段注册表（E1 是「缺文件」的报点本身，不列）
    try:
        import json as _json
        schema = _json.loads((ROOT / "references" / "ledger_schema.json")
                             .read_text(encoding="utf-8"))
        registered = {k for k in schema.get("machine_checks", {}) if k != "_desc"} - {"E1"}
    except Exception as e:  # noqa: BLE001
        rep.warn("C24", f"读 ledger_schema.json 失败（{e}），仅比对代码侧")
        registered = None

    def _key(x):
        mm = _re.match(r"([A-Z]+)(\d+)(b?)", x)
        return (mm.group(1), int(mm.group(2)), mm.group(3)) if mm else (x, 0, "")

    miss = sorted(derived - declared, key=_key)
    extra = sorted(declared - derived, key=_key)
    if miss:
        rep.fail("C24", f"代码里有 {len(miss)} 条依赖 coverage.md 的判据未登记进 "
                        f"COVERAGE_REQUIRED_CHECKS（缺文件时它们会静默消失）：{' '.join(miss)}")
    if extra:
        rep.fail("C24", f"COVERAGE_REQUIRED_CHECKS 有 {len(extra)} 条并不依赖 coverage.md："
                        f"{' '.join(extra)}——虚报未执行清单会让「未执行」失去可信度")
    if registered is not None:
        unreg = sorted(declared - registered, key=_key)
        if unreg:
            rep.fail("C24", f"COVERAGE_REQUIRED_CHECKS 含 schema.machine_checks 未注册的判据："
                            f"{' '.join(unreg)}（判据编号须先在 schema 登记）")
    if not (miss or extra):
        rep.ok("C24", f"缺 coverage.md 时被跳过的判据清单与代码/schema 一致（{len(declared)} 项）")


# 判据分发表：编号 → 执行体（**表驱动**：判定与调度分离，新增判据只改表 + 写函数）
#
# 为什么是表：调度此前是 `main()` 里一串裸调用，于是「只跑某条判据」无法表达——C 段
# 回归套件 25 次运行每次都把 22 条全跑一遍（1.6s × 25 ≈ 36.9s，其中 21/22 的计算与
# 本次注入无关）。表化后 `--only C13` 只付它自己的成本。
#
# **本表必须覆盖 `_registry()` 的全部编号**（C12 断言）。少登记一条，`--only` 就会
# 静默不跑它——「没判」与「判过没问题」输出完全相同，正是根因「入口静默」的同族。
# 表中用函数名字符串（而非对象）是为了让表能排在所有 `check_*` 定义之前、一眼看全。
CHECKS = (
    # (编号, 执行体, 是否接收 real 集合)
    (1,  "check_skill_name_refs",             True),
    (2,  "check_disabled_refs",               False),
    (3,  "check_subsections",                 False),   # C3 由两个函数共同报出
    (3,  "check_file_refs",                   False),
    (4,  "check_counts",                      False),
    (5,  "check_section_refs",                False),
    (6,  "check_cross_rings",                 True),
    (7,  "check_secbrowser_capability_claims", False),
    (8,  "check_secbrowser_method_refs",      False),
    (9,  "check_expert_index",                True),
    (10, "check_field_findings",              False),
    (11, "check_reason_enum",                 False),
    (12, "check_check_registry",              False),
    (13, "check_test_counts",                 False),
    (14, "check_schema_registry",             False),
    (15, "check_artifact_counts",             False),
    (16, "check_judgement_coverage",          False),
    (17, "check_bare_playbook_refs",          True),
    (18, "check_reason_enum_classifiable",    False),
    (19, "check_range_declarations",          False),
    (20, "check_invariant_routes",            True),
    (21, "check_std_maps",                    True),
    (22, "check_redaction",                   False),
    (23, "check_cp_gate_coverage",            False),
    (24, "check_coverage_skip_list",          False),
)


def _selected_ids(argv):
    """解析 `--only C13,C22`（或 `--only=C13`）→ 编号集合；未指定返回 None（全跑）。

    编号写法容错 `C13` / `13` / `c13`：回归套件传的是 `C13` 形态，人手敲常写裸数字。
    解析失败**不静默退回全跑**——那会让「只跑一条」变成「跑了全部还慢」，成本反而
    藏起来；故显式报错退出。
    """
    raw = None
    for i, a in enumerate(argv):
        if a == "--only" and i + 1 < len(argv):
            raw = argv[i + 1]
        elif a.startswith("--only="):
            raw = a.split("=", 1)[1]
    if raw is None:
        return None
    out = set()
    for tok in raw.split(","):
        tok = tok.strip().lstrip("Cc")
        if not tok:
            continue
        if not tok.isdigit():
            print(f"--only 参数非法：{tok!r}（应为 C13 或 13 这类编号）", file=sys.stderr)
            sys.exit(2)
        out.add(int(tok))
    return out


def main():
    if "--list-checks" in sys.argv:
        ids = _registry()
        src = Path(__file__).read_text(encoding="utf-8")
        fn_map = {}
        for m in re.finditer(r'rep\.(?:fail|warn|ok)\("C(\d+)"', src):
            fn_map.setdefault(m.group(1), 0)
            fn_map[m.group(1)] += 1
        table = {}
        for cid, fn, _need in CHECKS:
            table.setdefault(cid, []).append(fn)
        for i in ids:
            print(f"C{i}\t（{fn_map.get(str(i), 0)} 处报出点）"
                  f"\t{','.join(table.get(i, ['<未登记>']))}")
        sys.exit(0)
    as_json = "--json" in sys.argv
    only = _selected_ids(sys.argv)
    if only is not None:
        # 编号打错（`--only C99`）会选出空集 → 一条判据都不跑 → 输出「PASS 0 条」。
        # 那是**静默成功**：调用方（回归套件 / 人）会把它读成「这条判据没问题」。
        unknown = sorted(only - {cid for cid, _f, _n in CHECKS})
        if unknown:
            print(f"--only 指定了不存在的判据：C" + ",C".join(map(str, unknown))
                  + "（可用编号见 `--list-checks`）", file=sys.stderr)
            sys.exit(2)
    rep = R()
    # `real` 惰性求值：只跑不需要它的判据时省掉一次 `skills/` 全目录 stat（26.9ms）。
    # `None` = 尚未求值，与「算了但为空」必须区分开——后者是「skills 目录找不到」，
    # 前者只是「本轮没人要」，混用会让 C1 在 `--only C13` 下误报一条「找不到目录」。
    real = None
    for cid, fn_name, need_real in CHECKS:
        if only is not None and cid not in only:
            continue
        fn = globals().get(fn_name)
        if fn is None:
            # 表里写了不存在的执行体：不许当成「没有这条判据」，否则登记错误会静默
            rep.fail(f"C{cid}", f"判据分发表登记的 `{fn_name}` 不存在——该判据本轮未执行")
            continue
        if need_real:
            if real is None:
                real = real_skill_names()
            # C1 的比对域就是 real 集合，空集会让「任何名字都不存在」全部误报，故显式跳过
            # （其余需要 real 的判据在 real 为空时照常执行，用空集自然退化）。
            if cid == 1 and not real:
                rep.warn("C1", f"找不到全局 skills 目录（{SKILLS_ROOT}），跳过名称核验")
                continue
            fn(rep, real)
        else:
            fn(rep)

    out = rep.items
    if as_json:
        print(json.dumps({"items": out}, ensure_ascii=False, indent=2))
    else:
        cur = None
        for it in out:
            if it["id"] != cur:
                cur = it["id"]
                print(f"\n[{cur}]")
            print(f"  {it['level']:4s} {it['msg']}")
        f = sum(1 for i in out if i["level"] == "FAIL")
        w = sum(1 for i in out if i["level"] == "WARN")
        p = sum(1 for i in out if i["level"] == "PASS")
        print(f"\n{'='*60}\n结论: {'FAIL' if f else ('WARN' if w else 'PASS')}  (FAIL {f} / WARN {w} / PASS {p})")
    return 1 if any(i["level"] == "FAIL" for i in out) else 0


if __name__ == "__main__":
    import re as _re  # noqa: E402  (供 check_* 使用)
    sys.exit(main())