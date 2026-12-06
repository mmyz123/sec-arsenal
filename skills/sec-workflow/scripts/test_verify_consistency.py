"""C 段判据的常驻回归测试（`verify_consistency.py` 的 C1–C22）。

为什么必须有这个套件：
  C16 的规则是「每条注册判据至少被一个测试夹具断言『它会报』」，但它只扫
  `ledger_schema.json` 的 `machine_checks` / `s_checks` / `cr_checks`——**C 段判据
  自己在注册表之外，所以 C16 管不到 C 段**。结果是 C 段判据全靠「每次改完跑一遍
  看到 PASS」，而 PASS 同时兼容两种世界：「判据工作正常且数据干净」与「判据写坏/
  前提永不成立」。判据一旦被改坏（放宽正则、多加豁免、路径算错导致 skip 分支被
  走到），没有任何东西会发现——它只会更安静。

机制（**隔离注入**，不是「跑一遍看 PASS」）：
  1. 把本 skill 复制到临时目录，`SEC_WF_ROOT` 指向副本——注入故障不会碰真实文件；
  2. `SEC_WF_SKILLS_ROOT` / `SEC_WF_EXPERTS_ROOT` / `SEC_WF_API_MD` 指向临时伪造的
     外部依赖（否则副本旁边没有真实 skills/，C1/C9/C17 会走「找不到目录→跳过」，
     注入什么都不报，测试就成了新的自欺）；
  3. 每个用例只改 1–2 个文件，跑副本里的校验器，断言**目标判据段**出现 FAIL 或 WARN。
     **只跑目标判据**（`--only`）——每条用例本就只看自己那一段，把其余判据一起跑
     只是白花时间（25 次全量运行约 36.9s，单跑后降到 19s 量级）。

两组元判据：
  - **全覆盖**：C 段判据必须全部有用例，少了哪条就报哪条——否则本套件会变成
    「我加了 15 条却说 17 条都覆盖了」的第二个 C16 盲区。
  - **单跑==全跑**：`--only` 是省时手段，但「快」也可能是靠「少判」换来的。用一条
    **跨界**注入（改 SKILL.md 会同时惊动 C7/C8/C9）比对全跑与单跑的目标段，必须逐条
    相同；且该注入必须真能惊动别的判据，否则等价平凡成立、什么都证明不了。
  - **扫描表**：`read()` 缓存是降成本的实质手段，它失效得很安静（退化成每次读盘＝
    性能回退；或改文件仍读旧内容＝注入回归静默失效），故单独断言。

跑法：`python scripts/test_verify_consistency.py`（无参数，自建临时目录并在结束时清理）
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent                      # 真实 sec-workflow/
SKILLS = SRC.parent                    # 真实 skills/

WORK = None                            # 副本（注入发生地）
GOLDEN = None                          # 副本的原始快照（每用例前还原）
FAKE_SKILLS = None                     # 伪造的 skills 根（给 SEC_WF_SKILLS_ROOT）
FAKE_API = None                        # 伪造的 secbrowser api.md

_fails = []
_total = [0]


def check(cond, name, detail=""):
    _total[0] += 1
    if cond:
        print(f"PASS  {name}")
    else:
        print(f"FAIL  {name}" + (f"   —— {detail}" if detail else ""))
        _fails.append(name)


# ---------------------------------------------------------------------------
# 副本与环境
# ---------------------------------------------------------------------------
def _fake_skills_root(tmp):
    """造一个最小 skills 根：**每个真实 skill 名一个空目录** + 伪造的 secbrowser-agent。

    C1/C9/C17 取的是 `{p.name for p in root.iterdir() if p.is_dir() and (p/"SKILL.md").exists()}`
    ——**只要目录名 + 一个 SKILL.md 存在**。所以每个名字建一个空目录并放一个空
    SKILL.md 即可，不必软链（Windows 下 os.symlink 要提权/开发者模式，软链失败会让
    real 集合为空，于是任何名字都被判「不存在」，用例反而因为「误报」全绿，
    证明不了判据有效）。

    只有 secbrowser-agent 需要真内容（C7/C8 要读它的 api.md），故用伪造副本。
    """
    root = tmp / "fake_skills"
    root.mkdir()
    for d in SKILLS.iterdir():
        if d.is_dir() and d.name != "secbrowser-agent":
            (root / d.name).mkdir()
            (root / d.name / "SKILL.md").write_text(f"# {d.name}（探针占位）\n",
                                                    encoding="utf-8")
    sb = root / "secbrowser-agent" / "references"
    sb.mkdir(parents=True)
    real_api = SKILLS / "secbrowser-agent" / "references" / "api.md"
    return root, (real_api if real_api.exists() else None)


def restore(rels):
    for rel in rels:
        dst = WORK / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(GOLDEN / rel, dst)


def run(only=None):
    """跑副本里的校验器。`only` = 判据编号（如 "C13"）时只执行该条。

    为什么要 `--only`：每条用例只关心**自己的目标判据**能否报红，而此前每次都把
    22 条全跑一遍——25 次运行 × 1.6s ≈ 36.9s，其中 21/22 的计算与本次注入无关。
    单跑后同一用例只付目标判据的成本（实测 1.37s → 0.6s 量级）。

    **不削弱判据**：用例的断言本来就是 `sections(out).get(target)`（只看目标段），
    多跑的那 21 条从未参与断言，只是白花时间。
    """
    env = dict(os.environ)
    env["SEC_WF_ROOT"] = str(WORK)
    env["SEC_WF_SKILLS_ROOT"] = str(FAKE_SKILLS)
    env["SEC_WF_API_MD"] = str(FAKE_API)
    env["SEC_WF_EXPERTS_ROOT"] = str(FAKE_EXPERTS)
    cmd = [sys.executable, str(WORK / "scripts" / "verify_consistency.py")]
    if only:
        cmd += ["--only", only]
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                       errors="replace", env=env, cwd=str(WORK))
    return (r.stdout or "") + (r.stderr or "")


def sections(out):
    """把输出按 `[C1]` 段切成 {C1: [条目原文...]}。

    **遇 `====` 分隔线即退出所有段**：其后是全局统计（`结论: FAIL 1 / WARN 0 / ...`），
    不属于任何一个判据段。此前它会落进**最后一个判据段**，造成两处失真：
      ① 该段的「非 PASS」判断被统计行污染——统计行不以 `PASS` 开头，于是末段恒有 bad；
      ② 末条用例因此走「基线已有非 PASS → 须出现 FAIL」分支，**恰好通过**而非
         「证明了它会报」。末段的判据编号一旦变化，这条用例就静默失效。
    """
    sec, cur = {}, None
    for ln in out.splitlines():
        if ln.startswith("=" * 20):
            cur = None                     # 全局统计开始，脱离所有判据段
            continue
        m = re.match(r"^\[(C\d+)\]\s*$", ln)
        if m:
            cur = m.group(1)
            sec[cur] = []
        elif cur and ln.strip():
            sec[cur].append(ln.strip())
    return sec


class AnchorMiss(Exception):
    """注入锚点未命中——注入点本身失效，与被测判据能否报红无关。

    单列一类异常而不是让 `assert` 直接把套件崩掉：文档瘦身/改写会同时打断多个
    用例的锚点，崩在第一个就只看得见一个，修一个跑一次。捕获成一条 FAIL 用例后
    一次运行能列全部失效锚点，且报的是「锚点失效」而非「判据不漏」——两者修法
    完全不同（改锚点 vs 改判据）。
    """


def probe(rels, mutate, target):
    """还原 → 注入 → 跑（**只跑目标判据**）→ 返回目标判据段里「非 PASS」的条目。"""
    restore(rels)
    try:
        mutate()
    except AnchorMiss:
        restore(rels)                     # 半改的副本不能留给下一条用例
        raise
    out = run(only=target)
    items = sections(out).get(target, [])
    bad = [x for x in items if not x.startswith("PASS")]
    restore(rels)
    return bad, out


# ---------------------------------------------------------------------------
# 17 个注入
# ---------------------------------------------------------------------------
def _append(rel, text):
    p = WORK / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as f:
        f.write(text)


def _sub(rel, old, new):
    p = WORK / rel
    t = p.read_text(encoding="utf-8")
    if old not in t:
        raise AnchorMiss(f"{rel}：`{old[:50]}` 不在文档里")
    p.write_text(t.replace(old, new, 1), encoding="utf-8")


def _sub_re(rel, pattern, new):
    """按**正则**替换（注入锚点不写死会变的数字）。

    条目数声明每轮都在变——写死具体数字的锚点每次都要跟改，改漏了就是
    「注入锚点未命中」的 `AnchorMiss`（单条 FAIL，不再是整套件崩）。
    故凡涉及「N 项」这类计数的锚点，一律用正则匹配数字部分。
    """
    p = WORK / rel
    t = p.read_text(encoding="utf-8")
    t2, n = re.subn(pattern, new, t, count=1)
    if n != 1:
        raise AnchorMiss(f"{rel}：`{pattern[:60]}` 命中 {n} 次（须恰好 1 次）")
    p.write_text(t2)


C_ROUTE = "references/route-triggers.md"
C_SKILL = "SKILL.md"
C_IDX = "references/asset_templates/_index.md"
C_FIELD = "references/field_findings.md"
C_SCHEMA = "references/ledger_schema.json"
C_RANGE = "references/range_pikachu.json"
C_REG = "references/skill-registry.md"
C_ASVS = "references/asvs_map.json"
C_CHECKPOINTS = "references/checkpoints.md"

CASES = []


def case(code, name, rels):
    def deco(fn):
        CASES.append((code, name, rels, fn))
        return fn
    return deco


@case("C1", "反引号内拼错 playbook 名 → C1", [C_ROUTE])
def _c1():
    _append(C_ROUTE, "\n探针行：命中即加载 `auth-bypass-authentication-flaws` 照其执行。\n")


@case("C2", "已禁用 skill 名当活路由 → C2", [C_ROUTE])
def _c2():
    # C2 只盯 `business-logic-vuln`（唯一仍被文档提到、且已并入 business-logic-vulnerabilities 的旧名）
    _append(C_ROUTE, "\n探针行：命中即加载 `business-logic-vuln` 并按其步骤执行。\n")


@case("C3", "SKILL.md 引用不存在的 references 文件 → C3", [C_SKILL])
def _c3():
    _append(C_SKILL, "\n详见 `references/nonexistent-probe-file.md` 的说明。\n")


@case("C4", "路由表落空到泛指 L 类 → C4", [C_IDX])
def _c4():
    _append(C_IDX, "| I-probe-x | — | `references/logic_vuln.md`（L 类） |\n")


@case("C5", "§ 引用不存在的章节 → C5", [C_SKILL])
def _c5():
    _append(C_SKILL, "\n另见 §99.9 的补充说明。\n")


@case("C6", "方法论表有但 §3.2 未列 → C6", [C_ROUTE])
def _c6():
    # 须选「真实存在但 §3.2 E 列未列」的名字，否则它本来就在 ring1 里，注入无效果。
    # 且必须插进**「加载」列所在的表格内**：C6 环2 只认表格「加载」列，
    # 追加到文件末尾（表格外）在真实文档里不构成路由，注入就证明不了判据会报。
    _sub_re(C_ROUTE, r"(\| 参数拼进 SQL 查询[^\n]*\n)",
            r"\1| 探针行（安卓明文传输） | `android-cleartext-transmission` |\n")


@case("C7", "把规划中能力写成可用 → C7", [C_SKILL])
def _c7():
    # api.md 里塞一个「规划中」方法，SKILL.md 同期引用它
    # C7 的解析口径：必须在「## 能力索引」节内、块头是「### F<数字>」、
    # 标题后第一行含「状态：规划中」、方法签名写成子弹头行首。
    api = FAKE_API
    api.parent.mkdir(parents=True, exist_ok=True)
    base = api.read_text(encoding="utf-8") if api.exists() else "## 能力索引\n"
    # 必须插在「## 能力索引」**节内部**：C7 用 `split("\n## ")` 截节，
    # 追加到文件末尾会落在后续章节里，注入静默无效（本用例第一版即如此）。
    i = base.find("## 能力索引")
    if i < 0:
        base, i = "## 能力索引\n", 0
    cut = base.find("\n## ", i + 3)
    at = cut if cut > 0 else len(base)
    api.write_text(base[:at] + "\n### F8 探针能力\n> **状态：规划中**\n\n"
                              "- `probe.plannedMethod` params —— 探针用\n\n" + base[at:],
                   encoding="utf-8")
    _append(C_SKILL, "\n调试可用 `probe.plannedMethod` 抓二进制。\n")


@case("C8", "教 agent 调不存在的 secbrowser 方法 → C8", [C_SKILL])
def _c8():
    _append(C_SKILL, "\n调试时调用 `browser.probeNonexistentMethod` 取证据。\n")


@case("C9", "专家 prompt 引用不存在的 playbook → C9", [])
def _c9():
    p = FAKE_EXPERTS / "probe-expert" / "agents" / "probe.md"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("命中 X 类即 Skill(`auth-bypass-authentication-flaws`) 加载 playbook。\n",
                 encoding="utf-8")


@case("C10", "实战反馈闭环退回空骨架 → C10", [C_FIELD])
def _c10():
    (WORK / C_FIELD).write_text(
        "# 实战反馈收件箱\n\n> 空骨架：无任何条目。\n", encoding="utf-8")


@case("C11", "reason 枚举 schema ↔ SKILL.md 不一致 → C11", [C_SCHEMA, C_SKILL])
def _c11():
    # 双向注入：① schema 多一项（doc 侧没有）② §5.1 少一项（schema 侧有）。
    # ② 守的是**形态锚**：此前 C11 靠 `reason 强制枚举` 这个**措辞**定位，
    # 改写行文即失灵（doc 侧取到空集 → schema 9 项全判「独有」→ 报一个与真实
    # 原因无关的 FAIL）。现在锚在形态上：措辞怎么改都不影响比对。
    # 一条用例两个注入点——用例编号必须等于被测判据编号（C11），而元判据
    # 又要求「无重复编号」，故不拆成 C11/C11b 两条。
    d = json.loads((WORK / C_SCHEMA).read_text(encoding="utf-8"))
    ur = d["untested_reasons"]
    ur["reason_enum"] = list(ur.get("reason_enum") or []) + ["probe_reason_xyz"]
    (WORK / C_SCHEMA).write_text(json.dumps(d, ensure_ascii=False, indent=2) + "\n",
                                 encoding="utf-8")
    _sub(C_SKILL, "`rate_limited`(限流退避后仍不可达)", "`限流退避后仍不可达`")


@case("C18", "推荐的 reason 枚举值写出来无法归类 → C18", [C_SCHEMA])
def _c18():
    # 注入一个「schema 推荐了但分类器不认」的枚举值：§5.1 的承诺是
    # 「写出来的直接可归类」——schema 多推一个值而分类器没有映射 = 承诺不成立。
    d = json.loads((WORK / C_SCHEMA).read_text(encoding="utf-8"))
    ur = d["untested_reasons"]
    ur["reason_enum"] = list(ur.get("reason_enum") or []) + ["probe_unmapped_reason"]
    (WORK / C_SCHEMA).write_text(json.dumps(d, ensure_ascii=False, indent=2) + "\n",
                                 encoding="utf-8")


@case("C12", "文档声明 C 范围 ≠ 实际报出 → C12", [C_SKILL])
def _c12():
    # 锚点走正则取**真实上界**再改成更小的数：写死 `（C1–C19）` 会在每次新增 C 判据后
    # 变成「注入锚点未命中」的 AssertionError，套件整体崩掉、看不出是哪条判据失守。
    _sub_re(C_SKILL, r"（C1–C(\d+)）", "（C1–C1）")


@case("C13", "文档声明用例数 ≠ 脚本实际条目 → C13", [C_SKILL])
def _c13():
    # 锚点用正则、不写死数字（条目数每轮都在变，写死就得每次跟改，
    # 改漏了表现为「注入锚点未命中」的 AssertionError——套件崩掉看不出哪条失守）。
    _sub_re(C_SKILL, r"(\*\*结构化台账注入测试\*\*（)\d+( 项：)", r"\g<1>999\g<2>")


@case("C14", "schema 注册了代码不报的判据 → C14", [C_SCHEMA])
def _c14():
    d = json.loads((WORK / C_SCHEMA).read_text(encoding="utf-8"))
    # 编号动态拼接：写死字面量会被 C16 当成「S99 有断言」，注入自己把自己证明掉
    d.setdefault("s_checks", {})["S" + str(99)] = "探针：代码从不报出此编号"
    (WORK / C_SCHEMA).write_text(json.dumps(d, ensure_ascii=False, indent=2) + "\n",
                                 encoding="utf-8")


@case("C15", "数据文件条目数与文档声明不符 → C15", [C_RANGE])
def _c15():
    d = json.loads((WORK / C_RANGE).read_text(encoding="utf-8"))
    key = next((k for k, v in d.items() if isinstance(v, list) and v), None)
    assert key, "range_pikachu.json 里找不到可删条目的列表字段"
    d[key] = d[key][:-1]
    (WORK / C_RANGE).write_text(json.dumps(d, ensure_ascii=False, indent=2) + "\n",
                                encoding="utf-8")


@case("C16", "注册判据无任何测试断言 → C16", [C_SCHEMA])
def _c16():
    d = json.loads((WORK / C_SCHEMA).read_text(encoding="utf-8"))
    d.setdefault("s_checks", {})["S" + str(98)] = "探针：无夹具断言它会报"
    (WORK / C_SCHEMA).write_text(json.dumps(d, ensure_ascii=False, indent=2) + "\n",
                                 encoding="utf-8")


@case("C17", "代码块内裸写不存在的 playbook 名 → C17", [C_REG])
def _c17():
    _append(C_REG, "\n```\nI4 匿名不可达 → auth-bypass-authentication-flaws\n```\n")


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------
@case("C19", "文档里的范围/项数声明与注册表不符 → C19", [C_SKILL])
def _c19():
    # 注入一个「上界超出注册表」的范围 + 一个「项数不符」的计数。
    # 刻意不带 原/曾/长期/历史/迁移 等词——C19 对**历史陈述**有局部豁免，
    # 带上去会命中豁免（`_hist_exempt` 只看匹配点前 18 字），注入就静默无效。
    _append(C_SKILL, "\n探针段：S1–S99 与 E 段 99 项。\n")


@case("C20", "不变量路由表被手改 / 指向不存在的 playbook → C20",
      [C_IDX, "references/asset_templates/web.md"])
def _c20():
    # 两支一起注入（本套件一个编号只允许一个用例，而 C20 的失败分支有两条）：
    #   ① 改模板路由目标 → 再渲染，使总表与模板仍一致 → 命中「目标不存在」；
    #   ② 手改总表某行的 CWE → 命中「渲染不一致」。
    # 渲染必须重跑，否则 ① 会被 ② 的漂移掩盖，「目标不存在」永远测不到。
    # 模板文件也要进 rels，否则注入会漏到后续用例、报错点指错判据。
    _sub("references/asset_templates/web.md",
         "→ idor-broken-object-authorization + privacy-pii-disclosure\n",
         "→ no-such-playbook-xyz + privacy-pii-disclosure\n")
    subprocess.run([sys.executable, str(WORK / "scripts" / "render_routes.py"), "--write"],
                   cwd=str(WORK), check=True, capture_output=True)
    _sub(C_IDX, "| I1 | CWE-639 |", "| I1 | CWE-999 |")


@case("C21", "标准映射表用能力名当键（非真实 skill 名）→ C21", [C_ASVS])
def _c21():
    # 往 playbooks 里塞一个「能力名」式的死键：这是原表的真实病态（47 键中 22 个
    # 是 `xxe`/`jwt`/`cache-poisoning` 这类能力名），台账按真名记账就永远对不上。
    _sub(C_ASVS, '"playbooks": {\n', '"playbooks": {\n    "xxe-dead-capability-name": [\n      "V5"\n    ],\n')


@case("C22", "references 里沉淀客户资产子域 → C22（skill 每次加载都在扩散客户资产名）",
      ["references/ledger_notes.md"])
def _c22():
    # 占位域名用**拼接**构造：C22 会扫 `scripts/*.py`，源码里写完整域名会让守卫在本套件
    # 自己的文件上报警（真实夹具里曾出现客户子域，那正是被测对象，不能被当成泄漏）。
    # 注入进 md 的却是完整形态，判据一样命中。
    # 根域**从策略表反推**而非写死：发布版策略表随客户变化（脱敏后是 example 系），
    # 写死的根域会让这条用例在策略一改就变红——红的是夹具不是被测逻辑。
    _pol = json.loads((SRC / "references" / "redaction_policy.json")
                      .read_text(encoding="utf-8"))
    _roots = [r for r in (_pol.get("client_root_domains") or []) if r]
    assert _roots, "策略表无 client_root_domains——C22 夹具无输入"
    fake = "x." + _roots[0]
    _sub("references/ledger_notes.md",
         "`### {host} 授权矩阵 [web] [高价值] [判定依据]`",
         f"`### {fake} 授权矩阵 [web] [高价值] [判定依据]`")


C_CK = "references/checkpoints.md"


@case("C23", "CP 段声明了注册表里不存在的机检编号 → C23（文档承诺有人守，实际没有）",
      [C_SKILL])
def _c23_dangling():
    _sub(C_SKILL, "**机检：S36**", "**机检：S99**")


@case("C24", "跳过清单漏登一条依赖判据 → C24（缺 coverage.md 时该项静默消失）",
      ["scripts/verify_ledger.py"])
def _c24():
    # 从常量里摘掉 E25：代码侧 check_class_anchors 仍会报 E25，清单里没有它，
    # 于是缺 coverage.md 时「E25 没跑」这件事不再出现在任何输出里。
    _sub("scripts/verify_ledger.py",
         '"E19", "E20", "E21", "E22", "E23", "E24", "E25",',
         '"E19", "E20", "E21", "E22", "E23", "E24",')


# 另外两个出口不挂 @case：套件要求「一个编号一条用例」（`无重复用例编号`）——
# 那约束本身是对的（防「加了两条用例、其实都在测同一分支」掩盖另一分支没覆盖），
# 故把它们移到末尾的补充块里单独跑（同 S 段「CP 判据可见性补充」的处置方式）。
def _inj_cp_nogate():
    """在 §1.1b **段内**插一个新检查点，既不写机检、checkpoints.md 也没有它的段。

    必须插在段内：C23 只看 `### 1.1b` 到下一个 `##` 之间（§5 里也有 CP 字样，
    但那是引用不是定义）。插在文件末尾会被正确忽略——那样这条用例是「恰好通过」
    而非证明它会报。
    """
    _sub(C_SKILL, "- **CP8 跨资产共享面聚类",
         "- **CP9 新增检查点**：这一行没有机检，checkpoints.md 也没有对应小节。\n"
         "- **CP8 跨资产共享面聚类")


def _inj_cp_anchor():
    """改 `### 1.1b` 标题 → 抽取锚点失效，须报「锚点失效」而非内容漂移。"""
    _sub_re(C_SKILL, r"### 1\.1b\s", "### 1.1c ")


def _inj_cp_epath():
    """把 CP2 的机检声明改回 E 编号 → 该检查点挂在**默认收起**的路径上，须 WARN。

    E 段在台账有 `ledger.json` 时收起（`--legacy-e` 才展回）。只声明 E 编号的检查点
    在真实台账里一次都不执行，而 C23 若只核「编号存在」会照样 PASS——这正是
    CP2–CP7 六条长期挂 E 编号却没被任何判据发现的原因。
    """
    _sub(C_CHECKPOINTS, "**机检：S4**（写端点", "**机检：E3**（写端点")


def main():
    global WORK, GOLDEN, FAKE_SKILLS, FAKE_API, FAKE_EXPERTS
    tmp = Path(tempfile.mkdtemp(prefix="wfc-"))
    try:
        WORK = tmp / "wf"
        shutil.copytree(SRC, WORK, ignore=shutil.ignore_patterns(".git", "__pycache__"))
        GOLDEN = tmp / "golden"
        shutil.copytree(WORK, GOLDEN)
        FAKE_SKILLS, real_api = _fake_skills_root(tmp)
        FAKE_EXPERTS = tmp / "fake_experts"
        FAKE_EXPERTS.mkdir()
        FAKE_API = FAKE_SKILLS / "secbrowser-agent" / "references" / "api.md"
        if real_api is not None:
            shutil.copy2(real_api, FAKE_API)

        print("=" * 78)
        print("基线：无注入时副本必须 FAIL 0（否则后面的『注入后新增报出』不可归因）")
        base_out = run()
        base = sections(base_out)
        base_fail = [x for v in base.values() for x in v if x.startswith("FAIL")]
        check(not base_fail, "基线 FAIL 0", f"实际 {base_fail[:3]}")

        print("=" * 78)
        print("逐判据注入：目标判据段必须出现非 PASS 条目")
        for code, name, rels, fn in CASES:
            try:
                bad, out = probe(rels, fn, code)
            except AnchorMiss as e:
                check(False, f"{code} {name}", f"**注入锚点失效**：{e}——改锚点，不是改判据")
                continue
            # 基线上该判据是否本来就非 PASS（如 C9 的外部 skill 环境 WARN）——
            # 是则不能用「出现非 PASS」判定，须要求出现 FAIL。
            base_bad = [x for x in base.get(code, []) if not x.startswith("PASS")]
            if base_bad:
                ok = any(x.startswith("FAIL") for x in bad)
                check(ok, f"{code} {name}（基线已有非 PASS，须出现 FAIL）",
                      f"实际：{[x[:90] for x in bad[:2]] or '（该段无条目）'}")
            else:
                check(bool(bad), f"{code} {name}", f"注入后该判据仍 PASS / 无条目")
            if not bad and "--dump" in sys.argv:
                print(out[-3000:])

        print("=" * 78)
        print("机制哨兵：`--only` 过滤不得改变目标判据的结论（单跑 == 全跑）")
        # 为什么需要这一条：逐判据注入全部用 `run(only=code)` 单跑（25 次运行 × 全量
        # 1.37s ≈ 36.9s，其中 21/22 的计算与本次注入无关）。但「快」也可能是靠「少判」
        # 换来的——若 `--only` 的过滤把本该参与判定的状态也滤掉了，目标段结论会变，
        # 而每条用例仍各自 PASS（它们只比自己的段，无从发现基准被动过）。
        # 故用一条**跨判据**注入做哨兵：全跑与单跑必须给出**逐条相同**的目标段。
        sentinel = next(c for c in CASES if c[0] == "C3")   # 改 SKILL.md 会同时惊动 C5/C9/C12…
        s_code, s_name, s_rels, s_fn = sentinel
        s_ok = True
        restore(s_rels)
        try:
            s_fn()
        except AnchorMiss as e:
            restore(s_rels)
            s_ok = False
            check(False, f"单跑与全跑结论一致（哨兵 {s_code}）",
                  f"**注入锚点失效**：{e}——两条哨兵本次均不可用（无注入可依，比对会平凡成立）")
        if s_ok:
            full_sec = sections(run())
            one_sec = sections(run(only=s_code))
            restore(s_rels)
            check(one_sec.get(s_code) == full_sec.get(s_code),
                  f"单跑与全跑结论一致（哨兵 {s_code}）",
                  f"全跑={full_sec.get(s_code)} / 单跑={one_sec.get(s_code)}")
            # 哨兵本身也要够格：注入若只惊动自己，「单跑==全跑」平凡成立，测不到过滤。
            cross = [k for k, v in full_sec.items()
                     if k != s_code and any(not x.startswith("PASS") for x in v)]
            check(bool(cross),
                  f"哨兵注入确实跨界惊动其它判据（{','.join(cross) or '无'}）",
                  "该注入只影响自己——「单跑==全跑」平凡成立，证明不了过滤无害")

        print("=" * 78)
        print("元判据：扫描表（read 缓存）必须真生效、且可显式失效")
        # 扫描表是「降成本」的唯一实质手段（C13 从 403ms → 195ms）。它失效的方式很安静：
        # 退化成「每次都读盘」= 性能回退无人察觉；或「改了文件仍读旧内容」= 注入回归
        # 静默失效（后者正是 SourceGuardsTests 覆盖率恒零的同族事故）。
        spec = importlib.util.spec_from_file_location("_vc_meta",
                                                      SRC / "scripts" / "verify_consistency.py")
        vc = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(vc)
        probe_file = tmp / "cache_probe.md"
        probe_file.write_text("AAA", encoding="utf-8")
        vc.cache_clear()
        first = vc.read(probe_file)
        n_after_first = len(vc._TEXT_CACHE)
        second = vc.read(probe_file)
        check(first == "AAA" and second == "AAA" and len(vc._TEXT_CACHE) == n_after_first,
              "read() 二次读取命中扫描表（不重复入表）",
              f"首次={first!r} 二次={second!r} 表项 {n_after_first}→{len(vc._TEXT_CACHE)}")
        probe_file.write_text("BBBBBB", encoding="utf-8")        # size 变 → 自动失效
        check(vc.read(probe_file) == "BBBBBB", "文件 size 变化后自动失效重读",
              f"实际读到 {vc.read(probe_file)!r}")
        probe_file.write_text("CCC", encoding="utf-8")            # 同长度改写：靠 cache_clear
        vc.cache_clear()
        check(vc.read(probe_file) == "CCC", "cache_clear() 后读到新内容",
              f"实际读到 {vc.read(probe_file)!r}")

        print("=" * 78)
        print("元判据：C 段判据必须全部有用例（否则本套件自己有覆盖盲区）")
        src = (SRC / "scripts" / "verify_consistency.py").read_text(encoding="utf-8")
        declared = sorted({m for m in re.findall(r'rep\.(?:fail|warn|ok)\("(C\d+)"', src)},
                          key=lambda x: int(x[1:]))
        covered = sorted({c for c, _n, _r, _f in CASES}, key=lambda x: int(x[1:]))
        missing = [c for c in declared if c not in covered]
        check(not missing, f"C 段判据全覆盖（{len(covered)}/{len(declared)}）",
              f"无注入用例：{missing}")
        dup = [c for c in covered if [x[0] for x in CASES].count(c) > 1]
        check(not dup, "无重复用例编号", f"重复：{sorted(set(dup))}")

        print("=" * 78)
        print("C23 补充出口：未声明机检 / 锚点失效 / 挂错路径（判定分支必须条条有输出）")
        # C23 有四个判定分支，主径（声明了不存在的编号）走上面的 @case；另三条不挂
        # @case——套件要求「一个编号一条用例」，而它遵守这条约束的代价是「一条用例只
        # 证明一个分支会报」。这三个分支恰恰是最会静默的：不报 ≠ 没问题。
        for _label, _inj, _needle, _rels in [
            ("C23-补充 a 新增检查点无机检声明 → WARN 点名该检查点",
             _inj_cp_nogate, "CP9", [C_SKILL]),
            ("C23-补充 b `### 1.1b` 标题被改 → WARN「锚点失效」（不是内容漂移）",
             _inj_cp_anchor, "锚点失效", [C_SKILL]),
            ("C23-补充 c 机检声明挂在 E 段（结构化台账默认收起）→ WARN「挂错路径」",
             _inj_cp_epath, "Markdown 兼容路径", [C_CHECKPOINTS]),
        ]:
            restore(_rels)
            _inj()
            _got = sections(run(only="C23")).get("C23", [])
            restore(_rels)
            check(any(not x.startswith("PASS") and _needle in x for x in _got),
                  _label, f"实际：{[x[:80] for x in _got[:2]] or '（该段无条目）'}")

        print("=" * 78)
        print("C8 补充出口：文件名形态的令牌不是方法引用（第一段撞命名空间也不许误报）")
        # C8 判「反引号内的 ns.method 是否存在」，而 `evidence.json` / `capture.ps1`
        # 这类**文件名**的首段恰好与真实命名空间同名（api.md 确有 `evidence.*`、
        # `capture.*`）→ 被判成「教了不存在的方法」。实测这条误报在基线里长期存在，
        # 让 C8 恒 FAIL、进而拖垮「基线 FAIL 0」元判据（判据一红，整套注入回归的
        # 归因能力就没了：注入后新增的报出无法与既有噪声区分）。
        restore([C_SKILL])
        _append(C_SKILL, "\n导出落盘为 `evidence.json`，截图用 `capture.ps1` 完成。\n")
        _got = sections(run(only="C8")).get("C8", [])
        restore([C_SKILL])
        check(not any("evidence.json" in x or "capture.ps1" in x for x in _got),
              "C8-补充 a 文件名令牌（evidence.json / capture.ps1）→ 不算方法引用，不报",
              f"实际：{[x[:90] for x in _got[:2]] or '（该段无条目）'}")

        # 反向守卫：真方法名仍须被抓——否则「加个扩展名白名单」会把判据整体放空。
        restore([C_SKILL])
        _append(C_SKILL, "\n取证用 `browser.probeNonexistentMethod` 取回显。\n")
        _got = sections(run(only="C8")).get("C8", [])
        restore([C_SKILL])
        check(any("probeNonexistentMethod" in x for x in _got),
              "C8-补充 b 真方法名仍被抓（白名单没把判据放空）",
              f"实际：{[x[:90] for x in _got[:2]] or '（该段无条目）'}")

        print("=" * 78)
        print("C6 补充出口：环1↔环2 的「有触发条件」须按「加载」列判定（提及 ≠ 触发条件）")
        # 旧口径按**反引号全文**抓 route-triggers.md：删掉整行「参数拼进 SQL 查询 → sqli」
        # 后，该名仍在消歧表与散文里出现，C6 照旧报「44 个可测实体均在…有触发条件」——
        # 判据声称验「有触发条件」，实际只验了「文件里出现过这个词」。
        restore([C_ROUTE])
        _sub_re(C_ROUTE, r"\| 参数拼进 SQL 查询[^\n]*\n", "")
        _got = sections(run(only="C6")).get("C6", [])
        restore([C_ROUTE])
        check(any("sqli-sql-injection" in x and "提及" in x for x in _got),
              "C6-补充 a 删掉触发行（名字仍在别处出现）→ FAIL 且标明「提及 ≠ 触发条件」",
              f"实际：{[x[:90] for x in _got[:2]] or '（该段无条目）'}")

        restore([C_ROUTE])
        _p = WORK / C_ROUTE
        _t = _p.read_text(encoding="utf-8")
        for _h in ("| 触发条件 | 加载 |", "| 触发条件（满足任一即命中） | 加载 |",
                   "| 触发条件（资产类型特征） | 加载 |"):
            assert _h in _t, f"注入锚点未命中：{_h}"
            _t = _t.replace(_h, "| 特征 | 目标 |")
        _p.write_text(_t, encoding="utf-8")
        _got = sections(run(only="C6")).get("C6", [])
        restore([C_ROUTE])
        check(any("不可算" in x for x in _got)
              and not any("缺触发条件：['" in x for x in _got),
              "C6-补充 b 表头形态被改 → WARN「不可算」（不是拿空集差出 44 条 FAIL）",
              f"实际：{[x[:90] for x in _got[:2]] or '（该段无条目）'}")

        print("=" * 78)
        print("C13 补充出口：盘上有、specs 里没有的测试脚本（登记漏项不许静默）")
        # C13 有一条「文档声明数 vs 脚本实际数」的主径（上面的 @case）。若新增套件
        # 忘记登记进 specs，该套件的数字从头到尾无人核对，而 C13 照常 PASS——
        # 与 C12「表漏登记 ⇒ --only 下静默不执行」同族，故单列一条。
        _probe = WORK / "scripts" / "test_zzprobe.py"
        _probe.write_text("# 探针：未登记的测试脚本\n", encoding="utf-8")
        try:
            _got = sections(run(only="C13")).get("C13", [])
        finally:
            _probe.unlink(missing_ok=True)
        check(any(not x.startswith("PASS") and "未纳入计数核对" in x for x in _got),
              "C13-补充 新增测试脚本未登记到 specs → WARN 点名该脚本",
              f"实际：{[x[:80] for x in _got[:2]] or '（该段无条目）'}")

        print("C13 补充出口：总数公式的桶与其他桶口径（公式跨行时也不许静默）")
        # C13 用「总数公式里的桶」反查抽取器的桶白名单，缺登记即点名。这条守卫本身
        # 有两次失效史：①正则 `^total\s*=\s*(.+)$` 只吃第一行物理文本，公式一旦换行
        # 写成括号续行，`_want` 就偏小 → 缺登记的桶一次都不报（实测漏掉 `s20_checks`
        # 整年）；②`ast.walk` 全树会把辅助函数**体内**的 `bucket.append` 当成实例，
        # 多算（221 vs 运行期 219）。故探针注入一个**跨行**公式 + 一个未登记桶，
        # 断言两件事同时成立：跨行能读全、未登记被点名。
        _tl_rel = Path("scripts/test_ledgerlib.py")
        _tl_orig = (WORK / _tl_rel).read_text(encoding="utf-8")
        # 用 AST 定位 `total = …` 的**完整行范围**（lineno..end_lineno）再整段替换：
        # 正则 `^total…$` 会在多行公式中间截断，注入出一条括号不闭合的代码——首版
        # 即如此，C13 报「unexpected indent」，测的变成语法错误而不是守卫。
        import ast as _astmod
        _ass = next((n for n in _astmod.parse(_tl_orig).body
                     if isinstance(n, _astmod.Assign)
                     and any(isinstance(t, _astmod.Name) and t.id == "total"
                             for t in n.targets)), None)
        if _ass is None:                                  # 形态变了：按锚失效报，不伪装成通过
            check(False, "C13-补充 total 公式可跨行读全 且 未登记桶被点名",
                  "注入锚点失效：脚本里找不到 `total = …` 赋值——改锚点，不是改判据")
        else:
            _lines = _tl_orig.split("\n")
            _lines[_ass.lineno - 1:_ass.end_lineno] = [
                "total = (len(CASES) + len(checks)",
                "         + len(ghost_bucket))"]
            (WORK / _tl_rel).write_text("\n".join(_lines), encoding="utf-8")
            try:
                _got = sections(run(only="C13")).get("C13", [])
            finally:
                (WORK / _tl_rel).write_text(_tl_orig, encoding="utf-8")
            check(any(not x.startswith("PASS") and "ghost_bucket" in x for x in _got),
                  "C13-补充 total 公式可跨行读全 且 未登记桶被点名",
                  f"实际：{[x[:100] for x in _got[:2]] or '（该段无条目）'}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print("=" * 78)
    n = _total[0]
    print(("全部通过 ✅" if not _fails else "失败用例：%s" % _fails)
          + f"   （{n - len(_fails)}/{n}）")
    return 0 if not _fails else 1


if __name__ == "__main__":
    sys.exit(main())
