#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
台账校验器（ledger validator）· sec-workflow P1-⑥

用法：
    python verify_ledger.py <sec_todo 目录>            # 校验单个会话目录
    python verify_ledger.py <sec_todo 目录> --json     # 机读输出（供其他工具消费）
    python verify_ledger.py <sec_todo 目录> --auto-prev        # 附带跨轮段（自动扫更早台账）
    python verify_ledger.py <sec_todo 目录> --prev-dir D ...   # 附带跨轮段（显式指定前轮）

校验项（对应 references/ledger_schema.json）：
    E0 标题层级/段识别     E1 三文件存在          E2 资产状态枚举 + note 非空 + 清单↔coverage段一对一
    E3 矩阵写端点格已测（中英文写动作词表） E3b 无写端点/无此攻击面须显式声明+带证据
    E4 矩阵格完整证据指纹（SAFE/VIOLATED 须 `req#N + sha256/reqhash` 或 curl 块；
       裸 req#N 无 hash 不可重放、裸 hash 无 req# 不可追溯（防手编假指纹），
       与 evidence_recheck D0 口径统一；状态词容忍 markdown 加粗 **VIOLATED** 与
       大小写变体 safe/violated；全角冒号/井号归一化后判定）
    E5 非四态表述逃逸（含口语化安全词）
    E6 未测原因段与矩阵一致（含格↔因粒度对齐：含未测格的对象行须在原因段有对应条目）
    E7 CP5 表外条目质量门禁（P1-⑦，[x] 缺/空段=FAIL，非[x]降WARN）
    E8 类台账 tested/not_tested reason 非空（竖线为契约分隔符；箭头格式容错解析并 WARN 提示改竖线）
    E9 [x] 资产门禁凭证齐全 + 预判文件零校验（假设先于工具；缺文件/空文件=FAIL，高价值资产通道B<3=FAIL，普通资产通道B=0=WARN；VIOLATED 未回填闭环=WARN；B 数按假设归属逐资产统计——行识别/通道判定委托 import_ledger 单一真相源，散文式假设经 derive_prose_hypotheses 派生同源；B 语义启发：A 式特征匹配缺业务因果=WARN）
    E10 证据指纹形态自检（req#/sha256/curl 格式合规）
    E11 CP4 序列/状态机段机检（[x] 资产必须有非空「序列/状态机」段——token 重用/
        先删后读这类序列型漏洞"单请求看响应"测不出，段可空着不 FAIL 曾是门禁漏洞；
        执行启发：段非空但单行且无 req#/curl 证据=只画未测，WARN）
    E12 能力升级轮回访行（[x] 资产须有「能力升级轮回访」备注行——防 extractEndpoints
        类勘探能力升级后，历史资产首测枚举静默过时）
    E13 台账指纹↔evidence 导出交叉核验（**只信证据导出文件**：文件名含
        evidence/export/证据，或内容结构是导出（json 含 items/evidences/records 数组或
        fpLine、txt 多数行是 fpLine/curl）——任意含 req#N 的 .txt/.json（API 转储/
        JS 快照/笔记）不再喂饱孤儿校验；coverage 引用的 req#N 必须存在于导出——
        孤儿指纹（编造/串轮/张冠李戴）直接 FAIL；req#N-M 区间写法展开为 N..M 逐号校验；
        引用 req#N 的格子若带 URL，与导出 fpLine 的 URL 不符 = 张冠李戴 FAIL）
    E14 靶子行为基线五要素落盘（[x] 资产的 WAF 形态/限流阈值/错误页/登录门控/两路基线，
        §4.1 过程强控的机检化；缺要素 WARN）
    E15 未测占比上限（类维度 not_tested+blocked / 适用类全集 > 1/3、高价值 > 1/4，
        或矩阵维度未测格 / 总格 > 1/2 → [x] 资产 FAIL、非 [x] WARN；少记账防线：
        条目 <3 WARN、零条目 [x] FAIL、universe<4 免比例判定但显式提示；
        无写面声明行与证据列不计入）
    E16 授权范围守卫（清单头部「授权范围」行；**已入账** host 须落在授权域内，否则
        FAIL——§0.2 授权边界清单的机检化；[ ] 待测降 WARN；无该行 WARN；域匹配只认
        exact/点号真子域，不认子串包含）
    E17 CP6 系统性横向类段（资产须有该段且逐类交代 CORS/SSRF/越权读配置/批量枚举，
        §1.1b 声明的强制检查点落成机器制品；[x] FAIL、其余中间态 WARN、[ ] 静默）
    E20 findings.md 结论文件门禁（指纹严格形态 / 引用 req# ⊆ coverage / VIOLATED↔finding 闭环）
    E21 类台账 playbook 名有效性（对照 ~/.workbuddy/skills 目录名 + 路线图文件）
    E22 清单「级别」列 ↔ coverage 段头 [tier] 一致性
    E18 CP7 第二身份证据（「他人」列出现 SAFE/VIOLATED 时资产段内须有 abTest/
        session.save/双账号痕迹，否则 FAIL——「禁止拿匿名会话伪造 A/B」机检化）
    E19 写端点格方法标记 + 指纹复用矛盾（写端点结论格未声明方法 WARN；同一指纹被多格
        引用且声明方法互斥 FAIL；被 ≥4 格引用 WARN——账本↔现实格位级绑定）
    E14/E3b/E17 类型分派：mobile/安卓资产改查组件/明文/存储类基线与系统性面（
        组件暴露/WebView/存储/明文-pinning），不套 WAF/限流/两路与写面声明
         （「两条工作流同等地位」的机检化）
    E2 附带：清单须有「优先级」列（A′ 分诊阶段制品）
    E0 标题层级/段识别（新增）：H2 不被识别为资产分隔符；`### ` 标题须能识别为
        资产段（含「授权矩阵」或以 host 开头）或子段（序列/状态机/模板外/未测原因/
        类台账 开头），否则 WARN 防结构坍塌与误判。

退出码：0 = 全过；1 = 有 FAIL；2 = 用法错误。WARN 不影响退出码。
同类 WARN ≥5 时末尾聚合提示（防 WARN 淹没）。

v1.1（2026-10-07 SRC 实战补强，修的是**漏检**不是误报）：
  1. WRITE_HINTS 从 8 个英文词扩到 30 英文 + 30 中文——原词表对国内 SRC 的
     中文/拼音端点完全失效，实测 43 行矩阵识别到 0 个写端点，E3 静默漏检。
  2. 新增 E3b：矩阵若既无写端点行、也无任何写面声明 → WARN。三态出口：
     ①写端点行（「他人」列给结论）②「无写端点（结构性不存在）」声明 ③「写面未确认
     （未登录不可达/写面未知）」声明（②③须附证据指纹）。解决「站点真的没有写端点」/
     「写了但未登录不可达」/「我漏测了写端点」三者在旧二选一口径下无法区分的问题。
  3. 新增第五种未测态 out_of_scope(超出授权范围)——不是没测/没凭证/不限流，
     而是测不了也不该测（第三方域日志、CDN 侧配置）。E6 强制写明超出边界何处。
  4. E5 词表从 4 个补到 21 个：实测 `安全/OK/通过/没问题/符合预期` 带指纹时
     能逃过 E4（E4 只在 SAFE/VIOLATED 时要求指纹），故 E5 须独立覆盖口语化表述。

v1.4（语义层门禁批 · 修的是"格式合规但实质凑数"）：
  1. E13 扫 .txt + .json：#20 evidence.export json 实装后，原 glob("*.txt") 让
     json 工作流的孤儿指纹核对静默退化为 WARN 不跑——新能力反而绕过门禁。
  2. E9 通道 B 语义启发：B 行含 A 式特征词（参数像/自增/可猜测…）却无业务因果词
     → WARN。治"三条都标 B 但内容是『参数像 ID 所以测 IDOR』（仅算 A）"过门禁。
  3. E7 表外真伪启发：来源为「表外/业务直觉」但推理链只含通用漏洞类名、无资产
     特有业务对象 → WARN。治把路线图已覆盖的通用类误标表外（真表外须绑业务场景）。
  4. E11 序列执行启发：段非空但单行且无 req#/curl → WARN「只画未测」。序列型漏洞
     必须真连两步取参留证据，画状态机不发请求仍是漏检。
  5. evidence_recheck.py 同步读 respSha256（#20 json 导出的响应哈希字段）。

v1.5（口径统一批 · 治"两个校验器互相打架"与"排版标记吃掉数据"）：
  1. E4 收紧为严格指纹：SAFE/VIOLATED 必须含 `sha256/reqhash:<≥6hex>` 或 curl 块
     ——原 FP_RE 接受裸 req#N，而 evidence_recheck D0 要求带 hash，同一「证据引用」
     两个校验器合法形式相反（E4 放行、D0 FAIL），写台账必然踩坑。现统一向 D0
     对齐（D0 接受裸 sha256，故 E4 同）；E10 保留轻量存在性检查。
  2. markdown 加粗剥离：`**VIOLATED**`/`**SAFE**` 在 split_md_row 与 cell_state
     双双剥离——原 startswith 判定匹配不上带 `**` 的状态词，加粗的 VIOLATED 行
     不被识别（覆盖率统计 VIOLATED 报 0），纯排版标记吃掉真实数据。
"""
import json
import re
import sys
from collections import Counter
from pathlib import Path

# 同目录 evidence_recheck：E13 的「证据源判定」与其 D1 共用单一实现
# （原两脚本各写一份判定，E13 严格 / D1 宽松，口径漂移必致两器判若两物）。
# 同目录 import_ledger：E9 的「什么行算假设行」与其（结构化路径）共用单一实现
# （原 E9 自带第二套行启发，读数双向漂移，见 check_prediction_file 注释）。
sys.path.insert(0, str(Path(__file__).resolve().parent))
import evidence_recheck as _evr   # noqa: E402
import import_ledger as IL        # noqa: E402
import ledgerlib as L             # noqa: E402

SCHEMA = Path(__file__).resolve().parent.parent / "references" / "ledger_schema.json"

# ---- 账本原语：单一真相源在 ledgerlib ----
# 状态词表 / 写端点识别 / 无写面声明 / 第三态声明 / 严格指纹 / req# 展开 / 状态归一
# 原先全部在本文件内定义（同一条判定多处各写一遍，改一处漏一处）；现统一由同目录
# `ledgerlib` 提供，`verify_ledger`（Markdown 兼容路径）与结构化台账校验共用同一语义。
# 五态互斥：SAFE / VIOLATED / 三种未测态 / 超出授权范围 / 未测
# 「out_of_scope(超出授权范围)」= 不是没测、没凭证、不限流，而是**测不了也不该测**
# （第三方域日志读取、CDN 侧配置）——缺了它 agent 只能塞进 blocked 或散文。
# E5 正向白名单：格子首 token 必须是规范状态词（SAFE/VIOLATED/四种未测态/未测/空），
# 其余一切表述一律 FAIL——黑名单永远追不上措辞多样性（「已验证安全」曾零证据标测透）。
# 写端点词表须覆盖中文/拼音（「删除」「注销」「兑换」「重绑」），否则国内 SRC 端点
# 识别为 0，E3 静默失效；**不含裸「授权」**（OAuth 语境歧义，见 ledgerlib 注释）。
# 结构性无写面 / 第三态（写面未确认）声明、严格指纹（req#N + hash 同现或 curl 块）同理。
from ledgerlib import (  # noqa: E402
    STATES, SAFE_LIKE, UNTESTED_STATES, CANONICAL_STATES, DASHES,
    WRITE_HINTS_EN, WRITE_HINTS_ZH, WRITE_HINTS, is_write_endpoint,
    NO_SURFACE_DECL, is_no_surface_decl,
    WRITE_SURFACE_NOUNS, WRITE_UNCERTAIN_MARKS, is_write_unconfirmed_decl, is_decl_row,
    CURL_BLOCK_RE, CP5_MIN_CHAIN, norm_fp_text, has_strict_fp, expand_req_ids, norm_state,
    load_ledger, validate as validate_ledger, render_coverage, render_todo,
    render_hypotheses, render_findings,
    # S38 结论复核·重放触发型探针（单一真相源在 ledgerlib）
    status_needs_replay, status_head, validate_replay, REPLAY_REQUIRED_STATES,
    # 跨门禁共享常量（E7/E9/E18/E19 ↔ S12/S13/S16/S17）：单一真相源在 ledgerlib，
    # 原先此处各定义一份（同一条判定两处维护，改一处漏一处）。
    SECOND_IDENTITY_KEYS, METHOD_TOKEN_RE, WRITE_METHODS, extract_methods,
    # CLI 工具痕迹判定（E23 ↔ S25 单一真相源）：工具名词边界 / 阳性标记否定免疫 /
    # 「工具名与 req# 同行」= 已回浏览器复验
    cli_tool_candidate_lines, cli_browser_fp_lines,
    B_SHALLOW_WORDS, B_CAUSAL_WORDS, E7_GENERIC_VULN, E7_BIZ_SCENE,
    E7_SRC_ENUM, E7_SRC_OK_KEYS, E7_REJECT, E7_CHAIN_CAUSAL,
    # CP5 结论可追溯性判据（E24 ↔ S26 单一真相源）：四通路锚点 + finding 索引
    # 构造 + 结论态分类（三处共用，禁各写一遍）
    cp5_trace_anchors, findings_index, cp5_hit_entries, FINDING_ID_RE,
    # 矩阵维度占比门禁分桶（E15 ↔ S8 单一真相源）
    cap_class_profile, cap_matrix_profile, cap_profile_desc, cap_state_of as _cap_state,
    class_tested_unanchored,
    # 资产类型分派 + 基线/系统性关键词机制（E14/E17 ↔ S9/S10 单一真相源）：
    # 原先 BASELINE_GROUPS / _kw_hit / SKIP_NEG_RE / is_mobile_type 定义在本文件，
    # S 段要用同一份判定 → 上收 ledgerlib，此处只 import。
    is_mobile_type, BASELINE_GROUPS, BASELINE_GROUPS_MOBILE, SKIP_NEG_RE,
    SYSTEMIC_ITEMS, SYSTEMIC_ITEMS_MOBILE, kw_hit as _kw_hit,
    SYSTEMIC_SECTION_KEYS,
)


# ---- E16 授权范围守卫（§0.2 授权边界清单的机检化）----
# 根因：专家 prompt 写「授权范围机器守卫：授权边界必须落在资产清单头部」，但校验器
# 此前**没有任何该检查**——对 947 资产的真实 SRC，这是最该有的一条（越界测试是
# 合规红线，不能只靠散文纪律）。判定：清单头部须有「授权范围」行；有该行时，
# 每个 [x] 资产的 host 必须落在授权行列举的域/IP 内（exact / 子域 / 通配）。
AUTH_SCOPE_KEYS = ("授权范围", "授权边界", "授权域", "授权标的")

# 依赖 coverage.md 内容的 E 段判据。文件缺失时 run_checks 会整块跳过，这些判定
# 一条都不会执行——而输出里只看得到「FAIL n / PASS m」的计数，「未执行」与
# 「执行后通过」在读法上等价。故缺文件时把清单原样打出来，让覆盖率无法被假装算过。
# 与 run_checks 实际调用闭包的一致性由 verify_consistency.py C24 静态核对。
COVERAGE_REQUIRED_CHECKS = (
    "E0", "E2", "E3", "E3b", "E4", "E5", "E6", "E7", "E8", "E9",
    "E10", "E11", "E12", "E13", "E14", "E15", "E16", "E17", "E18",
    "E19", "E20", "E21", "E22", "E23", "E24", "E25", "E26",
)

# E5 非四态表述词表（保留作**诊断提示**：命中时给出「疑似想写 SAFE」的引导文案）。
# 门禁本体已改为 CANONICAL_STATES 正向白名单——封闭词表拦不住「已验证安全」
# 这类未枚举变体（第九轮实跑：写端点零证据标测透，四道闸全过）。
NON_STATE_WORDS = ("已测安全", "无问题", "正常", "已测无问题", "安全", "OK", "ok", "Ok",
                   "通过", "没问题", "符合预期", "看起来正常", "暂时正常", "无异常", "良好",
                   "已验证安全", "无越权", "不可越权", "防护正常", "secure", "passed",
                   "fine", "good", "clean")

# curl 块 / 严格指纹 / req# 展开 / 状态归一 —— 原语在 ledgerlib（见顶部 import）。
# 判定口径：可重放的 curl 必须是**命令块**（curl 后紧跟引号或选项），散文提
# 「curl 复测过」不算；严格指纹 = `req#N` 与 `sha256/reqhash:<≥6hex>` 同现 或 curl 块
# （与 evidence_recheck D0 逐字对齐——两器口径打架会让写台账的人必踩坑）。
FP_RE = re.compile(r"(req#\d+|reqhash:[0-9a-f]{6,}|sha256:[0-9a-f]{6,}|curl\s+[\"'-])")


class Report:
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

    def worst(self):
        for lv in ("FAIL", "WARN", "PASS"):
            for it in self.items:
                if it["level"] == lv:
                    return lv
        return "PASS"


def load_schema():
    try:
        return json.loads(SCHEMA.read_text(encoding="utf-8"))
    except Exception as e:
        print(f"[FATAL] 无法读取 schema: {SCHEMA}\n  {e}", file=sys.stderr)
        sys.exit(2)


def split_md_row(line):
    """解析 markdown 表格行 -> (cells, is_table)

    两种竖线语义必须区分（v1.0 修复过一半，v1.1 补完）：
      1. **列分隔符**：裸 `|`，把整行切成 N 个格子。
      2. **格内状态/证据分隔符**：schema 的 cell_format 规定格内写 `SAFE|req#1 sha256:xx`，
         这个 `|` 不是列分隔符。
    v1.0 只处理了反斜杠转义 `\\|`（保护后原样还原），但 schema 契约用的是**裸 `|`**，
    于是 `SAFE|req#2 sha256:cd34ef` 被切成两列 → 全行列数错位 → 证据指纹落到错误列    → E4 报「无指纹」、E3 认不出对象名。实测：7 列表被切成 8 列。

    修法：先按**表头列数**回填——但 split_md_row 是无状态函数，故改为：
    用「已知的格内组合模式」保护。即：当一行被切出的格数超出该表约定列数时，
    把因格内 `|` 产生的相邻格重新合并（状态词 + 证据词）。
    简化且稳健的做法：预先把 `状态词|证据词` 这种组合替换为占位符再切。
    """
    t = line.strip()
    if not t.startswith("|"):
        return [], False
    # ①-0 markdown 粗体标记剥离：`**VIOLATED**`/`**SAFE**` 等强调符号不参与状态识别、
    #   格内竖线保护与覆盖率统计（第六轮实测：加粗状态词致 cell_state 的 startswith
    #   判定与汇总统计双双漏识别，VIOLATED 报 0——纯标记问题不是数据问题）
    t = t.replace("**", "")
    # ① 格内裸竖线（schema cell_format：状态|证据）先保护——它不是列分隔符。
    #    判据：竖线左侧是词尾、右侧紧跟证据标记（req#/sha256:/curl /packetList）。
    t = re.sub(r"(?<=[\w一-鿿\)\]`])\|(?=(req#|reqhash:|sha256:|curl |packetList))", "\x02", t)
    # ①a 状态词后紧跟的裸竖线：格内 `状态|自由文本` 组合。
    #    实测 `SAFE|uid=44054678 本人页…` / `SAFE|memberType…` 不带 req# 前缀即被切列，
    #    全行列数错位 → E4 假阳性、角色列判定漂移。状态词后无空格紧跟竖线一律视为格内分隔。
    for _w in ("SAFE", "VIOLATED", "not_tested", "blocked", "out_of_scope", "限流暂弃", "未测"):
        t = re.sub(r"(?<=%s)\|(?=\S)" % _w, "\x02", t)
    # ①b 状态词带括号注后紧跟的裸竖线：`blocked(缺手机号验证)|文本`（ASCII 右括号紧贴竖线且后无空格）。
    #    常规表格列边界均为 ` | `（空格包裹），不受影响。
    t = re.sub(r"(?<=\))\|(?=\S)", "\x02", t)
    # ② 反斜杠转义竖线后保护（切列完成再还原，否则还原出的 | 已是列边界）
    t = t.replace("\\|", "\x01")
    cells = [c.strip().replace("\x01", "|").replace("\x02", "|") for c in t.strip("|").split("|")]
    if all(re.fullmatch(r":?-{2,}:?", c or "-") for c in cells if c):
        return cells, False  # 分隔行
    return cells, True


# 空态占位符（含 em-dash `—` 与全角连字符——中文台账最常用的空态符，曾因不在集合内
# 被 E5 白名单误报 80 个 FAIL）——DASHES 由 ledgerlib 提供（见顶部 import）。


def cell_state(cell):
    """从格子文本抽状态：取第一段非空 token，容忍 'SAFE|req#1 sha256:xx'。
    markdown 粗体标记（**VIOLATED**）先剥离——加粗是排版不是数据（第六轮踩坑）。
    大小写归一：safe/violated 与 SAFE/VIOLATED 同义（实测小写状态词曾不在
    SAFE_LIKE → E4 不查指纹、覆盖率统计不计，而 gen_report 用 .upper() 又能抓到——
    两个工具对同一格结论相反）。
    各类连字符（- – — ― － ─）一律归一为「未测」——它们是空态占位不是状态表述。"""
    c = cell.strip().replace("**", "")
    if not c or c in DASHES or c in {"/", "N/A"}:
        return "未测", ""
    head = re.split(r"[|｜\s]", c, maxsplit=1)[0].strip()
    hu = head.upper()
    if hu.startswith("SAFE"):
        return "SAFE", c
    if hu.startswith("VIOLATED"):
        return "VIOLATED", c
    for s in STATES:
        if head.startswith(s):
            return s, c
    return head, c


def is_asset_heading(text, hosts=None):
    """资产段标题判定（优化：正向特征 + 无法识别不再误判为资产段）。

    旧逻辑：凡不以子段关键字开头的 `### ` 一律当资产段 → 白名单漏一字即假阳性
    （实战：`### ① 授权矩阵`/`### ⑤ 已证实漏洞` 被误判为新资产段，连带 E4/E6/E7 连锁 FAIL）。
    新逻辑：
      - 子段：以 SUB_KEYS 关键字开头 → 明确非资产段。
      - 资产段：标题含「授权矩阵」或以已知 host 开头（host 来自资产待办清单）。
      - 其余：返回 (False, "unrecognized")，由 check_heading_levels WARN，不当资产段。
    返回 (is_asset, reason)。
    """
    SUB_KEYS = ("序列", "状态机", "模板外", "未测原因", "类台账", "类台帐", "台账",
                "门禁凭证", "系统性", "横向类")
    if any(text.startswith(k) for k in SUB_KEYS):
        return False, None
    if "授权矩阵" in text:
        return True, None
    if hosts:
        t0 = text.split()[0] if text.split() else text
        for h in hosts:
            h0 = h.split()[0] if h.split() else h
            if t0 == h0 or t0.startswith(h0) or text.startswith(h0) or h0 in text:
                return True, None
    return False, "unrecognized"


def find_blocks(md, hosts=None):
    """切出每个资产段（判定见 is_asset_heading）。

    资产段正向特征：标题含「授权矩阵」或以已知 host 开头；
    子段：以 序列/状态机/模板外/未测原因/类台账 等关键字开头；
    其余 `### ` 既非资产段也非子段 → 不再默认当资产段（旧逻辑靠白名单漏字即假阳性），
    交由 check_heading_levels 统一 WARN。
    """
    blocks, cur, name = [], [], None
    for line in md.splitlines():
        t = line.strip()
        if t.startswith("### "):
            ok, _reason = is_asset_heading(t[4:].strip(), hosts)
            if ok:
                if name is not None:
                    blocks.append((name, cur))
                name, cur = t[4:].strip(), []
            elif name is not None:
                cur.append(line)
        elif name is not None:
            cur.append(line)
    if name is not None:
        blocks.append((name, cur))
    return blocks


def check_heading_levels(md, rep, hosts=None):
    """E0：标题层级与段识别反馈。

    - H2 (`## `) 不被识别为资产分隔符（find_blocks 只切 `### `），误用会导致结构坍塌、
      资产段/子段错位、E4 连锁假 FAIL。检测即 WARN，给作者早期提示。
    - 无法识别的 `### ` 标题（既非资产段特征、也非子段关键字）→ WARN，
      不再静默误判为资产段（旧白名单逻辑漏字即假阳性）。
    """
    in_fence = False
    for line in md.splitlines():
        s = line.strip()
        if s.startswith("```") or s.startswith("~~~"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if s.startswith("## ") and not s.startswith("### "):
            rep.warn("E0", f"coverage.md 检测到 H2 标题 `{s[3:].strip()}`——资产段与子段均须用 "
                           f"`### ` 层级，H2 不被识别为资产分隔符（误用会导致结构坍塌、E4 假 FAIL）")
        if s.startswith("### "):
            _ok, reason = is_asset_heading(s[4:].strip(), hosts)
            if reason == "unrecognized":
                rep.warn("E0", f"coverage.md `### {s[4:].strip()}` 无法识别为资产段或子段——"
                               f"资产段须含「授权矩阵」或以 host 开头，子段须以 "
                               f"序列/状态机/模板外/未测原因/类台账 开头")


def sub_sections(lines):
    """资产段内按 '### xxx' 再切子段（序列/状态机、模板外、未测原因等）"""
    subs, cur, name = {}, [], None
    for line in lines:
        if line.startswith("### "):
            if name:
                subs[name] = cur
            name, cur = line[4:].strip(), []
        else:
            cur.append(line)
    # 段名行本身（如 'shop 授权矩阵 [x] [y]'）不作为子段，它属于矩阵段
    if name:
        subs[name] = cur
    return subs


def pick(subs, keywords):
    for k, v in subs.items():
        if any(w in k for w in keywords):
            return v
    return None


# 资产状态标记：规范四态 + 两个扩展标记（复测中/暂弃工具故障）。
# 原实现只认四态，自定义标记（[R] 复测中/[T] 暂弃工具故障）被判「未识别」后**整行被跳过**
# ——该资产从 rows 消失，连带 E2 清单↔coverage 一对一检查对它静默失效（假"无此资产"）。
# 扩展标记按 [~]（未深入）等价参与门禁：不是 [x]，不得标测透。
STATUS_MARKERS = ["[ ]", "[x]", "[~]", "[!]", "[R]", "[T]"]
MARKER_MEANING = {"[ ]": "待测", "[x]": "测透", "[~]": "未深入", "[!]": "跳过",
                  "[R]": "复测中（等价 [~]：未测透，不得标 [x]）",
                  "[T]": "暂弃·工具故障（等价 [~]：未测透，须写卡点）"}
NOTE_PLACEHOLDER = {"", "-", "–", "—", "/", "N/A", "na", "无", "待补", "TBD", "tbd"}

# 清单行的类型：一行代表什么，决定它能承载哪种结论。
#   资产 = 单个 host，可建矩阵段、可挂专属假设、可标 [x] 测透
#   集群 = 一组同构 host 的批量结论（族扫），**不可**标 [x]——它没有单台的矩阵格
#          与证据，标 [x] 等于让 N 台未单独验证的资产共享一次批量探针的结果
#   维度 = 跨资产的横向检查（如"261 台 × CORS"），可标 [x]（一次检查确有完成态），
#          但不计入"多少台资产已测透"
ROW_TYPES = ("资产", "集群", "维度")
ROW_TYPE_ALIASES = {"资产": "资产", "主机": "资产", "单机": "资产", "host": "资产",
                    "集群": "集群", "族": "集群", "批量": "集群", "批量族扫": "集群",
                    "维度": "维度", "横向": "维度", "检查项": "维度", "面": "维度"}
ROW_TYPE_HEADERS = ("行类型", "粒度")

# 清单有两种合法形态：表格（schema 的列契约）与 bullet（`- [x] `host` — 说明`）。
# 只认表格时，用 bullet 写的 38 行会被读成 0 行——E2 的段一对一会对着空集通过，
# E9 的逐资产配额、E16 的授权核验则建在少数遗漏的表格行上。两种形态都解析，
# 差异只在「怎么取标题与备注」，之后的校验完全共用。
BULLET_RE = re.compile(r"^\s{0,3}[-*+]\s+(\[[ x~!RT]\])\s+(.+)$")
_TICK_RE = re.compile(r"`([^`]+)`")
# 后缀白名单：`open.sq/xy*` 这类写法里 `open.sq` 不是域名，宽松的 `\.[a-z]{2,}`
# 会把缩写当成 host（真机上它被送进授权核验报「越界」，而 host 本身在范围内）。
_HOST_RE = re.compile(
    r"^([a-z0-9][a-z0-9.\-]*\.(?:com|cn|net|org|io|dev|co|info|biz|top|xyz|cc|tv|me"
    r"|site|online|cloud|app|hk|tw|jp|us|eu|de|uk))(?:\d{1,5})?$", re.I)
CLUSTER_N_RE = re.compile(r"(\d+)\s*台")


def _is_sep_row(cells):
    """Markdown 表格分隔行（| --- | :--: |）。"""
    return bool(cells) and set("".join(cells).strip()) <= set("-: ")


def _extract_host(body):
    """bullet 正文里取 host：优先反引号内的带点 token，其次首个 token。取不到返回 None。"""
    for m in _TICK_RE.finditer(body):
        hm = _HOST_RE.match(m.group(1).strip())
        if hm:
            return hm.group(1)
    first = (body.strip().split()[0] if body.strip() else "").strip("`*_")
    hm = _HOST_RE.match(first)
    return hm.group(1) if hm else None


def _note_of(body, host):
    """bullet 正文去掉 host 与紧随的破折号，剩下的当备注（[x] 凭证就在这段里）。"""
    rest = body
    if host:
        rest = re.sub(r"`?" + re.escape(host) + r"`?", "", rest, count=1)
    return rest.strip().lstrip("—–-").strip()

# 注意不能复用清单的「类型」列：那一列承载的是**资产技术类型**（web / mobile_special /
# 智能硬件），与「这一行代表几个资产」是两个正交维度。同名会把 web 行读成集群行。


class TodoRows(dict):
    """资产清单解析结果：`{title: (status, cells)}`，附每行的类型标注。

    为什么用 dict 子类挂属性而不是把元组改成三元组：下游有二十余处
    `for host, (st, cells) in todos.items()` 解包，改形态等于全量改写且容易漏；
    类型只是少数判据（E2 的集群禁 [x]、E16 的授权核验域、E9 的假设归属统计）需要，
    其余判据按"资产"语义照旧。
    """

    def __init__(self):
        super().__init__()
        self.types = {}          # title -> 资产/集群/维度

    def assets(self):
        """只返回**单台资产**行（集群/维度行不是可验证单元，不参与每资产门禁）。"""
        return {h: v for h, v in self.items() if self.types.get(h, "资产") == "资产"}


def check_asset_todo(d, rep):
    f = d / "资产待办清单.md"
    if not f.exists():
        rep.fail("E1", "缺 资产待办清单.md")
        return TodoRows()
    text = f.read_text(encoding="utf-8")
    lines = text.splitlines()
    rows = TodoRows()
    # 「行类型」列：可选列，缺失时全部按「资产」处理（旧台账零改动）。
    hdr_cells, type_idx = None, None
    for ln in lines:
        cs, is_tb = split_md_row(ln)
        if is_tb and cs and cs[0].strip() in {"资产", "host", "资产名"}:
            hdr_cells = cs
            type_idx = next((k for k, c in enumerate(cs)
                             if c.strip().strip("*` ") in ROW_TYPE_HEADERS), None)
            break
    cur_hdr = None          # 当前所在表的表头首格（区分资产表 / 维度表 / 统计表）
    for i, line in enumerate(lines, 1):
        cells, is_tb = split_md_row(line)
        bullet = None
        host_in_bullet = None
        if is_tb:
            nxt = split_md_row(lines[i])[0] if i < len(lines) else []
            if _is_sep_row(nxt):                     # 本行是表头
                cur_hdr = cells[0].strip().strip("*` ")
                continue
            if _is_sep_row(cells):
                continue
        if is_tb and len(cells) >= 3:
            if cells[0] in {"资产", "host", "资产名"}:
                continue
            title = cells[0].strip()
            note_raw = cells[-1].strip()
        else:
            bullet = BULLET_RE.match(line)
            if not bullet:
                continue
            body = bullet.group(2).strip()
            host_in_bullet = _extract_host(body)
            title = host_in_bullet or body[:40]
            note_raw = _note_of(body, host_in_bullet)
            cells = [title, "", "", note_raw]
        # E2 状态列判定（第九轮修复）：原实现整行 substring 找标记——备注写
        # 「上轮已标 [x]」即把 [~] 资产劫持成 [x]（[ ] 还在匹配列表首位）。
        # 现按列从左到右找**列首即标记**的格子（状态列在备注列之前，列首匹配
        # 天然优先）；找不到才兜底整行扫描并 WARN 提示标记写进了非状态列。
        st = bullet.group(1) if bullet else None
        for c in cells:
            cs = c.strip()
            hit = next((s for s in STATUS_MARKERS if cs.startswith(s)), None)
            if hit:
                st = hit
                break
        if st is None:
            st = next((s for s in STATUS_MARKERS if s in line), None)
            if st is not None:
                rep.warn("E2", f"资产待办清单.md:{i} 状态标记 `{st}` 不出现在任何列首"
                               f"（疑似写进了备注列）——请把标记放到状态列，否则整行扫描"
                               f"可能把备注里的历史标记当成本轮状态")
        # 表头不是资产表的，其数据行是横向维度/统计项，不是可验证的单台资产——
        # 按资产处理会让「App 5/6 客户端」这类待办项进授权核验，报成越界 host。
        rtype = ("资产" if cur_hdr in {"资产", "host", "资产名"} else "维度") if is_tb else "资产"
        if bullet and host_in_bullet is None:
            # 没有 host 的 bullet 不可能是单台资产：写「N 台」或「集群」的是族扫结论，
            # 其余（横切检查、待办维度）是维度行。让它们以「资产」身份进入授权核验，
            # 会把「App 5/6 客户端」这种待办项当成越界 host 报出来。
            # 只认「集群」字样：正文出现「N 台」的多是横向检查（「CORS：261×2 → 反射 2 台」
            # 「配置接口：3 台同源」），把它们判成族扫会让真正的横向检查顶替掉集群语义。
            rtype = "集群" if "集群" in bullet.group(2) else "维度"
        elif type_idx is not None and type_idx < len(cells):
            raw = cells[type_idx].strip().strip("*` ")
            if raw:
                rtype = ROW_TYPE_ALIASES.get(raw)
                if rtype is None:
                    rep.warn("E2", f"资产待办清单.md:{i} 「行类型」列值 `{raw}` 不在 "
                                   f"{'/'.join(ROW_TYPES)} 内——按「资产」处理（该判断影响"
                                   f"集群能否标 [x]，写错会让批量结论冒充单台覆盖）")
                    rtype = "资产"
        if st is None:
            # 未识别标记不丢行：按 [~] 跟踪并 WARN（丢行=该资产逃逸全部段级检查）
            rows[title] = ("[~]", cells)
            rows.types[title] = rtype
            rep.warn("E2", f"资产待办清单.md:{i} 未识别状态标记（{title[:40]}）——"
                           f"已按 [~]（未深入）跟踪；合法标记：{'/'.join(STATUS_MARKERS)}"
                           f"（[R] 复测中 / [T] 暂弃·工具故障）")
            continue
        rows[title] = (st, cells)
        rows.types[title] = rtype
        # 集群行不得标 [x]：一行代表 N 台，「测透」必须逐台成立。
        # 这是"一次族扫撑起 N 台覆盖"的唯一机检入口——少了它，批量探针的结论
        # 会以 [x] 形态进入资产计数，覆盖率随之虚高。
        if rtype == "集群" and st == "[x]":
            rep.fail("E2", f"资产待办清单.md:{i} 集群行标 [x]（{title[:40]}）——"
                           f"集群不是一个可验证单元：它没有单台的矩阵格、证据指纹与专属假设，"
                           f"标 [x] 等于让整批未单独验证的资产共享一次批量探针的结论。"
                           f"集群行最高 [~]，成员须各自建行（或备注列给出成员清单+逐台证据）")
        note = note_raw
        if st in ("[~]", "[!]", "[T]") and (not note or note in NOTE_PLACEHOLDER):
            rep.warn("E2", f"资产待办清单.md:{i} {st}（{MARKER_MEANING[st]}）但 note 为空/占位"
                           f"（须写原因：卡点/缺什么/为什么跳过）")
        if st == "[x]" and (not note or note in NOTE_PLACEHOLDER
                            or not re.search(r"\d|req#|sha256|curl", note)):
            rep.warn("E2", f"资产待办清单.md:{i} 标 [x] 但 note 无门禁凭证——schema 要求 "
                           f"[x] 在 note 留门禁凭证（矩阵格数、四态统计、抽检格 hash 之一）")
    # 分诊列（E2 附带 · 治"947 资产 vs 串行循环"无优先级层）：清单须有「优先级」列，
    # 主循环据其取资产而非按 recon 输出顺序——否则测谁取决于枚举顺序，最高危面可能排最后。
    # **有 ledger.json 时跳过**：结构化台账里该要求由 S1 判（列集合是 `todo_cols` 字段，
    # 不依赖 Markdown 表头），此处再判一遍就是同一纪律两处审判（E2 的「结构性消失」
    # 声明也必须对这一项成立，否则 PARITY_MAP 的 E2=None 是假的）。
    hdr_line = None if (Path(d) / "ledger.json").exists() else next(
        (ln for ln in lines
         if split_md_row(ln)[1] and split_md_row(ln)[0]
         and split_md_row(ln)[0][0].strip() in {"资产", "host", "资产名"}), None)
    if hdr_line:
        hcells, _ = split_md_row(hdr_line)
        if not any("优先级" in c for c in hcells):
            rep.warn("E2", "资产待办清单.md 表头无「优先级」列——A′ 分诊阶段须给跨资产排序"
                           "（高危类型×暴露面×业务价值），主循环按优先级取资产，"
                           "避免按 recon 输出顺序平均用力")
        if type_idx is None:
            rep.warn("E2", "资产待办清单.md 表头无「行类型」列——单台资产 / 集群（族扫）/ 横向"
                           "维度三类行混在一起时，批量结论会与单台「测透」同等计入覆盖。"
                           "建议加「行类型」列（缺省按资产处理），集群行不得标 [x]")
    n_cluster = sum(1 for t in rows.types.values() if t == "集群")
    n_dim = sum(1 for t in rows.types.values() if t == "维度")
    rep.ok("E2", f"资产清单解析 {len(rows)} 条"
                 + (f"（资产 {len(rows.assets())} · 集群 {n_cluster} · 维度 {n_dim}；"
                    f"无主机信号的批量行按维度处理，族扫请显式标「行类型=集群」）"
                    if (n_cluster or n_dim) else ""))
    return rows


def _check_no_surface(rows, ev_idx, rep, host):
    """E3b：矩阵中「无写面声明 / 写面未确认声明」的行须带证据指纹。

    完整模式与快速模式共用——防「用声明掩盖漏测」（声明了却拿不出证据，等于没声明）。
    两类声明同一把关：①结构性无写面（NO_SURFACE_DECL，证据=「已枚举端点均为 GET」）
    ②写面存在但未确认/不可达（is_write_unconfirmed_decl，证据=「写面不可达」的实测回显）。
    """
    ok_rows = []
    for obj, cells in rows.items():
        is_decl = (is_no_surface_decl(obj)
                   or is_write_unconfirmed_decl(obj))
        if not is_decl:
            continue
        if ev_idx is not None and ev_idx < len(cells) and \
                not any(FP_RE.search(b) for b in (cells[ev_idx],)) and \
                not any(FP_RE.search(c) for c in cells):
            rep.fail("E3b", f"{host}: `{obj}` 声明无写面/写面未确认但无证据指纹——"
                            f"须给出「已枚举端点均为 GET/无 POST」或「写面不可达」的可重放证据（req#/curl）")
        else:
            ok_rows.append(obj)
    if ok_rows:
        # 豁免命中此前是**静默**的：有证据的声明与「忘了写声明」在输出上无法区分，
        # 只剩一条「矩阵内无写端点也无声明」的 WARN 兜底——而它恰好被声明豁免掉。
        rep.ok("E3b", f"{host}: {len(ok_rows)} 行无写面/写面未确认声明均带证据指纹："
                      f"{'、'.join(o[:28] for o in ok_rows[:2])}")


def _check_fp_and_state(rows, role_idx, ev_idx, rep, host):
    """E4 证据指纹 + E5 未测态逃逸（完整模式与快速模式共用的核心门禁）。

    E4：SAFE/VIOLATED 格须含完整可重放指纹（req#N 与 sha256/reqhash 同现，或 curl 块）。
    E5：首 token 非规范状态词一律 FAIL——封闭词表拦不住「已验证安全」这类口语化表述。
    声明行整行豁免（其证据要求由 E3b 单独把关）——**两类**：①结构性无写面声明
    （NO_SURFACE_DECL）②写面存在但未确认/不可达声明（is_write_unconfirmed_decl，
    E3b 第三态）。两者格内文字是**声明标记**而非状态值，若走 E5 白名单必然 FAIL
    （实测：漏豁免②时「写端点（未登录不可达·写面未知）」每格报非规范状态）。
    快速模式必须保留本组检查：预算最紧时假证据/状态逃逸恰是最高风险面。
    """
    for obj, cells in rows.items():
        if is_no_surface_decl(obj) or is_write_unconfirmed_decl(obj):
            continue
        for r, idx in role_idx.items():
            if idx >= len(cells):
                continue
            st, raw = cell_state(cells[idx])
            if st in SAFE_LIKE or st == "VIOLATED":
                blobs = [raw]
                if ev_idx is not None and ev_idx < len(cells):
                    blobs.append(cells[ev_idx])
                if not any(has_strict_fp(b) for b in blobs):
                    rep.fail("E4", f"{host}: `{obj}×{r}` 标 {st} 但无完整可重放证据指纹"
                                   f"（须含 `req#N + sha256/reqhash:<≥6hex>` 或 curl 命令块；"
                                   f"裸 req#N 无 hash 不可验内容、裸 hash 无 req# 不可追溯，"
                                   f"与 evidence_recheck D0 口径一致，视同未测）")
            elif not is_canonical_state(st):
                hint = ("（疑似想写 SAFE——规范表述须为 SAFE + 证据指纹）"
                        if st in NON_STATE_WORDS else
                        "（规范态只有：SAFE / VIOLATED / not_tested / blocked / "
                        "out_of_scope / 限流暂弃 / 未测）")
                rep.fail("E5", f"{host}: `{obj}×{r}` 用了非规范状态表述 `{st}`{hint}")


def check_matrix(lines, rep, host, quick=False, atype=None):
    # 预扫描：定位候选矩阵表头（含「匿名」列的表格行，匿名是契约强制列），用于 E4 精确诊断
    has_any_table = False
    candidate_header = None
    for l in lines:
        s = l.strip()
        if s.startswith("|") and s.endswith("|"):
            has_any_table = True
            cells, is_tb = split_md_row(l)
            if is_tb and any("匿名" in c for c in cells):
                candidate_header = cells
    # 只在「矩阵表头（匿名+证据列）出现的那一段」内收集行，且**遇到下一个 '### ' 子段标题即停止**。
    # v1.0 只在表头处开始收集却不停止 → 会把「序列/状态机」「未测原因」子段的行
    # （如 `S2 先删后读归属篡改`）当矩阵行收进来 → E3 对不存在「他人」列的子段行误报 FAIL。
    mat, buf, started = None, [], False
    for l in lines:
        s = l.strip()
        # 子段边界：矩阵表只到下一个 '### ' 为止
        if started and s.startswith("### "):
            break
        cells, is_tb = split_md_row(l)
        if is_tb and "匿名" in cells and any(k in " ".join(cells) for k in ("证据", "hash", "curl", "指纹")):
            if not started:
                mat, started = [], True
            buf = [l]                             # 表头行本身也要留（role_idx 依赖它）
            continue
        if started:
            buf.append(l)
    if mat is not None:
        mat = mat + buf
    if mat is None:
        # 放宽后精确诊断：矩阵契约只强制「匿名」+「证据」两列；低权/自己/他人/管理员为推荐列，
        # 缺失不 FAIL（静态站/纯匿名面本就无这些角色）。只在缺「匿名」或「证据」时才 FAIL，
        # 消除"少一列就全红"的格式误伤（实战 region 行漏「管理员」列曾连锁误报）。
        if has_any_table and candidate_header is not None:
            has_anon = any("匿名" in c for c in candidate_header)
            has_ev = any(k in " ".join(candidate_header)
                         for k in ("证据", "hash", "curl", "指纹"))
            if not has_anon and not has_ev:
                rep.fail("E4", f"{host}: 未找到授权矩阵表（契约强制含「匿名」+「证据」列）")
            elif not has_anon:
                rep.fail("E4", f"{host}: 矩阵表头缺强制列「匿名」（契约最小要求：匿名 + 证据）")
            elif not has_ev:
                rep.fail("E4", f"{host}: 矩阵表头缺强制列「证据」（须有 证据/hash/curl/指纹 列）")
            else:
                rep.fail("E4", f"{host}: 未找到合规矩阵表头（须同时含「匿名」+「证据」列）")
            return {}, {}
        rep.fail("E4", f"{host}: 未找到授权矩阵表（须有含「匿名」+「证据」列的表头）")
        return {}, {}

    header, rows = None, {}
    for line in mat:
        cells, is_tb = split_md_row(line)
        if not is_tb:
            continue
        if "匿名" in cells and any(k in " ".join(cells) for k in ("证据", "hash", "curl", "指纹")):
            header = cells
            continue
        if header is None or cells[0] == header[0]:
            continue
        obj = cells[0]
        if not obj or set(obj) <= set("- "):
            continue
        if obj in rows:
            # 同名对象第二行不再静默丢弃（第九轮修复）：detail/delete 分行写时，
            # 旧实现 `if obj in rows: continue` 让第二行整行消失 → E3 写端点闸/
            # E4 指纹/E6 原因全看不到，越权删除分支从矩阵里蒸发。按独立行校验。
            n = 2
            while f"{obj}#{n}" in rows:
                n += 1
            rep.warn("E4", f"{host}: 矩阵对象 `{obj}` 有第 {n} 个同名行——已按独立行校验"
                           f"（读/写端点分行写时第二行曾被静默丢弃，越权分支逃逸全部段级检查；"
                           f"如非刻意分行请合并为一行）")
            rows[f"{obj}#{n}"] = cells
            continue
        rows[obj] = cells

    role_idx = {}
    if header:
        for r in ("匿名", "低权", "自己", "他人", "管理员"):
            if r in header:
                role_idx[r] = header.index(r)
    ev_idx = None
    if header:
        # 子串匹配：证据列表头常写成「证据指纹」/「hash」/「curl 指纹」等，
        # 若按列表成员精确匹配（k in header）则永远取不到列 → E4 假阳性全报。
        for i, h in enumerate(header):
            if any(k in h for k in ("证据", "hash", "curl", "指纹")):
                ev_idx = i
                break

    # 放宽：矩阵契约只强制「匿名」列；低权/自己/他人/管理员为推荐列，缺失仅 WARN，
    # 不在缺列时把整张表判 FAIL（实战常因静态站/纯匿名面无这些角色而误伤）。
    if "匿名" not in role_idx:
        rep.fail("E4", f"{host}: 矩阵表头缺强制列「匿名」（契约最小要求：匿名 + 证据）")
    missing_rec = [r for r in ("低权", "自己", "他人", "管理员") if r not in role_idx]
    if missing_rec:
        rep.warn("E4", f"{host}: 矩阵表头缺少推荐角色列：{','.join(missing_rec)}（非强制；"
                       f"但缺「他人」列时写端点 BOLA 分支无法落账，须补列或对该写端点显式标 "
                       f"not_tested(端点不可见) 说明）")

    # 数据行列数校验：列数不足会导致 ev_idx 越界、证据列错位（实战 region 行漏「管理员」列
    # → 证据读不到 → 误报「无指纹」）。提前 WARN 指明根因，避免误导排查。
    if header and rows:
        ncol = len(header)
        for obj, cells in rows.items():
            if len(cells) != ncol:
                rep.warn("E4", f"{host}: 矩阵数据行 `{obj}` 列数 {len(cells)} 与表头 {ncol} 不符，"
                                f"角色/证据列可能错位——须补齐缺列（如「管理员」）后再校验")

    mobile = is_mobile_type(atype)

    # E3b 无写面声明须带证据（完整模式与快速模式共用同一实现）
    # 类型分派：写面（HTTP 写端点）是网页流概念——安卓资产的对应物是"导出组件/Provider
    # 写操作"，由 §3.2 G 列 android-* playbook 覆盖，不套 E3b（否则安卓资产被要求
    # 声明"本 App 无 POST 端点"，语义错位）。
    if not mobile:
        _check_no_surface(rows, ev_idx, rep, host)

    # 快速模式出口（审计 P0）：SKILL.md §6「预算极紧出口」此前只跑 E3b，而
    # E4/E5 位于其后 → 预算最紧时**假证据/状态逃逸**这两类最高风险反而不设防
    # （实测：假证据格在 --quick 下 FAIL 0 通过）。现 quick = E3b + E4 + E5，
    # 与 §6 文档口径对齐（结构存在性 + 假证据 + 未测态）；E6/E7/E11/E12/E14/E15
    # 等段级软检查仍留给完整模式。
    if quick:
        _check_fp_and_state(rows, role_idx, ev_idx, rep, host)
        return rows, role_idx

    # E3 写端点在「他人」列须有结论（仅网页流：写面=HTTP 写端点）
    saw_write = False
    for obj, cells in rows.items():
        if is_no_surface_decl(obj):
            continue
        is_write = is_write_endpoint(obj)
        # 第三态：写面存在但未确认/不可达的显式声明同样是「已面对写面」——
        # 计入 saw_write 以免 E3b 误 WARN；证据指纹由 _check_no_surface 单独把关，
        # 且仍须在「他人」列给非占位结论（不得用 未测 占位蒙混）。
        if not is_write and is_write_unconfirmed_decl(obj):
            is_write = True
        if not is_write:
            continue
        saw_write = True
        idx = role_idx.get("他人")
        if idx is None or idx >= len(cells):
            rep.warn("E3", f"{host}: 写端点 `{obj}` 无「他人」列——越权删除分支无法验，"
                            f"须补列或在矩阵显式标 not_tested(端点不可见) 说明（不得留空假装已测）")
            continue
        st, _ = cell_state(cells[idx])
        if st in ("未测", ""):
            rep.fail("E3", f"{host}: 写端点 `{obj}` 在「他人」列为未测——越权删除分支长在这里（违反红线误用豁免）")
    if not mobile and not saw_write and not any(is_no_surface_decl(o) for o in rows):
        rep.warn("E3b", f"{host}: 矩阵内既无写端点行、也无任何写面声明——须三选一："
                        f"①列写端点行并在「他人」列给结论；②声明「无写端点（结构性不存在）」；"
                        f"③声明「写面未确认（未登录不可达/写面未知）」等（②③须附证据指纹）。"
                        f"不可静默留空。注意：声明须写在**矩阵对象行**（对象名含上述关键词"
                        f"并附指纹）；写在正文段或普通 cell 里不生效，校验器只扫矩阵行")

    # E4 证据指纹 + E5 未测态逃逸（与快速模式共用同一实现）
    _check_fp_and_state(rows, role_idx, ev_idx, rep, host)
    return rows, role_idx


# norm_state（未测态括号注归一）由 ledgerlib 提供——五态互斥约束的是**状态词**，
# 括号注是原因载体，按前缀归一即可两全（详见 ledgerlib.norm_state）。


def is_canonical_state(head):
    """E5 正向白名单判定：格子首 token 是否是规范状态词。

    第九轮实锤：封闭词表拦不住「已验证安全」——E3（写端点闸）/E4（指纹）/
    E5（词表）/E6（原因）四道全过，零证据标测透。白名单口径：首 token 属于
    SAFE/VIOLATED/四种未测态（含括号注前缀）/未测/空 才合法，其余一律非规范表述。
    """
    if head in CANONICAL_STATES:
        return True
    return norm_state(head) is not None


def classify_verdict(verdict):
    """类台账结论段分桶：证实（有 finding）/ 排除（测过无果）/ 搁置（未消化）。

    原词桶只认「证实/已验证/排除/SAFE/VIOLATED」——旧专家示例用过的
    「CLEAN/无命中/无漏洞」落进搁置桶 → 类测透率虚低 + 复测待办虚高。
    三处消费方（coverage_summary / carry_forward.collect_retest / gen_report
    .class_ledger_stats）必须同口径，故收为此处单一实现。
    """
    v = (verdict or "").upper()
    if any(k in verdict for k in ("证实", "已确认", "已验证")) or "VIOLATED" in v:
        return "证实"
    if any(k in verdict for k in ("排除", "消歧", "CLEAN", "无命中", "无漏洞", "不适用")) \
            or "SAFE" in v or "安全" in verdict:
        return "排除"
    return "搁置"


def check_untested(lines, rep, host, matrix, status=None):
    sub = pick(sub_sections(lines), ["未测原因"])
    if sub is None:
        blank = 0
        for obj, cells in matrix.items():
            for i, c in enumerate(cells[1:], start=1):
                st, _ = cell_state(c)
                if st in UNTESTED_STATES or norm_state(st):
                    blank += 1
        if blank:
            rep.warn("E6", f"{host}: 矩阵有 {blank} 个未测态格子，但无「未测原因」段（§5.1 四段必写）")
        else:
            rep.warn("E6", f"{host}: 无「未测原因」段——若确实全测过可忽略，否则报告无法承接四态")
        return

    seen = 0
    for line in sub:
        cells, is_tb = split_md_row(line)
        if not is_tb or len(cells) < 2:
            continue
        if cells[0] in {"端点", "endpoint"}:
            continue
        st = norm_state(cells[1]) or next((s for s in sorted(UNTESTED_STATES) if s in cells[1]), None)
        if st is None:
            rep.warn("E6", f"{host}: 未测原因段 `{cells[0]}` 状态不是未测态之一"
                           f"（须以 not_tested/blocked/限流暂弃/out_of_scope 开头，括号内写具体原因）：{cells[1][:30]}")
        else:
            seen += 1
            if st == "blocked(需凭证)" and len(cells) >= 3:
                why = cells[2]
                if not why or why in {"-", "–"}:
                    rep.fail("E6", f"{host}: blocked 项 `{cells[0]}` 未写缺哪种凭证（复测交接依据）")
            if st == "out_of_scope(超出授权范围)" and len(cells) >= 3:
                why = cells[2]
                if not why or why in {"-", "–"}:
                    rep.fail("E6", f"{host}: 超出授权范围项 `{cells[0]}` 未写超出边界何处"
                                   f"（须写明是第三方域/非授权资产，便于移交")
    if not seen:
        rep.warn("E6", f"{host}: 未测原因段无有效条目")
        return
    # E6 加强（A1）：格↔因粒度对齐——每个含未测格的「对象行」须在原因段有对应条目。
    # 矩阵是对象×角色粒度、原因段是端点级粒度，此前"28 个未测格配 3 条原因"也 PASS
    # （零号靶实测暴露）→ 现按对象名关键 token 在原因段全文模糊匹配：
    # ASCII token（index.php / tls.peet.ws 等 ≥4 字符）+ 中文连续段（≥3 字，防"首页"类泛词误配）。
    reason_blob = "\n".join(sub)
    orphan_objs = []
    for obj, cells in matrix.items():
        has_untested = any(
            cell_state(c)[0] in UNTESTED_STATES or norm_state(cell_state(c)[0])
            for c in cells[1:])
        if not has_untested:
            continue
        # E3b 声明行自带原因（行名即原因，且须附证据指纹），不重复索要「未测原因」条目——
        # 否则 E3b 认可的合法第三态/无写面出口，落到 E6 又被当普通对象行判 orphan（同族假报）。
        if is_no_surface_decl(obj) or is_write_unconfirmed_decl(obj):
            continue
        tokens = (re.findall(r"[A-Za-z0-9_.\-]{4,}", obj)
                  + re.findall(r"[\u4e00-\u9fa5]{3,}", obj))
        if not tokens:
            continue  # 无有效 token 的对象名（过短/纯符号）无法机检，不误报
        if not any(t in reason_blob for t in tokens):
            orphan_objs.append(obj)
    if orphan_objs:
        msg = (f"{host}: {len(orphan_objs)} 个含未测格的对象行在「未测原因」段无对应条目："
               f"{'、'.join(o[:24] for o in orphan_objs[:4])}"
               f"{' 等' if len(orphan_objs) > 4 else ''}——未测格不得无因（§5.1 四态承接）")
        if status == "[x]":
            rep.fail("E6", msg)
        else:
            rep.warn("E6", msg + "（资产非 [x]，标 [x] 前必须补齐）")
        return
    rep.ok("E6", f"{host}: 未测原因 {seen} 条，对象行全覆盖（格↔因粒度对齐）")


def check_baseline(lines, rep, host, status=None, atype=None):
    """E14：§4.1 靶子行为基线五要素落盘机检（过程强控的文字纪律机检化）。

    根因：基线（WAF 形态 / 限流阈值 / 错误页 / 登录门控 / 两路 replacer 直连 vs
    浏览器导航）此前只有文字纪律"C 阶段动手前校验基线已生成"，漏写基线直接开火 →
    假设建在错误前提上、静默丢包产出假阴性。现 [x] 资产缺任一要素 = WARN
    （提示补盘，不 FAIL：关键词覆盖不全的合法措辞不应被误杀）。

    类型分派（本轮）：网页流才查 WAF/限流/两路——安卓资产改查
    `BASELINE_GROUPS_MOBILE`（Root/明文/组件暴露/存储），不再被要求填
    「WAF 形态=未测」这类无意义样板（那正是"两条流同等地位"落空处）。
    """
    # 完成度门禁降级（同 E17）：[ ] 静默；[x] FAIL、其余中间态 WARN——治
    # 「基线是 C 阶段前置过程强控，却在恒为 [~] 的真实项目里从未被机检」。
    if status in (None, "[ ]"):
        return
    hard = (status == "[x]")
    groups = BASELINE_GROUPS_MOBILE if is_mobile_type(atype) else BASELINE_GROUPS
    missing = []
    for name, kws in groups:
        if name == "登录门控":
            # 严口径保留：须显式「登录门控」短语，或某行同时含「门控」与
            # 「未授权/登录态」（原关键词表含裸「门控/登录态」时任何提登录的
            # 台账都命中，该要素检查实际恒真，等于只查 3 个要素）。
            ok = _kw_hit(lines, kws) or any(
                "门控" in l and ("未授权" in l or "登录态" in l) for l in lines)
        else:
            ok = _kw_hit(lines, kws)
        if not ok:
            missing.append(name)
    if missing:
        kind = "安卓流" if is_mobile_type(atype) else "网页流"
        (rep.fail if hard else rep.warn)(
            "E14", f"{host}: {kind}靶子行为基线缺 {' / '.join(missing)}——"
                   f"C 阶段前基线须落盘，漏写则假设可能建在错误前提上、"
                   f"开火因静默丢包产出假阴性" + ("" if hard else f"（资产为 {status}）"))
    else:
        kind = "安卓流" if is_mobile_type(atype) else "网页流"
        rep.ok("E14", f"{host}: {kind}靶子行为基线已落盘")


def _host_in_scope(host, toks):
    """host 是否落在授权 token 集合内（**仅** exact / 点号分隔的真子域）。

    修复（红线 #1 守卫可绕过）：原第三条件 `t in h0`（子串包含）会把
    `notcorp.example.com`（尾缀恰是 `corp.example.com` 但非点号分隔）、`corp.example.com.evil.com`、
    `evil.example/?x=corp.example.com` 全判为「在授权范围内」——越界测试（红线 #1）的
    机器守卫被一串「后缀包含」域名直接绕过。授权域只认两种正当形态：精确相等，
    或 `.<token>` 点号分隔的真子域。同时剥离端口、路径与尾部点。
    """
    h = (host or "").strip().lower()
    h0 = (h.split()[0] if h.split() else h).split("/")[0].split(":")[0].rstrip(".")
    if not h0:
        return False
    for t in toks:
        t = (t or "").strip().lower().lstrip("*").lstrip(".").rstrip(".")
        if not t:
            continue
        if h0 == t or h0.endswith("." + t):
            return True
    return False


def check_auth_scope(d, rep, todos):
    """E16：授权范围守卫（§0.2 授权边界清单的机检化）。

    根因：专家 prompt 写「授权范围机器守卫：授权边界必须落在资产清单头部」，
    但校验器此前**没有任何该检查**——对 947 资产的真实 SRC，越界测试是合规红线，
    不能只靠散文纪律。判定：清单头部须有「授权范围」行；有该行时每个 [x] 资产
    的 host 必须落在授权行列举的域/IP 内（exact / 子域 / 通配 token）。
    无该行时 WARN（不 FAIL，避免历史台账被硬伤）；[x] host 越界时 FAIL。
    """
    f = d / "资产待办清单.md"
    if not f.exists():
        return
    text = f.read_text(encoding="utf-8")
    scope_line = next((ln for ln in text.splitlines()
                       if any(k in ln for k in AUTH_SCOPE_KEYS)), None)
    # 只核「资产」行：集群行的标题是「api/i 集群 53 台」这类描述、维度行是「CORS 261×2」
    # 这类检查名，都不是 host，拿去比对授权域只会产出"越界"误报——误报会让真正的
    # 越界 host 淹没在噪声里。
    asset_rows = todos.assets() if hasattr(todos, "assets") else todos
    has_x = any(st == "[x]" for st, _c in asset_rows.values())
    if scope_line is None:
        rep.warn("E16", "资产待办清单.md 无「授权范围」行——建议在清单头部写明授权域/边界"
                        f"（越界测试违红线 #1，边界须落盘可核{'；本轮已有 [x] 资产' if has_x else ''}）")
        return
    toks = set()
    for m in re.finditer(r"(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?"
                         r"|[A-Za-z0-9*][A-Za-z0-9\-.*]*\.[A-Za-z]{2,}", scope_line):
        toks.add(m.group(0).lower().lstrip("*").lstrip("."))
    # 完成度门禁降级（治「完成度类门禁只在 [x] 生效 → 真实项目恒为 [~] 时零触发」）：
    # 越界 host 出现在清单里即是红线风险（与测没测无关），故所有**已入账**状态
    # （[x]/[~]/[!]/[R]/[T]）越界一律 FAIL；仅 [ ]（尚未开始的候选）降 WARN。
    bad = [(h, st) for h, (st, _c) in asset_rows.items()
           if st != "[ ]" and not _host_in_scope(h, toks)]
    soft = [h for h, (st, _c) in asset_rows.items()
            if st == "[ ]" and not _host_in_scope(h, toks)]
    if bad:
        rep.fail("E16", f"{'、'.join(sorted(h for h, _ in bad))} 不在授权范围行列举内"
                        f"（状态 {'、'.join(sorted({s for _, s in bad}))}"
                        f"；{scope_line.strip()[:70]}…）——越界测试违红线 #1，"
                        f"须移出清单或修正授权范围")
    elif soft:
        rep.warn("E16", f"{'、'.join(sorted(soft))}（[ ] 待测）不在授权范围行内"
                        f"——开始测试前须确认授权，否则违红线 #1")
    else:
        rep.ok("E16", f"授权范围守卫通过（清单 host 均落在授权域内，{len(toks)} 个授权 token）")


def check_systemic_section(lines, rep, host, status=None, atype=None):
    """E17：CP6 系统性横向类段（仅 [x] 硬门禁 · 防"系统性类靠人工触发"）。

    CP6 是 §1.1b 声明的强制检查点，却一直是纯散文纪律——门禁覆盖跟着"可检测性"
    走的结果，最高价值的系统性类反而零机检。本项把它落成机器制品：标 [x] 前
    必须有一节「系统性横向类（CP6）」逐类交代对应流体统性面。
    非 [x] 静默（同 E14：这是完成度门禁，不在中间态误伤）。
    类型分派：网页流查 CORS/SSRF/越权读配置/批量枚举，安卓流查
    组件暴露/WebView-jsbridge/存储/网络明文-pinning（同 E14/E3b 分派）。
    """
    # 完成度门禁降级：仅 [ ]（未开始）静默；[x] FAIL、其余中间态（[~]/[!]/[R]/[T]）
    # WARN——治「CP6 被声明为强制检查点却在恒为 [~] 的真实项目里从未被机检」
    # （实测：删掉 [~] 资产的 CP6 段，E17 完全静默；改 [x] 才 FAIL）。
    if status in (None, "[ ]"):
        return
    hard = (status == "[x]")
    items_spec = SYSTEMIC_ITEMS_MOBILE if is_mobile_type(atype) else SYSTEMIC_ITEMS
    kind = "安卓流" if is_mobile_type(atype) else "网页流"
    sub = pick(sub_sections(lines), list(SYSTEMIC_SECTION_KEYS))
    items = "、".join(n for n, _ in items_spec)
    tail = "" if hard else f"（资产为 {status}，标 [x] 前必须补齐）"
    if sub is None:
        (rep.fail if hard else rep.warn)(
            "E17", f"{host}: 无「系统性横向类（CP6）」段——{items} 四类"
                   f"系统性攻击面必须显式落账（工具原生覆盖 ≠ 方法论强制，"
                   f"靠「顺手」测必漏，见 §1.1b CP6）{tail}")
        return
    joined = " ".join(sub).lower()
    missing = [n for n, kws in items_spec if not any(k.lower() in joined for k in kws)]
    rows = 0
    for line in sub:
        cells, is_tb = split_md_row(line)
        if not is_tb:
            continue
        if all(set(c.strip()) <= set("-: ") for c in cells if True) and cells:
            continue
        first = cells[0].strip() if cells else ""
        if first in ("类", "攻击面", "对象", "系统性类"):
            continue
        if first:
            rows += 1
    if rows < len(items_spec):
        (rep.fail if hard else rep.warn)(
            "E17", f"{host}: {kind}「系统性横向类」段仅 {rows} 行（<{len(items_spec)}）——"
                   f"四类须逐类给结论：{items}（不适用也要记 not_tested + reason）{tail}")
    elif missing:
        rep.warn("E17", f"{host}: {kind}「系统性横向类」段未覆盖 {', '.join(missing)}——"
                        f"四类须逐类显式交代")
    else:
        # 段存在 + 行数够 + 四类不缺 = 合规，**不论资产状态**。
        # 此前只有 `elif hard:`（仅 [x]）一个 PASS 出口，于是 [~] 资产「段填满」时
        # 三个分支全不命中 → 零输出，与「本判据没执行」在输出上完全等价。
        # 真实 SRC 台账里登录门控资产恒为 [~]，这条判据就此结构性沉默。
        rep.ok("E17", f"{host}: {kind}系统性横向类四类已落盘"
                      + ("" if hard else f"（资产为 {status}，标 [x] 前须补成实测结论）"))


def check_second_identity(lines, matrix, role_idx, rep, host):
    """E18：CP7 「他人」列结论须有第二身份证据（"禁止拿匿名会话伪造 A/B"机检化）。

    §1.1b CP7 与 §5.1 轨道三都要求「他人」列结论来自双账号 A/B，但此前无机检——
    匿名会话的 403 被写进「他人」列无人拦。分级判定（避免把合法措辞误杀）：
      - 「他人」列 **VIOLATED**（正的越权结论）无第二身份证据 → FAIL
        （越权结论必须能指名两个身份，否则是编造）；
      - 「他人」列 **SAFE** 无第二身份证据 → WARN（提示补 abTest 双侧指纹；
        SAFE 措辞多样，硬 FAIL 易误杀合规台账）。
    """
    idx = role_idx.get("他人")
    self_idx = role_idx.get("自己")
    if idx is None:
        return
    viol, safe, untested, blank = [], [], [], []
    for obj, cells in matrix.items():
        if is_decl_row(obj):
            continue                       # 声明行格内是声明标记，不是「他人」列结论
        if idx >= len(cells):
            blank.append(obj)
            continue
        st, _ = cell_state(cells[idx])
        if st == "VIOLATED":
            viol.append(obj)
        elif st in SAFE_LIKE:
            safe.append(obj)
        elif st.startswith("blocked") or st.startswith("not_tested") or st in UNTESTED_STATES:
            untested.append(obj)
        elif st in ("未测", ""):
            # 只对**做过登录态实测**的行索要「他人」列：静态资源/构建产物这类行连
            # 「自己」列都没结论，本就不存在双账号概念（实测 src9：三行静态资源全空，
            # 报出来是纯噪声）；「自己」列为 blocked 的行整行已被凭证阻断，也不索要。
            sst = cell_state(cells[self_idx])[0] if (
                self_idx is not None and self_idx < len(cells)) else "未测"
            if sst in SAFE_LIKE or sst == "VIOLATED":
                blank.append(obj)
    if not viol and not safe:
        # 「整列没填」与「按 CP7 正确标了 blocked(需凭证)」此前走同一个 return，
        # 在输出上完全等价。真实台账里合规做法占多数（src9 的 7 个资产全填 blocked），
        # 于是 E18 永不出声——真正漏填的「他人」列被同一份沉默盖住。
        # 三态出口：有空格 → WARN（促补）；全用未测态交代 → PASS（可见的合规）。
        if blank:
            rep.warn("E18", f"{host}: 「他人」列 {len(blank)} 格未填"
                            f"（{'、'.join(blank[:3])}）——CP7 要求逐格给实测结论；"
                            f"拿不到第二身份就写 `blocked(需凭证)` 并注明缺哪种凭证，"
                            f"直接留空等于把越权面整体跳过")
        elif untested:
            rep.ok("E18", f"{host}: 「他人」列 {len(untested)} 格均以未测态交代"
                          f"（{'、'.join(untested[:3])}），符合 CP7 无第二身份时的处理")
        return
    joined = " ".join(lines).lower()
    if any(k in joined for k in SECOND_IDENTITY_KEYS):
        rep.ok("E18", f"{host}: 「他人」列 {len(viol) + len(safe)} 格结论且段内有两身份证据")
        return
    if viol:
        rep.fail("E18", f"{host}: 「他人」列有 {len(viol)} 格 VIOLATED 越权结论"
                        f"（{'、'.join(viol[:3])}）但段内无任何第二身份证据"
                        f"（abTest/session.save/双账号）——越权结论必须能指名两个身份，"
                        f"须补 abTest 双侧指纹或改 blocked(需凭证)")
    if safe:
        rep.warn("E18", f"{host}: 「他人」列有 {len(safe)} 格 SAFE 结论"
                        f"（{'、'.join(safe[:3])}）但段内未见第二身份证据——"
                        f"「他人」列结论须来自双账号 A/B（abTest/session.save），"
                        f"匿名会话的 403 不等于他人态安全（§1.1b CP7）")


def check_write_method(lines, matrix, role_idx, rep, host):
    """E19：写端点格方法标记 + 指纹复用矛盾（账本↔现实格位级绑定）。

    根因：fpLine 形态不含 HTTP 方法、evidence.export json 条目无 method 字段 →
    同 URL 的一条 GET 指纹可填进该 URL 的 DELETE 格（D3/E13 只对 URL），
    "写端点「他人」列必测"这条最核心门禁可被一条读请求冒充。可达成的机械闭环：
      ①写端点行的结论格未声明方法 → WARN（提示补 `curl -X` 块或 `方法:X` 标记）；
      ②同一指纹（req#/reqhash）被多格引用且声明方法**互斥**（交集为空）→ FAIL；
      ③同一指纹被 ≥4 格引用 → WARN（一格一请求原则）。
    完整"指纹↔方法"核对需 secbrowser 在 export items 增 method（已记上游需求）。
    """
    # 表头 → 证据列（与 check_matrix 同口径）
    ev_idx = None
    for line in lines:
        cells, is_tb = split_md_row(line)
        if is_tb and "匿名" in cells and any(
                k in " ".join(cells) for k in ("证据", "hash", "curl", "指纹")):
            for i, h in enumerate(cells):
                if any(k in h for k in ("证据", "hash", "curl", "指纹")):
                    ev_idx = i
                    break
            break
    fp_use = {}
    no_method, ro_only = {}, {}
    for obj, cells in matrix.items():
        if is_decl_row(obj):
            continue
        is_write = is_write_endpoint(obj)
        for r, idx in role_idx.items():
            if idx >= len(cells):
                continue
            st, raw = cell_state(cells[idx])
            if st not in SAFE_LIKE and st != "VIOLATED":
                continue
            blob = raw + (" " + cells[ev_idx] if ev_idx is not None and ev_idx < len(cells) else "")
            methods = extract_methods(blob)
            for tok in re.findall(r"req#(\d+)", blob):
                fp_use.setdefault("#" + tok, []).append((obj, r, methods))
            for tok in re.findall(r"reqhash:([0-9a-fA-F]{6,})", blob):
                fp_use.setdefault("h:" + tok.lower()[:16], []).append((obj, r, methods))
            if not is_write:
                continue
            if not methods:
                no_method.setdefault(obj, []).append(r)
            elif not (methods & WRITE_METHODS):
                ro_only.setdefault(obj, []).append(f"{r}={'/'.join(sorted(methods))}")
    # 每行一条（不是每格一条）——避免 WARN 通胀淹没真正要处理的项
    for obj, roles in no_method.items():
        rep.warn("E19", f"{host}: 写端点 `{obj}` 的 {','.join(roles)} 格结论未声明方法——"
                        f"fpLine 不含方法，同 URL 的读指纹可冒充写结论；"
                        f"请用 curl `-X <METHOD>` 块或加 `方法:DELETE` 标记")
    for obj, cells_ in ro_only.items():
        rep.warn("E19", f"{host}: 写端点 `{obj}` 的 {','.join(cells_)} 结论仅由只读方法支撑"
                        f"——越权探测用 OPTIONS/HEAD/错参 GET 合规，但若该格意在证明越权写，"
                        f"须补写方法（DELETE/PUT/PATCH/POST）证据")
    for k, uses in fp_use.items():
        if len(uses) < 2:
            continue
        msets = [u[2] for u in uses if u[2]]
        if len(msets) >= 2 and not set.intersection(*[set(m) for m in msets]):
            rep.fail("E19", f"{host}: 指纹 {k} 被 {len(uses)} 格引用且声明方法互斥"
                            f"（{['/'.join(sorted(m)) for m in msets]}）——同一请求不可能"
                            f"既读又写，属复用/张冠李戴，须重测")
        elif len(uses) >= 4:
            rep.warn("E19", f"{host}: 指纹 {k} 被 {len(uses)} 格引用（≥4）——"
                            f"疑似一格一请求原则被破（同一请求充多格结论）")


def check_tool_recheck(lines, rep, host, status=None):
    """E23：工具产出的候选必须回浏览器复验才可落库（机器化 §3.1「工具择机判据」第三步）。

    根因：「工具阳性 = 候选，终判须回 secbrowser 以登录态重放」此前**只是文字纪律**
    ——而 `sqlmap --curl` 产出的 curl 块**恰好能过 E4 严格指纹门禁**（curl 块即算
    严格指纹），于是「工具跑出疑似注入 → 直接写进矩阵格标 VIOLATED」可以全程不碰
    浏览器，**没有机器防线**。这正是 §3.1 双轨分工（工具管面扩张、浏览器管点判定）
    要治的那条缝。

    判据（形态守卫，非词表）：
      ①「工具产出了候选」= 同一行内出现**工具名**（词边界）且有**未被否定的阳性
        标记**（命中/疑似/发现/检出/可注入/…）——「未跑 sqlmap」「sqlmap 未发现注入点」
        这类否定形态不算（`cli_tool_candidate_lines` 统一实现，E 段与 S 段共用）。
      ②「已回浏览器复验」= 资产段内存在**浏览器取证痕迹** `req#N`
        （`cli_browser_fp_lines`）——工具自己的产出（sqlmap 报告 / nuclei 命中行 /
        ffuf JSON）**不含** `req#`，那是 secbrowser 侧的 packet id。
        **资产段级**而非行级：台账里工具说明常在备注行、`req#` 指纹在矩阵格，
        两者不同行是常态；真正要拦的是「整段用了工具却一条浏览器取证都没有」。

    分级与完成度门禁同源：`[x]` FAIL（标了测透却留着未复验的工具候选）／非 `[x]`
    WARN（进行中资产尚未复验属预期）。
    """
    blob = "\n".join(lines)
    cand = cli_tool_candidate_lines(blob)
    if not cand:
        return
    rechecked = cli_browser_fp_lines(blob)
    if rechecked:
        rep.ok("E23", f"{host}: 工具候选已回浏览器复验（段内 {len(rechecked)} 行带 req# 取证）")
        return
    sample = cand[0].strip()[:60]
    tail = "" if status == "[x]" else f"（资产为 {status or '未知'}，标 [x] 前必须复验）"
    (rep.fail if status == "[x]" else rep.warn)(
        "E23", f"{host}: 有工具产出的候选但资产段内无任何浏览器取证指纹（`{sample}`）——"
               f"工具阳性只是候选，须回 secbrowser 以登录态重放该请求并取 `req#` 指纹"
               f"才可落库（§3.1 工具择机判据第三步；工具自身的 --curl 输出能过 E4 "
               f"指纹门禁，但不是浏览器取证）{tail}")


def _cp5_columns(sub):
    """CP5「模板外对象/流」表的**列定位**（E7 与 E24 共用，禁各写一遍）。

    列序在不同台账里不同（实测：src6/src8/src9 的 CP5 表是 5 列
    `对象/流 | 来源 | 假设 | 业务推理链 | 状态`，而骨架模板曾用 4 列），故一律
    **按表头名定位**，不写死下标。

    返回 `{"obj","src","hyp","chain","state"}` → 各列下标（找不到时为 None）。
    「状态」列必须按表头名取——早前用「最后一个非空列」兜底，推理链列非空而状态列
    为空时会把推理链当状态读（E24 会拿推理链去判结论态，判据直接失效）。
    """
    idx = {"obj": None, "src": None, "hyp": None, "chain": None, "state": None}
    for line in sub:
        cells, is_tb = split_md_row(line)
        if not is_tb:
            continue
        if not any("推理链" in c or "因果" in c for c in cells):
            continue
        for i, c in enumerate(cells):
            if "对象" in c:
                idx["obj"] = i
            elif "来源" in c:
                idx["src"] = i
            elif "假设" in c:
                idx["hyp"] = i
            elif "推理链" in c or "因果" in c:
                idx["chain"] = i
            elif "状态" in c:
                idx["state"] = i
        break
    # 兜底（表头缺列名时）：契约列序 `对象 | 来源 | 假设 | 推理链 | 状态`
    return {"obj": 0 if idx["obj"] is None else idx["obj"],
            "src": 1 if idx["src"] is None else idx["src"],
            "hyp": 2 if idx["hyp"] is None else idx["hyp"],
            "chain": 3 if idx["chain"] is None else idx["chain"],
            "state": (len(cells) - 1) if idx["state"] is None else idx["state"]}


def _cp5_rows(sub):
    """CP5 段 → 表外条目列表（`{"obj","source","hypothesis","chain","status"}`）。

    字段名与结构化台账 `assets[].cp5[]` **同构**——E 段（Markdown 路径）与 S 段
    （结构化路径）喂同一份判据原语的前提。
    """
    ci = _cp5_columns(sub)
    out = []
    for line in sub:
        cells, is_tb = split_md_row(line)
        if not is_tb or len(cells) < 4:
            continue
        if cells[0] in {"对象/流", "对象"}:
            continue
        def cell(k):
            i = ci[k]
            return cells[i].strip() if i is not None and i < len(cells) else ""
        out.append({"obj": cell("obj"), "source": cell("src"),
                    "hypothesis": cell("hyp"), "chain": cell("chain"),
                    "status": cell("state")})
    return out


def check_cp5(lines, rep, host, status=None):
    """P1-⑦：CP5 表外条目质量门禁。

    严重度与资产完成态挂钩——
      - 资产标 [x]（已全测）：缺「模板外对象/流」段 / 段为空 = 硬 FAIL
        （CP5 发散门禁必须过，否则 [x] 不成立）。
      - 资产标 [~]/[ ]/[!]（未全测）：同上情形降为 WARN——CP5 是完整测试周期的
        末环，进行中资产尚未触达属预期，不必在每轮中间态就 FAIL，避免误伤进度。
    """
    sub = pick(sub_sections(lines), ["模板外"])
    if sub is None:
        if status == "[x]":
            rep.fail("E7", f"{host}: 标 [x] 却无「模板外对象/流」段 = 未过 CP5 发散门禁（不得标 [x]）")
        else:
            rep.warn("E7", f"{host}: 无「模板外对象/流」段——资产非 [x]（仅 {status or '未知'}），"
                           f"CP5 发散门禁尚未触发，标 [x] 前须补齐")
        return
    rows = 0
    # 占位表达式 / 来源枚举 / 因果连接词词表 —— 单一真相源在 ledgerlib（E7 ↔ S12 共用）。

    for e in _cp5_rows(sub):
        obj = e["obj"]
        src = e["source"]
        chain = e["chain"]
        rows += 1
        if not chain or chain in {"-", "–"}:
            rep.fail("E7", f"{host}: 表外条目 `{obj}` 业务推理链为空（须写成因→果因果句）")
            continue
        if len(chain) < CP5_MIN_CHAIN:
            rep.fail("E7", f"{host}: 表外条目 `{obj}` 推理链仅 {len(chain)} 字（<{CP5_MIN_CHAIN}，疑凑数）")
        hit = any(p.search(chain) for p, _ in E7_REJECT)
        if hit:
            rep.fail("E7", f"{host}: 表外条目 `{obj}` 推理链 `{chain[:24]}` 属占位表达")
        # E7 来源枚举（第九轮扩展）：原枚举只有 §0.5/表外/业务直觉/通道A/B——
        # 而 SKILL.md §2.1 教标「触发表」、§4.1 教「历史复刻」、§5.2 教「L-xx」，
        # 照文档写反被 WARN（文档与校验器互相打架，写台账的人必踩）。
        # 现按「枚举 + 形态识别」双通道：明细编号（L-01/M-03）、路线图指针
        # （§x.y）、复刻/触发表述、playbook 名均为合法来源。
        E7_SRC_OK = (src in E7_SRC_ENUM
                     or re.fullmatch(r"[LM]-\d+", src) is not None
                     or any(k in src for k in E7_SRC_OK_KEYS))
        if src and not E7_SRC_OK:
            rep.warn("E7", f"{host}: 表外条目 `{obj}` 来源 `{src[:20]}` 不在枚举内"
                           f"（合法值：§0.5/触发表/L-xx/历史复刻/表外/业务直觉/通道A/通道B…）")
        # E7 加强：推理链须含因果连接词——纯陈述句（如"参数像 ID"这类特征描述）
        # 满足字数却不是业务推理。WARN 级：措辞多样的合法推理不应被误杀。
        if not E7_CHAIN_CAUSAL.search(chain):
            rep.warn("E7", f"{host}: 表外条目 `{obj}` 推理链缺因果连接词（若…则…/→/导致）"
                            f"——满足字数但可能是陈述非推理，须写成因→果因果句")
        # E7 加强（表外真伪启发）：只含通用漏洞类名、无资产特有业务对象 → 疑似
        # 路线图已覆盖项误标「表外」。WARN 级：合法表外也可能用类名起头，由人工确认。
        # 口径（第十轮修正）：只有 `表外` 触发——`业务直觉` 本就是通道 B 的同义词
        # （业务语义推理），把它一并归入「表外嫌疑」是同一枚举值双重语义（既合法来源
        # 又被当表外审），与 SKILL.md 只教 A/B/表外 的口径打架。
        if src == "表外" and any(g in chain for g in E7_GENERIC_VULN) \
                and not any(b in (chain + obj) for b in E7_BIZ_SCENE):
            rep.warn("E7", f"{host}: 表外条目 `{obj}` 只含通用漏洞类名、无资产特有业务对象"
                            f"（钱/券/库存/订单/邀请/提现…）——疑似路线图已覆盖项误标「表外」；"
                            f"真表外须绑定本资产业务场景（§5.2 CP5 防模板锚定）")
    if rows == 0:
        if status == "[x]":
            rep.fail("E7", f"{host}: 标 [x] 但「模板外对象/流」段为空 = 未过 CP5 发散门禁")
        else:
            rep.warn("E7", f"{host}: 「模板外对象/流」段为空——资产非 [x]（仅 {status or '未知'}），"
                           f"CP5 尚未触发，标 [x] 前须补齐")
    else:
        rep.ok("E7", f"{host}: 表外条目 {rows} 条")


def _findings_md_index(d):
    """findings.md → `{fid: {"fingerprint","hypotheses","host"}}`（与 `ledgerlib.findings_index` 同构）。

    **分段纪律同 import_ledger**：主表只认首个 `## ` 之前的行——其余段（如 src8
    「已排除（防重复投入，非 finding）」）的行若被读成 finding，会凭空造出可引用的
    `F-NNN`，让 CP5 条目的「直引 finding」通路假命中（假闭环：结论挂到不存在或
    不该算 finding 的行上）。

    列定位按**表头名**（证据指纹 / 关联假设 / 资产），不写死下标。
    """
    out = {}
    f = Path(d) / "findings.md" if d is not None else None
    if f is None or not f.exists():
        return out
    text = norm_fp_text(f.read_text(encoding="utf-8", errors="replace"))
    head = []
    for ln in text.splitlines():
        if ln.strip().startswith("## "):
            break
        head.append(ln)
    cols = None
    for ln in head:
        cells, is_tb = split_md_row(ln)
        if not is_tb or not cells:
            continue
        if cells[0].strip() in ("编号", "ID", "id"):
            cols = [c.strip() for c in cells]
            continue
        if cols is None:
            continue
        fid = cells[0].replace("**", "").strip()
        if not re.match(r"[A-Z]-\d+", fid):
            continue
        def col(*keys):
            for i, c in enumerate(cols):
                if any(k in c for k in keys):
                    return cells[i].strip() if i < len(cells) else ""
            return ""
        out[fid] = {"fingerprint": col("指纹", "证据"),
                    "hypotheses": col("关联假设", "假设"),
                    "host": col("资产")}
    return out


def check_cp5_binding(lines, rep, host, status, d=None):
    """E24：CP5 表外条目「已证实」须带**可追溯落点**（结论可被第三方复核）。

    病灶（与 S19 对假设的要求同构）：CP5 是「模板外形态」的权威载体，而形态
    回流路线图的判据是「**已落 finding**」——已落 finding ＝ 该形态在目标侧真的
    产出了可报告的问题。若一条 CP5 条目只写「已证实」却**没有任何可追溯落点**
    （既无 `F-NNN` 引用、也无 req# 指纹），则它只是**自述**：
      · 永远进不了路线图候选（回流判据不认裸「已证实」）；
      · 第三方无法复核（结论挂在哪次请求上都不知道）；
      · 「证完了却没落地」——与假设侧「命中须有 finding 承接」是同一条纪律。

    **判据与 S26 完全同源**：两段都调 `ledgerlib.cp5_trace_anchors`（四通路锚点），
    E 段把 `findings.md` 解析成与结构化索引同构的 `findings_index` 再喂进去——
    同一门禁两路径禁各写一遍（两处各写一套必然漂移）。

    **只要「落点」不要「必须落 finding」**：CP5 的「已证实」有两类结论——目标侧
    缺陷（应落 finding）与**加固/低危/观测事实**（nginx 版本泄露、token 存
    localStorage…），后者本就不该被要求产生 finding。判据若绑死 finding，对真实
    台账（src6 无 findings.md、其「已证实」全是加固项）会产生**结构性 FAIL**：
    把「不是漏洞的观测」误判成「漏报漏洞」。故本门禁只判**可追溯性**，不判
    「是不是漏洞」；「能否升级进路线图」由 harvest 的「已落 finding」门槛负责。

    分级与完成度门禁同源：`[x]` FAIL（标了测透却留着自述已证实）/ 非 `[x]` WARN
    （进行中资产尚未回填属预期）。
    """
    sub = pick(sub_sections(lines), ["模板外"])
    if sub is None:
        return
    fnd_index = _findings_md_index(d)
    hits, missing = 0, []
    for e, _oc in cp5_hit_entries(_cp5_rows(sub)):
        hits += 1
        anchors, _bound = cp5_trace_anchors(e, fnd_index)
        if not anchors:
            missing.append(e["obj"])
    if not hits:
        return
    if missing:
        (rep.fail if status == "[x]" else rep.warn)(
            "E24", f"{host}: 表外条目 {len(missing)}/{hits} 条标「已证实」但无可追溯落点"
                   f"（{'、'.join(missing[:3])}）——「已证实」须能追到证据：`F-NNN` 引用 / "
                   f"假设列挂已落地假设 / `req#N` 可重放号 / 严格指纹或 curl 块；"
                   f"否则第三方无法复核，该形态也无法回流路线图（harvest 门槛=已落 finding）")
    else:
        rep.ok("E24", f"{host}: 表外条目已证实 {hits} 条，均带可追溯落点")


CLASS_LINE_RE = re.compile(r"(?m)^\s*[-*]?\s*(tested|not_tested)\s*:\s*(.+)$")


def parse_class_entries(blob):
    """解析类台账 tested/not_tested 行 → [(kind, 条目列表, used_arrow)]。

    契约分隔符是竖线（`类|playbook|结果`，schema class_ledger）。箭头格式
    （`类→playbook→结果`）是历史文档（专家提示词/SKILL.md prose）教过的写法，
    解析器只认竖线时照箭头写的台账「证实/排除/搁置」统计静默变 0、整段消失——
    假统计曾一路绿灯进报告。现容错解析箭头，同时返回 used_arrow 让调用方
    WARN 提示改回竖线（口径统一，不是两种合法格式）。
    """
    out = []
    for m in CLASS_LINE_RE.finditer(blob):
        kind, value = m.group(1), m.group(2)
        for chunk in value.split(";"):
            chunk = chunk.strip()
            if not chunk:
                continue
            if "|" in chunk or "｜" in chunk:
                parts = [p.strip() for p in re.split(r"[|｜]", chunk) if p.strip()]
                out.append((kind, parts, False))
            elif "→" in chunk:
                parts = [p.strip() for p in chunk.split("→") if p.strip()]
                out.append((kind, parts, True))
            else:
                out.append((kind, [chunk], False))
    return out


def check_class_ledger(lines, rep, host):
    blob = "\n".join(lines)
    bad = re.findall(r"not_tested\s*:\s*([^|\n]+)\|\s*(?=\n|$)", blob)
    for b in bad:
        rep.fail("E8", f"{host}: not_tested `{b.strip()[:24]}` 的 reason 为空")
    entries = parse_class_entries(blob)
    n_t = sum(1 for k, _p, _a in entries if k == "tested")
    n_n = sum(1 for k, _p, _a in entries if k == "not_tested")
    arrow_items = sum(1 for _k, _p, a in entries if a)
    if arrow_items:
        rep.warn("E8", f"{host}: 类台账有 {arrow_items} 条使用箭头分隔（类→playbook→结果）——"
                       f"schema 契约是竖线（类|playbook|结果），已容错解析；请改回竖线，"
                       f"否则跨工具统计口径不一致（曾出现照箭头写的台账统计静默变 0）")
    has_lines = bool(re.search(r"^\s*[-*]?\s*(tested|not_tested)\s*:", blob, re.M))
    if n_t + n_n == 0:
        if has_lines:
            rep.warn("E8", f"{host}: 有 tested/not_tested 行但解析出 0 条类台账条目——"
                           f"统计整段消失（分隔符/格式不符契约：类|playbook|结果），"
                           f"§6 要求原样引用的类测透率会是假 0%")
        else:
            rep.warn("E8", f"{host}: 未见 tested/not_tested 类台账（轨道一）")
    else:
        rep.ok("E8", f"{host}: 类台账 tested={n_t} not_tested={n_n}")
    # E8 加强：覆盖面收缩启发——reason 枚举（platform_mismatch/out_of_scope）
    # 可被合法地用来缩小"适用类全集"，但 tested=0 或 not_tested 远超 tested
    # 时须复核不是把覆盖面收缩当合规。WARN 级：合法场景（纯静态站/授权外资产）
    # 不应被误杀，由执行者确认。
    if n_t == 0 and n_n >= 5:
        rep.warn("E8", f"{host}: 类台账 tested=0 而 not_tested={n_n}——确认不是用 "
                        f"reason 枚举合法缩小覆盖面；每资产须有真实 tested 结论")
    elif n_t > 0 and n_n > 3 * n_t and n_n >= 8:
        rep.warn("E8", f"{host}: not_tested({n_n}) 远超 tested({n_t})——占比失衡，"
                        f"复核是否为覆盖面收缩")


def check_class_anchors(lines, rep, host, status=None):
    """E25：类台账「已测」须带可复核证据锚点（判据与 S28 同源）。

    `tested` 条目是「该类已测」的记账声明，且**直接计入未测占比的分母**
    （E15 的 `universe = tested + not_tested`）。若这条声明无从复核，分母就被
    撑大、未测占比被压低 —— E15 算得再准，也是在算一份自述数字（记账层的
    「测过==安全」幻觉）。

    判据复用 `hyp_has_action_anchor`（`req#N` / 严格指纹 / curl 块），与 S27
    对假设「已排除」的要求**同一原语**：只写「已排除（理由）」算不出是哪次请求
    得出的结论。`not_tested` 不在此判（归因由 E8 的 reason 管）。

    分级：`[x]` FAIL / 非 `[x]` WARN。每资产聚合一条（逐条报会把十几条摊成
    十几行噪声，反而不看）。
    """
    entries = parse_class_entries("\n".join(lines))
    unanchored = class_tested_unanchored(entries)
    if not unanchored:
        return
    n_tested = sum(1 for k, _p, _a in entries if k == "tested")
    names = "、".join(str(x)[:18] for x in unanchored[:3])
    more = f" 等 {len(unanchored)} 类" if len(unanchored) > 3 else ""
    (rep.fail if status == "[x]" else rep.warn)(
        "E25", f"{host}: 类台账 tested {len(unanchored)}/{n_tested} 条无证据锚点"
               f"（{names}{more}）——「已测」计入未测占比分母，无锚点则分母不可复核、"
               f"覆盖率虚高；须给 `req#N` 或严格指纹（同 S27 对「已排除」的要求，"
               f"工具阴性亦须回浏览器取 req#，§3.1）")


def check_gate_evidence(rows, rep, host, note):
    if rows == 0 and not note:
        rep.warn("E9", f"{host}: 标 [x] 但既无矩阵也无门禁凭证 note")


def matrix_state_census(matrix, role_idx=None):
    """矩阵格子**一次性普查**：返回 `(五态四键计数, 未测原因桶计数)`。

    单一遍历 + 单一分类入口（`ledgerlib.count_reason_buckets`）。此前 E15 与报告
    五态分档**各写一套**：一个只按状态词前缀分桶、另一个按括号注精确匹配枚举串，
    同一份台账于是分出两套数——`not_tested(需凭证)` 在前者算「端点不可见」、
    在后者算「需凭证」；`无此攻击面(结构性不存在)` 两边都算「未测」。消费者越多，
    漂移越多（本项目第 4 条纪律）。现两个口径从同一次普查里取，物理上不可能再分叉。

    **五态四键口径不变**（E15 的分母依赖它）：`未测` = 空白/占位，`其他未测态` =
    显式写了未测态的格。原因桶只作呈现维度，**不参与 E15 计算**——把「结构性 N/A」
    剔出分母会把覆盖率算好看，那是放松门禁。
    """
    idxs = sorted(set((role_idx or {}).values()))
    pairs = []
    for obj, cells in matrix.items():
        # 结构性无写面声明行不是测试格（见 matrix_five_counts 原注释）
        if is_no_surface_decl(obj):
            continue
        for i in idxs:
            if i >= len(cells):
                continue
            st, _raw = cell_state(cells[i])
            # 传**原文**给原因分类器（不是 cell_state 归一后的 raw）：`—` 被
            # cell_state 归一成空串，而「显式声明不适用」与「漏填」是两种事实，
            # 混成一桶会让报告分不清"不用测"和"忘了测"。
            pairs.append((st, (cells[i] or "").strip().replace("**", "")))
    counts = {"SAFE": 0, "VIOLATED": 0, "未测": 0, "其他未测态": 0}
    for st, _raw in pairs:
        if st in ("SAFE", "VIOLATED"):
            counts[st] += 1
        elif st == "未测":
            counts["未测"] += 1
        else:
            counts["其他未测态"] += 1
    return counts, L.count_reason_buckets(raw for _st, raw in pairs)


def matrix_five_counts(matrix, role_idx=None):
    """矩阵格子五态计数（E15 与 coverage_summary 共用，见 matrix_state_census）。

    只数**角色列**（匿名/低权/自己/他人/管理员）——原实现遍历 cells[1:]，
    把证据列（req#1 sha256:…）也当成格子：cell_state 对 `req#1 sha256:xx`
    的首 token 是 `req#1`（非规范态）→ 计进「其他未测态」→ 覆盖率摘要的
    未测数被证据列灌水、E15 占比上限被证据列顶爆（实测：1 SAFE + 4 未测
    + 1 证据列 = 报 5/6 超限）。证据列不是测试格，不参与五态统计。
    """
    return matrix_state_census(matrix, role_idx)[0]


def is_high_value(cell):
    """资产清单「级别」列判定是否高价值（审计 P2）。

    原实现要求列值严格等于「高价值」/「high」——实账写「高」「核心业务」即失配，
    高价值资产被按 1/3 而非 1/4 放行（门禁被静默放宽）。现含「高」或「high」
    即认（宽松匹配，宁严勿松；「低价值」不含「高」不受影响）。
    """
    c = (cell or "").strip().lower()
    return ("高" in c) or ("high" in c)


def check_coverage_cap(matrix, lines, rep, host, status=None, high_value=False, role_idx=None):
    """E15：未测占比上限（上一轮审计 P0——专家 prompt 写的硬门禁此前只有 E8 软 WARN，
    且口径完全不同：比 not_tested>3×tested（对 tested 而非对适用类全集）、不区分
    高价值资产、无矩阵维度检查、WARN 不阻止标 [x]——「放过一多半还标测透」拦不住）。

    两个维度封顶（超过即不得标 [x]，最高只能标 [~]）：
      - 类维度：not_tested / (tested+not_tested) > 1/3（高价值资产 > 1/4）
      - 矩阵维度：（未测格 + 其他未测态格）/ 总格 > 1/2
    非 [x] 资产降级 WARN（进行中资产尚未触达属预期，不误伤进度）。
    """
    is_x = status == "[x]"
    tail = ("（资产非 [x]，仅提示；标 [x] 前必须降下来）" if not is_x else
            "（超上限不得标 [x]，最高只能标 [~] 未深入——放过一多半还标测透=覆盖幻觉）")
    # 类维度：适用类全集 = tested + not_tested（schema 规定并集即全集）
    entries = parse_class_entries("\n".join(lines))
    prof_c = cap_class_profile(entries)
    n_t = prof_c["tested"]
    n_n = prof_c["not_tested"]
    universe = prof_c["universe"]
    # 少记账防线（审计 P0）：原 `if universe >= 4` 在样本 <4 时**静默免检**——
    # 「[x] 资产只记 3 条 tested」即可让未测占比门禁空转（实测整账 FAIL 0）。
    # 现把「面板过小」从静默改为显式信号：条目过少→WARN 提示疑似少记账；
    # [x] 资产零类台账条目→FAIL（没有任何类覆盖声明就不算测透）。
    n_entries = sum(1 for k, _p, _a in entries if k in ("tested", "not_tested"))
    if is_x and n_entries == 0:
        rep.fail("E15", f"{host}: [x] 资产无任何类台账条目（tested/not_tested 全空）——"
                        f"没有类覆盖声明就不算测透，须逐类记账（含未测类的 reason）")
    elif is_x and n_entries < 3:
        rep.warn("E15", f"{host}: 类台账条目仅 {n_entries} 条（<3）——[x] 资产的类覆盖声明过少，"
                        f"疑似只记已测类（少记账会绕过未测占比门禁），请自查适用类全集是否漏记")
    if universe >= 4:                      # 样本太少时不判比例（防 1/3 边界噪声误伤）
        ratio = prof_c["ratio"]
        cap = 0.25 if high_value else 1 / 3
        # 类维度豁免（与矩阵维度同口径）：未测条目**全部**带实质归因 且 至少一个
        # 已测类 → 占比超限系目标属性（端点不可见 / 需凭证 / 红线）非自查懈怠。
        # 实测 5 份真实台账 100 条 not_tested **全部带归因**，原实现仍逐资产报出
        # 「大量类未真正触达」，约 9 条纯结构性噪声淹没真信号。
        # 归因须**有实质**（≥8 字自解释 / 括号理由 / 证据指纹）——`reason:需凭证`
        # 这类空壳归因**不豁免**，否则「一句 reason 免检整张台账」= 新的门禁真空。
        # 豁免仅限非 [x] 资产（与矩阵维度同边界）：[x] 是「测透」完成态声明，
        # 结构性未测过半仍不得标 [x]（覆盖幻觉防线，最高只能标 [~]）。
        if prof_c["structural_only"] and not is_x:
            rep.ok("E15", f"{host}: 类台账未测 {n_n}/{universe}={ratio:.0%} 全为结构性不可达"
                          f"（{cap_profile_desc(prof_c)}），另 {n_t} 类已测——"
                          f"占比超限系目标属性非自查懈怠，免比例判定（标 [x] 前仍须复核）")
        elif ratio > cap:
            cap_txt = "1/4（高价值资产）" if high_value else "1/3"
            (rep.fail if is_x else rep.warn)(
                "E15", f"{host}: 类台账未测占比 {n_n}/{universe}={ratio:.0%} 超上限 {cap_txt}——"
                       f"用 reason 合法缩小适用范围可以，但占比超限说明大量类未真正触达{tail}")
    elif is_x:
        rep.warn("E15", f"{host}: 类台账适用类全集仅 {universe} 条（<4），未测占比按样本不足免比例判定"
                        f"——但请确认这不是「少记账」：漏记 not_tested 类会让未测占比门禁空转")
    # 矩阵维度：只在**可判定格**上算占比（角色不适用空白从分母剔除）；未测全部有归因
    # → 结构性不可达，免比例判定。与 S8 共用 `cap_matrix_profile`（单一真相源）。
    # 原实现把角色不适用空白计入未测 → 占比被顶到 80–93%（实测 src9 6 资产全触发），
    # 固定噪声淹没真信号：占比超限是**目标属性**（登录门控/端点不可见），非自查懈怠。
    # 注意：legacy `cell_state` 把空白/破折号归一为「未测」（供覆盖率摘要保守计数），
    # 占比门禁需区分「角色不适用」与「裸未测」，故此处先取原始文本判空。
    idxs = sorted(set((role_idx or {}).values()))
    states = [_cap_state(cells[i]) for obj, cells in matrix.items()
              if not is_no_surface_decl(obj) for i in idxs if i < len(cells)]
    prof = cap_matrix_profile(states)
    if prof["applicable"]:
        ratio = prof["untested"] / prof["applicable"]
        if prof["structural_only"] and not is_x:
            rep.ok("E15", f"{host}: 矩阵可判定格 {prof['applicable']} 中未测 {prof['untested']}"
                          f"（{ratio:.0%}）全为结构性不可达（{cap_profile_desc(prof)}），"
                          f"另 {prof['na']} 格角色不适用——占比超限系目标属性非自查懈怠，"
                          f"免比例判定（标 [x] 前仍须复核）")
        elif ratio > 0.5:
            (rep.fail if is_x else rep.warn)(
                "E15", f"{host}: 矩阵可判定格未测 {prof['untested']}/{prof['applicable']}"
                       f"（{ratio:.0%}）超 1/2 上限——未测格须逐格见于"
                       f"「未测原因」段且总量不得过半（角色不适用 {prof['na']} 格已从分母剔除）{tail}")


def check_sequence(lines, rep, host, status=None):
    """E11：CP4 序列/状态机段机检（治"序列段可空着不 FAIL"的门禁漏洞）。

    token 重用（同 token 连调两次）/ 先删后读归属篡改这类序列型漏洞，
    "单请求看响应"系统性测不出——coverage.md 的「序列/状态机」段是唯一载体。
    此前该段空着不触发任何校验（E6 只管未测原因段）→ 现有机检：
      - [x] 资产：缺段或段内无内容 = FAIL（序列门禁未过，不得标 [x]）
      - 非 [x]：缺段 = WARN（进行中资产尚未触达属预期，不误伤进度）
    """
    sub = pick(sub_sections(lines), ["序列", "状态机"])
    has_content = bool(sub) and any(l.strip() and not l.strip().startswith("###")
                                    for l in sub)
    if not has_content:
        if status == "[x]":
            rep.fail("E11", f"{host}: 标 [x] 但无「序列/状态机」段或段为空——"
                            f"token 重用/先删后读等序列型漏洞单请求测不出，须画状态机并落盘"
                            f"（§1.1b CP4 / §1.3⑤，高价值资产跨≥2 边组合路径强制）")
        else:
            rep.warn("E11", f"{host}: 无「序列/状态机」段——资产非 [x]（仅 {status or '未知'}），"
                            f"高价值/多步流资产须在标 [x] 前补齐")
    else:
        seq_blob = "\n".join(sub)
        has_fp = bool(re.search(r"req#\d+|sha256:[0-9a-f]{6,}|curl ", seq_blob))
        n_rows = sum(1 for l in sub if l.strip().startswith("|"))
        if not has_fp and n_rows < 2:
            rep.warn("E11", f"{host}: 序列/状态机段疑似只画未测（单行、无 req#/curl 证据）——"
                            f"序列型漏洞（token 重用/先删后读归属篡改）须真连两步取参并留证据"
                            f"（§5.6 sequence.run 编排），只画状态机不发请求仍是漏检")
        else:
            rep.ok("E11", f"{host}: 序列/状态机段已落盘")


# 「未跑 endpoint_diff」类**跳过型否定句**里的关键词不计命中（第九轮修复）：
# 原 E12 `endpoint_diff in blob` 恒真——写「未跑 endpoint_diff」照样 PASS，
# 复访纪律的机检名存实亡。发现型否定（未检出 WAF / 无限流阈值）是**合法基线
# 结论**（测了，结果是无），照常计命中——两者语义相反，不能一起误杀。
def check_revisit(lines, rep, host, status=None):
    """E12：能力升级轮回访行（§5.1 跨轮纪律的机检）。

    browser.extractEndpoints 类勘探能力升级后，历史资产的首测枚举即过时。
    §5.1 要求"diff 无新增也须在台账备注一行「能力升级轮回访 <日期>，无新增端点」"，
    此前无机检 → 现 [x] 资产缺该行 = WARN（复访被静默跳过即漏新端点）。
    """
    if status != "[x]":
        return
    if "能力升级轮回访" in "\n".join(lines) \
            or any(re.search(r"回访[^\n]{0,12}无新增", l) for l in lines) \
            or _kw_hit(lines, ("endpoint_diff",)):
        rep.ok("E12", f"{host}: 能力升级轮回访行在")
    else:
        rep.warn("E12", f"{host}: 标 [x] 但无「能力升级轮回访」行——勘探能力升级"
                        f"（如 extractEndpoints）后历史资产枚举可能已过时，须跑 "
                        f"scripts/endpoint_diff.py 回访并在台账备注结论（§5.1）")


# E13 证据源识别：**只信证据导出文件**。原实现 glob 目录内全部 .txt/.json 求并集，
# 任意含 `req#N` 字符串的文件（API 转储/JS 快照/笔记/探针日志）都能喂饱孤儿校验——
# 「禁止手编指纹」的铁律因此无机器防线（实测：丢一个仅含 req#999 的 api_dump.json
# 即可让孤儿指纹静默转 PASS）。识别规则（命名约定 + 内容结构双通道）见
# evidence_recheck.looks_like_evidence（E13↔D1 单一实现）：
#   1. 文件名含 evidence/export/证据（不区分大小写）→ 信
#   2. .json 内容可解析且含 items/evidences/records 非空数组或 fpLine 字段 → 信
#   3. .txt 非空行多数（≥1/2）含 req#/curl → 信
#   其余一律忽略，并在输出里列出「被忽略但含 req# 的文件」供人工核对。
REQ_ANY_RE = re.compile(r"req#\d+")


def _looks_like_evidence(p: Path):
    """证据导出判定——委托 evidence_recheck.looks_like_evidence（E13↔D1 单一实现）。

    原两脚本各维护一份判定（E13 严格 / D1 宽松），口径漂移会让同一文件在两器
    里判若两物。现证据源识别只此一处实现，本函数为薄转发。
    """
    return _evr.looks_like_evidence(p)


def _export_req_urls(text):
    """从证据导出文本抽 {req#N: set(URL)}——fpLine/curl 形态：
    `curl "https://host/path" → 200 req#N reqhash:...`。URL 仅用于张冠李戴判定。"""
    out = {}
    t = norm_fp_text(text)
    for m in re.finditer(r'curl\s+"([^"]+)"[^\n]*?req#(\d+)', t):
        out.setdefault(int(m.group(2)), set()).add(m.group(1))
    for m in re.finditer(r'req#(\d+)[^\n]*?curl\s+"([^"]+)"', t):
        out.setdefault(int(m.group(1)), set()).add(m.group(2))
    return out


def check_family_scan(d, rep, todos=None):
    """E26：族扫冒充逐台深测（C 项）——从探针元数据反算「同一组路径横扫 ≥5 台」的簇，
    簇内 host 不得以**单台 [x]** 标完成。

    数据源：sec_todo 内的证据/探针导出（`ledgerlib.probe_url_pairs` 是唯一读取实现，
    通用证据导出与 probe/*.json 探针导出两种落盘形态都认；发现范围 = 目录一层
    `*.json` + `probe/` 子目录，深度受控）。族扫判据与 S38 / coverage_layers
    共用同一原语 `ledgerlib.family_clusters`——三处各写一份必然漂移。

    判据分级：
      · 簇内 host 出现在单台 `[x]` 资产行 → FAIL（族扫结论对整族有效，但单台 [x]
        声明的是逐台深测；应改为「集群」行聚合——行类型=集群、最高 `[~]`——或给
        本机专属矩阵与指纹）；
      · 有簇但无单台 [x] 落在簇内 → PASS（族扫按集群承载，口径正确）；
      · 无探针导出 → 判据**不可达**，显式 WARN「未判 ≠ 通过」（不凭空判 FAIL：
        E13 已单管「[x] 须证据落盘」，这里不重复索要同一份文件）。
    """
    types = getattr(todos, "types", {}) or {}
    x_assets = [h for h, v in (todos or {}).items()
                if (v[0] if isinstance(v, (list, tuple)) and v else None) == "[x]"
                and types.get(h, "资产") == "资产"]
    pdir = d / "probe"
    cands = sorted(d.glob("*.json")) + \
        (sorted(x for x in pdir.rglob("*.json")) if pdir.is_dir() else [])
    pairs, n_files = [], 0
    for f in cands:
        try:
            if not _looks_like_evidence(f):
                continue
        except Exception:                                        # noqa: BLE001
            continue
        n_files += 1
        pairs += L.probe_url_pairs(f)
    if not pairs:
        if x_assets:
            rep.warn("E26", f"扫了 {len(cands)} 个候选文件无可解析的探针导出"
                            f"（probe 目录 {pdir} {'存在' if pdir.is_dir() else '不存在'}）"
                            f"——族扫判据不可达（未判 ≠ 通过）：无法反算「同一组路径横扫"
                            f"≥{L.FAMILY_MIN_HOSTS} 台」的簇；[x] 单台资产若实际是批量"
                            f"探针扫出来的，须降为集群行 [~] 或补本机专属指纹")
        else:
            rep.ok("E26", "无探针导出且无 [x] 单台资产——族扫判据无对象")
        return
    fams, n_hosts = L.family_clusters(pairs)
    if not fams:
        rep.ok("E26", f"探针导出 {n_files} 份 / {n_hosts} 台 host，未发现"
                      f"「≥{L.FAMILY_MIN_HOSTS} 台路径集合完全相同」的族扫簇")
        return
    bad = []
    for f in fams:
        hit = sorted(set(f["hosts"]) & set(x_assets))
        if hit:
            bad.append((f, hit))
    if not bad:
        rep.ok("E26", f"{len(fams)} 个族扫簇（共 {sum(len(f['hosts']) for f in fams)} 台 / "
                      f"{n_hosts} 台 host）均未以单台 [x] 标完成——族扫按集群承载，口径正确")
        return
    for f, hit in bad:
        pshow = "、".join(str(p)[:28] for p in f["paths"][:4])
        rep.fail("E26", f"族扫冒充逐台深测：{len(f['hosts'])} 台 host 的探针路径集合完全相同"
                        f"（{f['n_paths']} 条：{pshow}…），其中 {len(hit)} 台被标单台 [x]"
                        f"（{'、'.join(hit[:6])}{'…' if len(hit) > 6 else ''}）——族扫对整族"
                        f"有效但不是逐台深测；应在清单以「集群」行聚合（行类型=集群，最高 [~]），"
                        f"单台 [x] 须各给本机专属矩阵与指纹")


def check_evidence_cross(d, rep, todos=None):
    """E13：台账指纹 ↔ evidence 导出交叉核验（治"有指纹但张冠李戴/指错包"）。

    E4/E10 只验指纹形态；本项在 sec_todo 目录内找到**证据导出文件**（白名单规则见
    evidence_recheck.looks_like_evidence，E13↔D1 单一实现）时，把 coverage.md 引用的 req#N 与导出
    实际包含的 req# 对账：
      - 导出存在但台账引用了导出中不存在的 req#N = FAIL（孤儿指纹：编造/
        串轮/张冠李戴——E4 形态校验发现不了这类）
      - 引用 req#N 的格子自带 URL 且与导出 fpLine 的 URL 不符 = FAIL（张冠李戴：
        把 A 端点的指纹写到 B 端点行，只验存在性发现不了）
      - 目录内无证据导出：按资产状态分级——清单含 `[x]`（完成态）资产时 FAIL
        （「测透」声明的指纹必须可交叉验证；evidence.export 的 path 不落盘是
        上游已知问题，须从响应体 items 自行落盘，否则完成态声明无可对账证据），
        否则 WARN（进行中资产尚未落盘属预期，不阻断）
    req#N-M 区间写法展开为 N..M 逐号校验（原实现只抽首数）。
    """
    cov = d / "coverage.md"
    if not cov.exists():
        return
    cov_text = norm_fp_text(cov.read_text(encoding="utf-8", errors="replace"))
    cited = expand_req_ids(cov_text)
    if not cited:
        return
    exported, export_urls, ignored = set(), {}, []
    for f in sorted(list(d.glob("*.txt")) + list(d.glob("*.json"))):
        try:
            text = f.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            continue
        if not _looks_like_evidence(f):
            if REQ_ANY_RE.search(text):
                ignored.append(f.name)
            continue
        exported |= expand_req_ids(text)
        for rid, urls in _export_req_urls(text).items():
            export_urls.setdefault(rid, set()).update(urls)
    if not exported:
        # E13 分级（v20）：清单含 [x] 资产时无导出 = FAIL——「测透」是完成态声明，
        # 其指纹必须可交叉验证（治 #54 暴露的「无门禁检查被引用证据文件是否存在」：
        # 台账写入数十处指纹而导出从未落盘，WARN 不阻断即可带着零对账证据标 [x]）。
        # 非 [x] 维持 WARN（进行中资产尚未落盘属预期）。零 req# 引用不凭空索要。
        has_x = any((v[0] if isinstance(v, (list, tuple)) and v else None) == "[x]"
                    for v in (todos or {}).values())
        if has_x:
            rep.fail("E13", f"资产清单含 [x]（完成态）资产但 sec_todo 内无证据导出文件"
                            f"（命名含 evidence/export/证据，或内容为 items/fpLine 结构）——"
                            f"coverage.md 引用的 {len(cited)} 个 req# 无法交叉验证；[x] 声明"
                            f"「测透」必须指纹可对账：evidence.export 后从响应体 items "
                            f"自行落盘（path 参数不落盘是上游已知问题），或降为 [~]")
        else:
            rep.warn("E13", f"sec_todo 内无证据导出文件（命名含 evidence/export/证据，或内容为"
                            f" items/fpLine 结构）——coverage.md 引用的 {len(cited)} 个 req# "
                            f"无法交叉验证；建议 evidence.export 落盘到同目录"
                            f"（E13 即可对账孤儿指纹；标 [x] 前必须落盘，否则 FAIL）")
        return
    orphan = sorted(cited - exported, key=int)
    if orphan:
        rep.fail("E13", "台账引用了 evidence 导出中不存在的 req#："
                        + ", ".join("#" + str(n) for n in orphan[:10])
                        + ("..." if len(orphan) > 10 else "")
                        + "——孤儿指纹（编造/串轮/张冠李戴），E4 形态校验发现不了，须回补或删除"
                        + (f"（已忽略非证据文件：{'、'.join(ignored[:5])}）" if ignored else ""))
    else:
        note = f"（已忽略非证据文件：{'、'.join(ignored[:5])}）" if ignored else ""
        rep.ok("E13", f"台账 {len(cited)} 个 req# 全部命中 evidence 导出（无孤儿指纹）{note}")
    # URL 三元组校验：引用 req#N 的格子自带 URL 时，须与导出 fpLine 的 URL 一致
    if export_urls:
        mismatches = []
        for line in cov_text.splitlines():
            if not line.strip().startswith("|"):
                continue
            for cell in line.split("|"):
                ids = expand_req_ids(cell)
                if not ids:
                    continue
                cell_urls = set(re.findall(r'https?://[^\s"'']+', cell))
                if not cell_urls:
                    continue
                for rid in ids:
                    exp = export_urls.get(rid)
                    if exp and not (cell_urls & exp):
                        mismatches.append((rid, sorted(cell_urls)[0], sorted(exp)[0]))
        if mismatches:
            rid, got, exp = mismatches[0]
            rep.fail("E13", f"张冠李戴 req#{rid}：台账格子 URL `{got[:60]}` 与证据导出 "
                            f"URL `{exp[:60]}` 不符（共 {len(mismatches)} 处）——把 A 端点的"
                            f"指纹写到 B 端点行，E4 只验形态发现不了，须改正引用或重测")
    # E13 增强：hash 一致性下沉（治「只跑 verify_ledger 时台账 hash 抄错/手编不受检」）。
    # 原 E13 只验「req# 是否存在」（孤儿），hash 一致性本是 evidence_recheck D2 职责，
    # 但 D2 需显式 --evidence 才跑——不做交叉比对时该盲区裸奔。此处对 glob 到的导出
    # 做一次 hash 一致性核对：台账引用的 hash 与导出同 req# 的任一哈希（fpLine /
    # respSha256 / reqHash，前缀容错）都不符 → FAIL（请求级与响应级均不符）。
    ev_hash, ev_meta = {}, {}
    for f in sorted(list(d.glob("*.txt")) + list(d.glob("*.json"))):
        if not _looks_like_evidence(f):
            continue
        f_ev, f_meta = _evr.load_evidence(f)
        for rid, h in f_ev.items():
            if h and not ev_hash.get(rid):
                ev_hash[rid] = h
        for k, v in f_meta.items():
            ev_meta.setdefault(k, v)
    if ev_hash or ev_meta:
        ledger_fps = {}
        for m in re.finditer(
                r"req#(\d+)\s*[、,，;；/]?\s*(?:sha256|reqhash):([0-9a-fA-F]{6,})", cov_text):
            ledger_fps.setdefault(m.group(1), set()).add(m.group(2))
        drift = []
        for rid, hs in ledger_fps.items():
            if rid not in ev_hash and rid not in ev_meta:
                continue
            cands = set()
            if ev_hash.get(rid):
                cands.add(ev_hash[rid])
            mm = ev_meta.get(rid) or {}
            for k in ("resp", "req"):
                if mm.get(k):
                    cands.add(mm[k])
            if cands and not any(_evr._hash_match(h, c) for h in hs for c in cands):
                drift.append(rid)
        if drift:
            rep.fail("E13", "台账指纹 hash 与 evidence 导出不符："
                            + ", ".join("#" + str(n) for n in drift[:8])
                            + "——引用的 hash 既不命中导出的 fpLine 哈希，也不命中 "
                            + "respSha256/reqHash（请求级与响应级均不符）；疑似手编 hash "
                            + "或引用他轮请求，须重测取证")


def check_prediction_file(d, rep, todos):
    """E9 扩展：预判文件零校验（假设先于工具，P1-⑥ 门禁的机器化）。

    根因：§2.1 门禁要求每资产预判至少 1 条通道 B（高价值 ≥3），但此前只靠文字纪律，
    agent 可以「跳过假设直接测」却不留痕。本检查把「假设先于工具」变成标 [x] 的前置门禁：
      - 有 [x] 资产但缺 逻辑漏洞预判.md/移动端漏洞预判.md → FAIL
      - 预判文件存在但无任何假设行（零校验）→ FAIL
      - [x] 资产存在但通道 B 数量为 0 → WARN（§2.1 门禁提醒，不阻断）
      - 存在高价值 [x] 资产但通道 B < 3 → FAIL
    通道 B 识别：来源列等于 'B' 或含 '通道B'。判读：'参数像 ID 所以测 IDOR' 仅算 A，不算 B。
    网页+安卓混部同轮：两份预判文件都参与统计（只读第一份会让移动端假设整体逃过门禁）。
    簇级假设（CP8 段）参与统计：全局计数一次、逐资产配额按成员计入（与 S13 的
    `hyps_all = hyps + asset_cluster_hyps` 同口径，防「S13 过 / E9 挂」反向漂移）。
    行识别/通道判定/host 归属委托 `import_ledger._parse_hypotheses`（单一真相源，
    散文式假设走 `ledgerlib.derive_prose_hypotheses` 派生——原第二套行启发导致
    src9 28→21、src6 5→24/B 0→16、src8 B 8→10 三向漂移，已塌缩）。
    """
    preds = [d / f for f in ("逻辑漏洞预判.md", "移动端漏洞预判.md") if (d / f).exists()]
    pred_names = "、".join(p.name for p in preds)
    # 假设配额是**每资产**口径：集群/维度行不是可验证单元，没有（也不该有）专属假设。
    # 把「api/i 集群 53 台」当资产去要求 3 条通道 B，只会逼出凑数假设——配额必须落在
    # 真正做过逐端点验证的单台行上。
    asset_rows = todos.assets() if hasattr(todos, "assets") else todos
    has_x = any(st[0] == "[x]" for st in asset_rows.values())
    has_hv_x = any(st[0] == "[x]" and len(st[1]) >= 3
                   and is_high_value(st[1][2]) for st in asset_rows.values())
    if not preds:
        if has_x:
            rep.fail("E9", "缺 逻辑漏洞预判.md/移动端漏洞预判.md，但有资产标 [x]"
                            "（假设先于工具：预判文件不存在=门禁未过，不得标 [x]）")
        else:
            # 上一轮审计 P0-3：E9 门禁时点——无 [x] 时原仅一句泛 WARN，
            # 「已下结论但零假设」与「还没开始测」分不清。coverage 里已有
            # SAFE/VIOLATED 结论 = 先测后补假设（锚定已测路径），点名警告。
            covf = d / "coverage.md"
            concluded = bool(covf.exists() and re.search(
                r"\b(SAFE|VIOLATED)\b", covf.read_text(encoding="utf-8", errors="replace")))
            if concluded:
                rep.warn("E9", "缺预判文件且 coverage.md 已有 SAFE/VIOLATED 结论——"
                               "「假设先于工具」被绕过（先测后补假设=锚定已测路径，"
                               "§2.1 门禁二）；请立即补 逻辑漏洞预判.md 并回溯每条结论到假设")
            else:
                rep.warn("E9", "缺预判文件（当前无 [x] 资产，仅 WARN；标 [x] 前必须补）")
        return
    # 假设行识别/通道判定/host 归属全部委托 import_ledger 的同一解析
    # （`_parse_hypotheses`）——「什么行算假设行」全工程单一真相源。原 E9 在此自带
    # 第二套行启发，实测读数双向漂移：src9 E9 数 28 条 / 结构化 21 条（非假设行被
    # 计入）；src6 散文式 E9 数 5 条、通道 B 0 条 / 派生 24 条、16 条（散文式的
    # 通道 B 整体逃过 E9 门禁）；src8 通道 B 8 → 10（两条 B 行被漏数）。
    text = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in preds)
    hyp = IL._parse_hypotheses(d, list(todos.keys()))
    rows = []                       # [(host|None, row_dict)]——host 为 import 的归属结果
    if hyp.get("mode") == "table":
        for h, rs in (hyp.get("per_host") or {}).items():
            rows += [(h, r) for r in rs]
    elif hyp.get("mode") == "prose":
        for host in asset_rows:
            rows += [(host, r) for r in L.derive_prose_hypotheses(hyp.get("prose"), host)]
    # 簇级假设（CP8 · 第 ⑤ 条）与 S13 `hyps_all = hyps + asset_cluster_hyps`
    # **同口径**：全局计数一次（不按成员翻倍——总数/命中率都是单计），逐资产配额
    # 计入每个成员（共享面的形态写在簇上即算成员想过）。E9 是 S13 的导入前镜像，
    # 两处口径不一致会出「S13 过 / E9 挂」的反向漂移（散文式无 CP8 段，恒空）。
    cl_rows = []                    # [(members, row_dict)]
    for c in hyp.get("cluster_hyps") or []:
        mem = [str(m).strip() for m in (c.get("members") or []) if str(m).strip()]
        for r in c.get("hypotheses") or []:
            cl_rows.append((mem, r))
    total = len(rows) + len(cl_rows)
    b_rows = 0
    b_shallow = 0         # E9 语义启发：疑似 A 式特征匹配冒充通道 B 的条数
    per_host_b = {}      # A2：按假设归属的逐资产通道 B 计数
    per_host_all = {}
    x_hosts = [k for k, v in todos.items() if v[0] == "[x]"]

    def _acct(attr_hosts, r):
        """一条假设的全局计数 + 逐资产配额计数（资产行与簇级行共用同一账户口径）。"""
        nonlocal b_rows, b_shallow
        is_b = (r.get("channel") == "B")
        if is_b:
            b_rows += 1
            # E9 语义启发：标了 B 但文本是 A 式特征匹配（参数像/自增/可猜测…）且无业务
            # 因果词 → 疑似拿 A 充 B。只 WARN（合法 B 可能含特征词，靠因果词区分）。
            rtext = " ".join(str(r.get(k) or "") for k in
                             ("kind", "url", "rationale", "channel_raw", "status"))
            if any(w in rtext for w in B_SHALLOW_WORDS) \
                    and not any(w in rtext for w in B_CAUSAL_WORDS):
                b_shallow += 1
        for hh in attr_hosts:
            per_host_all[hh] = per_host_all.get(hh, 0) + 1
            if is_b:
                per_host_b[hh] = per_host_b.get(hh, 0) + 1

    for h, r in rows:
        # 逐资产归属：用 import 的段头/URL 列归属；**URL 指向清单外主机的行是 stray，
        # 不得被单 [x] 资产兜底重新归属**（那样别家主机的 B 会充抵本资产配额，A2 逐资产
        # 门禁被掏空）；仅当行内**毫无主机信号**（h 为 None，路径式 URL/无 URL 列）时，
        # 才按旧规则单 [x] 资产兜底（多资产时不归，宁严勿松）。
        hh = h if h in todos else None
        if hh is None and h is None and len(x_hosts) == 1:
            hh = x_hosts[0]
        _acct([hh] if hh else [], r)
    for mem, r in cl_rows:
        _acct([m for m in mem if m in todos], r)
    if has_x and total == 0:
        rep.fail("E9", f"{pred_names}: 预判文件存在但无任何假设行（零校验）——"
                        f"[x] 资产要求先写假设再测，假设清单不能为空")
        return
    if has_hv_x and b_rows < 3:
        rep.fail("E9", f"{pred_names}: 存在高价值 [x] 资产但通道 B 仅 {b_rows} 条（<3，未过 §2.1 门禁二，不得标 [x]）")
        return
    if has_x and b_rows == 0:
        rep.warn("E9", f"{pred_names}: 通道 B 假设数量为 0（§2.1 门禁未过，建议补业务语义推理假设）——"
                        f"每资产至少 1 条（高价值 ≥3）；当前仅报 WARN，不阻断")
        return
    # A2：逐资产 B 分配检查（治"B 全堆在一个资产、其余 [x] 资产 0 条也过全局门禁"）。
    # 全局 B 达标只证明文件里有 B，不证明每个 [x] 资产都分到——§2.1 门禁是每资产口径。
    zero_hyp_hosts = []       # [x] 但预判文件里 A/B 皆 0 的资产（聚合一条报，不逐台刷屏）
    for host, (st, cells) in asset_rows.items():
        if st != "[x]":
            continue
        hb = per_host_b.get(host, 0)
        is_hv = len(cells) >= 3 and is_high_value(cells[2])
        if is_hv and hb < 3:
            rep.fail("E9", f"{host}: 高价值 [x] 资产的通道 B 仅 {hb} 条（<3，未过 §2.1 门禁二）——"
                            f"B 按假设 URL 归属统计，全局达标而本资产 0 条同样是「跳过假设直接测」")
            return
        if not is_hv and hb == 0:
            if per_host_all.get(host, 0) > 0:
                rep.warn("E9", f"{host}: 普通 [x] 资产的通道 B 为 0（§2.1 门禁：每资产至少 1 条）"
                                f"——全局达标而本资产只有 A 类假设")
            else:
                # 原实现只在 per_host_all>0 时告警，于是「全球假设都写在别的 host 上、
                # 这台一条没有」的情况完全不报——逐资产配额形同虚设。零假设本身就要说。
                zero_hyp_hosts.append(host)
    if zero_hyp_hosts:
        _zh = sorted(zero_hyp_hosts)
        rep.warn("E9", f"{len(_zh)} 个 [x] 资产在预判文件里一条假设都没有（A/B 皆 0）："
                       f"{'、'.join(_zh[:8])}{'…' if len(_zh) > 8 else ''}——"
                       f"这些资产的「测透」没有假设可回溯，§2.1 的每资产配额未过")
    # 闭环 WARN：coverage 有 VIOLATED 但预判文件未回填『已验证/已证实/已排除』→ 假设↔验证闭环缺口
    if b_shallow:
        rep.warn("E9", f"{pred_names}: {b_shallow} 条通道 B 假设疑似 A 式特征匹配"
                        f"（含「参数像/自增/可猜测」类特征词却无业务因果）——§2.1 通道 B 须是"
                        f"业务语义推理（如「邀请码无验证→可枚举→自邀请刷奖励」），"
                        f"特征匹配仅算通道 A，不充数")
    # 闭环：coverage 有 VIOLATED 但预判文件未回填『已验证/已证实/已排除』→ 假设↔验证
    # 闭环缺口。上一轮审计 #11：原仅 WARN——「假设↔验证闭环」是假设驱动的收口，
    # 软告警等于没闭；[x] 资产升 FAIL（未闭合不得标 [x]）。
    cov = d / "coverage.md"
    if cov.exists() and "VIOLATED" in cov.read_text(encoding="utf-8", errors="replace"):
        if not re.search(r"已验证|已证实|已确认|已排除", text):
            msg = (f"{pred_names}: coverage 有 VIOLATED 但预判文件未回填『已验证/已证实/已排除』"
                   f"——每条发现须回溯到假设并回填状态（假设↔验证闭环）")
            if has_x:
                rep.fail("E9", msg + "（[x] 资产此为硬门禁：闭环未闭合不得标 [x]）")
            else:
                rep.warn("E9", msg + f"（当前仅 WARN；标 [x] 前必须闭合）")
            return
    rep.ok("E9", f"{pred_names}: 假设 {total} 条 / 通道 B {b_rows} 条"
                 + (f"（逐资产：{'、'.join(f'{h}={per_host_b.get(h, 0)}' for h in sorted(per_host_b))}）"
                    if per_host_b else "")
                 + "（[x] 门禁凭证齐全）")


def _extract_fps(blob):
    """从文本块抽全部证据指纹标记（req#N / sha256:xxxx / reqhash:xxxx / curl）。

    区间写法 `req#32-33` 展开为逐个 req#（与 expand_req_ids 同口径——原实现在此
    只抽到 `req#32`，同一台账两处口径不一致）。
    """
    ids = {f"req#{m.group(1)}" for m in re.finditer(r"req#(\d+)", blob)}
    for m in re.finditer(r"req#(\d+)\s*[-~－]\s*(\d+)", blob):
        lo, hi = int(m.group(1)), int(m.group(2))
        if 0 <= lo <= hi <= lo + 500:
            ids |= {f"req#{i}" for i in range(lo, hi + 1)}
    return ids | set(re.findall(r"(?:sha256|reqhash):[0-9a-fA-F]{4,}", blob)) \
        | set(re.findall(r"curl\s", blob))


def check_fp_format(d, rep):
    """E10：证据指纹形态自检——SAFE/VIOLATED 引用的指纹须为可重放形态。

    仅做轻量形态校验（req#/sha256/curl 任一即可），不要求有 secbrowser 导出做交叉比对
    （那是 evidence_recheck.py 的职责）。命中 '已测安全/无问题' 等无指纹口语表述由 E5 覆盖。
    与 E4 分工：E10 提示「有没有指纹」（存在性，宽松），E4 判「指纹完不完整」
    （SAFE/VIOLATED 须 req#N+hash 或 curl，与 D0 口径统一，严格）。
    """
    cov = d / "coverage.md"
    if not cov.exists():
        return
    text = cov.read_text(encoding="utf-8")
    fps = _extract_fps(text)
    if not fps:
        rep.warn("E10", "coverage.md 未检出任何证据指纹（req#/sha256/curl）——"
                        "若确有 SAFE/VIOLATED 结论须补指纹，否则视为未测")
    else:
        rep.ok("E10", f"coverage.md 检出证据指纹 {len(fps)} 处（形态自检通过；漂移复核见 evidence_recheck.py）")


def check_findings(d, rep, viol_hosts):
    """E20：findings.md 结论文件门禁（治「结论文件零机检」）。

    根因：findings.md 是 sec-report 的输入契约（每条已验证 finding 一行，字段对齐
    §1.1），却**不在任何校验器的扫描范围内**——可有与 coverage 不一致的 VIOLATED、
    可引用不存在/无 hash 的指纹、可整段缺失而无人察觉。结论文件逃逸机检 = 报告可
    建立在不存在的证据上。

    VIOLATED 判定**只数矩阵格**（`cell_state`，由 main 传入 viol_hosts），不用全文
    关键词 `\\bVIOLATED\\b`——骨架模板的说明行含字面量 `VIOLATED`（教作者怎么写
    状态词），全文搜会把它当真实结论 → **生成即假 FAIL**（工具链自身按契约产出的
    文本被下游启发式误判，同「覆盖率摘要行含 VIOLATED」类根因）。

    判定：
      - coverage 有 VIOLATED 格但缺 findings.md → WARN（结论快照未落盘，跨轮易丢）
      - finding 行引用 req# 但无 sha256/reqhash（严格指纹口径同 E4/D0）→ FAIL
      - findings 引用的 req# ∉ coverage 引用的 req# 集 → FAIL（结论挂到未入账证据）
      - coverage 有 VIOLATED 格但 findings 无任何 finding 条目 → FAIL（VIOLATED 必须对应 finding）
    """
    cov = d / "coverage.md"
    cov_text = norm_fp_text(cov.read_text(encoding="utf-8", errors="replace")) if cov.exists() else ""
    has_viol = bool(viol_hosts)
    fnd = d / "findings.md"
    if not fnd.exists():
        if has_viol:
            rep.warn("E20", "coverage.md 有 VIOLATED 格但缺 findings.md——结论快照未落盘，"
                            "跨轮/出报告时易丢（每验证一条 finding 立即追加，字段对齐 sec-report §1.1）")
        return
    text = norm_fp_text(fnd.read_text(encoding="utf-8", errors="replace"))
    bad_fp, n_rows = [], 0
    for line in text.splitlines():
        s = line.strip()
        if not s.startswith("|"):
            continue
        cells = [c.strip() for c in s.strip("|").split("|")]
        if not cells or all(set(c) <= set("-: ") for c in cells):
            continue
        first = cells[0].replace("**", "").strip()
        if first in ("编号", "假设", "假设编号", "ID", "id"):
            continue
        if re.match(r"[A-Z]-\d+", first):
            n_rows += 1
            if re.search(r"req#\d+", s) and not has_strict_fp(s):
                bad_fp.append(first or s[:20])
    if bad_fp:
        rep.fail("E20", f"findings.md 有 {len(bad_fp)} 条 finding 引用 req# 但无 hash"
                        f"（{'、'.join(bad_fp[:3])}）——严格指纹口径同 E4/D0：须 "
                        f"`req#N + sha256/reqhash:<≥6hex>` 或 curl 块")
    fnd_ids, cov_ids = expand_req_ids(text), expand_req_ids(cov_text)
    orphan = sorted(fnd_ids - cov_ids, key=str)
    if cov_ids and orphan:
        rep.fail("E20", "findings.md 引用了 coverage.md 未引用的 req#："
                        + ", ".join("#" + str(n) for n in orphan[:8])
                        + "——finding 挂到未入账证据上（先入 coverage 矩阵/证据列再记 finding）")
    if has_viol and n_rows == 0:
        rep.fail("E20", "coverage.md 有 VIOLATED 格但 findings.md 无任何 finding 条目"
                        "——VIOLATED 必须对应一条 finding（schema matrix.rules）")
    if not (bad_fp or orphan or (has_viol and n_rows == 0)):
        rep.ok("E20", f"findings.md 与 coverage 一致（{n_rows} 条 finding）")


# 路线图/参考文件名（playbook 列的历史写法：logic_vuln / mobile_logic_vuln / non-web-targets-methodology …）
KNOWN_ROADMAP_FILES = {"logic_vuln", "mobile_logic_vuln", "non-web-targets-methodology",
                       "non_web_targets", "logic-vuln", "mobile-logic-vuln", "logicvuln"}


def _known_playbooks():
    """可测实体 playbook 名集合 = ~/.workbuddy/skills 下的目录名（+ 路线图文件名）。

    运行时自适应：读不到 skills 目录则返回非空的路线图集（仍能拦明显拼错名）。
    """
    names = set(KNOWN_ROADMAP_FILES)
    root = Path.home() / ".workbuddy" / "skills"
    if root.is_dir():
        try:
            for p in root.iterdir():
                if p.is_dir():
                    names.add(p.name.lower())
        except OSError:
            pass
    return names


def check_class_playbook(lines, rep, host):
    """E21：类台账 playbook 名有效性（治「类台账第二段零校验」）。

    根因：E8 只解析 tested/not_tested 结构与 reason 非空，**playbook 列可为任意
    字符串**——可引用不存在的 playbook（拼错/已废弃），或把类名/结果错填到 playbook
    位，`tested:cors|logic_vuln|…` 的 playbook 列与真实 playbook 集无从核对。

    段位约定：三段 `类|playbook|结果` 取第二段；两段取第一段（schema canonical 为
    三段，两段为历史兼容——两段式的首段**既可能是 playbook 也可能是类名**，见下）。
    名不在已知集 → WARN（宁松：合法新 playbook 落地时先告警提示更新白名单，不误杀）。

    形态守卫（真实台账反证）：playbook 命名约定是纯 ASCII 标识符
    （`sqli-sql-injection` / `logic_vuln` / `non-web-targets-methodology`）。实测历史
    两段式台账首段普遍是**中文类名描述**（`check_access_key 枚举 oracle`、
    `匿名列目录/读对象`、`Statuspage API 匿名`）——把类名当 playbook 名判必然假 WARN。
    故仅当该段整体匹配 `^[a-z0-9][a-z0-9._-]+$` 才做有效性核对，否则视为类名跳过。
    """
    known = _known_playbooks()
    if not known:
        return
    bad = []
    for _kind, parts, _arrow in parse_class_entries("\n".join(lines)):
        idx = 1 if len(parts) >= 3 else 0
        if idx >= len(parts):
            continue
        seg = parts[idx].strip()
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]+", seg.lower()):
            continue                      # 含空白/CJK/斜杠等 → 是类名描述，非 playbook 引用
        if seg.lower() not in known:
            bad.append(seg)
    if bad:
        rep.warn("E21", f"{host}: 类台账 playbook 名 {'、'.join(sorted(set(bad))[:5])} 不在已知 "
                        f"playbook 集（~/.workbuddy/skills 目录名 + 路线图文件）——疑拼写错误/"
                        f"已废弃/把类名填到了 playbook 位（schema canonical：`类|playbook|结果`）")


def check_tier_consistency(rep, todos, blocks):
    """E22：清单「级别」列 ↔ coverage 段头 [tier] 一致性。

    根因：E15 的高价值门槛（1/4 vs 1/3）取**清单级别列**，而人读的是 coverage
    段头 `[高价值]/[标准]`——两处可漂移，不一致时门禁按低档放行而读者以为高档。

    段头 tier 从 `### <host> 授权矩阵 [type] [tier] …` 的方括号里取（排除类型/环境
    标记），缺任一侧静默。
    """
    seg_tier = {}
    for name, _lines in blocks:
        host = name.split()[0] if name.split() else name
        hs = re.findall(r"\[([^\]]+)\]", name)
        t = next((x for x in hs if not is_mobile_type(x)
                  and x not in ("web", "测试", "注入样例")), None)
        if t:
            seg_tier[host] = t
    for host, (st, cells) in todos.items():
        if len(cells) < 3:
            continue
        tier, seg = cells[2].strip(), seg_tier.get(host)
        if not tier or not seg:
            continue
        if is_high_value(tier) != is_high_value(seg):
            rep.warn("E22", f"{host}: 清单级别「{tier}」与 coverage 段头「{seg}」不一致"
                            f"——高价值门槛（E15 1/4 vs 1/3）按清单列判定，段头是给读者看的，"
                            f"两处漂移会让门禁档位与读者理解不一")


def coverage_summary(matrix, host, lines=None, role_idx=None):
    """⑦ 覆盖率诚信透明化：逐资产统计矩阵格子五态分布 + 类级覆盖率。

    防 defer 陷阱——`blocked`/`not_tested`/`out_of_scope` 是"已分类的搁置"，
    不等于"测透安全"；摘要把两者分开计数，报告（D 阶段）必须原样引用，
    不得只报"已测 N 项"制造覆盖幻觉。
    类级覆盖率（lines 提供时）：解析「类台账」的 tested/not_tested 行，
    把类维度也纳入统计——防"某类漏洞全资产都没测"的类级 defer。
    """
    counts, reasons = matrix_state_census(matrix, role_idx)
    total = sum(counts.values())
    tested = counts["SAFE"] + counts["VIOLATED"]
    pct = f"{tested * 100 // total}%" if total else "N/A"
    out = (f"{host}: 格子 {total} | SAFE {counts['SAFE']} | VIOLATED {counts['VIOLATED']}"
           f" | 未测/搁置 {counts['未测'] + counts['其他未测态']}"
           f"（not_tested/blocked/out_of_scope/限流暂弃，须逐格见于未测原因段）"
           f" | 测透率(SAFE+VIOLATED)={pct}")
    # 类级覆盖率：tested 条目按状态分桶（已证实=有 finding；已排除=测过排除；其余=搁置）
    if lines is not None:
        blob = "\n".join(lines)
        cls = {"证实": 0, "排除": 0, "搁置": 0, "未测": 0}
        for kind, parts, _arrow in parse_class_entries(blob):
            if kind == "tested" and len(parts) >= 2:
                verdict = parts[-1]      # 末段=结论段：两段式`类|结论`与三段式`类|playbook|结论`通用
                cls[classify_verdict(verdict)] += 1
            elif kind == "not_tested":
                cls["未测"] += 1
        c_total = sum(cls.values())
        if c_total:
            out += (f" | 类台账 {c_total} 类: 证实 {cls['证实']} / 排除 {cls['排除']}"
                    f" / 搁置 {cls['搁置']} / 未测 {cls['未测']}"
                    f" | 类测透率={(cls['证实'] + cls['排除']) * 100 // c_total}%")
    # 未测原因分布（§6 报告门禁第 6 项的数据源）：把「未测/搁置」这个总数拆成
    # 「为什么没测」——报告成稿时照抄这一行，"去要账号"与"去查网络"就不会混。
    # 放在最后一行：它是上一行的**拆解**，插在中间会把类台账数字挤到第二行。
    dist = L.untested_reason_line(reasons)
    if dist:
        out += f"\n    └ 未测原因分布: {dist}"
    return out


def _norm_cov(t):
    """渲染漂移比对的归一化：去尾空白/空行、去粗体标记（`**` 是排版不是数据）。"""
    return [l.rstrip() for l in (t or "").replace("**", "").splitlines() if l.strip()]


# ---------------------------------------------------------------------------
# S38 结论复核·重放触发型探针
# ---------------------------------------------------------------------------
def _curl_probe(spec):
    """默认重放探针：CURL 发触发型载荷，返回 (ok, body, err)。

    可插拔：verify_ledger.check_replay 的 probe_fn 参数可注入 secbrowser 路由或测试替身。
    `url` 已含触发字符（如 `name=kobe'`），GET 直发；POST 走 data。目标不可达 → ok=False。
    """
    import socket, subprocess
    url = spec["url"]
    # 轻量可达性预判：避免对离线目标无谓开火（离线门禁应跳过而非误报）。
    try:
        from urllib.parse import urlparse
        p = urlparse(url)
        host = p.hostname or "127.0.0.1"
        port = p.port or (443 if p.scheme == "https" else 80)
        with socket.create_connection((host, port), timeout=2):
            pass
    except OSError as e:
        return False, "", f"目标不可达 {host}:{port}（{e.__class__.__name__}）"
    method = (spec.get("method") or "GET").upper()
    cmd = ["curl", "-s", "--max-time", "12", "-o", "-"]
    if method != "GET":
        cmd += ["-X", method]
        if spec.get("data") is not None:
            cmd += ["-d", spec["data"]]
    if spec.get("cookie"):
        cmd += ["-b", spec["cookie"]]
    for h in (spec.get("headers") or []):
        cmd += ["-H", h]
    cmd.append(url)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=18)
        return True, r.stdout, None
    except Exception as e:                              # noqa: BLE001
        return False, "", f"探针执行异常：{e.__class__.__name__}: {e}"


def check_replay(d, rep, lg, replay=False, probe_fn=None):
    """S38：结论复核·重放触发型探针（治门禁信任自记 status 之假阴性盲区）。

    两模式：
      - 静态（默认）：status 主词 ∈ REPLAY_REQUIRED_STATES 的 finding 必须带合法 `replay`
        规格，否则 WARN——强制记录「怎么验证的」，堵住"标了 SAFE 却没真测"。
      - 动态（--replay 且目标可达）：对每个带规格的此类 finding 实弹发触发型载荷，
        断言 `absent` 签名不出现；若出现 → FAIL「疑似假阴性：重放仍复现 <sig>」。

    返回 (ran, contradictions) 供调用方聚合（保持与 check_* 一致的 rep 累加风格）。
    """
    probe = probe_fn or _curl_probe
    findings = lg.get("findings") or []
    need = [f for f in findings if status_needs_replay(f.get("status", ""))]
    if not need:
        rep.ok("S38", "无 SAFE/未复现/靶场状态变更-未复现/待复核 等需重放复核的结论")
        return 0, []
    missing = []
    for f in need:
        ok, err = validate_replay(f.get("replay"))
        if not ok:
            missing.append((f.get("id"), err))
            rep.warn("S38", f"{f.get('id')}：status=`{f.get('status')}` 属需重放复核类，但"
                           f"缺合法 `replay` 规格——{err}；无法机检排除假阴性，须补录"
                           f"{{method,url,absent}}")
    if not replay:
        if missing:
            rep.warn("S38", "--replay 未开启：上述缺规格项未做实弹重放；以 "
                           f"`python verify_ledger.py {d} --replay` 实跑可补机检")
        else:
            rep.ok("S38", f"静态复核：{len(need)} 条需重放结论均带合法 replay 规格"
                           f"（{', '.join(f.get('id') for f in need)}）")
        return 0, []
    # ---- 动态实弹重放 ----
    ran, contradictions = 0, []
    for f in need:
        spec = f.get("replay")
        ok, err = validate_replay(spec)
        if not ok:
            continue
        alive, body, perr = probe(spec)
        if not alive:
            rep.warn("S38", f"{f.get('id')}：重放探针不可达（{perr}），跳过实弹校验")
            continue
        ran += 1
        hit = [s for s in spec.get("absent", []) if s in body]
        if hit:
            contradictions.append((f.get("id"), hit[0]))
            rep.fail("S38", f"{f.get('id')}：重放触发型载荷仍复现 `{hit[0]}`——疑似假阴性，"
                           f"status=`{f.get('status')}` 与重放结论冲突，请复核（务必先用触发型载荷）")
        else:
            rep.ok("S38", f"{f.get('id')}：重放触发型载荷未复现 `{spec['absent'][0]}`，"
                           f"与 `{f.get('status')}` 一致")
    if contradictions:
        rep.fail("S38", f"--replay 发现 {len(contradictions)} 条疑似假阴性："
                       + "、".join(f"{i}({s})" for i, s in contradictions)
                       + "——门禁此前因信任自记 status 而全程 PASS，现被实弹重放拦截")
    elif ran:
        rep.ok("S38", f"--replay 实弹重放 {ran} 条，全部与结论一致（无假阴性）")
    return ran, contradictions


def check_structured_ledger(d, rep, replay=False):
    """S 段：结构化台账校验 + 渲染漂移守卫（台账反转 ②）。

    仅当 `<sec_todo>/ledger.json` 存在时运行：
      - 跑 `ledgerlib.validate` 的 S1–S12 不变量（结构化字段判定，无正则猜语义）；
      - **渲染漂移守卫**：`coverage.md` 必须等于 `ledgerlib.render_coverage(ledger.json)`
        ——反转后 Markdown 是派生制品，手改即与真相源脱节（S0）。

    无 `ledger.json` 时静默跳过（旧台账仍由上方 Markdown 兼容路径把关）。
    """
    try:
        lg = load_ledger(d)
    except Exception as e:                                    # noqa: BLE001
        rep.warn("S0", f"ledger.json 解析失败：{e}")
        return
    if lg is None:
        return
    for it in validate_ledger(lg, ctx={"dir": d}):
        rep.add(it["code"], it["level"], it["msg"])
    # 渲染漂移守卫（S0）：**四份派生制品**都必须等于 ledger.json 的渲染结果。
    # 反转后 Markdown 全是派生制品；只守 coverage.md 会让 清单/预判/findings 手改裸奔。
    targets = [("coverage.md", lambda: render_coverage(lg)),
               ("资产待办清单.md", lambda: render_todo(lg))]
    if lg.get("hyp_title") or any(a.get("hypotheses") for a in lg.get("assets") or []):
        targets.append((lg.get("hyp_file") or "逻辑漏洞预判.md", lambda: render_hypotheses(lg)))
    if lg.get("fnd_title") or lg.get("findings"):
        targets.append((lg.get("fnd_file") or "findings.md", lambda: render_findings(lg)))
    drifted = []
    for fn, rd in targets:
        p = d / fn
        if p.exists() and _norm_cov(p.read_text(encoding="utf-8", errors="replace")) != _norm_cov(rd()):
            drifted.append(fn)
    if drifted:
        rep.fail("S0", f"{'、'.join(drifted)} 与 ledger.json 渲染结果不一致——反转后这些是"
                       f"**派生制品**，请跑 `python ledgerlib.py render <dir>` 重新生成，勿手改")
    else:
        rep.ok("S0", f"{len(targets)} 份派生制品（{'、'.join(f for f, _ in targets)}）"
                     f"与 ledger.json 渲染一致")
    # S38 结论复核·重放触发型探针（治门禁信任自记 status 之假阴性盲区）
    check_replay(d, rep, lg, replay=replay)


def hint_cross_unchecked(d, rep):
    """未开启跨轮段时的**主动出口**：显式声明「CR1–CR6 未判」，而不是静默。

    跨轮段只在 `--auto-prev` / `--prev-dir` 显式开启时跑（单账校验不该扫历史目录），
    于是「多轮目标忘了加参数」与「首测无历史」在输出上完全等价——都是零 CR 行，
    且工具照样报 FAIL 0，读起来和「跑过且没问题」一模一样。而跨轮段是发现
    「同一资产两轮结论互斥」「finding 修复后又回来」「上轮未测项静默消失」的**唯一**
    机制：它没跑，这些缺陷在单账视角下结构性不可见。

    分级（分支穷尽，不外抛静默）：
      无 ledger.json      → PASS 跨轮段不适用（Markdown 兼容台账没有可对照的结构）
      无更早同级台账      → PASS 首测，不适用
      有更早但无共同资产  → PASS 跨轮对照无从下手（不是「无问题」）
      有更早且有共同资产  → WARN **未判**（可动作：加 `--auto-prev`）
    """
    try:
        import cross_round
        cur = L.load_ledger(d)
    except Exception as e:                                    # noqa: BLE001
        rep.warn("CR0", f"跨轮段状态不可判：{e}——按「未判」对待，不要读成没有问题")
        return
    if cur is None:
        rep.ok("CR0", "本轮无 ledger.json（Markdown 兼容台账），跨轮段不适用")
        return
    try:
        prevs = cross_round.find_prev_dirs(d)
    except Exception as e:                                    # noqa: BLE001
        rep.warn("CR0", f"更早台账目录不可枚举：{e}——跨轮段状态不可判")
        return
    if not prevs:
        rep.ok("CR0", "未找到更早的同级台账——跨轮段不适用（首测）")
        return
    cur_hosts = {str(a.get("host") or "") for a in cur.get("assets") or []}
    shared = []
    for p in prevs:
        try:
            pl = L.load_ledger(p)
        except Exception:                                     # noqa: BLE001
            continue
        if not pl:
            continue
        h = {str(a.get("host") or "") for a in pl.get("assets") or []} & cur_hosts
        if h:
            shared.append((p.name, len(h)))
    if not shared:
        rep.ok("CR0", f"{len(prevs)} 个更早台账与本轮无共同资产——跨轮对照无从下手"
                      f"（CR1–CR6 不适用；若本轮是复测轮，说明上一轮资产未被继承）")
        return
    rep.warn("CR0", f"跨轮段未开启：{'、'.join(f'{n}({c} 个)' for n, c in shared[:3])}"
                    f"{' 等' if len(shared) > 3 else ''} 与本轮有共同资产——"
                    f"CR1–CR6 **未判**（不是「无问题」）。复测/续跑轮须加 `--auto-prev`"
                    f"（或 `--prev-dir <目录>`），否则「同一资产两轮结论互斥」「finding "
                    f"修复后又回来」「上轮未测项静默消失」三类缺陷在单账视角下结构性不可见")


def run_checks(d, quick=False, cross=False, prev_dirs=None, auto_prev=False,
               legacy_e=True, replay=False):
    """跑全部 E 段 + S 段检查，返回 `(Report, coverage_summaries)`。

    抽成公共函数供 `verify_parity.py` 复用——**同一份判定结果**才能做「E ⊆ S」覆盖
    对等证明（另起一份实现去比对，比的是两份实现的差异而非两段判定的差异）。

    `cross` 开跨轮段（CR1–CR4，见 `cross_round.py`）：与单账检查正交，须显式开启
    ——单账校验是每轮随时跑的，跨轮要扫历史目录，不该进默认路径。

    `legacy_e`（E 段退役开关）：E 段是 Markdown 兼容路径，其判定已被 S 段等价覆盖
    （`verify_parity.py` 逐项证明 E ⊆ S）。目录有 `ledger.json` 时同一条缺陷会被两段
    各报一次，读者要查对照表才知道 `E7` 与 `S12` 是同一件事。故 CLI 层在结构化台账
    存在时传 `False`：**E 段照跑**（保留覆盖率摘要与对等证明的输入），但产出的条目打
    `legacy_e` 标记，由打印层收起。传 `True` 时行为与退役前完全一致（默认值，供
    对等证明/故障注入/测试夹具使用——它们要的正是两段的全量判定）。
    """
    d = Path(d)
    schema = load_schema()
    rep = Report()
    _e_from = len(rep.items)          # E 段起始偏移（退役标记用，见函数 docstring）

    todos = check_asset_todo(d, rep)
    hosts = list(todos.keys())

    cov = d / "coverage.md"
    summaries = []
    blocks = []
    viol_hosts = []
    if not cov.exists():
        rep.fail("E1", "缺 coverage.md")
        rep.fail(
            "E1",
            f"因缺 coverage.md，以下 {len(COVERAGE_REQUIRED_CHECKS)} 项判据未执行"
            f"（覆盖率不可算，不得据此宣称已覆盖/已测透）："
            + " ".join(COVERAGE_REQUIRED_CHECKS)
            + "——补建覆盖台账后重跑，或改状态为 [~] 未深入",
        )
    if cov.exists():
        cov_text = cov.read_text(encoding="utf-8")
        check_heading_levels(cov_text, rep, hosts)
        blocks = find_blocks(cov_text, hosts)
        if not blocks:
            rep.fail("E4", "coverage.md 无 '### <host>' 资产段")
        # A3：资产清单 host ↔ coverage 段一对一（缺段 = 该资产全部段级检查被静默跳过）
        seg_hosts = {n.split()[0] if n.split() else n for n, _ in blocks}
        # 只有「资产」行才需要 coverage 段：集群/维度行的结论写在各自备注与 findings，
        # 没有单台矩阵段，按段一对一去要求它们等于逼人给批量结论伪造资产段。
        for host, (st, cells) in (todos.assets() if hasattr(todos, "assets") else todos).items():
            if host not in seg_hosts:
                if st == "[x]":
                    rep.fail("E2", f"{host}: 资产清单标 {st} 但 coverage.md 无对应资产段——"
                                    f"矩阵/序列/指纹等段级检查被静默跳过，须建段或改状态")
                else:
                    rep.warn("E2", f"{host}: 资产清单标 {st} 但 coverage.md 无对应资产段"
                                    f"（进行中资产可后补，标 [x] 前必须建）")
        # E2 反向（治「派生/关联段无清单行 → 段级门禁静默」）：coverage 段 host ∉ 清单
        # 时，该段拿不到状态（status=None）→ E11/E14/E17 等完成度门禁**静默跳过**，
        # 且无人提示。派生资产（如统一认证跳转目标）必须同样在清单建行（备注标
        # 「派生自 <host>」）并给状态，否则其结论不受任何门禁约束。
        for name in (n for n, _ in blocks):
            h = name.split()[0] if name.split() else name
            if h not in todos:
                rep.warn("E2", f"coverage.md 段 `{h}` 无对应资产清单行——该段段级门禁"
                                f"（E11/E14/E17/E21 等）因状态未知而静默跳过；派生/关联资产"
                                f"须在清单建行（备注标「派生自 <host>」）并给状态")
        for name, lines in blocks:
            st = todos.get(name.split()[0] if name.split() else name)
            status = st[0] if st else None
            atype = st[1][1] if (st and len(st[1]) > 1) else None
            high_value = bool(st and len(st[1]) >= 3 and is_high_value(st[1][2]))
            matrix, role_idx = check_matrix(lines, rep, name, quick=quick, atype=atype)
            if matrix_five_counts(matrix, role_idx)["VIOLATED"]:
                viol_hosts.append(name)
            if not quick:
                check_untested(lines, rep, name, matrix, status)
                check_sequence(lines, rep, name, status)
                check_revisit(lines, rep, name, status)
                check_cp5(lines, rep, name, status)
                # E24 CP5「已证实」须带可追溯落点（判据与 S26 同源）
                check_cp5_binding(lines, rep, name, status, d)
                check_baseline(lines, rep, name, status, atype)
                check_class_ledger(lines, rep, name)
                # E25 类台账「已测」须带可复核锚点（判据与 S28 同源）
                check_class_anchors(lines, rep, name, status)
                check_class_playbook(lines, rep, name)   # E21 类台账 playbook 名有效性
                # E17 CP6 系统性横向类 / E18 CP7 第二身份 / E19 写方法+指纹复用
                check_systemic_section(lines, rep, name, status, atype)
                check_second_identity(lines, matrix, role_idx, rep, name)
                check_write_method(lines, matrix, role_idx, rep, name)
                # E23 工具产出的候选须回浏览器复验（§3.1 双轨分工的机器防线）
                check_tool_recheck(lines, rep, name, status)
                # E15 未测占比上限（专家 prompt 硬门禁的机器实装）
                check_coverage_cap(matrix, lines, rep, name, status, high_value, role_idx)
            check_gate_evidence(matrix, rep, name, st[1][-1] if st else "")
            summaries.append(coverage_summary(matrix, name, lines, role_idx))
    check_prediction_file(d, rep, todos)
    check_fp_format(d, rep)
    check_evidence_cross(d, rep, todos)
    # E26 族扫冒充逐台深测（C 项）：从探针元数据反算族扫簇，单台 [x] 不得落在簇内。
    # 不依赖 coverage.md（数据源是证据/探针导出），故不进 COVERAGE_REQUIRED_CHECKS。
    check_family_scan(d, rep, todos)
    # E16 授权范围守卫（清单级）；E20 findings 结论文件；E22 清单级别↔段头一致性
    check_auth_scope(d, rep, todos)
    check_findings(d, rep, viol_hosts)
    check_tier_consistency(rep, todos, blocks)
    # ---- E 段退役分界：以上是 Markdown 兼容路径（E0–E25），以下是结构化路径（S0–S32）----
    # 退役是**标记式**而非删除式：E 段条目照常生成（覆盖率摘要、`verify_parity` 的对等
    # 证明、`gate_drill` 的故障注入都要吃它），只是由打印层在结构化台账存在时收起，
    # 避免同一条缺陷报两遍。`--legacy-e` 可随时展回全量。
    _e_to = len(rep.items)
    if not legacy_e:
        for it in rep.items[_e_from:_e_to]:
            it["legacy_e"] = True
    # S 段：结构化台账（台账反转 ②）——仅当 ledger.json 存在时运行（增量，不留门禁真空；
    # 无 ledger.json 的目录仍走上面的 Markdown 兼容路径）。
    check_structured_ledger(d, rep, replay=replay)
    # 跨轮段（CR0–CR6）：同一资产在历史台账里结论互斥 / 未测项静默消失 / finding 回归。
    # 与 E/S 正交，只在 `--prev-dir` / `--auto-prev` 显式开启时跑（单账校验不该扫历史目录）。
    if cross:
        import cross_round                            # 局部 import：默认路径零开销
        items, n_shared, names = cross_round.run(d, prev_dirs, auto=auto_prev)
        for it in items:
            rep.add(it["id"], it["level"], it["msg"])
        if names:
            rep.ok("CR1", f"跨轮对照 {' / '.join(names)}（共同资产 {n_shared} 个）")
    else:
        # 不开跨轮段是合法用法，但**必须留痕**：否则「没判」与「判过没问题」输出等价。
        hint_cross_unchecked(d, rep)
    return rep, summaries


def render_report(d, rep, summaries, legacy_e_off, quick):
    """把 `(Report, summaries)` 渲染成与命令行**逐字节相同**的判决文本。

    抽成纯函数的唯一理由：`test_verify_ledger.py` 要跑上百次注入，每次起子进程光是
    CPython 启动就 0.54s（实测），105 次 ≈ 57s，而真正的检查只占 20s 出头。进程内复用
    `run_checks` 的前提是能拿到**同一份判决文本**——渲染逻辑若在 main 与测试里各写一遍，
    「快」就变成了「换了口径」。故这里只允许存在一处实现，main 与测试共用。

    返回 `(文本, 对外条目列表)`；`--json` 不走此函数。
    """
    all_items = rep.items
    out = all_items if not legacy_e_off else [i for i in all_items
                                              if not i.get("legacy_e")]
    hidden = len(all_items) - len(out)
    lines, cur = [], None
    for it in out:
        if it["id"] != cur:
            cur = it["id"]
            lines.append(f"\n[{cur}]")
        lines.append(f"  {it['level']:4s} {it['msg']}")
    f = sum(1 for i in out if i["level"] == "FAIL")
    w = sum(1 for i in out if i["level"] == "WARN")
    p = sum(1 for i in out if i["level"] == "PASS")
    lines.append(f"\n{'='*60}\n结论: {'FAIL' if f else ('WARN' if w else 'PASS')}  "
                 f"(FAIL {f} / WARN {w} / PASS {p})"
                 + ("  [--quick 快速模式：E0/E1/E2/E3b/E4/E5/E9/E10/E13（含假证据拦截），"
                    "段级软检查未跑，不得作为交付门禁结论]" if quick else ""))
    if hidden:
        lines.append(f"（E 段 {hidden} 项判定已由 S 段等价覆盖并收起（E ⊆ S 见 verify_parity）；"
                     f"`--legacy-e` 展回全量，无 ledger.json 的旧台账自动走 E 段）")
    # A5：WARN 疲劳对冲——同类 WARN ≥5 聚合提示，防数十条 WARN 淹没真正要处理的项
    warn_ids = Counter(i["id"] for i in out if i["level"] == "WARN")
    hot = {k: v for k, v in warn_ids.items() if v >= 5}
    if hot:
        lines.append("⚠️ WARN 集中项（同类≥5，可能已被淹没，建议逐类处理）："
                     + "，".join(f"{k}×{v}" for k, v in sorted(hot.items())))
    if summaries:
        lines.append(f"\n== 覆盖率摘要（D 阶段报告必须原样引用，不得只报已测数）==")
        for s in summaries:
            lines.append(f"  {s}")
    lines.append("\n提醒：WARN 项多为『未测原因段缺失』，若确有未测请补段后复校。")
    return "\n".join(lines) + "\n", out


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    d = Path(sys.argv[1])
    if not d.is_dir():
        print(f"[FATAL] 不是目录: {d}", file=sys.stderr)
        sys.exit(2)
    as_json = "--json" in sys.argv
    # 快速模式（审计 P0）：--quick 跑「结构存在性 + E3b + E4 + E5 + E9 + E10 + E13」，
    # 保住假证据/状态逃逸拦截（最高风险面）与跨轮对账，只跳过段级软检查。
    quick = "--quick" in sys.argv
    # 跨轮段开关（CR1–CR4）：`--auto-prev` 自动扫 sec_todo 根下更早台账；
    # `--prev-dir D` 可多次显式指定（跨机器/跨批次复测时前轮不在同一 sec_todo 下）。
    auto_prev = "--auto-prev" in sys.argv
    prev_dirs = [sys.argv[i + 1] for i, a in enumerate(sys.argv[:-1]) if a == "--prev-dir"]
    cross = auto_prev or bool(prev_dirs)
    # E 段退役：结构化台账存在时，E 段判定由 S 段等价覆盖（`verify_parity` 证 E ⊆ S），
    # 双段同时打印会让同一条缺陷出现两次、读者还要查 `E7↔S12` 对照表。默认收起，
    # `--legacy-e` 展回（排查「S 段到底有没有等价覆盖」时用）。
    legacy_e_off = (d / L.LEDGER_FILE).exists() and "--legacy-e" not in sys.argv
    # S38 实弹重放开关：默认只做静态规格检查；`--replay` 才会对需重放结论发触发型载荷
    # （治门禁信任自记 status 之假阴性盲区）。需目标在线，离线时 S38 自动跳过该项。
    replay = "--replay" in sys.argv

    rep, summaries = run_checks(d, quick=quick, cross=cross,
                                prev_dirs=prev_dirs, auto_prev=auto_prev,
                                legacy_e=not legacy_e_off, replay=replay)
    schema = load_schema()
    if as_json:
        all_items = rep.items
        out = all_items if not legacy_e_off else [i for i in all_items
                                                  if not i.get("legacy_e")]
        print(json.dumps({"dir": str(d), "schema": schema["version"], "items": out,
                          "legacy_e_hidden": len(all_items) - len(out),
                          "coverage": summaries,
                          "worst": rep.worst()}, ensure_ascii=False, indent=2))
        return 1 if any(i["level"] == "FAIL" for i in out) else 0
    text, out = render_report(d, rep, summaries, legacy_e_off, quick)
    print(text, end="")
    return 1 if any(i["level"] == "FAIL" for i in out) else 0


if __name__ == "__main__":
    sys.exit(main())