#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""账本原语 + 结构化台账模型 · sec-workflow（台账反转 ② 的真相源层）

本模块是 sec-workflow 台账体系的**单一原语真相源**，并承载「结构化台账 → Markdown」
的反转：

  一、原语（状态词表 / 写端点识别 / 无写面声明 / 严格指纹 / req# 展开 / 状态归一）
      原先散落在 `verify_ledger.py` 内，同一条判定被多处各写一遍（改一处漏一处，
      实测写端点识别就在两处重复）。现集中于此，`verify_ledger.py` 直接 import。

  二、结构化台账（`ledger.json`）的模型 / 校验（S 不变量）/ 渲染（coverage.md、
      资产待办清单.md）。

两条重构红线（见 `refactor/重构方案与进度.md`）：
  - **只许塌缩**：原 30+ 条「正则猜 Markdown 语义」的检查，塌缩为「结构化字段 +
    少量不变量」——语义由**字段名**承载，不再从散文里猜（E0 标题层级 / E2 清单↔段
    一对一 / E22 级别一致 等在结构化后**结构性消失**，不是被移植）。
  - **不许留门禁真空**：`ledger.json` 不存在时，调用方仍走 Markdown 兼容路径；
    结构化路径是**增量**，不是替换。

用法：
    python ledgerlib.py validate <sec_todo 目录>     # 校验 ledger.json（S 不变量）
    python ledgerlib.py render   <sec_todo 目录>     # ledger.json → coverage.md / 资产待办清单.md
    python ledgerlib.py import   <sec_todo 目录>     # 现有 Markdown → ledger.json（迁移引导）
"""
import datetime
import json
import re
import sys
from pathlib import Path

# ============================================================================
# 一、原语（单一真相源）
# ============================================================================

# 五态互斥：SAFE / VIOLATED / 三种未测态 / 超出授权范围 / 未测
# 「out_of_scope(超出授权范围)」= 不是没测、没凭证、不限流，而是**测不了也不该测**
# （第三方域日志读取、CDN 侧配置）——缺了它 agent 只能塞进 blocked 或散文。
STATES = ["SAFE", "VIOLATED", "not_tested(端点不可见)", "blocked(需凭证)", "限流暂弃",
          "out_of_scope(超出授权范围)", "未测"]
SAFE_LIKE = {"SAFE"}
UNTESTED_STATES = {"not_tested(端点不可见)", "blocked(需凭证)", "限流暂弃",
                   "out_of_scope(超出授权范围)"}

# 正向白名单（非黑名单）：格子首 token 必须是规范状态词，其余一切表述一律 FAIL。
# 黑名单永远追不上措辞多样性——实测「已验证安全」（零证据）曾穿过四道闸标测透。
CANONICAL_STATES = ({"SAFE", "VIOLATED", "未测", ""}
                    | {s.split("(")[0] for s in UNTESTED_STATES}
                    | {"not_tested", "blocked", "out_of_scope"})

# 空态占位符（含 em-dash `—` 与全角连字符——中文台账最常用的空态符，曾因不在集合内
# 被 E5 白名单误报 80 个 FAIL）。
DASHES = {"-", "–", "—", "―", "－", "─"}

# 写端点识别：E3 据此强制「他人」列有结论。词表须覆盖中文/拼音命名，否则国内 SRC
# 端点（「删除」「注销」「兑换」「重绑」）识别为 0，E3 静默失效——门禁漏检比误报危险。
WRITE_HINTS_EN = ("delete", "del", "update", "modify", "edit", "remove", "rm", "cancel", "close",
                  "reset", "clear", "purge", "redeem", "rebind", "transition", "transfer",
                  "submit", "create", "insert", "add", "save", "upload", "import", "enable",
                  "disable", "revoke", "grant", "bind", "unbind", "publish", "approve", "reject")
# **不含裸「授权」**——该词在本域高频指 OAuth 授权/授权范围/授权入口（非写操作），
# 实测把 `/api 授权入口（OAuth 发起）` 误判为写端点 → E3 对非写行索要「他人」列（假 FAIL）。
# 写语义改由「授予」「绑定」「解绑」等无歧义词承担。
WRITE_HINTS_ZH = ("删除", "删", "修改", "更新", "编辑", "移除", "取消", "关闭", "重置", "清空",
                  "注销", "兑换", "申领", "重绑", "转移", "提交", "保存", "新增", "创建",
                  "上传", "导入", "启用", "禁用", "撤销", "授予", "绑定", "解绑", "发布",
                  "审批", "审核", "拒绝", "写入", "下单", "支付", "退款", "退货")
WRITE_HINTS = WRITE_HINTS_EN + WRITE_HINTS_ZH

# ---------------------------------------------------------------------------
# S38 结论复核·重放触发型探针（治「门禁信任自记 status、对假阴性失明」盲区）
#
# 根因：verify_ledger / verify_parity / score_range 全部信任 agent 在 finding 里
# 写下的 status。若 agent 把一条其实能复现的漏洞误标成「未复现/靶场状态变更-未复现」
# （P8 实锤：sqli_str 用非触发型探针复测 → 假阴性 → 所有门禁全程 PASS/WARN），
# 机器门禁无任何步骤能发现。故：
#   1) 静态（默认）：凡 status 主词属 REPLAY_REQUIRED_STATES 的 finding，必须带 `replay`
#      复核规格（method+url+absent），否则 WARN——强制记录「怎么验证的」。
#   2) 动态（--replay 且目标可达）：实弹重放触发型载荷，断言 absent 签名不出现；若出现
#      → FAIL「疑似假阴性」。此步才是真正抓假阴性，但需目标在线，故默认不跑、显式开启。
# 设计取舍：动态重放默认 CURL 探针（便携、无需 secbrowser 在场，CI/离线可跳过）；
# secbrowser 路由留作可选 probe_fn 注入（见 verify_ledger.check_replay）。
REPLAY_REQUIRED_STATES = ("SAFE", "未复现", "靶场状态变更-未复现", "待复核")
REPLAY_ABSENT_MAX = 8          # 单 finding 复核签名上限（防误配巨型列表噪声）


def status_head(status):
    """取 status 括号前的规范主词：`待复核(2026-...)` → `待复核`；`SAFE` → `SAFE`。"""
    return re.split(r"[（(]", (status or "").strip())[0].strip()


def status_needs_replay(status):
    """status 主词是否属于「声称无漏洞/未复现/待复核」需重放复核类。"""
    s = (status or "").strip()
    if not s:
        return False
    if status_head(s) in REPLAY_REQUIRED_STATES:
        return True
    # 裸 `SAFE` 作为独立首词（含 `SAFE(...)`）
    if s.upper().split()[0] == "SAFE":
        return True
    return False


def validate_replay(spec):
    """replay 规格合法性：(ok, err)。须含 url + 非空 absent 列表。"""
    if not isinstance(spec, dict):
        return False, "replay 须为对象 {method,url,absent[,present,headers,cookie]}"
    if not spec.get("url"):
        return False, "replay.url 必填（触发型载荷完整 URL，含 query 触发字符）"
    absent = spec.get("absent")
    if not isinstance(absent, list) or not absent:
        return False, "replay.absent 须为非空列表（预期不出现的漏洞签名，命中即疑似假阴性）"
    if len(absent) > REPLAY_ABSENT_MAX:
        return False, f"replay.absent 超过上限 {REPLAY_ABSENT_MAX}（疑似误配，请收敛到关键签名）"
    if not all(isinstance(a, str) and a for a in absent):
        return False, "replay.absent 须为字符串列表且元素非空"
    return True, ""


# ---------------------------------------------------------------------------
# 跨门禁共享常量（E7/E9/E18/E19 ↔ S12/S13/S16/S17）
# 原先这些词表/正在 verify_ledger.py 内定义、同一条判定又在别处各写一份——
# 单一真相源原则：此处定义，verify_ledger 直接 import（消除重复定义，红线「只许塌缩」）。
# ---------------------------------------------------------------------------

# CP5 表外条目质量（E7 ↔ S12）
CP5_MIN_CHAIN = 20
E7_SRC_ENUM = ("§0.5", "逻辑_vuln§0", "mobile_logic_vuln§0", "non-web§3.5",
               "表外", "业务直觉", "通道A", "通道B", "A", "B")
E7_SRC_OK_KEYS = ("触发表", "触发词", "复刻", "历史", "路线图", "playbook", "模板", "§", "联想")
E7_CHAIN_CAUSAL = re.compile(r"(→|则|若|导致|即可|使得|因为|所以|因而|从而|方能|才会)")
E7_REJECT = [
    (re.compile(r"^(待验证|同上|与上条相同|换参数|常规测试|模板没有|其他|剩下|全部|等等)"), "纯占位/无推理"),
    (re.compile(r"^(测|试|验证|检查).{0,12}(越权|注入|绕过)$"), "只有动作无业务因果"),
    (re.compile(r"^(其他|剩下|全部|等等|其他业务)$"), "泛指占位"),
]
E7_GENERIC_VULN = ("越权", "IDOR", "注入", "未授权", "竞态", "SSRF", "XSS", "CSRF", "绕过")
E7_BIZ_SCENE = ("钱", "券", "库存", "订单", "积分", "邀请", "提现", "红包", "折扣", "会员",
                "账号", "密码", "绑定", "支付", "退款", "余额", "优惠", "秒杀", "购物车",
                "收货", "地址", "返利", "分销", "审核", "签到", "抽奖")

# 通道 B 语义启发（E9 ↔ S13）：B 须是业务语义推理，不是 A 式特征匹配
# （「参数像 ID 所以测 IDOR」仅算 A）。命中特征词且缺业务因果词 → WARN，不 FAIL
# （合法 B 也可能含「自增订单号」等词，靠因果词区分，宁松勿误杀）。
B_SHALLOW_WORDS = ("参数像", "疑似ID", "自增", "顺序ID", "数字ID", "可猜测", "像ID",
                   "IDOR特征", "可遍历")
B_CAUSAL_WORDS = ("→", "则", "若", "导致", "造成", "刷", "提权", "获利", "从而",
                  "即可", "方能", "才会")

# CP7 第二身份证据（E18 ↔ S16）
SECOND_IDENTITY_KEYS = ("abtest", "session.save", "双账号", "a/b", "两个账号", "第二账号",
                        "他人账号", "低权账号", "双会话", "会话 a", "会话 b", "账号 b",
                        "账号a", "账号 a")

# ---- CLI 工具痕迹（E23 ↔ S25 单一真相源）----
# 「工具阳性 = 候选，终判须回浏览器」此前只是文字纪律——而 `sqlmap --curl` 产出的
# curl 块**恰好能过 E4 严格指纹门禁**（curl 块即算严格指纹），于是「工具跑出疑似
# 注入 → 直接写进矩阵格标 VIOLATED」可以全程不碰浏览器，**没有机器防线**。
# 本组常量给出「哪里出现了工具」「是不是阳性候选」「有没有回浏览器复验」三处判据的
# 共用定义（E 段与 S 段共用同一份实现——同一条判定两处各写一遍必然漂移）。
#
# 工具名取自 `sec-toolbox` §2 路由表的 13 个工具。匹配用**词边界**：`hydra` 不得被
# `hydrangea` 触发，也不得把无关英文单词里的字母串当工具命中。
CLI_TOOL_NAMES = ("sqlmap", "dalfox", "ffuf", "nuclei", "hydra", "fscan",
                  "jwt_tool", "jwttool", "hashcat", "tshark", "jadx", "binwalk",
                  "searchsploit", "cai-tools")
CLI_TOOL_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(" + "|".join(re.escape(t) for t in CLI_TOOL_NAMES) + r")"
    r"(?![A-Za-z0-9_-])", re.I)
# 「工具产出了候选」的阳性标记（跨工具通用）。**否定形态免疫**：「未发现」「无命中」
# 「未复现」这类**否定结果**不算阳性候选（否则一句「sqlmap 未发现注入点」会被当成
# 工具命中，反向逼出本不该要的浏览器复验）。
CLI_HIT_MARKERS = ("命中", "疑似", "发现", "检出", "可注入", "injectable",
                    "vulnerable", "vuln", "阳性")
# 工具名**前文**的否定词（工具没跑 / 不可用 / 不适用）——「未跑 sqlmap」不是用了工具。
CLI_TOOL_NEG_RE = re.compile(
    r"未跑|未执行|未使用|未用|未做|未安排|无需|不必|略过|跳过|不跑|没跑|没有跑|"
    r"未跑过|不可用|未安装|没安装|未装|无此工具|不需要|不适用|不涉及")
# 阳性标记**前文**的否定字（逐字回看 3 字，覆盖「未/无/没/不/非/尚/0」与「没有」）。
CLI_HIT_NEG_CHARS = "未无没不非尚0"
# 「已回浏览器复验」的痕迹：**浏览器的 req# 指纹**（`req#N`）。工具自己的产出
# （sqlmap 报告 / nuclei 命中行 / ffuf JSON / dalfox 结果）**不含** `req#`——那是
# secbrowser 侧的 packet id，故此判据专治「工具阳性直接落库、未回浏览器复验」。
BROWSER_FP_RE = re.compile(r"req#\d+")


def _hit_marker_hit(line):
    """行内是否有**未被否定**的阳性标记。"""
    for mk in CLI_HIT_MARKERS:
        start = 0
        low = line.lower()
        mkl = mk.lower()
        while True:
            i = low.find(mkl, start)
            if i < 0:
                break
            pre = line[max(0, i - 3):i]
            if not any(c in pre for c in CLI_HIT_NEG_CHARS):
                return True
            start = i + len(mkl)
    return False


def cli_tool_candidate_lines(text):
    """返回「工具产出了候选」的证据行（工具名 + 未被否定的阳性标记）。

    形态守卫优先于词表：认的是「工具名作为一个词出现」+「同行有阳性标记」这两个
    **形态**，而不是任何子串命中。行级判定——「工具名与阳性标记必须说在同一句话
    里」，否则「本资产用 ffuf 铺过路径，注入点经浏览器复验 req#42 已排除」会被误判。

    否定形态免疫：「未跑 sqlmap」「sqlmap 未发现注入点」不算候选——前者是工具没用上，
    后者是**否定结果**（工具跑了但没发现，反向逼出本不该要的浏览器复验）。
    """
    out = []
    for ln in (text or "").splitlines():
        m = CLI_TOOL_RE.search(ln)
        if not m:
            continue
        pre = ln[max(0, m.start() - 12):m.start()]
        if CLI_TOOL_NEG_RE.search(pre):
            continue
        if _hit_marker_hit(ln):
            out.append(ln.strip())
    return out


def cli_browser_fp_lines(text):
    """返回含浏览器取证痕迹（`req#N`）的行。

    **资产段级**判据（非行级）：台账里工具说明常写在备注行、`req#` 指纹写在矩阵格
    ——两者不同行是常态。真正要拦的形态是「整段用了工具却一条浏览器取证都没有」：
    工具产出（sqlmap 报告 / nuclei 命中行 / ffuf JSON）**不含** `req#`，那是
    secbrowser 侧的 packet id，故全段无 `req#` 即意味着结论未经浏览器复验。

    `sqlmap --curl` 产出的 curl 块**能过 E4 严格指纹门禁**（curl 块即算严格指纹），
    正是这条缝的成因——E4 管「证据形态可重放」，E23 管「证据来自浏览器」。
    """
    return [ln.strip() for ln in (text or "").splitlines() if BROWSER_FP_RE.search(ln)]

# ---- 资产类型分派（E3b/E14/E17 按类型取检查集；"两条流同等地位"的机检化）----
# E3b（写面声明）· E14（WAF/限流/两路基线）· E17（系统性横向类）都是**网页流**概念，
# 却被无条件套到安卓资产上——`init_ledger --mobile` 骨架照抄 web 基线行，安卓资产只能填
# 「WAF 形态=未测」这类无意义样板来过关键词门禁。现按类型分派：mobile 资产用组件/存储/
# 传输类基线与系统性面。**定义上收到此文件**（原先在 verify_ledger，S 段要用同一份常量，
# 两处各写一份必漂移——红线「只许塌缩」）。
MOBILE_TYPE_MARKERS = ("mobile", "android", "安卓", "apk", "app", "移动")


def is_mobile_type(atype):
    """资产类型是否属移动端（决定基线/系统性面用哪张表）。"""
    a = (atype or "").lower()
    return any(m in a for m in MOBILE_TYPE_MARKERS)


# 网页流靶子行为基线五要素。「登录门控」用严口径：须显式写「登录门控」短语，或某行
# 同时含「门控」与「未授权/登录态」——裸「门控/登录态」会让任何提登录的台账都命中，
# 该要素检查实际恒真（等于只查 3 个要素）。
BASELINE_GROUPS = [
    ("WAF 指纹形态", ("WAF",)),
    ("限流阈值", ("限流", "Retry-After", "429", "503")),
    ("错误页形态", ("错误页", "网关页", "默认错误")),
    ("登录门控", ("登录门控", "全局登录门控")),
    ("两路基线", ("两路", "双通道", "repeater 直连", "浏览器导航", "sendInPage")),
]
# mobile 基线组（替代 web 的 WAF/限流/两路基线）
BASELINE_GROUPS_MOBILE = [
    ("Root/越狱态", ("root", "越狱", "rooted")),
    ("明文传输/pinning", ("明文", "cleartext", "pinning", "证书锁定")),
    ("组件暴露面", ("导出组件", "exported", "组件暴露", "deeplink")),
    ("存储/日志面", ("存储", "SharedPreferences", "日志", "logcat")),
]
# 跳过型否定句里的关键词不计命中：写「未跑 endpoint_diff」不该算跑过。
SKIP_NEG_RE = re.compile(r"未跑|未执行|未使用|未做|未安排|无需|不必|略过|跳过|不跑|没有跑|未跑过")
SYSTEMIC_SECTION_KEYS = ("系统性", "横向类")
# CP6 系统性横向类四类（网页流）——「逐类交代」的机检项，缺哪类报哪类。
SYSTEMIC_ITEMS = (
    ("CORS 反射凭据", ("cors", "跨域", "acac")),
    ("SSRF", ("ssrf", "服务端请求", "169.254", "内网")),
    ("越权读配置", ("配置", "env", "actuator", "debug", "swagger")),
    ("批量枚举/导出", ("枚举", "遍历", "导出", "批量")),
)
SYSTEMIC_ITEMS_MOBILE = (
    ("组件暴露系统性", ("组件暴露", "导出组件", "exported", "provider", "receiver")),
    ("WebView/JSBridge 系统性",
     ("webview", "jsbridge", "addjavascriptinterface", "javascript 接口")),
    ("存储系统性", ("存储", "sharedpreferences", "sqlite", "外部存储", "日志")),
    ("网络明文/pinning 系统性", ("明文", "cleartext", "pinning", "证书锁定", "全网放行")),
)


def kw_hit(lines, kws):
    """关键词命中判定（跳过型否定句免疫 · **大小写不敏感**）——E14/E17 ↔ S9/S10 共用。

    大小写不敏感不是宽松、是正确语义：关键词表里写小写 `cors`/`ssrf`，而台账里的
    类名是缩写大写的 `CORS 反射凭据`/`SSRF`（真实台账实测如此）——按字面比较会把
    已交代的类判成「未覆盖」。legacy E17 早已是 `k.lower() in joined`（E 段本文件第
    899 行口径），本函数是把它原样上收，避免 E 段与 S 段判据分叉。
    """
    for ln in lines:
        if SKIP_NEG_RE.search(ln):
            continue
        low = ln.lower()
        if any(k.lower() in low for k in kws):
            return True
    return False


# 写方法标记（E19 ↔ S17）
METHOD_TOKEN_RE = re.compile(
    r"(?:-X|--request)\s+([A-Za-z]+)"            # curl -X DELETE
    r"|(?:方法|method|m)\s*[:=]\s*([A-Za-z]+)"   # 方法:DELETE / m:GET
    r"|\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+[\"'/]"  # DELETE /path
)
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def extract_methods(blob):
    """从证据文本抽声明的方法集合（大写）——E19 ↔ S17 共用。"""
    out = set()
    for m in METHOD_TOKEN_RE.finditer(blob or ""):
        for g in m.groups():
            if g:
                out.add(g.upper())
    return out


def channel_of(text):
    """假设来源列 → 通道标签（'A'/'B'/'表外'/'?'）——E9 ↔ S13 共用。

    口径：含「表外」/「业务直觉」→ 表外；来源列**首个 token** 为 `B`/`通道B` → B；
    `A`/`通道A` → A；其余（含 A 或空）→ A。取首 token 而非全串包含，避免
    `B（业务语义：API 授权）` 里的 `API` 把 B 拉成 A。
    语义纪律：'参数像 ID 所以测 IDOR' 只是 A 式特征匹配，不算通道 B。
    """
    s = (text or "").strip()
    if not s:
        return "?"
    if "表外" in s or "业务直觉" in s:
        return "表外"
    head = re.split(r"[（(·:：\s]", s, maxsplit=1)[0].strip().upper()
    if head in ("B", "通道B"):
        return "B"
    if head in ("A", "通道A"):
        return "A"
    if "通道B" in s and "通道A" not in s:
        return "B"
    return "A"


# ---------------------------------------------------------------------------
# 假设结论态（第 ⑤ 条重构：假设升为一等实体 + 命中率闭环）
#
# 病灶：假设的「状态」列长期是**自由文本**（实测五种台账并存 `已证实（见 F-001）` /
# `已验证` / `部分证实（oracle 存在…）` / `未验证` / `not_tested(需凭证…)`），机检只能数条数、
# 查关键词——于是「假设是否命中」这个**唯一能证明测试有效的信号**不可计算，「覆盖率」成了
# 替代指标；而覆盖率对登录门控目标是结构性上限（src9 实测测透率 10–15%），恒报 WARN 却与
# 效果无关。本条把结论态规范化后即可计算**假设命中率** = confirmed / 已终结假设数。
#
# 与 `classify_state` 同构的分工：原始文本**原样存 `status`**（渲染逐字符回放，S0 守卫），
# 分类另走 `classify_hyp_outcome()`——存储无损、判定独立。
#
# 形态守卫（本域第 4 次踩同一坑：`n/a` 撞 `n/admin`、「授权」撞 OAuth、`csrf_post_login.php`
# 撞 `post_login.php`）：否定式与前缀词互相包含——`未验证` 含 `验证`、`未命中` 含 `命中`、
# `部分证实` 含 `证实`。故按优先级判定，不得按词表顺序短路：
#   partial > not_tested(显式声明) > untestable > refuted > confirmed > not_tested(归因词) > open
# 新增 `untestable`（第 ⑥ 轮）：**请求根本没到达被测逻辑**（网关 404 兜底 / 需凭证 / 被封 /
# 超时）与 `refuted`（测了，假设被证据排除）是两件不同的事——混为一态会让命中率分母被
# 「没测成」虚夸（实测 src9 八条「已排除」里七条是环境性阻断），路线图把基础设施阻断
# 误读成「该类不命中」，反向指导人放弃本该想办法绕过的类。
# ---------------------------------------------------------------------------
HYP_OUTCOMES = ("confirmed", "partial", "untestable", "refuted", "not_tested", "open")
HYP_PARTIAL_RE = re.compile(r"部分证实|部分命中|部分验证|部分成立|部分排除")
# 显式声明不测（`not_tested(reason:…)` 是**声明**，优先于任何原因词——
# 否则 `not_tested(需凭证)` 会被 `需凭证` 拉成 untestable）
HYP_DECLARED_NT_RE = re.compile(r"not_tested|blocked|未测|未提交|未做|未跑|未执行")
# 不可测：环境阻断（阻断词 = 请求到不了被测逻辑的面目）
HYP_UNTESTABLE_RE = re.compile(
    r"兜底|统一\s*404|网关|需凭证|需登录|未登录|无凭证|拿不到|被封|WAF|防火墙|"
    r"超时|限流|环境缺失|端点不可达|服务不可用|无法访问|端点不可见|需授权|需有效|不可达")
HYP_REFUTED_RE = re.compile(r"已排除|已证伪|未命中|未复现|未成立|不存在")
HYP_CONFIRMED_RE = re.compile(r"已证实|已验证|已确认|已命中|成立")
HYP_NOTTESTED_RE = HYP_DECLARED_NT_RE
# 假设「来源表」列枚举（哪张联想表产出这条假设）——与「通道(A/B)」是两件不同的事：
# 通道判「怎么想出来的」（特征匹配/业务推理），来源表判「从哪张表想出来的」。
# 不记录则「哪张表产出最高命中」不可计算（实测五份台账零记录，上一轮的要求全部落空）。
# 「工具」= 由 CLI 工具铺面产出（ffuf/nuclei/sqlmap 等枚举/初筛得到的端点或参数）——
# 单列一值，使「哪张表产出最高命中」之外还能回答「工具铺面的命中率如何」，
# 这正是 §3.1 工具择机判据的效果度量入口（工具用得对不对，看它产出的假设命中率）。
HYP_SOURCES = ("触发表", "§0.5", "形态表", "反向索引", "L-明细", "种子包", "工具",
               "表外", "业务直觉", "其他")

# 预判行脚手架识别（import ↔ E9 共用）：占位编号形态 + 未填写内容形态。
# **形态守卫优先于词表**——词表漏一个占位前缀就能让脚手架冒充真假设：实战 ID 前缀是
# `H-`（H-01），而模板占位写 `L-XX`，原 E9 占位集合只认前者，占位改写成 `H-XX`
# 即可混过「预判文件无任何假设行」的零校验门禁。
PRED_PLACEHOLDER_RE = re.compile(r"^[A-Za-z]{1,3}-XX$")
PRED_TBD_RE = re.compile(r"待定|待补")


def pred_is_scaffold_row(cells):
    """脚手架未填写行 → True（占位编号 `L-XX/H-XX`，或 类型/URL/理由 全写「待定/待补」）。"""
    if not cells:
        return False
    if PRED_PLACEHOLDER_RE.match((cells[0] or "").strip()):
        return True
    filled = [c for c in cells[1:4] if (c or "").strip()]
    return bool(filled) and all(PRED_TBD_RE.search(c) for c in filled)
# finding 侧：关联假设列的 id 形态（`H-07/H-08` → 两个；`—`/`表外` → 空）
HYP_ID_RE = re.compile(r"\b([A-Za-z]-\d+)\b")
FINDING_ID_RE = re.compile(r"\bF-\d+\b")


def hyp_outcome_hits(status):
    """`status` 命中的**全部**结论态（不短路）——S35③「一词多态」的判据原语。

    与 `classify_hyp_outcome` 共用同一组正则（后者委托本函数取优先级首项），
    刻意分成两个函数是因为**消费者语义不同**：结论只有一个，命中可以有多个。
    多态本身不是错（优先级就是为否定式互含而设），但当「被压掉的那个态」是
    `not_tested`/`open` 时，说明这句状态文里明说了「还有面没测」却被优先级吞掉了。
    """
    s = (status or "").strip()
    if not s:
        return {"open"}
    hits = set()
    if HYP_PARTIAL_RE.search(s):
        hits.add("partial")
    if HYP_DECLARED_NT_RE.search(s):
        hits.add("not_tested")
    if HYP_UNTESTABLE_RE.search(s):
        hits.add("untestable")
    if HYP_REFUTED_RE.search(s):
        hits.add("refuted")
    if HYP_CONFIRMED_RE.search(s):
        hits.add("confirmed")
    return hits or {"open"}


# 判定优先级（**唯一实现**）：否定式互相包含，`未验证`⊃`验证`、`未命中`⊃`命中`、
# `部分证实`⊃`证实`——故必须按序取首项，不得按词表顺序短路。
HYP_PRIORITY = ("partial", "not_tested", "untestable", "refuted", "confirmed", "open")


def classify_hyp_outcome(status):
    """假设「状态」列原文 → 结论态（第 ⑤ 条命中率闭环的判定原语）。

    返回 ∈ `HYP_OUTCOMES`：
      confirmed   已证实 / 已验证 / 已确认——假设被真实验证成立
      partial     部分证实——部分面成立、可利用性/后续面未定
      not_tested  显式声明不测（`not_tested(…)` / 未测 / blocked）——带归因的合法终结
      untestable  不可测：请求没到达被测逻辑（网关兜底/需凭证/被封/超时）——**同样是
                  终结，但不进命中率分母**（没测成不构成「测过没找到」的证据）
      refuted     已排除 / 已证伪 / 未命中——测了，假设被证据排除
      open        既无结论也无归因（裸「未验证/待验证」或空）——**唯一需被门禁拦下的态**

    实现委托 `hyp_outcome_hits` + `HYP_PRIORITY`（同一组正则不重复写两遍）。
    """
    hits = hyp_outcome_hits(status)
    for state in HYP_PRIORITY:
        if state in hits:
            return state
    return "open"


def hyp_outcome(h):
    """假设条目 → 结论态。**只由原始 `status` 现场分类**（不设可覆写字段——否则同一事实
    存两处，与「一个字段不承载两处原文」纪律冲突）。"""
    return classify_hyp_outcome((h or {}).get("status"))


def hyp_status_text(h):
    """假设的「结论记录全文」= `status` + `evidence`（结论态之外的全部原文）。

    为什么必须合读：**asset 方言把归因与可重放锚点从结论列拆了出去**——
    `结论`列写 `已排除`（裸三字，过不了任何归因判据），`证据/归因`列才写着
    `req#7139/7140` 与实测反证。只读 `status` 会让 asset 方言的每条「已排除」
    都误判成「无可复核锚点」（S27 全员假阳），每条 `not_tested` 都误判成「无归因」。
    legacy 方言三件事同列，`evidence` 恒空 → 返回值与裸 status 逐字节相同（零回归）。

    **结论态分类不在此列**：`classify_hyp_outcome` 仍只读 `status`——结论列是
    结论态的唯一权威，证据列提到「未测」是叙述不是改判（合读会把结论列的
    「已证实」被证据列一句「未复现」顶掉，一词多态误报）。
    """
    h = h or {}
    st = str(h.get("status") or "")
    ev = str(h.get("evidence") or "")
    return f"{st}\n{ev}" if ev else st


# 终结态（untestable/refuted）的质量判据——两者都**退出命中率分子**（不产出 finding），
# 裸关键词即可把「没测成/少测」伪装成结论，故须带归因或证据二选一：
#   归因 = 括号理由（半/全角）· 冒号归因（`reason:`）· ≥8 字自解释；
#   证据 = 请求/响应指纹（req#/hash）或 curl 块引用。
HYP_EVIDENCE_RE = re.compile(r"req#\d+|reqhash|resphash|sha256|respSha|curl\s", re.I)


def hyp_has_attribution(status):
    """状态文是否带归因或证据——S19 ④⑤ 两支的共用判据。

    实测校准（src9）：四条 untestable 全为 `已排除（网关统一 404 兜底，端点不可达）`
    形（括号理由）；而 src7 `L-01` 是裸 `已排除`——正是「少测的合法外衣」原形。
    """
    s = str(status or "")
    if ("(" in s and ")" in s) or ("（" in s and "）" in s):
        return True
    if ":" in s or "：" in s:
        return True
    if len(s.strip()) >= 8:
        return True
    return bool(HYP_EVIDENCE_RE.search(s))


def hyp_has_action_anchor(status):
    """状态文是否留了**可重放的测试动作痕**——S27「测过」族的判据（S19 的姊妹判据）。

    两种形态，与 E4「严格指纹」同一口径（同一概念不另立词表）：
      ① `req#N`：browser.packetDetail 的直接入口，第三方拿到编号即可重放并取回
         完整请求/响应；
      ② 严格指纹（`req#N` + `sha256/reqhash:<≥6hex>` 同现）或 curl 命令块。

    **只写理由/响应码/裸哈希不算**：「已排除（405）」无法复核是哪次请求得出的 405，
    裸响应体哈希不可追溯（手编 12 位假 hash 曾穿过全链）——理由可以凭空写，锚点不能。
    """
    t = str(status or "")
    return bool(expand_req_ids(t)) or has_strict_fp(t)


# --- 未闭合子面（S35「部分证实须可继承」的判据原语） ---------------------------
# `partial` 文内「说了还有个面没测」的那一段。**只认「分隔符之后 + 未测类词」的形态**：
# 主句的「已证实」「差异存在」不算子面，否则每条 partial 都会被拆出一堆假子面。
_FACET_SPLIT_RE = re.compile(r"[；;、]|→|->|—>")
_FACET_TAIL_RE = re.compile(r"未测|未验证|未证实|未复现|待补|待测|未覆盖|未检查|未尝试")
# 子面 → reason 枚举（与 `untested_reasons.reason_enum` 同一套，不新立词表）。
# 顺序＝具体优先：一条「网关兜底 + 需登录」应先落 need_credential 而不是 skipped_unreachable。
_FACET_REASON_MAP = (
    (("限流", "频次", "rate"), "rate_limited"),
    (("凭证", "登录", "账号"), "need_credential"),
    (("自动化",), "not_automated"),
    (("工具", "poc", "POC"), "no_tooling"),
    (("超范围", "越界", "授权外", "不在范围"), "out_of_scope"),
    (("红线",), "redline_readonly"),
    (("平台", "机型", "系统版本", "真机"), "platform_mismatch"),
    (("不可达", "超时", "被封", "封禁", "WAF", "网关", "兜底"), "skipped_unreachable"),
)


def _facet_reason(seg):
    for keys, code in _FACET_REASON_MAP:
        if any(k in seg for k in keys):
            return code
    return ""


def hyp_open_facets(status):
    """`partial` 结论里未闭合子面的提取（S35① 的判据原语）。

    `部分证实（oracle 存在，见 F-003）；限流未测 → 可利用性未证实`
      → [{"facet": "限流", "reason": "rate_limited"},
         {"facet": "可利用性", "reason": ""}]

    **为什么必须提出来**：`partial` 是全链唯一没有下游兜底的结论态——S19 只拦 `open`
    （partial 直接放行）、S27 只管 `refuted`/`not_tested` 的锚点与归因、§5.1 未测四态
    没有它的槽位、`carry_forward` 也不继承它。于是「部分证实」可以永远挂着，而它文内
    明说的「还有个面没测」既不留痕也不进下一轮——**比 `refuted` 更隐蔽的少测外衣**
    （refuted 至少被 S27 逼着交可重放锚点）。
    """
    if classify_hyp_outcome(status) != "partial":
        return []
    out, seen = [], set()
    for seg in _FACET_SPLIT_RE.split(str(status or "")):
        if not _FACET_TAIL_RE.search(seg):
            continue
        name = _FACET_TAIL_RE.sub("", seg)
        name = re.sub(r"[*_`【】\[\]]", "", name)
        name = _PAREN_NOTE_RE.sub("", name)
        name = name.strip(" ：:，,。.、（）()")
        if not name or len(name) > 20 or name in seen:
            continue
        seen.add(name)
        out.append({"facet": name, "reason": _facet_reason(seg)})
    return out


def hyp_finding_refs(h):
    """假设 → 其结论落地的 finding id 集（显式 `finding_id` 链接 或 `status` 文内的 `F-NNN`）。"""
    out = set()
    fid = str((h or {}).get("finding_id") or "").strip()
    if FINDING_ID_RE.fullmatch(fid):
        out.add(fid)
    out |= set(FINDING_ID_RE.findall(str((h or {}).get("status") or "")))
    return out


# ---------------------------------------------------------------------------
# 形态归一与种子匹配（第 ③/⑤/⑧ 条：假设种子包 + S21「该有而没写」）
#
# 病灶（本项目已第 4 次踩同一坑）：用**子串**判「两个措辞是否同一形态」——
# `sqli` 撞 `sqli-blind`、`n/a` 撞 `…/n/admin/*`、`csrf_post_login.php` 撞
# `post_login.php`、「授权」撞 OAuth。故一律走「组件归一全等」三步：
#   ① `norm_kind`：剥括号注（括号里是**备注**不是形态名）→ 小写 → 去空白分隔符；
#   ② `kind_components`：**先剥整串括号注再拆**组件（括号注内含分隔符时先拆会把备注
#      撕进组件——`写端点越权（delete/update/remove 归属校验）` 拆出
#      `写端点越权（delete`，与别名 `写端点越权` 全等失败；种子 `form` 直接当假设
#      「类型」列写时 12/38 个种子因此无法自覆盖，S21 假报「该有而没写」）；
#   ③ 组件与种子别名集逐一同范全等，**禁子串**。
# ---------------------------------------------------------------------------
_PAREN_NOTE_RE = re.compile(r"[（(][^）)]*[）)]")
_KIND_SPLIT_RE = re.compile(r"[\s/、,，·|]+")


def norm_kind(s):
    """形态名规范化：剥括号注 → 小写 → 去空白/分隔符（**单一实现**，hyp_hitrate 委托）。

    不做子串等价（假命中根因）；必须剥括号注——`越权读配置（假阳性风险）` 的括号是
    备注，不剥会把同族拆成两个键（hyp_hitrate by_class 读数失真）。
    """
    t = _PAREN_NOTE_RE.sub("", s or "").strip().lower()
    return re.sub(r"[\s/、,，·]+", "", t)


# 漏洞类别名表（hyp_hitrate 与 S40 类级归因共用同一份——单一真相源）。
# 「路径遍历」同时出现在 dir-traversal / path-traversal 是**有意的**：两族在靶场真值表里
# 本就分开，不做族归并猜测；归到先登记的 dir-traversal，与 score_range 的读数一致。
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


def class_of_kind(kind):
    """形态名 → 真值表类别（别名表命中则归一，否则原样规范化；禁子串）。

    下沉到本模块供 S40 与 `hyp_hitrate` 共用：门禁按类聚合同一组键，读数器按类出命中率，
    两侧若各写一份别名表必然漂移（本项目老病）。
    """
    n = norm_kind(kind)
    if not n:
        return ""
    for cls, aliases in CLASS_ALIASES.items():
        if n == norm_kind(cls) or n in {norm_kind(a) for a in aliases}:
            return cls
    return n


def kind_components(s):
    """kind 原文 → 归一组件列表（`路径穿越 / 目录列举` → `['路径穿越','目录列举']`）。

    空组件丢弃（`//`、首尾分隔符不得产空串——空串会命中任何含空别名的种子集）。
    顺序纪律：**先剥整串括号注、再按分隔符拆**（见上注②——括号注是备注，
    含在里面的 `/` 不是形态分隔符）。
    """
    bare = _PAREN_NOTE_RE.sub("", s or "")
    out = []
    for c in _KIND_SPLIT_RE.split(bare):
        n = norm_kind(c)
        if n:
            out.append(n)
    return out


# 假设 URL 列 → 主机 / 路径 的归一（S22 URL↔域交叉核对、S23 近重复门禁共用）。
# 与 `import_ledger._url_host` **同一形态守卫**：裸双标签串不是主机——须带 `scheme://`
# 前缀，或后跟 `/` `?` `:` `#`（路径/查询/端口起点）；否则安卓包名/版本串（`v1.2`、
# `op1_mem.php` 的 `mem.php`）会被当成「清单外主机」逃过单 [x] 资产兜底，通道 B 配额
# 被静默掏空。此处不复用 import 的实现（避免循环依赖），口径与 `HOST_RE` 对齐。
_HYP_HOST_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+")


def _hyp_url_host(url):
    """假设 URL 列 → 主机名（无主机信号返回 ""）。"""
    s = url or ""
    for m in _HYP_HOST_RE.finditer(s):
        if s[:m.start()].endswith("://") or s[m.end():m.end() + 1] in ("/", "?", ":", "#"):
            return m.group(0).lower()
    return ""


def _norm_url_path(url):
    """URL → 归一路径（去 scheme+host、去查询/片段、小写、去尾斜杠）；无路径返回 ""。"""
    s = url or ""
    m = re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://", s)
    if m:
        s = s[m.end():]
        s = re.sub(r"^[^/?#]+", "", s)          # 去 host[:port]
    s = re.split(r"[?#]", s)[0]
    s = s.lower().rstrip("/")
    return s


# 假设种子包（第 ③/⑤/⑧ 条与 S21 的共同数据源 · `references/hyp_seeds.json`）。
# 选 JSON 而非 md：三个消费方（draft_hyps 草稿 / S21 门禁 / by_source 统计）都要
# **无歧义机器可读**——md 会漂移（同源纪律：真相源是数据文件，不是文档）。
HYP_SEEDS_FILE = Path(__file__).resolve().parent.parent / "references" / "hyp_seeds.json"
_SEEDS_CACHE = None


def load_hyp_seeds(reload=False):
    """种子包 → `[{id, scope, tiers, form, see, guess, test, kinds, channel, s21, playbook, src}]`。

    文件缺失/损坏 → `[]`：S21 随之**静默禁用**（不报「种子包缺失」FAIL——references
    是 skill 附属数据，缺失即功能未装，不是台账的错）；`draft_hyps.py` 自行报错。
    """
    global _SEEDS_CACHE
    if _SEEDS_CACHE is None or reload:
        try:
            data = json.loads(HYP_SEEDS_FILE.read_text(encoding="utf-8-sig"))
            seeds = data.get("seeds") if isinstance(data, dict) else data
            _SEEDS_CACHE = [s for s in (seeds or []) if isinstance(s, dict) and s.get("id")]
        except Exception:
            _SEEDS_CACHE = []
    return _SEEDS_CACHE


# S21 路由：infra 种子按**资产类型标签**命中（五份实战台账 `type` 全是 `web`——
# 对象存储/GitLab/CAS 在 recon 眼里都是 web 面，真实类型只存在于 `type_label`）。
# **逐种子路由**（`label_kw` 随种子走，不设全局通配词）：infra 种子互描述不同服务
# 类型（镜像仓库/对象存储/代码仓库/CI-CD/K8s/DB 面板/监控/云 IAM），一个全局
# 「网关」词会把「账号网关(openresty)」通配到「镜像仓库匿名拉取」上——假「该有」
# 比漏报更贵（门禁自己的话不可信后，真的该有也没人看）。web 种子分两类：
#   · 横向类（`web_horizontal`）：CORS/Cookie/响应头/登录门控/票据外泄——对全部
#     HTTP 面资产生效（CAS 的开放重定向、S3 的 CORS 都真实存在）；
#   · 业务形态类：只对非 infra 标签资产生效（金额/库存/支付对对象存储无意义）。
# 关键词命中走 `_kw_in_text`：≤4 位纯 ASCII 词须词边界（`cd` 禁撞 `cdn`——
# 实测 src8「管理后台(Vue SPA·nginx·CDN 边缘)」会被裸 `cd` 误路由到 CI-CD 种子）。
MOBILE_LABEL_KEYWORDS = ("安卓", "android", "apk", "app", "ios", "移动端",
                         "手机", "鸿蒙", "harmonyos")


# 关键词命中走子串：产品名连写是常态（`AliyunOSS`/`AmazonS3`/`Nacos`），词边界会把
# 它们全挡住。裸 `ci`/`cd` 类**不入** label_kw（子串撞 `CDN`——实测 src8
# 「管理后台(Vue SPA·nginx·CDN 边缘)」），连写形态（`ci/cd`/`cicd`）由种子数据保证。
def _kw_in_text(kw, text):
    """路由关键词命中（子串；关键词形态纪律在种子数据侧，见上注）。"""
    k = (kw or "").strip()
    return bool(k) and k in text


# 标签里的**技术栈 token 不是服务类型**，路由前先剥：`统一认证(CAS·JBossWeb)` 的
# `oss`⊂`JBossWeb` 会把它误路由到对象存储种子（子串撞词本项目已第 5 次踩——
# 前四次：`sqli`⊂`sqli-blind`、`n/a`⊂`n/admin`、`授权`⊂OAuth、`post_login.php`⊂
# `csrf_post_login.php`）。只剥纯栈词（服务器/框架/前端/OS），**不剥**服务类型
# 信号词（docker/k8s/harbor/nacos…那些本就是种子要路由到的面）。
LABEL_STACK_TOKENS = ("nginx", "apache", "openresty", "jbossweb", "jboss", "tomcat",
                      "iis", "node", "express", "yii2", "php", "vue", "react",
                      "angular", "vite", "spa", "ssr", "ubuntu", "cdn", "edgeone",
                      "wordpress", "drupal", "cms", "paas", "saas", "portal",
                      "admin", "test", "测试环境")


def _routing_label(a):
    """资产 → 路由用标签（小写 + 剥技术栈 token；`type` 全 web 的台账里标签是唯一类型信号）。"""
    low = (a.get("type_label") or "").lower()
    for t in LABEL_STACK_TOKENS:
        low = low.replace(t, " ")
    return low


def _alias_in_text(alias, text):
    """别名在**状态散文**里的命中：≤4 位纯 ASCII 词（`s3`/`oss`/`ci`/`cos`）须词边界
    （否则 `because` 里的 `cos`、`across` 里的 `oss` 会假覆盖，把「没声明」洗成
    「已声明」）；中文/长词走子串。与标签路由的子串判据**刻意不同**：标签是 recon
    的结构化产物（连写常态），状态文是人写散文（撞词是风险）。"""
    a = (alias or "").strip()
    if not a:
        return False
    if re.fullmatch(r"[A-Za-z0-9_.-]+", a) and len(a) <= 4:
        return re.search(r"(?<![A-Za-z0-9])" + re.escape(a) + r"(?![A-Za-z0-9])",
                         text, re.I) is not None
    return a in text


def _infra_label_hit(a):
    """标签（剥栈词后）是否命中任一 infra 种子的路由关键词（并集——决定 web 业务形态种子是否适用）。"""
    label = _routing_label(a)
    return any(_kw_in_text(k, label)
               for s in load_hyp_seeds() if "nonweb_infra" in (s.get("scope") or [])
               for k in (s.get("label_kw") or []))


def seed_scope_matches(seed, a):
    """种子 `scope` → 是否适用于该资产（tier 门禁另判，见 S21）。

    generic → 全部资产；nonweb_infra → 该种子自己的 `label_kw` 命中标签；
    mobile_special → `type=mobile_special` 或标签命中移动关键词；
    web → 横向类种子对全部资产生效，业务形态种子只对**非** infra 标签资产生效。
    """
    scopes = seed.get("scope") or []
    if "generic" in scopes:
        return True
    label = _routing_label(a)
    atype = (a.get("type") or "").strip()
    if "nonweb_infra" in scopes:
        return any(_kw_in_text(k, label) for k in (seed.get("label_kw") or []))
    if "mobile_special" in scopes:
        return atype == "mobile_special" or any(_kw_in_text(k, label)
                                                for k in MOBILE_LABEL_KEYWORDS)
    if "web" in scopes:
        if seed.get("web_horizontal"):
            return True
        return not _infra_label_hit(a)
    return False


def seed_covered(hyps, seed):
    """该形态是否已被假设覆盖——两条通道（OR）：

    ① **写过**：任一条假设的 kind 组件与种子别名集归一全等（无论结论态——
       S19 管结论质量，S21 只管「想没想过」这个面）；
    ② **显式声明**：任一条假设的**状态文**出现该形态别名，且结论为
       not_tested/untestable（`not_tested(镜像仓库需凭证)`——kind 写「未授权访问」
       但把具体形态声明了，是 honest 覆盖；裸关键词无声明不算）。

    无别名集的种子不门禁（数据不全时宁可不报，不凭空造「该有」）。
    """
    aliases = {norm_kind(x) for x in (seed.get("kinds") or [])}
    aliases.discard("")
    if not aliases:
        return True
    for h in hyps or []:
        if any(c in aliases for c in kind_components(h.get("kind") or "")):
            return True
        if hyp_outcome(h) in ("not_tested", "untestable"):
            st = str(h.get("status") or "")
            if any(_alias_in_text(k, st) for k in (seed.get("kinds") or [])):
                return True
    return False


def routed_seeds(a, gate="s21"):
    """资产 → 路由种子（scope 路由 × 级别门禁双重过滤）。

    `gate` 选级别门禁读哪一列：
      · `"s21"` → `s21` 列（**门禁口径**：未列出 = 只产草稿与来源统计，不门禁）；
      · `"tiers"` → `tiers` 列（**草稿口径**：种子的适用级别，含不门禁的种子）。
    两个口径必须分开：混用一个会让「有意不门禁」的种子（安全响应头/CSRF 等有
    专职 playbook 的形态）连草稿都进不了——草稿的价值恰在于把**全部**适用形态
    摊给 agent 审阅，门禁的宽严是另一回事。
    """
    tier = a.get("tier") or ""
    key = "s21" if gate == "s21" else "tiers"
    return [s for s in load_hyp_seeds()
            if tier in (s.get(key) or []) and seed_scope_matches(s, a)]


def s21_routed_seeds(a):
    """S21 门禁口径的资产路由种子（scope 路由 × `s21` 级别门禁）。"""
    return routed_seeds(a, "s21")


def draft_routed_seeds(a):
    """草稿口径的资产路由种子（scope 路由 × `tiers` 适用级别）——`draft_hyps.py` 用。"""
    return routed_seeds(a, "tiers")


def asset_cluster_hyps(ledger, host):
    """该资产所属簇的**簇级假设**（第 ⑤ 条：跨资产/共享面假设的表示）。

    病灶：「这几台是同一个 CORS 配置」只能写在单资产预判段里，其他资产的通道 B
    统计为 0（跨资产假设无表示）。簇级假设挂 `clusters[].hypotheses`（簇实体拥有），
    对每个成员可见：S13 配额与 S21 覆盖都含它；而命中率**按资产读数不含簇级、
    合计只计一次**（防 N 成员簇把同一条假设计 N 遍，见 hyp_hitrate.analyse）。
    """
    out = []
    for c in (ledger or {}).get("clusters") or []:
        mem = [str(m).strip() for m in (c.get("members") or [])]
        if host and host in mem:
            out += list(c.get("hypotheses") or [])
    return out


def finding_hyp_refs(f):
    """finding 的「关联假设」列 → 假设 id 集（`H-07/H-08` → 两个；`—`/`表外`/空 → 空集）。"""
    s = str((f or {}).get("hypotheses") or "").strip()
    if not s or s in DASHES or s in {"/", "N/A", "n/a"} or "表外" in s:
        return set()
    return set(HYP_ID_RE.findall(s))


def finding_hyp_cell_kind(f):
    """finding「关联假设」列的形态：`linked`（有规范 id）· `explicit_none`（`—`/表外，显式
    声明非假设驱动）· `broken`（非空但抽不出 id，如占位符 `L-XX`）· `empty`（未填）。"""
    s = str((f or {}).get("hypotheses") or "").strip()
    if not s:
        return "empty"
    if s in DASHES or s in {"/", "N/A", "n/a"} or "表外" in s:
        return "explicit_none"
    return "linked" if finding_hyp_refs(f) else "broken"


# ---------------------------------------------------------------------------
# finding 的机器可消费字段：CWE 编号 · CVSS **向量** · 复测态
#
# 病灶：CWE/CVSS 此前只以自由散文存在于「类型」列（实测 src8 的 11 条 finding 里
# 仅 1 条在类型列括号里写了 `CWE-209/CWE-200`、0 条有 CVSS），报告无法被任何工具或
# 评审流程消费；而 severity 只有「中/中低/低」这类中文档位，跨项目不可比。
#
# **CVSS 只认向量不认分数**：分数依赖具体环境（同一漏洞在内外网分值不同），只有向量
# 可被第三方按同一环境重算——与「声称必须可复核」的核心纪律一致。裸分数 `7.5` 判为
# 形态错误，不是「顺便也能用」。
# ---------------------------------------------------------------------------
CWE_RE = re.compile(r"CWE-?(\d+)(?![\d])", re.I)
CVSS_VER_RE = re.compile(r"CVSS:(3\.[01]|4\.0)/([A-Za-z0-9:/.\-]+)")
CVSS_BASE_METRICS = {
    "3.0": ("AV", "AC", "PR", "UI", "S", "C", "I", "A"),
    "3.1": ("AV", "AC", "PR", "UI", "S", "C", "I", "A"),
    "4.0": ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"),
}
BARE_SCORE_RE = re.compile(r"^\d{1,2}(\.\d)?$")
RETEST_HISTORY_RE = re.compile(r"上轮|前轮|上一轮|此前|曾经|曾修|历史|previous|prior|round\s*\d", re.I)
RETEST_STATES = ("未复测", "未修复", "部分修复", "已修复", "已复现")
# 「状态」列里出现复测语义的形态（用于发现「复测结论被塞进自由文本」——见 S30 的
# 无列分支）。只认完整词，`未修复`/`修复中` 等前缀形态由 `classify_retest` 判；
# 这里要的是「有人在状态列写了复测结论」这一事实，取宽一点，误报代价只是一次提醒。
RETEST_IN_STATUS_RE = re.compile(
    r"已复现|回归|reopen|已修复|已修补|修复确认|部分修复|未修复|仍可复现|复测", re.I)
RETEST_ALIAS = {
    "未复测": "未复测", "未测": "未复测", "待复测": "未复测", "n/a": "未复测",
    "未修复": "未修复", "仍存在": "未修复", "仍可复现": "未修复", "open": "未修复",
    "未修": "未修复",
    "部分修复": "部分修复", "部分": "部分修复", "partial": "部分修复",
    "已修复": "已修复", "已修补": "已修复", "修复确认": "已修复",
    "fixed": "已修复", "closed": "已修复",
    "已复现": "已复现", "回归": "已复现", "复现": "已复现",
    "regressed": "已复现", "regression": "已复现", "reopen": "已复现",
}


def parse_cwe(text):
    """CWE 单元格 → `{ids, explicit_none, malformed}`。

    `explicit_none`：`—` / `n/a` / `无` 表示「本 finding 无对应 CWE」（加固项、观测事实
    本就不该硬套编号）——这是显式声明，不报噪声。空格 ≠ 声明，缺失另判。
    """
    s = str(text or "").strip()
    ids, malformed = [], []
    if not s:
        return {"ids": ids, "explicit_none": False, "malformed": malformed}
    hits = CWE_RE.findall(s)
    for m in hits:
        cid = f"CWE-{int(m)}"
        if cid not in ids:
            ids.append(cid)
    # 形态守卫：去掉已识别的 CWE 片段与分隔符后仍有实义字符 → 非法（如 `CWE-ABC`、`209`）
    rest = CWE_RE.sub("", s)
    rest = re.sub(r"[、,，/;；\s]+", "", rest)
    rest = re.sub(r"^(—|-|无|n/a|N/A)$", "", rest)
    if rest:
        malformed.append(s[:40])
    return {"ids": ids, "explicit_none": (not ids and not rest), "malformed": malformed}


def parse_cvss(text):
    """CVSS 单元格 → `{vector, version, missing, bare_score, explicit_none, malformed}`。

    只接受 `CVSS:<ver>/<metrics>` 形态；`missing` 为基指标缺项（**不可用「部分向量」蒙混**：
    缺项的向量无法重算出确定分值）。裸分数单独标记（FIRST 口径：分数不可审计）。
    """
    s = str(text or "").strip()
    out = {"vector": "", "version": "", "missing": [], "bare_score": False,
           "explicit_none": False, "malformed": []}
    if not s:
        return out
    if s in DASHES or s.lower() in ("n/a", "无"):
        out["explicit_none"] = True
        return out
    if BARE_SCORE_RE.match(s):
        out["bare_score"] = True
        return out
    m = CVSS_VER_RE.search(s)
    if not m:
        out["malformed"].append(s[:40])
        return out
    ver, body = m.group(1), m.group(2).rstrip("/")
    out["vector"] = f"CVSS:{ver}/{body}"
    out["version"] = ver
    got = {seg.split(":")[0].upper() for seg in body.split("/") if ":" in seg}
    out["missing"] = [k for k in CVSS_BASE_METRICS.get(ver, ()) if k not in got]
    return out


def classify_retest(text):
    """复测态单元格 → 五态之一 / `""`（未填）/ `"?"`（值域外）。

    五态**不可混**：`已修复` 是「复测确认不再复现」，`未修复` 是「复测仍在」，
    `已复现` 是「上轮修过、这轮又出现」——把「因为出了别的 bug 就把原 finding 记为
    已修复」是记账错误，会让旧洞活过审计。故值域外不静默归入最近的一档。

    带注释的写法（`已修复（req#12 reqhash:…）`）按**前缀最长匹配**识别：复测态后面
    通常紧跟证据锚点。取最长前缀是形态守卫——`修复` 这类短词不参与匹配，避免
    「未修复」被 `修复` 吞成「已修复」（本项目第 N 次踩「子串当等价」）。
    """
    s = str(text or "").strip()
    if not s:
        return ""
    if s in RETEST_STATES:
        return s
    low = s.lower()
    if low in RETEST_ALIAS:
        return RETEST_ALIAS[low]
    hits = [st for st in RETEST_STATES if s.startswith(st)]
    if hits:
        return max(hits, key=len)
    for k in sorted(RETEST_ALIAS, key=len, reverse=True):
        if re.search(rf"(?<![a-z]){re.escape(k)}(?![a-z])", low):
            return RETEST_ALIAS[k]
    return "?"


def retest_needs_anchor(state):
    """哪些复测态必须有可重放锚点：凡是声称「复测做了什么」的态都要（未复测不用）。"""
    return state in ("未修复", "部分修复", "已修复", "已复现")


# ---------------------------------------------------------------------------
# 分类坐标的**语义**一致性（S29 的第二层：形态合法 ≠ 坐标正确）
#
# 病灶：只判形态时两个矛盾都能出门——`类型=反射型 XSS` + `CWE-89`（SQL 注入）形态
# 完全合法；向量算出 9.8（严重）配档位「低」也合法。两条都可机检，且都不涉及
# 「机器替你定性」：
#   · CVSS 3.x base score 是向量的**确定函数**（不含环境指标，与「只认向量」不冲突）。
#     只报**跨两档以上**的矛盾——「初判」本就有 ±1 档的合理误差，`中低` 这类半档
#     写法更要容忍，否则噪声淹没真信号。
#   · 类↔CWE 只用**黑名单**：类型里明确写了某漏洞族、而 CWE 全落在该族之外才报。
#     不断言「唯一正确编号」（同一类可有多个编号），也不做关键词族归类去合并 finding
#     ——机器猜分类在本项目被证伪过。
# CVSS 4.0 不算分：MacroVector 查表工程量与收益不成比例，报告侧也不需要分数（只给
# 向量），故 4.0 向量只判形态、跳过语义层。
# ---------------------------------------------------------------------------
_CVSS3_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_CVSS3_AC = {"L": 0.77, "H": 0.44}
_CVSS3_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS3_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
_CVSS3_UI = {"N": 0.85, "R": 0.62}
_CVSS3_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _cvss3_roundup(x):
    """FIRST 规范的 roundup：向上取到 1 位小数（用整数运算避开浮点边界）。"""
    n = int(round(x * 100000))
    return n / 100000.0 if n % 10000 == 0 else (n // 10000 + 1) / 10.0


def cvss_base_score(vector):
    """CVSS 3.0/3.1 向量 → base score（0.0–10.0）；4.0 或不可算返回 `None`。

    公式取自 FIRST 规范（ISS/Impact/Exploitability 三段），只依赖向量本身——
    同一向量在任何环境都算出同一分值，这正是「可审计」的含义。
    """
    r = parse_cvss(vector)
    ver, vec = r.get("version"), r.get("vector")
    if ver not in ("3.0", "3.1") or not vec or r.get("missing"):
        return None
    m = {}
    for seg in vec.split("/")[1:]:
        if ":" in seg:
            k, v = seg.split(":", 1)
            m[k.upper()] = v.upper()
    try:
        scope_changed = m.get("S") == "C"
        iss = 1 - ((1 - _CVSS3_CIA[m["C"]]) * (1 - _CVSS3_CIA[m["I"]])
                   * (1 - _CVSS3_CIA[m["A"]]))
        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss
        pr = (_CVSS3_PR_C if scope_changed else _CVSS3_PR_U)[m["PR"]]
        expl = (8.22 * _CVSS3_AV[m["AV"]] * _CVSS3_AC[m["AC"]] * pr
                * _CVSS3_UI[m["UI"]])
    except KeyError:
        return None
    if impact <= 0:
        return 0.0
    total = 1.08 * (impact + expl) if scope_changed else (impact + expl)
    return _cvss3_roundup(min(total, 10.0))


# 中文/英文严重度档位 → 数值档（0=信息 1=低 2=中 3=高 4=严重；半档 1.5=中低）。
# 只认**整词**优先级：`中低` 必须先于 `中` 匹配，否则「中低」被读成「中」
# （本项目第 N 次踩「子串当等价」，见 `classify_state` 的优先级纪律）。
SEVERITY_LEVELS = (
    ("严重", 4), ("致命", 4), ("critical", 4),
    ("高危", 3), ("高", 3), ("high", 3),
    ("中高", 2.5), ("中危", 2), ("中", 2), ("medium", 2),
    ("中低", 1.5),
    ("低危", 1), ("低", 1), ("low", 1),
    ("信息", 0), ("提示", 0), ("info", 0), ("无", 0),
)
SCORE_LEVELS = ((9.0, 4), (7.0, 3), (4.0, 2), (0.1, 1))     # 下界 → 档
SCORE_LEVEL_NAMES = ("信息", "低", "中", "高", "严重")       # 档 → 中文名（报错用）


def severity_level(text):
    """严重度单元格 → 数值档；无法判定（`待定级`/空）返回 `None`。

    **按关键词长度降序匹配**：`中低` 必须先于 `中` 命中，否则「中低」被读成「中」
    ——本项目第 N 次踩「子串当等价」，凡「一个键是另一个键的前缀」的词表都必须
    定优先级，而不是依赖书写顺序。
    """
    s = str(text or "").strip().lower()
    if not s:
        return None
    for k, lv in sorted(SEVERITY_LEVELS, key=lambda kv: -len(kv[0])):
        if s.startswith(k) or s == k:
            return lv
    for k, lv in sorted(SEVERITY_LEVELS, key=lambda kv: -len(kv[0])):
        if k in s:
            return lv
    return None


def score_level(score):
    for low, lv in SCORE_LEVELS:
        if score >= low:
            return lv
    return 0


# 类型关键词 → 该族可能对应的 CWE 集合（**只用于黑名单**：类型明确说了是这一族，
# 而 CWE 全落在族外才报）。一个 finding 的类型可提及多个族（「越权读取文件」），
# 只要 CWE 命中**任一**被提及族的集合即放行——这是「宁可漏报不误报」的形态守卫。
KIND_CWE_FAMILY = (
    (re.compile(r"xss|跨站脚本|脚本注入", re.I), {79, 80, 83, 87, 692}, "XSS"),
    (re.compile(r"sql\s*注入|sqli", re.I), {89, 564, 943}, "SQL 注入"),
    (re.compile(r"nosql", re.I), {943}, "NoSQL 注入"),
    (re.compile(r"ssrf|服务端请求伪造", re.I), {918}, "SSRF"),
    (re.compile(r"路径遍历|目录遍历|path traversal|\blfi\b|任意文件|文件读取|读取文件|"
                r"文件包含|任意读",
                re.I), {22, 23, 36, 98, 540, 552, 829}, "路径遍历/文件读取"),
    (re.compile(r"命令注入|cmdi|os command|命令执行", re.I), {78, 77, 88, 74, 94}, "命令注入"),
    (re.compile(r"xxe|实体注入", re.I), {611, 827}, "XXE"),
    (re.compile(r"反序列化|deserial", re.I), {502, 95, 915}, "反序列化"),
    (re.compile(r"越权|\bidor\b|\bbola\b|权限绕过|未授权访问", re.I),
     {639, 284, 862, 863, 566, 269, 285}, "越权/IDOR"),
    (re.compile(r"开放重定向|open redirect|url 跳转", re.I), {601}, "开放重定向"),
    (re.compile(r"点击劫持|clickjack", re.I), {1021, 693}, "点击劫持"),
    (re.compile(r"\bcsrf\b|跨站请求伪造", re.I), {352}, "CSRF"),
    (re.compile(r"文件上传|upload", re.I), {434, 646}, "文件上传"),
    (re.compile(r"硬编码|密钥泄露|凭据泄露|源码泄露|源码级", re.I), {798, 259, 321, 540, 538, 200}, "凭据/源码泄露"),
    (re.compile(r"明文传输|未加密传输|cleartext|hsts|严格传输安全", re.I), {319, 614, 311}, "传输加密"),
    (re.compile(r"会话固定|session fixat", re.I), {384}, "会话固定"),
    (re.compile(r"ssti|模板注入", re.I), {1336, 94, 917}, "SSTI"),
    (re.compile(r"crlf|响应拆分|header injection|头注入", re.I), {93, 113}, "CRLF 注入"),
    (re.compile(r"ldap", re.I), {90}, "LDAP 注入"),
    (re.compile(r"源映射|source\s*map|未捕获异常|堆栈|信息泄露|信息披露", re.I),
     {200, 209, 538, 540, 548, 1006, 497}, "信息泄露"),
    (re.compile(r"请求走私|smuggling", re.I), {444}, "请求走私"),
    (re.compile(r"拒绝服务|\bdos\b|资源耗尽", re.I), {400, 770, 1333}, "拒绝服务"),
)


def kind_cwe_conflict(kind, cwe_text):
    """类型与 CWE 是否**不属同一漏洞族** → 冲突族名（无冲突返回 `""`）。

    形态守卫：`kind` 未提及任何已知族、或 CWE 为空/显式声明无 → 不判
    （`—` 就是「本 finding 无对应类」，此时不该再索要编号一致性）。
    """
    r = parse_cwe(cwe_text)
    if not r["ids"] or r["malformed"]:
        return ""
    ids = {int(x.split("-")[1]) for x in r["ids"]}
    fams = [(name, allowed) for rx, allowed, name in KIND_CWE_FAMILY if rx.search(str(kind or ""))]
    if not fams:
        return ""
    if any(ids & allowed for _n, allowed in fams):
        return ""
    return "/".join(n for n, _a in fams)


# ---------------------------------------------------------------------------
# URL 路径归一（跨轮对齐与 SARIF 去重键共用的**同一份**实现）
#
# 病灶：路径归一原来是 `cross_round.py` 的私有函数，SARIF 去重键需要同一概念时
# 直接 `__import__` 对方的私有函数——第二个消费者一出现就复制一份，是本项目的
# 老病（同一修复有两处实现）。归一放在原语层，两个消费者都调它。
#
# 形态守卫（每一条都是「不取」的出口，宁漏不误）：含通配符/占位符（`*` `{` `}` `%`
# `<` `>` `$`）的路径不作键——一段通配能配到多段具体路径；过短路径（`/api`）不作键
# ——会把两个不同对象配到一起。无前导斜杠的相对路径补斜杠后与绝对路径同形
# （pikachu 记 `vul/sqli/sqli_str.php`，另一端可能记 `/vul/sqli/sqli_str.php`）。
# ---------------------------------------------------------------------------
_TEMPLATE_CHARS = set("*{}%<>$")
_RAW_PATH_RE = re.compile(r"/[A-Za-z0-9_\-./]+")
_REL_PATH_RE = re.compile(r"(?<![/\w.-])([A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)+)")
MIN_PATH_LEN = 6


def obj_paths(text):
    """文本 → 可作对齐键的 URL 路径集（小写、去尾斜杠的 `/x/y` 形串）。"""
    s = str(text or "")
    out = set()

    def _take(raw, end):
        # 正则字符类不含通配符，`/js/app.*.js` 会在此被截成 `/js/app.`——紧跟通配符即丢弃
        if end < len(s) and s[end] in _TEMPLATE_CHARS:
            return
        p = re.sub(r"/{2,}", "/", raw).rstrip("/").lower()
        if not p or p in ("/", "/."):
            return
        if len(p) < MIN_PATH_LEN and p.count("/") < 2:
            return
        out.add(p)

    for m in _RAW_PATH_RE.finditer(s):
        _take(m.group(0), m.end())
    for m in _REL_PATH_RE.finditer(s):
        if m.start() and s[m.start() - 1] == "/":
            continue                                    # 已被绝对路径分支覆盖
        _take("/" + m.group(1), m.end())
    return out


def findings_index(ledger):
    """结构化台账 → `{fid: {"fingerprint","hypotheses","host"}}` 索引（E24/S26 共用取数）。

    **取数与判定分离**：本函数只负责「把 finding 收成可查的索引」，判定在
    `cp5_trace_anchors`。E 段（Markdown 路径）从 `findings.md` 解析出同构索引，
    两段喂同一份索引 → 同一判据（同一门禁两路径禁各写一遍）。
    """
    out = {}
    for f in (ledger or {}).get("findings") or []:
        fid = str(f.get("id") or "").strip()
        if not fid:
            continue
        out[fid] = {"fingerprint": str(f.get("fingerprint") or ""),
                    "hypotheses": str(f.get("hypotheses") or ""),
                    "host": str(f.get("host") or "")}
    return out


def cp5_trace_anchors(entry, fnd_index):
    """CP5 表外条目是否带**可追溯落点**（结论可被第三方复核）→ (锚点集合, 承接 finding 集)。

    **为什么需要**：CP5 是「模板外形态」的权威载体，其「已证实」是一个**结论断言**。
    断言若不可追溯（既无 finding 引用、也无可重放请求号），则：
      · 第三方无法复核（结论挂在哪次请求上都不知道）；
      · 形态无法回流路线图——`harvest_cp5.py` 的升级门槛是「已落 finding」，
        自述型结论永远进不了候选档（「证完了却没落地」）。

    **四条通路（形态守卫，非词表——不判「是不是漏洞」，只判「有没有落点」）**：
      ① **结论直引 finding**：`status` 文内 `F-NNN` 且该 finding 真实存在；
      ② **假设列继承假设**：CP5「假设」列（或「来源」列）引用了假设 id（`H-01`/`L-03`
         形态），且该 id **真实出现在某 finding 的「关联假设」列** → **CP5 与假设是
         同一形态的两个载体**（CP5 记业务推理链、假设记特征/语义），假设列是连接位。
         存在性校验由「该 id 被 finding 的关联假设列引用」完成——**不另查假设表**，
         故「UTF-8」「HTTP-2」这类普通词形不会被误当假设 id（台账里不存在这样的假设，
         也就不会被任何 finding 引用）。
      ③ **可重放请求号**：`status` 文内 `req#N`（证据级落点，不必是 finding）；
      ④ **严格指纹 / curl 块**：`req#N` 与 `sha256|reqhash` 同现，或 curl 命令块。

    指纹级**归属**判定同 `evidence_backed_refs`：一个 `req#N` 被多条 finding
    共用时无法判定归属哪条（同一响应承载多个问题），只算「有落点」不算「已承接」。

    返回 `(anchors, bound_fids)`：`anchors` ∈ `{"finding","hyp","req","fingerprint"}`。
    """
    idx = fnd_index or {}
    st = str((entry or {}).get("status") or "")
    # 假设 id 的两个可能载体：CP5 表有「假设」列（首选，语义精确）与「来源」列
    #（枚举位，实践中偶有人写明细编号 L-xx）——两处都扫，只认「被 finding 关联
    # 假设列引用过」的 id（存在性由 finding 侧自证）。
    hyp_cells = " ".join(str((entry or {}).get(k) or "")
                         for k in ("hypothesis", "source"))
    anchors, bound = set(), set()
    # ① 结论直引 finding
    for m in FINDING_ID_RE.findall(st):
        if m in idx:
            anchors.add("finding")
            bound.add(m)
    # ② 假设列引用假设 id → 继承该假设已落地的 finding
    for hid in HYP_ID_RE.findall(hyp_cells):
        for fid, meta in idx.items():
            if hid in finding_hyp_refs({"hypotheses": meta.get("hypotheses") or ""}):
                anchors.add("hyp")
                bound.add(fid)
    # ③ 可重放请求号 + 指纹级唯一归属
    reqs = expand_req_ids(st)
    if reqs:
        anchors.add("req")
        owners = {}
        for fid, meta in idx.items():
            for r in expand_req_ids(meta.get("fingerprint") or ""):
                owners.setdefault(r, set()).add(fid)
        for r in reqs:
            own = owners.get(r) or set()
            if len(own) == 1:                 # 多义 req# 不判归属
                bound |= own
    # ④ 严格指纹 / curl 块
    if has_strict_fp(st):
        anchors.add("fingerprint")
    return anchors, bound


def cp5_hit_entries(cp5):
    """CP5「模板外对象/流」中结论为**命中**（已证实/部分证实）的条目。

    命中判据复用 `classify_hyp_outcome`（与假设侧同一份状态判定，避免两套口径）。
    E24/S26 两段共用本函数——**命中筛选只此一处**（各写一遍必然漂移：一边漏
    `partial`、一边把 `open` 当命中）。
    """
    out = []
    for e in (cp5 or []):
        oc = classify_hyp_outcome(e.get("status"))
        if oc in ("confirmed", "partial"):
            out.append((e, oc))
    return out


def evidence_backed_refs(item, ledger, hyp_id=None):
    """一条表外条目（CP5 段或假设）是否已被**可重放证据**承接 → 返回承接的 finding id 集。

    **为什么需要**：形态回流的旧门槛是「在 ≥N 份台账复现」——那是用**出现频次**
    代理**价值**，两头都错：

    · 真价值形态常只命中一次（实战里高价值发现多是一次命中：前端密钥盗用、
      源码级堆栈泄露、环境矩阵泄露）→ 频次门槛把它们永远压在「待复现」档，
      路线图永远长不出这一行；
    · 而**我方测试手段的坑**（跨主机 404 同哈希、空参数语义差）根本不该进
      路线图——它是方法论问题，不是目标侧形态，却与真形态同档混在一起。

    **改用「是否已落 finding」作判据**：finding 是**已验证结论的落地实体**，
    带指纹（可重放）、带严重度、带端点——「已落 finding」＝ 这条形态在目标侧
    真的产出了可报告的问题。方法论坑不会落 finding（它不是目标侧缺陷），
    于是两者天然分开。

    承接判据（**与 S19「落链」同口径**，两处共用同一份实现，禁各写一遍）：
    ① **正向**：`finding_id` 字段直连，或 `status` 文内含 `F-NNN` 引用；
    ② **反向**：假设 id 出现在某 finding 的「关联假设」列（`finding_hyp_refs`）——
       真实台账多走这条（实测 src8 `L-03→F-001` / src9 `H-01→F-001`）。
    引用**不存在的** finding 不算承接（假闭环）——沿用 S19 的「无悬空」口径。

    `hyp_id`：假设条目的 id（CP5 条目无 id，传 None —— 故 CP5 只能走正向）。
    返回**真实存在的** finding id 集（空集 = 未被承接）。
    """
    fnd_ids = {str(f.get("id") or "").strip() for f in (ledger or {}).get("findings") or []}
    out = set()
    fid = str((item or {}).get("finding_id") or "").strip()
    if fid and fid in fnd_ids:
        out.add(fid)
    for m in FINDING_ID_RE.findall(str((item or {}).get("status") or "")):
        if m in fnd_ids:
            out.add(m)
    hid = str(hyp_id or "").strip()
    if hid:
        for f in (ledger or {}).get("findings") or []:
            if hid in finding_hyp_refs(f):
                fid2 = str(f.get("id") or "").strip()
                if fid2 in fnd_ids:
                    out.add(fid2)
    # ③ **指纹级承接**（CP5 条目的唯一通路）：条目自身状态文内的 `req#N` 与某
    # finding 的 `fingerprint` 里的 `req#N` **同现** → 该形态已由这条 finding 承接。
    # CP5 段无 id 字段、无「关联假设」列，故只能走指纹——这是**形态守卫**
    # （同一个可重放请求 id 同现），不是词表猜测。
    #
    # **收紧：指纹映射须唯一**——一个 `req#N` 若被多条 finding 共用（同一响应
    # 承载多个问题，如 src8 的 req#29 同时被「版本泄露」「响应头全缺」「畸形
    # Set-Cookie」三条引用），则该 req# 无法判定归属哪条 finding，**不作承接**
    # （否则会把「空参数 vs 缺参数语义差」误接到三条无关 finding 上——实测）。
    # 唯一映射的 req# 才承接（如 src8 req#26→F-002、req#27→F-001）。
    item_reqs = expand_req_ids(str((item or {}).get("status") or ""))
    if item_reqs:
        req_map = {}
        for f in (ledger or {}).get("findings") or []:
            fid2 = str(f.get("id") or "").strip()
            if fid2 not in fnd_ids:
                continue
            for r in expand_req_ids(str(f.get("fingerprint") or "")):
                req_map.setdefault(r, set()).add(fid2)
        for r in item_reqs:
            owners = req_map.get(r) or set()
            if len(owners) == 1:
                out.update(owners)
    return out


def _chain_groups(hyps):
    """假设 → 链连通分量（缺口 J：链式假设「整链终结」与「按链计命中」的共用原语）。

    链由 `chain` 字段声明（如 `H-05 → H-06` / `H-06` / `步骤:H-01 H-02`），
    抽取其中与本台账内已知假设 id 相交的部分，做无向连通（A→B、B→C ⇒ A/B/C 同链）。
    无 `chain` 字段的假设自成单点分量。返回 `{hyp_id: frozenset(同链 id 集)}`。
    """
    by_id = {}
    for h in hyps or []:
        hid = str(h.get("id") or "").strip()
        if hid:
            by_id.setdefault(hid, h)          # 首个出现为主，重复 id 已在 S19 警告
    adj = {k: set() for k in by_id}
    for h in hyps or []:
        hid = str(h.get("id") or "").strip()
        if not hid:
            continue
        chain = str(h.get("chain") or "").strip()
        if not chain:
            continue
        for m in HYP_ID_RE.findall(chain):
            if m in by_id and m != hid:
                adj[hid].add(m)
                adj[m].add(hid)
    seen, comps = set(), []
    for k in by_id:
        if k in seen:
            continue
        stack, comp = [k], set()
        while stack:
            x = stack.pop()
            if x in seen:
                continue
            seen.add(x); comp.add(x)
            for y in adj.get(x, ()):
                if y not in seen:
                    stack.append(y)
        comps.append(comp)
    g = {}
    for comp in comps:
        for x in comp:
            g[x] = comp
    return g


def hit_rate(hypotheses):
    """假设命中率（第 ⑤ 条效果度量）：`confirmed`/`partial` 计入分子、`refuted` 入分母——
    分母是**已终结且真测过**的假设（有结论的），未测/open/不可测不计：
    `untestable`（网关兜底/需凭证/被封）是「没测成」，不构成「测过没找到」的证据，
    混进分母会把「测不了」当「测得不准」（实测 src9 八条排除里七条是环境性阻断）。

    返回 `{n, terminated, confirmed, partial, refuted, not_tested, untestable, open,
          untestable_ratio, hit, hit_loose}`：`hit` = confirmed/terminated（严格已证实），
    `hit_loose` = (confirmed+partial)/terminated（含部分证实）。
    另附加**链式维度**（缺口 J，防「拆链充数」）：`chain_*` 不改写 headline 命中率，
    而是并行的更严读数——整链全环节命中才计入 `chain_hit`、整链全环节终结（无 open）
    才计入 `chain_closed` 分母；半链命中在 headline 里仍算命中，但在 `chain_hit_rate`
    里不算，给审阅者一条「该链是否真闭环」的信号。
    """
    hs = list(hypotheses or [])
    cnt = {k: 0 for k in HYP_OUTCOMES}
    for h in hs:
        cnt[hyp_outcome(h)] += 1
    term = cnt["confirmed"] + cnt["partial"] + cnt["refuted"]
    # 链式维度（缺口 J）：连通分量级统计，半链命中不算命中
    groups = _chain_groups(hs)
    by_id = {str(h.get("id") or "").strip(): h for h in hs
             if str(h.get("id") or "").strip()}
    comp_seen, chain_n = set(), 0
    chain_closed, chain_hit = 0, 0
    for h in hs:
        hid = str(h.get("id") or "").strip()
        comp = groups.get(hid)
        if comp is None:
            continue
        key = frozenset(comp)
        if key in comp_seen:
            continue
        comp_seen.add(key)
        ocs = [hyp_outcome(by_id[x]) for x in comp if x in by_id]
        if not ocs:
            continue
        chain_n += 1
        if all(o != "open" for o in ocs):
            chain_closed += 1
            if all(o in ("confirmed", "partial") for o in ocs):
                chain_hit += 1
    return {
        "n": len(hs), "terminated": term,
        "confirmed": cnt["confirmed"], "partial": cnt["partial"], "refuted": cnt["refuted"],
        "not_tested": cnt["not_tested"], "untestable": cnt["untestable"], "open": cnt["open"],
        "untestable_ratio": (cnt["untestable"] / len(hs)) if hs else None,
        "hit": (cnt["confirmed"] / term) if term else None,
        "hit_loose": ((cnt["confirmed"] + cnt["partial"]) / term) if term else None,
        "chain_n": chain_n, "chain_closed": chain_closed,
        "chain_hit": chain_hit,
        "chain_hit_rate": (chain_hit / chain_closed) if chain_closed else None,
    }


def is_write_endpoint(obj):
    """对象名是否疑似写端点（E3/E19 共用；原先两处各写一遍判断，现单一实现）。

    **形态守卫**（与 `n/a` 撞 `n/admin`、「授权」撞 OAuth 同族）：短英文 token 用子串
    匹配会毒中同形词——`add` 撞 `admin`、`rm` 撞 `form`/`confirm`。故先剔除路径段
    `admin`（是名词不是动词），再对 ≤2 字符 token（`rm`）要求词边界。
    """
    obj = obj or ""
    low = re.sub(r"admin", "", obj.lower())          # admin 是名词段，非写动词
    for h in WRITE_HINTS_EN:
        if len(h) <= 2:                              # rm/del 类短词须词边界
            if re.search(r"(?<![a-z])" + re.escape(h) + r"(?![a-z])", low):
                return True
        elif h in low:
            return True
    return any(h in obj for h in WRITE_HINTS_ZH)


# 结构性无写端点的显式声明：不显式写明「本站无 X 类攻击面」，E3 无从区分
# 「真的没有写端点」与「我漏测了写端点」——两者在校验器眼里一样。
NO_SURFACE_DECL = ("无写端点", "无此攻击面", "结构性不存在", "攻击面不存在", "不适用",
                   "no_write_surface", "not_applicable", "n/a")


def is_no_surface_decl(obj):
    """对象名是否声明「结构性无写面」（E3/E3b 第一态）。

    中文声明词用子串匹配；**ASCII 声明词须整词匹配**——`n/a` 是 3 字符 token，
    子串匹配会命中普通路径里的 `n/a`（实测：`...cn/admin/...` 含 `n/admin` →
    被误判为「无写面声明」）。
    """
    obj = obj or ""
    for d in NO_SURFACE_DECL:
        if any("\u4e00" <= ch <= "\u9fff" for ch in d):
            if d in obj:
                return True
        else:
            if re.search(r"(?<![A-Za-z0-9_])" + re.escape(d) + r"(?![A-Za-z0-9_])", obj, re.I):
                return True
    return False


# 第三态声明：写面**存在但未确认/不可达**（未登录无枚举 oracle）。既非「无写端点」
# （不能声称结构性不存在），也不能静默留空——识别 = 写面名词 且 未定标记同现。
WRITE_SURFACE_NOUNS = ("写端点", "写接口", "写面", "写操作", "写路径")
WRITE_UNCERTAIN_MARKS = ("未确认", "未知", "不可达", "未枚举", "待确认", "不可见",
                         "未验证", "需凭证", "未登录", "无法枚举")


def is_write_unconfirmed_decl(obj):
    """对象名是否声明「写面存在但未确认/不可达」（E3b 第三态）。

    须**同时**含写面名词 + 未定/不可达标记——单靠名词会把「无写端点（结构性不存在）」
    误吞（其无未定标记），单靠标记又会吞掉普通未测行。与门后语义精确。
    """
    obj = obj or ""
    return (any(n in obj for n in WRITE_SURFACE_NOUNS)
            and any(m in obj for m in WRITE_UNCERTAIN_MARKS))


def is_decl_row(obj):
    """声明行（第一态「无写面」或第三态「写面未确认」）——「行名即原因」，下游门禁豁免。"""
    return is_no_surface_decl(obj) or is_write_unconfirmed_decl(obj)


# 严格指纹：`req#N` 与 `sha256/reqhash:<≥6hex>` 同现，或 curl 命令块。
# 裸 req#N 无 hash（不可验内容）与裸 hash 无 req#（不可追溯，手编 12 位假 hash 曾穿过
# E4/E10/E13/D0/D1 全链）都不算；散文提「curl 复测过」不是可重放证据。
CURL_BLOCK_RE = re.compile(r"curl\s+[\"']|curl\s+-")
CP5_MIN_CHAIN = 20
# 退化哈希：空响应体的 SHA-256。
# 上游已修（2026-10-24）：失败探针的 respSha256 现在回缺失值 null（见 PacketModel.RespSha256），
# 新台账不会再出现「不同目标共享此值」。此处排除**不是**给上游兜底，而是
# 兼容历史数据快照：旧 JSONL/台账里仍存着 e3b0c442…（当时上游退化成合法假值），
# 删掉会让旧台账的 S20 跨主机同哈希反推把它们整批当「共享层」（实测 src8 假 WARN 2 条）。
EMPTY_BODY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def _is_success_status(status):
    """证据条目的状态码是否是「成功的页面应答」（2xx）——S20 共享面反推的纳入条件。

    取不到（老台账无 `status` 键 / 值不是数字）返回 True——维持原判据，不因缺字段
    新增排除。拿到数字时只认 2xx：
      - 5xx 是网关/上游的错误页，多主机逐字节相同只说明网关是同一个公共组件；
      - 4xx 是各站同款「路径不存在/被拒」模板页；
      - 3xx 是通用跳转页（登录页 302 跳根最常见），同框架站点必然同字节。
    这三类都**不**是「资产共享后端」的证据，纳入只会制造假 WARN。
    """
    if status is None or isinstance(status, bool):
        return True
    try:
        code = int(status)
    except (TypeError, ValueError):
        return True
    return 200 <= code < 300


def norm_fp_text(t):
    """指纹文本归一化：全角冒号/井号 → ASCII（合法 hash 只是标点全角曾致 E4 误报）。"""
    return (t or "").replace("：", ":").replace("＃", "#")


def has_strict_fp(blob):
    """严格指纹判定（E4/E10/D0 共用口径）。"""
    t = norm_fp_text(blob)
    if CURL_BLOCK_RE.search(t):
        return True
    if re.search(r"req#\d+", t) and re.search(r"(?:sha256|reqhash):[0-9a-fA-F]{6,}", t):
        return True
    return False


# ---------------------------------------------------------------------------
# 族扫簇（C 项：族扫冒充逐台深测的门禁原语 · E26 / S38 / 覆盖分层反算三处共用）
#
# 病灶（ysrc 实测）：214 台 = 每族用同一组 8~12 条探针路径横扫，写进台账就成了
# 「已覆盖 214 台」。族扫是合法结论（同构族的批量反证有效），但它**不是逐台深测**
# ——单台专属的矩阵格、本机指纹、逐台业务假设一条都没有。判据必须读 req 元数据
# （探针导出），「我扫了 N 台」的声明本身区分不了这两种工作量；阈值统一为
# ≥5 台（原 C 项草稿写 ≥10，与覆盖反算先落地的 5 不一致即静默放走 5~9 台的簇）。
FAMILY_MAX_PATHS = 12      # 族扫的薄覆盖上限（同族横扫通常 8–12 条路径）
FAMILY_MIN_HOSTS = 5       # ≥5 台路径集合完全相同才成簇，低于此数按个案处理

_PROBE_URL_RE = re.compile(r"[a-z][a-z0-9+.-]*://([^/]+)(/.*)?$", re.I)


def probe_url_pairs(path):
    """证据/探针导出文件 → `[(host, path)]`（族扫判据的**唯一读取实现**）。

    两种真实落盘形态都认：
      · 通用证据导出（`unwrap_evidence` 解包，条目带 `url` / fpLine 内 curl 段）；
      · 探针扫描导出（probe/*.py 产物）：`[{host, recs:[{path, status, reqId}]}]`
        或 `[{host, path, ...}]`——条目没有 url 字段，host 与 path 分置两处。
    txt / fpLine 导出没有结构化 url，返回空集（与 `evidence_recheck._export_items`
    同口径：不重复实现解包，入口都走 `unwrap_evidence`）。
    """
    p = Path(path)
    if not p.is_file() or p.suffix.lower() != ".json":
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8-sig", errors="replace"))
    except Exception:                                            # noqa: BLE001
        return []
    items, _inner = unwrap_evidence(data)
    if items is None:
        items = data if isinstance(data, list) else []
    out = []
    for it in items:
        if not isinstance(it, dict):
            continue
        host = str(it.get("host") or it.get("hostname") or "").strip().lower()
        recs = it.get("recs") if isinstance(it.get("recs"), list) else None
        if recs:
            if not host:
                continue
            for r in recs:
                pa = (r.get("path") if isinstance(r, dict) else None) or ""
                if pa:
                    out.append((host, str(pa)))
            continue
        url = str(it.get("url") or it.get("uri") or "")
        if url:
            m = _PROBE_URL_RE.match(url)
            if m:
                out.append((host or m.group(1).split(":")[0], m.group(2) or "/"))
            continue
        pa = str(it.get("path") or "")
        if host and pa:
            out.append((host, pa))
    return out


def family_clusters(pairs):
    """`(host, path)` 对 → `([{hosts, paths, n_paths}], 参与归并的 host 数)`。

    按 host 归并路径集合，`frozenset(路径)` 相同、台数 ≥ `FAMILY_MIN_HOSTS` 且
    路径数 ≤ `FAMILY_MAX_PATHS` 的为一簇——「同一组探针横扫一批 host」的机器形态。
    路径数超上限的 host 不入簇：逐台深测的路径集合各不相同，不会撞成簇；撞成簇
    的恰是「同一份探针脚本跑了一遍清单」。
    """
    per_host = {}
    for h, pa in pairs:
        per_host.setdefault(h, set()).add(pa)
    buckets = {}
    for h, ps in per_host.items():
        if not ps or len(ps) > FAMILY_MAX_PATHS:
            continue
        buckets.setdefault(frozenset(ps), []).append(h)
    out = []
    for ps, hs in buckets.items():
        if len(hs) >= FAMILY_MIN_HOSTS:
            out.append({"hosts": sorted(hs), "n_paths": len(ps), "paths": sorted(ps)})
    out.sort(key=lambda d: -len(d["hosts"]))
    return out, len(per_host)


def expand_req_ids(text):
    """展开文本中的 req# 引用为整数集合；支持区间 `req#32-33` / `req#32~33`。"""
    ids = set()
    t = norm_fp_text(text)
    for m in re.finditer(r"req#(\d+)\s*[-~－]\s*(\d+)", t):
        lo, hi = int(m.group(1)), int(m.group(2))
        if 0 <= lo <= hi <= lo + 500:            # 防呆：异常区间不展开
            ids.update(range(lo, hi + 1))
    for m in re.finditer(r"req#(\d+)", t):
        ids.add(int(m.group(1)))
    return ids


def norm_state(text):
    """未测态前缀归一化：`not_tested(无第二账号)`/`blocked(缺手机号验证)` 等自定义
    括号注与规范枚举同义（状态词相同、括号内是具体原因）。返回规范态或 None。

    五态互斥约束的是**状态词**，括号注是原因载体，按前缀归一即可两全。
    """
    t = (text or "").strip()
    for p in ("not_tested", "blocked", "out_of_scope"):
        if t == p or t.startswith(p + "(") or t.startswith(p + "（"):
            return {"not_tested": "not_tested(端点不可见)",
                    "blocked": "blocked(需凭证)",
                    "out_of_scope": "out_of_scope(超出授权范围)"}[p]
    return None


def classify_state(head):
    """把状态文本**分类**为状态桶（SAFE/VIOLATED/not_tested/blocked/out_of_scope/
    限流暂弃/未测/空白/其他）。

    与 `parse_cell` 的存储分离：存储保留**原始文本**（`blocked(需凭证)` 的括号注是
    原因载体，不可丢——丢了渲染就不保真）；分类只用于判定。这是「形态守卫」的一体两面。
    """
    h = (head or "").strip()
    if not h or h in DASHES or h in {"/", "N/A", "n/a"}:
        return ""
    hu = h.upper()
    if hu.startswith("SAFE"):
        return "SAFE"
    if hu.startswith("VIOLATED"):
        return "VIOLATED"
    for s in ("not_tested", "blocked", "out_of_scope", "限流暂弃"):
        if h.startswith(s):
            return s
    if h.startswith("未测"):
        return "未测"
    return h                                            # 非规范表述（如「已验证安全」）


UNTESTED_BUCKETS = {"not_tested", "blocked", "out_of_scope", "限流暂弃"}
# 覆盖率统计把空白/「未测」占位也计入未测（与 E15 同口径）——「测了多少」的度量；
# 而「未测原因承接」只问显式未测态（S5）——两者语义不同，不可混用。
UNTESTED_FOR_CAP = UNTESTED_BUCKETS | {"未测", ""}

# ---------------------------------------------------------------------------
# 未测原因分类（报告五态分档 / 覆盖率摘要 / S33 的单一真相源）
#
# 病灶：`blocked(需凭证)` 这个**状态词**只回答「没测」，不回答「为什么没测」——
# 原因全在括号注里。此前两个消费者各按**状态词**分桶（一个精确匹配括号注、一个
# 只看前缀），于是同一份台账分出两套数：
#   · `not_tested(需凭证)` 归进「端点不可见」（按状态词），实际缺的是账号；
#   · `blocked(网络不可达)` 归进「需凭证」，复测交接清单于是给出"去要账号"的错误指引；
#   · `无此攻击面(结构性不存在)` 归进「未标注（空白格）」，把已声明的不存在面说成漏填；
#   · `out_of_scope(资源红线…)` 因括号注与枚举串不等而掉进「未标注」。
# 而这张分档表是 §6 报告门禁第 6 项的唯一数据源（「没测」必须与「安全」一样显眼）。
# **分错桶比不分类更坏**：读者会拿「需凭证」去要账号，实际那是网络不可达。
#
# 判据形态：**形态守卫优先，词表兜底**——
#   ⓪ 先看是不是**枚举字面值**（`need_credential` 这类 snake_case 记号）——它是
#      契约里的具名写法，命中即按其定义归桶，不走词表（§5.1 明文承诺「写出来的
#      直接可归类」——此前这条承诺是假的：9 个推荐值有 8 个落 unknown，S33 会
#      把 agent 按文档写的标准写法判成「无法归类」）；
#   ① 再看首词是不是结构化声明（`无此攻击面`/`无写端点`/`out_of_scope`/`限流暂弃`）：
#      这类**首词即语义**，括号里写什么是附注，不再往下判；
#   ② 再按语义规则**定序**匹配（顺序即判据，首个命中即返回）；
#   ③ 都没命中才按状态词的**定义**兜底（`blocked`=受限、`not_tested`=没测到），
#      并留 `unknown` 出口由 S33 报出来（分类不了就得说，不能静默落进某个桶）。
#
# 顺序不可随手调（三条已踩过的冲突）：
#   · `no_source` 先于 `redline`——「无已知 key·猜 key=扫描器行为禁」的根因是没有来源，
#     不是主动放弃；反序会把"没来源"美化成"我们选择不测"。
#   · `redline` 先于 `need_credential`——「PUT/POST 属写操作红线」含"写"不含凭证，但
#     「避免失败登录触发锁定」这类自限句必须归红线，不能被读成"缺凭证"。
#   · `need_credential` 先于 `unreachable`——「未登录不可达」的根因是没账号，不是网络；
#     反序会让复测交接清单去查网络。
#   · 枚举字面值通道必须**最先**：字面值是契约里的具名写法，语义由契约定义，
#     不该被词表猜出来的意思覆盖（如 `not_automated` 含「未执行」会被 deferred 抢走，
#     但它的定义是「工具未集成」——两者对复测的指令不同：前者须补工具，后者须补测）。
# ---------------------------------------------------------------------------

# 枚举字面值 → 桶（§5.1 / schema `reason_enum` 的 9 个推荐写法的归类契约）。
# **整词边界匹配**：值多写在括号注里（`need_credential（缺账号）`），前后不可有
# 字母数字下划线，否则 `need_credential_x` 之类自造串会被误判成合法枚举。
# 「字面值 → 桶」的映射在此**单点定义**，C 段判据核验它与 schema 的
# `reason_desc` 描述语义一致（枚举值集合本身由 schema 持有，见 C11）。
REASON_ENUM_BUCKET = {
    "redline_readonly": "redline",          # 越红线（改/删他人数据）
    "not_automated": "deferred",            # playbook 存在但本工具未集成 → 须补工具/改用其他手段
    "no_tooling": "deferred",               # 无底座（云/IoT/固件/二进制…）→ 本轮无测法
    "platform_mismatch": "deferred",        # 平台不匹配（web 资产不测安卓类）
    "skipped_unreachable": "unreachable",   # 主机不可达
    "out_of_scope": "out_of_scope",         # 授权外
    "need_credential": "need_credential",   # 缺登录态/角色/设备/配额
    "waf_blocked": "waf",                   # WAF 拦截无法判别
    "rate_limited": "rate_limited",         # 限流退避后仍不可达
}

# 分档输出顺序（报告表格、摘要行的顺序都取这里，避免两处各排一遍）
UNTESTED_REASON_BUCKETS = (
    "need_credential", "endpoint_invisible", "redline", "deferred", "no_source",
    "unreachable", "waf", "rate_limited", "out_of_scope", "structural",
)

# 桶 → 报告用语（单一措辞表，两个消费者共用；新增桶须同时补这里）
REASON_LABELS = {
    "need_credential": "需凭证",
    "endpoint_invisible": "端点不可见",
    "redline": "红线主动不测",
    "deferred": "主动未做(须补测)",
    "no_source": "无来源(禁枚举)",
    "unreachable": "不可达",
    "waf": "WAF 拦截",
    "rate_limited": "限流暂弃",
    "out_of_scope": "授权外",
    "structural": "结构性 N/A",
    "already_tested": "已测说明(非未测)",
    "unknown": "未归类",
    "blank": "空白格",
}

# ① 首词守卫：首词即语义，括号注只是附注
_REASON_HEAD = (
    # 「已测说明」不是未测原因：`匿名已测（SAFE req#43）` 是**已完成的结论**，
    # 被写进「未测原因」表是为了解释"其余角色为何无需单独测"。它合法，但不是
    # 未测——混进未测分档会让报告把已测面列成未覆盖面（同一件事两处口径相反）。
    ("already_tested", re.compile(
        r"^\s*(匿名|低权|自己|他人|管理员)?\s*(已测|已排除|已证实)")),
    ("structural", re.compile(r"^\s*无(此攻击面|写端点|此面|写面)")),
    ("out_of_scope", re.compile(r"^\s*out_of_scope")),
    ("rate_limited", re.compile(r"^\s*限流暂弃")),
)

# ② 语义规则（顺序即判据，首个命中即返回）
_REASON_SEM = (
    ("no_source", re.compile(
        r"无.{0,10}来源|来源不可知|不可知|猜词表|猜\s*(key|前缀)|"
        r"禁止.{0,8}(猜|爆破)|前缀无")),
    ("redline", re.compile(
        r"红线|越界|扫描器行为|不落盘|避免.{0,8}(压力|锁定|封)|禁爆破")),
    ("out_of_scope", re.compile(
        r"授权外|超出授权|派生资产|非本清单|第三方域|statuspage\.io|"
        r"不在.{0,8}授权|非\s*SRC")),
    ("rate_limited", re.compile(r"限流|429|退避|Retry-After")),
    # 「验证码」不带「页」：`not_tested(需过验证码)` 原被归成 endpoint_invisible，
    # 报告里就变成「端点不可见」——读者据此去补枚举，而实际要做的是过人机校验。
    ("waf", re.compile(r"WAF|被拦截|captcha|geetest|验证码")),
    ("need_credential", re.compile(
        r"凭证|账号|帐号|登录态|登录后|未登录|会话|access\s*key|token|凭据|"
        r"认证入口|需登录|授权\s*code|authorization\s*code|SSO|401|LT/ST|"
        r"需.{0,4}授权|手机号|号码|本人|实名|设备.{0,4}配额|cookie", re.I)),
    ("unreachable", re.compile(
        r"网络不可达|主机不可达|端口不可达|需.{0,6}可达|SYN|无应答|超时|timeout|"
        r"DNS|连接失败")),
    ("structural", re.compile(
        r"结构性|不适用|无此攻击面|无写端点|无写面|静态|无对象级|无角色差异|"
        r"无该形态|无此面|无服务端参数|未见.{0,10}(入口|参数|写面)|未见参数|"
        r"不区分角色|同一形态|无.{0,6}参数化|无.{0,6}入口|无.{0,10}参数")),
    ("deferred", re.compile(
        r"未做|未探测|未执行|未验证|待后续|未跑|未提交|未下载|留待|本轮不做|不做|需构造")),
    ("endpoint_invisible", re.compile(
        r"端点不可见|不可枚举|未枚举|SPA|懒加载|bootstrap|需导航|未解析|"
        r"落点未知|未获取|需.{0,12}枚举")),
)

# ③ 状态词定义兜底（状态词的语义就是桶名，不是猜）
_REASON_BY_STATEWORD = {
    "blocked": "need_credential",        # blocked 的定义 = 受限（凭证/权限/设备）
    "not_tested": "endpoint_invisible",  # not_tested 的定义 = 没测到
}


def _re_enum_hit(s, lit):
    """文本里是否出现枚举字面值 `lit`（**整词边界**）。

    边界判据：前后不可再接 `[A-Za-z0-9_]`。枚举值是契约——`need_credential_x`
    是自造串、不是 `need_credential`；不加边界会把两者混同，契约就名存实亡。
    （形近但非枚举的串由 C1/C17 按 skill 名口径管，此处只管枚举边界。）
    """
    m = re.search(r"(?<![A-Za-z0-9_])" + re.escape(lit) + r"(?![A-Za-z0-9_])", s)
    return bool(m)


def classify_untested_reason(text):
    """状态串 / 未测原因原文 → 原因桶（`UNTESTED_REASON_BUCKETS` 之一 + `blank`/`unknown`）。

    输入可以是格子状态（`blocked(需会话码)`）、未测原因表的 why 列、类台账
    `not_tested` 的第三段（都是「为什么没测」的同一类事实，只是载体不同）。
    状态为 SAFE/VIOLATED 时返回 `""`（不是未测，无原因可言）。
    """
    s = str(text or "").strip()
    if not s:
        return "blank"
    if s in DASHES:
        # 破折号是**显式声明**「该角色/该格不适用」（§5.1 格子写法），与空字符串
        # （漏填）是两种事实：前者已经有结论（不适用），后者还没有。混成一桶会让
        # 报告读者分不清「这格不用测」和「这格忘了测」。E15 的分母不受影响
        # （两者都计入未测，保守口径）。
        return "structural"
    if s in {"/", "N/A", "n/a"}:
        return "blank"
    hu = s.upper()
    if hu.startswith("SAFE"):
        return ""
    if hu.startswith("VIOLATED"):
        return ""
    if hu.startswith("未测"):
        # 字面「未测」是占位（§5.1 四态之外的自造态），本身不含原因
        return "blank" if s == "未测" else "unknown"
    # ⓪ 枚举字面值通道（契约具名写法，语义由契约定义，不走词表猜）
    # 整词边界：前后不可再接字母/数字/下划线，否则 `need_credential_x` 这类
    # 自造串会被当成合法枚举——枚举值是契约，边界模糊等于契约失效。
    for _lit, _bucket in REASON_ENUM_BUCKET.items():
        if _re_enum_hit(s, _lit):
            return _bucket
    for name, pat in _REASON_HEAD:
        if pat.search(s):
            return name
    for name, pat in _REASON_SEM:
        if pat.search(s):
            return name
    first = re.split(r"[（(]", s, maxsplit=1)[0].strip()
    if first in _REASON_BY_STATEWORD:
        return _REASON_BY_STATEWORD[first]
    return "unknown"


def count_reason_buckets(texts):
    """状态串序列 → 原因桶计数（Counter）。**唯一**的分类入口，两个消费者都调这。

    `SAFE`/`VIOLATED` 原样成键（它们不是原因桶，但在同一份计数里便于一次遍历出
    全部数字）；未测态归到 `UNTESTED_REASON_BUCKETS` 与 `blank`/`unknown`。
    """
    from collections import Counter
    out = Counter()
    for t in texts or ():
        b = classify_untested_reason(t)
        if b:
            out[b] += 1
        else:
            out["SAFE" if str(t).strip().upper().startswith("SAFE") else "VIOLATED"] += 1
    return out


def untested_reason_line(counter):
    """原因桶计数 → 报告/摘要用的单行分布串（零计数桶不出现，保持行短）。"""
    parts = [f"{REASON_LABELS.get(b, b)} {counter[b]}"
             for b in UNTESTED_REASON_BUCKETS if counter.get(b)]
    if counter.get("blank"):
        parts.append(f"{REASON_LABELS['blank']} {counter['blank']}")
    if counter.get("unknown"):
        parts.append(f"{REASON_LABELS['unknown']} {counter['unknown']}")
    return " / ".join(parts)


def is_canonical_state(head):
    """E5/S2 正向白名单：状态文本是否是规范状态词（含括号注与空白占位）。"""
    return classify_state(head) in (CANONICAL_STATES | {""})


def parse_cell(text):
    """把格子文本解析为 `{"state", "evidence"}` —— **唯一**做状态/证据切分的函数。

    `state` 保留**原始状态文本**（不摘括号注），分类由 `classify_state` 承担。
    治「37 处正则猜语义」：状语与证据的分离只此一处。

    **占位破折号原样保留**（`state="—"`）：破折号是原文明确写的「该角色不适用」，
    渲染时必须逐字符回放；原实现把 `DASHES` 归一成 `""`，渲染出空白格——实测 src6
    矩阵里 4 个 `—` 全变空。分类不受影响（`classify_state("—")` 仍返回 `""`）。
    """
    c = norm_fp_text((text or "").strip().replace("**", ""))
    if not c or c in {"/", "N/A", "n/a"}:
        return {"state": "", "evidence": None}
    if c in DASHES:
        return {"state": c, "evidence": None}
    parts = re.split(r"[|｜]", c, maxsplit=1)
    head = parts[0].strip()
    ev = parts[1].strip() if len(parts) > 1 and parts[1].strip() else None
    return {"state": head, "evidence": ev}


# ============================================================================
# 二、结构化台账模型
# ============================================================================

LEDGER_SCHEMA = "sec-ledger/1"
LEDGER_FILE = "ledger.json"
DEFAULT_ROLES = ["匿名", "低权", "自己", "他人", "管理员"]
EVIDENCE_COL = "证据"
# 派生制品的列：**原文表头存 `hyp_cols` / `fnd_cols`**（src8 的预判表头是「来源」而非
# 「来源(A/B)」），缺省值只在原文无表头（骨架台账）时用，与 `init_ledger` 模板同形
# （9 列：+来源表 +轮次 +链）。`FND_FIELDS` 是 finding 主表列 → 字段的固定映射
# （历史上的 8 列表头逐位一致；后加的 CWE/CVSS向量/复测 为「有则结构化、无则按老形态」），
# S18/S29/S30 读的 `fingerprint`/`id`/`cwe`/`cvss`/`retest` 就在其中。列序写死会让新增列
# （来源表/轮次/链/CWE/CVSS向量/复测）在 import→render 往返时被静默丢弃
# （见 `_hyp_pos_field`/`_fnd_pos_field` 兜底），继而 S0 逐行比对必 FAIL。
DEFAULT_HYP_COLS = ["假设编号", "类型", "URL", "理由", "通道(A/B)", "来源表", "状态", "轮次", "链", "类"]
DEFAULT_FND_COLS = ["编号", "资产", "类型", "端点", "严重度(初判)",
                    "证据指纹(req#/curl)", "状态", "关联假设", "CWE", "CVSS向量", "复测"]
FND_FIELDS = ("id", "host", "kind", "endpoint", "severity", "fingerprint",
              "status", "hypotheses", "cwe", "cvss", "retest")
# findings 表列名 → 字段映射。与 `HYP_COL_FIELDS` 同范式：**渲染按原文表头 `fnd_cols` 走**，
# 未登记列名按位置兜底。历史台账的表头是 8 列（无 CWE/CVSS/复测），新增列只出现在新台账
# 里——写死 8 字段渲染会让带新列的台账在 import→render 往返时丢列，S0 逐行比对必 FAIL。
FND_COL_FIELDS = {
    "编号": "id", "ID": "id", "id": "id",
    "资产": "host", "主机": "host", "host": "host",
    "类型": "kind", "漏洞类型": "kind", "kind": "kind",
    "端点": "endpoint", "URL": "endpoint", "url": "endpoint", "endpoint": "endpoint",
    "严重度(初判)": "severity", "严重度": "severity", "severity": "severity",
    "证据指纹(req#/curl)": "fingerprint", "证据指纹": "fingerprint",
    "证据": "fingerprint", "fingerprint": "fingerprint",
    "状态": "status", "status": "status",
    "关联假设": "hypotheses", "假设": "hypotheses", "hypotheses": "hypotheses",
    "CWE": "cwe", "cwe": "cwe", "CWE编号": "cwe",
    "CVSS向量": "cvss", "CVSS": "cvss", "cvss": "cvss", "CVSS vector": "cvss",
    "复测": "retest", "复测状态": "retest", "retest": "retest",
    "章节": "asvs", "ASVS": "asvs", "asvs": "asvs",
}
# 位置兜底（与 `import_ledger._fnd_entries` 的位置读逐位镜像）：前 8 列语义固定，
# 第 9 列起按列名——历史表头的第 9 列从未出现过，登记列不上去即视为无此列。
_FND_POS_FIELDS = ("id", "host", "kind", "endpoint", "severity", "fingerprint",
                   "status", "hypotheses")


def _fnd_pos_field(i, ncol):
    """未登记列名的位置兜底字段（前 8 列与历史表头逐位一致；之后返回 None）。"""
    return _FND_POS_FIELDS[i] if i < len(_FND_POS_FIELDS) else None


def _fnd_cells(f, cols=None):
    """finding 条目 → 表格单元格（列序按 `cols`，未登记列名按位置兜底不静默移位）。"""
    cols = cols or DEFAULT_FND_COLS
    ncol = len(cols)
    out = []
    for i, c in enumerate(cols):
        key = FND_COL_FIELDS.get((c or "").strip()) or _fnd_pos_field(i, ncol)
        v = f.get(key) if key else None
        out.append("、".join(v) if isinstance(v, list) else str(v or ""))
    return out
# ---------------------------------------------------------------------------
# 共享面簇（第 ③ 条重构：1:1 平面清单 → 共享面关系图）
#
# 病灶：清单是 **asset ↔ section 1:1** 的平面结构，跨主机派生资产**无处安放**——而真实 SRC 里
# 网关/WAF/认证/存储/CI-CD 是**多主机共享**的：实测 src8 的 `admin.app.example.com`(nginx) 与
# `pcs3`(openresty) 对未知路径的 404 响应体**逐字节同哈希**（`55f7d9e99b8e…`）→ 同一个边缘
# 兜底层。平面清单里这条关系只以散文存在（「与不存在路径 canary 响应体逐字节同哈希」），
# **跨资产系统性漏洞因此结构性不可见**。
#
# 本段把「共享面」升为一等实体：`clusters` 声明簇（种类/成员/共享面/共享指纹/结论），
# 门禁 S20 保证 ①成员真实存在 ②结论有证据 ③**簇级测一次、成员须继承**（继承标记
# `inherit:<簇名>`，防止「簇里测了一遍却在每个成员重复测」的白费预算）
# ④**从证据反推**：同一响应体哈希出现在 ≥2 个主机而未被任何簇声明 → WARN（新增检测面）。
# ---------------------------------------------------------------------------
CLUSTER_KINDS = ("网关/WAF", "认证/SSO", "对象存储", "CDN/边缘", "CI-CD", "共享后端", "其他")
CLUSTER_INHERIT_MARK = "inherit:"
# 资产备注里「已用散文声明共享面」的信号词（S20 的前置检测面）。
# 只认结构性说法，不认「相似/同类」这类泛词——后者会把「都用了 nginx」误判成同一后端。
CLUSTER_NOTE_RE = re.compile(
    r"(同簇|同一(?:后端|网关|认证|应用|套|桶|OSS)|共用(?:网关|后端|认证|桶|应用)|"
    r"共享(?:后端|网关|认证|桶|应用|层|面))")
# 「非同簇/不是同一后端」是否定表述，不是声明信号
CLUSTER_NOTE_NEG = ("非", "不", "无", "未", "勿")
CLUSTER_MIN_MEMBERS = 2
HOST_IN_URL_RE = re.compile(r"https?://([^/\s\"'`]+)")
# 裸主机名（无 scheme）：`other.example.com`。落点里写「扩散至 other.example.com」是
# 正常写法，而 `HOST_IN_URL_RE` 只认带 scheme 的 URL——只用它会让这种落点在**形态层**
# 就判「无可指实体」，与 `_strong_dim_check`（它认 host 类）自相矛盾。
BARE_HOST_RE = re.compile(r"\b((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,})\b", re.I)
# 路径级 URL 抽取：host + path（S20 跨主机同路径比对用；host 段可含端口，path 缺省为 "/"）
HOST_PATH_IN_URL_RE = re.compile(r"https?://([^/\s\"'`]+)(/[^\s\"'`]*)?")


def evidence_host_path(item):
    """证据条目 → `(host, path)`；取不到返回 `None`（path 缺省为 `/`）。

    path 保留查询串之前的部分、去掉尾斜杠（`/css/` ≡ `/css`），便于跨主机比对同一路径。
    """
    for k in ("url", "fpLine", "requestEcho"):
        v = item.get(k)
        if not isinstance(v, str):
            continue
        m = HOST_PATH_IN_URL_RE.search(v)
        if m:
            path = (m.group(2) or "/").split("?")[0].split("#")[0].lower()
            if len(path) > 1:
                path = path.rstrip("/") or "/"
            return m.group(1).split(":")[0].lower(), path
    return None


def cluster_inherit_refs(ledger):
    """台账内出现的全部 `inherit:<簇名>` 标记（跨资产共享面的继承声明）。

    **只扫资产侧**（矩阵行／格的证据文本）——继承是**成员的动作**，簇自己写一句
    `inherit:<自己>` 不算数（否则继承闭环可被簇的自述自证，门禁形同虚设）。
    """
    out = set()
    for a in ledger.get("assets") or []:
        for row in a.get("matrix") or []:
            blob = " ".join([str(row.get("obj") or ""), str(row.get("evidence") or "")] +
                            [str(c.get("state") or "") + " " + str(c.get("evidence") or "")
                             for c in (row.get("cells") or {}).values() if isinstance(c, dict)])
            for m in re.finditer(re.escape(CLUSTER_INHERIT_MARK) + r"([^\s,;、|)）]+)", blob):
                out.add(m.group(1))
        for key in ("baseline_raw", "revisit"):
            for m in re.finditer(re.escape(CLUSTER_INHERIT_MARK) + r"([^\s,;、|)）]+)",
                                 " ".join(a.get(key) or [])):
                out.add(m.group(1))
    return out


TIERS = ("高价值", "标准")
STATUS_MARKERS = ["[ ]", "[x]", "[~]", "[!]", "[R]", "[T]"]
ASSET_TYPES = ("web", "mobile_special")
# 覆盖率上限（与 E15 同口径）：类维度 not_tested 占比、矩阵维度未测格占比
CAP_CLASS = {"高价值": 0.25, "标准": 1 / 3}
CAP_MATRIX = 0.5
KNOWN_ROADMAP_FILES = {"logic_vuln", "mobile_logic_vuln", "non-web-targets-methodology"}

# ---------------------------------------------------------------------------
# 覆盖台账「子段」模型（渲染 ↔ 门禁共用）
#
# 子段（序列/状态机 · 模板外对象/流 · 未测原因 · 类台账 · 系统性横向类）的**标题与有无
# 都是原文的一部分**：src6 写 `序列/状态机（CP4）` 且**整段没有「系统性横向类」**，
# src7 起才写 `序列/状态机（CP4 · 高价值必填）`。硬套默认标题会既改题又凭空多出一张空表
# （实测 src6/src7 各多出 8/3 张空表）。故：默认值仅供无原文（骨架台账）时使用，
# 有原文一律按 `asset["sections"]` 的键序/标题渲染。表头是四轮一致的不变量，故留在代码。
# ---------------------------------------------------------------------------
SECTION_DEFAULTS = [
    ("seq", "序列/状态机（CP4 · 高价值必填）"),
    ("cp5", "模板外对象/流（CP5 · 防模板锚定）"),
    ("unt", "未测原因（§6 报告门禁数据源）"),
    ("cls", "类台账（轨道一 · 竖线分隔：类|playbook|结果）"),
    ("sys", "系统性横向类（CP6 · 逐类交代，不适用也记 not_tested+reason）"),
]
SECTION_TABLE = {
    "seq": ("| 序列 | 步骤 | 观测 |", "|---|---|---|"),
    "cp5": ("| 对象/流 | 来源 | 假设 | 业务推理链(因→果,≥20字) | 状态 |",
            "| --- | --- | --- | --- | --- |"),
    "unt": ("| 端点 | 态 | 原因 |", "| --- | --- | --- |"),
    "sys": ("| 类 | 端点/入口 | 假设与结论 | 证据 |", "| --- | --- | --- | --- |"),
}
# 「最强模式」子段：只在该资产声明了 `mode: strongest` 时渲染/判据。
# 与其余子段同构（标题+表），故仍走 `_sub_block`；区别只在**默认不出现**——
# 常规台账不该被强加一张空表（那会让每个资产都多一条无内容的段）。
STRONG_SECTION_KEY = "strg"
STRONG_SECTION_TITLE = "最强模式全量覆盖（不计成本 · 四视角/全量端点/模式扩散/多轮证伪）"
# 表头随是否分轮而变：旧台账四列零改动；声明轮次后多一列「轮次」置首。
STRONG_TABLE = ("| 维度 | 覆盖对象 | 状态 | 证据/落点 |", "| --- | --- | --- | --- |")
STRONG_ROUND_TABLE = ("| 轮次 | 维度 | 覆盖对象 | 状态 | 证据/落点 |",
                      "| --- | --- | --- | --- | --- |")
STRONG_ROUND_RE = re.compile(r"^R?(\d+)$", re.I)
# 收敛声明：诚实收敛（测到饱和、无可指新增）是**合法结局**，不是失败。
# 没有这个出口时，「每轮须有新增」会逼着 Agent 编一个新 req# 出来换绿——
# 门禁把诚实判红、把造假判绿，是最坏的一种设计。
COLLAPSE_RE = re.compile(r"收敛|饱和|无新增|已饱和|saturat", re.I)


def strong_round(e):
    """行 → 轮次序号（1-based）；空/`R1`/`1` 都归第 1 轮，兼容旧台账。"""
    m = STRONG_ROUND_RE.match(str((e or {}).get("round") or "").strip())
    return int(m.group(1)) if m else 1


def strong_table(rows):
    """有任一行显式声明轮次 → 五列表头，否则四列（旧台账渲染保真）。"""
    if any(str((e or {}).get("round") or "").strip() for e in rows or []):
        return STRONG_ROUND_TABLE
    return STRONG_TABLE
# 最强模式的四个强制维度。**不是可选项**：声明 strongest 后四维缺一即 FAIL——
# 「不计成本」若只体现在某一维堆量，效果与常规模式无差（见 §8 的收益排序）。
STRONG_DIMENSIONS = (
    ("多视角独立假设", "四视角各自产出假设且互不可见（业务语义/参数特征/序列状态/证伪审计）"),
    ("全量端点台账", "逐端点建格，不以模块结论外推（含写端点 L0–L2）"),
    ("模式扩散", "已确认模式横向铺到同类端点/同类资产"),
    ("多轮对抗证伪", "结论经至少一轮「只找反例」复审并留推翻记录"),
)
STRONG_DIM_KEYS = tuple(d for d, _ in STRONG_DIMENSIONS)
# 维度状态：与矩阵格同一套已判定/未测语义，但不复用 `classify_state`
# （那一套的未测态是「端点级」语境，这里问的是「这一维做了没有」）。
STRONG_DIM_STATES = ("done", "partial", "not_tested")
STRONG_MODE_KEY = "mode"
STRONG_MODE_VALUE = "strongest"


def strong_has_anchor(blob):
    """S39 专用：落点文本是否含**可指向台账实体**的引用。

    与 `hyp_has_action_anchor`（S27 专用）**刻意不同**：S27 问的是「结论有没有测试
    动作痕」，故只认 `req#N` 与严格指纹——假设编号、finding 号都不是「哪次请求」。
    但 S39 的四维产出物本来就不是请求：多视角假设的产出是假设条目、模式扩散的产出是
    已确认 finding 或被扩散到的另一台 host。用 S27 的口径去判 S39，会把「引用假设
    编号」误判成「无落点」（这正是初版 S39 的缺陷——报错文案写了「假设编号/finding 号
    也算」，判据却只认 req#，文案与实现互相矛盾）。

    故此处单列：`req#N` / 严格指纹 / curl 块 / 假设编号 / finding 号 / URL 主机 任一即可。
    **具体该是哪一类由 `_strong_dim_check` 按维度判**——本函数只做「有没有可指实体」的
    粗筛，让「一个都没写」与「写错类型」给出不同文案（前者修文案，后者修内容）。
    """
    t = str(blob or "")
    if hyp_has_action_anchor(t):
        return True
    return bool(HYP_ID_RE.search(t) or FINDING_ID_RE.search(t)
                or HOST_IN_URL_RE.search(t) or BARE_HOST_RE.search(t))


def _strong_anchor_kinds(blob):
    """落点文本 → 它引用了哪几类实体（`req` / `finding` / `hyp` / `host` / `curl`）。

    用途是 S39 的**维度专属落点**判定：光有「一个可复核锚点」不够——四维各自的落点
    必须指向**该维度真正产出的那类实体**。否则同一个 `req#40` 可以同时充当「四视角
    假设已产出」「全量端点已建格」「模式已扩散」「已做对抗复审」的证明，四维门禁
    退化成一次填表。这是本判据存在的全部理由。
    """
    t = str(blob or "")
    out = set()
    if re.search(r"req#\d+", t):
        out.add("req")
    if FINDING_ID_RE.search(t):
        out.add("finding")
    if HYP_ID_RE.search(t):
        out.add("hyp")
    if CURL_BLOCK_RE.search(norm_fp_text(t)):
        out.add("curl")
    for m in HOST_IN_URL_RE.finditer(t):
        out.add("host")
    return out


def _strong_dim_check(ledger, a, dim, blob):
    """S39 的**维度专属**落点判据 → `(ok, 说明)`。

    四个维度各自要求引用**不同类别**的实体，因为它们的产出物本来就不同：

    | 维度 | 产出物 | 落点须引用 |
    |---|---|---|
    | 多视角独立假设 | 假设条目 | 本资产假设表里**真实存在**的假设编号，且 ≥2 个不同编号 |
    | 全量端点台账 | 端点矩阵格 | 台账内**真实存在**的 `req#`（且矩阵有真实对象行） |
    | 模式扩散 | 被扩散到的其他端点/资产 | `F-NNN`（已确认模式）**或**台账内另一台 host |
    | 多轮对抗证伪 | 被推翻的结论 | 一条 `refuted` 的假设，或一个 finding |

    「真实存在」这一层是关键：只写 `H-99` / `req#9999` / `F-9` 也能过 `hyp_has_action_anchor`
    （它只验形态），但那些编号在台账里不存在——**结论挂在空气上**。这里把引用与
    台账实体做交叉核对（判据原语复用 `expand_req_ids` / `finding_hyp_refs`，
    不另写一套抽取）。
    """
    hyps = asset_hypotheses(ledger, a)
    hyp_ids = {str(h.get("id") or "").strip() for h in hyps}
    hyp_ids.discard("")
    refuted = {str(h.get("id") or "").strip() for h in hyps
               if hyp_outcome(h) == "refuted"}
    fnd_ids = {str(f.get("id") or "").strip() for f in (ledger.get("findings") or [])}
    # **排除待判字段自身**：`_ledger_req_ids` 的口径是「assets 子树全部字符串」，
    # 而 `strongest` 段也在 assets 里——直接用它比对，落点里写的 `req#9999` 会因为
    # 「它自己就在台账里」而自证通过（判据拿被检验的证词当证据）。故从副本里剔掉
    # `strongest` 再取 req# 全集：这一维要证明的是「端点证据来自**别处**已入账的请求」。
    _lg_wo_strong = {"assets": [{k: v for k, v in x.items() if k != "strongest"}
                                for x in (ledger.get("assets") or [])]}
    ledger_reqs = _ledger_req_ids(_lg_wo_strong)
    other_hosts = {str(x.get("host") or "").strip().lower()
                   for x in (ledger.get("assets") or [])} - {str(a.get("host") or "").lower()}
    blob = str(blob or "")
    cited_h = set(HYP_ID_RE.findall(blob))
    cited_f = set(FINDING_ID_RE.findall(blob))
    cited_r = expand_req_ids(blob)
    cited_hosts = {m.group(1).split(":")[0].lower() for m in HOST_IN_URL_RE.finditer(blob)}
    # 裸主机（`扩散至 other.example.com`）与 URL 主机同权——扩散对象是资产，不是请求，
    # 强求带 scheme 会把最自然的写法判成无落点。
    cited_hosts |= {m.group(1).lower() for m in BARE_HOST_RE.finditer(blob)}

    if dim == "多视角独立假设":
        real = cited_h & hyp_ids
        if not cited_h:
            return False, ("未引用任何假设编号——这一维的产出物是假设，"
                           "落点须写本资产假设表里的编号（如 `H-01,H-05`）")
        ghost = sorted(cited_h - hyp_ids)
        if ghost:
            return False, (f"引用的假设 {'/'.join(ghost)} 不在本资产假设表里"
                           f"——结论挂在空气上（写真实编号，或先补假设）")
        if len(real) < 2:
            return False, (f"只引用了 1 条假设（{next(iter(real))}）——四视角各产假设，"
                           f"落点须 ≥2 个不同编号才能证明「多视角」而非「一条假设反复写」")
        return True, ""

    if dim == "全量端点台账":
        if not cited_r:
            return False, ("未引用任何 `req#`——这一维的产出物是逐端点矩阵格，"
                           "落点须给端点请求的 `req#`（可再加严格指纹）")
        ghost = sorted(cited_r - ledger_reqs)
        if ghost:
            return False, (f"引用的 req# {ghost[:4]} 不在本台账内"
                           f"——端点证据须来自本台账已入账的请求")
        rows = [r for r in (a.get("matrix") or []) if not r.get("decl")]
        if not rows:
            return False, ("本资产矩阵无真实对象行——「全量端点台账」无从谈起"
                           f"（只有声明行不算逐端点建格）")
        return True, ""

    if dim == "模式扩散":
        if cited_f & fnd_ids:
            return True, ""
        if cited_hosts & other_hosts:
            return True, ""
        ghost_f = sorted(cited_f - fnd_ids)
        if ghost_f:
            return False, (f"引用的 finding {'/'.join(ghost_f)} 不在本台账 findings 里"
                           f"——扩散依据须是已确认的模式")
        return False, ("未引用已确认 finding（`F-NNN`）也未引用台账内另一台 host"
                       "——这一维的产出物是「铺到别处」，落点须写扩散到了哪个端点/资产")

    if dim == "多轮对抗证伪":
        if cited_h & refuted:
            return True, ""
        if cited_f & fnd_ids:
            return True, ""
        return False, ("未引用被推翻的假设（`refuted`）或 finding——"
                       "这一维的产出物是「反例」，落点须写推翻了什么；"
                       "只写「已做复审」等于没做")

    return True, ""


def strong_dim_anchor_conflicts(rows):
    """同一落点被 ≥3 个维度共用 → 返回冲突说明（S39 的防形式主义判据）。

    四维产出物不同，落点理应不同。一个 `req#40 reqhash:abc123` 同时充当四个维度的
    证明，说明落点是**为了过门禁填的**，不是真的分四步做的。阈值取 3 而非 2：两条
    维度偶尔可共用一个锚点（如「全量端点」的 req# 同时是「对抗复审」里重放的那次），
    但三条以上共用就没有合理解释了。
    """
    seen = {}
    for e in rows or []:
        st = str(e.get("state") or "").strip().lower()
        if st != "done":
            continue
        blob = " ".join(str(e.get(k) or "") for k in ("evidence", "scope"))
        for tok in re.findall(r"req#\d+|F-\d+|[A-Za-z]-\d+", blob):
            seen.setdefault(tok, set()).add(str(e.get("dim") or "").strip())
    return [(tok, sorted(dims)) for tok, dims in seen.items() if len(dims) >= 3]


# 类台账条目：`segs` 是原文全部竖线段（回放用），派生视图靠**形态守卫**抽取——
# 盲猜段位会让 2 段行（`<类>|<结果>`，src6）与 3 段行（`<类>|<playbook>|<结果>`）
# 互相错认（实测 2 段行被渲染出尾随空段、reason 被读成 playbook）。
CLASS_PLAYBOOK_RE = re.compile(r"^[a-z0-9][a-z0-9._-]+$")


def parse_class_entry(line):
    """`tested:`/`not_tested:` 行 → `{kind, segs, cls, playbook, reason, result}`。

    **segs 保原样**（渲染逐字符回放）；`playbook` 只认整体匹配 `^[a-z0-9][a-z0-9._-]+$`
    的段（中文类名/结果串被排除，与 E21「playbook 名 vs 中文类名」同源形态守卫），
    `reason` 只认 `reason:` 前缀段。返回 None 表示该行不是类台账条目。
    """
    s = (line or "").strip()
    for kind in ("tested", "not_tested"):
        if not s.startswith(kind + ":"):
            continue
        segs = [x.strip() for x in s[len(kind) + 1:].split("|")]
        cls = segs[0] if segs else ""
        playbook, reason = "", ""
        for x in segs[1:]:
            if re.match(r"^reason\s*[:：]", x):
                reason = re.sub(r"^reason\s*[:：]\s*", "", x)
            elif not playbook and CLASS_PLAYBOOK_RE.fullmatch(x):
                playbook = x
        rest = [x for x in segs[1:] if x != playbook and not re.match(r"^reason\s*[:：]", x)]
        return {"kind": kind, "segs": segs, "cls": cls, "playbook": playbook,
                "reason": reason, "result": "|".join(rest)}
    return None


# ---------------------------------------------------------------------------
# 矩阵维度占比门禁的分桶分析（E15 ↔ S8 单一真相源）
#
# 为什么需要「可判定格」而非「全格」：台账矩阵的角色列是固定五列
# （匿名/低权/自己/他人/管理员），但**对某一行而言角色可能结构性不适用**——
# 例：静态 JS bundle 行只有「匿名」是可测目标，低权/自己/他人/管理员对该行
# 结构上无独立可测面（读到的字节与匿名一致），台账留空即「角色不适用 N/A」。
# 原实现把空白格计入未测 → 矩阵未测占比被 N/A 空白顶到 80–93%（实测 src9
# 6 资产全部触发），WARN 永远降不下来，**固定噪声淹没真信号**。
#
# 新口径：把所有角色格按桶分类，占比只在**可判定格**（已判定 + 未测）上算，
# 角色不适用空白（N/A）既不计已测也不计未测、只从分母剔除；且当未测格**全部
# 有归因**（blocked/not_tested/out_of_scope/限流暂弃/写面三态声明）时走豁免：
# 这类未测是**目标结构性不可达**（登录门控/端点不可见/超范围/限流）的属性，
# 不是自查懈怠 → 不按比例判。裸「未测」与非规范表述才是「未交代的漏测」，
# 只要出现就恢复常态比例门禁（保留「放过一多半还标测透」的拦截力）。
# ---------------------------------------------------------------------------
NA_BUCKET = ""                      # 角色不适用（空白/占位破折号）
STRUCTURAL_DECL_TAG = "写面三态声明"  # 已声明的结构性/未确认写面（带证据约束）


def cap_state_of(cell_text):
    """占比门禁的状态取值（E15 ↔ S8 共用）：空白/占位破折号 → ``""``（角色不适用）。

    与 `classify_state` 的差别在于**保留空白与「未测」之别**：legacy `cell_state`
    把两者都归一为「未测」（供覆盖率摘要保守计数），而占比门禁必须区分——空白是
    「该角色对此行无独立可测面」（N/A），裸「未测」才是「没测也没交代」。
    """
    t = (cell_text or "").strip().replace("**", "")
    if not t or t in DASHES or t in {"/", "N/A", "n/a"}:
        return ""
    return parse_cell(t)["state"]


def cap_matrix_profile(states):
    """矩阵维度占比门禁的分桶分析。`states` = 参与占比的**角色格状态原文**列表
    （调用方负责排除声明行与证据列）。

    返回::

        {"judged","attr","bare","na","other","applicable","untested",
         "structural_only","reasons"}

    - judged  = SAFE/VIOLATED（已判定）
    - attr    = 有归因的未测（blocked/not_tested/out_of_scope/限流暂弃 + 写面三态声明）
    - bare    = 裸「未测」（无归因，唯一表示「没测也没交代」的桶）
    - na      = 角色不适用空白（从分母剔除）
    - other   = 非规范表述（未声明的杂项）
    - applicable = judged + attr + bare + other     （= 全部格 − na）
    - untested   = attr + bare + other
    - structural_only = True ⇔ 未测全部有归因 且 至少一个已判定格 且 无非规范杂项
    """
    prof = {"judged": 0, "attr": 0, "bare": 0, "na": 0, "other": 0,
            "applicable": 0, "untested": 0, "structural_only": False, "reasons": {}}
    reasons = prof["reasons"]
    for s in (states or []):
        b = classify_state(s)
        if b in ("SAFE", "VIOLATED"):
            prof["judged"] += 1
        elif b == NA_BUCKET:
            prof["na"] += 1
        elif b in UNTESTED_BUCKETS:
            prof["attr"] += 1
            reasons[b] = reasons.get(b, 0) + 1
        elif b == "未测":
            prof["bare"] += 1
        elif is_no_surface_decl(s) or is_write_unconfirmed_decl(s):
            prof["attr"] += 1
            reasons[STRUCTURAL_DECL_TAG] = reasons.get(STRUCTURAL_DECL_TAG, 0) + 1
        else:
            prof["other"] += 1
            reasons[str(b)[:24]] = reasons.get(str(b)[:24], 0) + 1
    prof["applicable"] = prof["judged"] + prof["attr"] + prof["bare"] + prof["other"]
    prof["untested"] = prof["attr"] + prof["bare"] + prof["other"]
    prof["structural_only"] = bool(prof["applicable"] and prof["judged"]
                                  and prof["bare"] == 0 and prof["other"] == 0)
    return prof


def cap_profile_desc(prof):
    """把 cap_matrix_profile 的 reasons 渲染为一行可读归因描述（E15/S8 消息共用）。"""
    bits = [f"{k}×{v}" for k, v in sorted(prof["reasons"].items(), key=lambda kv: -kv[1])]
    return "、".join(bits) if bits else "无"


# ---- 类维度占比门禁的归因分桶（E15 ↔ S8 单一真相源）----
# 矩阵维度早有「未测全部有归因 → 免比例判定」的豁免（`cap_matrix_profile` 的
# `structural_only`），**类维度却没有**——同一维度组两个口径不一致。实测 5 份
# 真实台账的 100 条 `not_tested` 条目**全部带归因**，却仍被判「大量类未真正
# 触达」，产出约 9 条纯结构性噪声（src9 4 条 / src8 3 条 / src7 1 条 /
# src6 1 条），把真信号淹没。
#
# 归因实质的判据是**形态**而非「有 reason 前缀就算」：`reason:` 后接 ≥8 字
# 自解释（或括号理由 / 证据指纹）才算实质归因。`reason:需凭证`（4 字）、
# `reason:无` 这类空壳归因**不豁免**——否则 agent 可以用一句「需凭证」把
# 整张类台账免检（比原噪声更坏：门禁真空）。这与 S19 的 `hyp_has_attribution`
# 同构：归因须有实质，裸关键词只是把「没测成」洗成「测过」。
CAP_CLASS_REASON_MIN = 8


def class_entry_reason(entry):
    """类台账条目 → 其归因实质文本（`not_tested` 的末段；`tested` 返回空）。

    条目形态由 `parse_class_entries` 给出：`<类>|<结果>`（2 段）或
    `<类>|<playbook>|<结果>`（3 段）——**归因恒在末段**。`reason:` 前缀剥掉
    （它是**语法标记**不是归因内容），剩下的才是实质。
    """
    parts = entry.get("parts") if isinstance(entry, dict) else None
    if not parts:
        return ""
    last = str(parts[-1]).strip()
    if last.startswith("reason:"):
        last = last[len("reason:"):].strip()
    return last


def class_entry_has_substance(entry):
    """类台账条目是否带**实质**归因（E15/S8 类维度豁免的共用判据）。

    实质归因 = 括号理由 · 或 ≥8 字自解释 · 或证据指纹（req#/sha256/curl）。
    裸关键词（`需凭证` 4 字）**不算**——否则「一句 reason 免检整张台账」成为
    新的门禁真空（比原噪声更坏）。与 `hyp_has_attribution` 同构：归因须有实质。
    """
    txt = class_entry_reason(entry)
    if not txt:
        return False
    if ("(" in txt and ")" in txt) or ("（" in txt and "）" in txt):
        return True
    if re.search(r"req#\d+|reqhash|resphash|sha256|respSha|curl\s", txt, re.I):
        return True
    return len(txt) >= CAP_CLASS_REASON_MIN


def state_has_attribution(state):
    """未测态文本是否带**实质**归因——S4（写端点他人列）的豁免判据。

    与 S8/E15 类维度豁免**共用** `class_entry_has_substance` 这一原语（同一判定
    不另立词表：归因实质＝括号理由·证据指纹·≥8 字自解释）。

    须先**剥掉状态词前缀**再判，否则 `not_tested` 本身 10 字符会被
    「≥8 字自解释」误认成实质归因 → 豁免把漏判原样放回来（判据声称的量与
    它实际读的形态必须一致）。剥后为空 ⇒ 无归因。
    """
    s = str(state or "").strip()
    for pre in ("not_tested", "blocked", "out_of_scope", "限流暂弃",
                "untestable", "未测"):
        if s.startswith(pre):
            s = s[len(pre):].strip()
            break
    return class_entry_has_substance({"parts": ["untested", s]})


def cap_class_profile(entries):
    """类维度占比门禁的分桶分析（E15 ↔ S8 单一真相源）。

    `entries` = `parse_class_entries` 的产出 `[(kind, parts, used_arrow), ...]`。

    返回::

        {"tested","not_tested","universe","ratio","attributed","bare",
         "structural_only","reasons"}

    - tested    = `tested` 条目数
    - not_tested = `not_tested` 条目数
    - universe  = tested + not_tested（schema：并集即适用类全集）
    - attributed = 未测条目中带**实质**归因的条数
    - bare      = 未测条目中归因空洞的条数（`reason:需凭证` 这类）
    - structural_only = True ⇔ 未测条目**全部**带实质归因 且 至少一个已测类
      （零已测类不豁免——「一条没测」不是「结构性不可达」而是未开工）
    """
    prof = {"tested": 0, "not_tested": 0, "universe": 0, "ratio": 0.0,
            "attributed": 0, "bare": 0, "structural_only": False, "reasons": {}}
    reasons = prof["reasons"]
    for kind, parts, _arrow in (entries or []):
        if kind == "tested":
            # 单段 `tested:某类`（无 playbook / 无结果）不算「已测类」——与 E15
            # 原口径 `len(p) >= 2` 一致（口径守卫：判据须自洽，不依赖当前数据
            # 恰好都 ≥2 段）。
            if len(parts) >= 2:
                prof["tested"] += 1
            continue
        if kind != "not_tested":
            continue
        prof["not_tested"] += 1
        if class_entry_has_substance({"parts": parts}):
            prof["attributed"] += 1
            reasons["带实质归因"] = reasons.get("带实质归因", 0) + 1
        else:
            prof["bare"] += 1
            reasons["归因空洞"] = reasons.get("归因空洞", 0) + 1
    prof["universe"] = prof["tested"] + prof["not_tested"]
    prof["ratio"] = (prof["not_tested"] / prof["universe"]) if prof["universe"] else 0.0
    prof["structural_only"] = bool(prof["not_tested"] and prof["attributed"] == prof["not_tested"]
                                   and prof["tested"] > 0)
    return prof


def class_entries(cl):
    """结构化类台账 → **与 E 段同形**的 `[(kind, parts, used_arrow), ...]`。

    单一构造器：S8（占比）与 S28（测过须可复核）都从这一份取数，E15/E25 从
    `parse_class_entries(原文)` 取同形结构——**两路径喂同一判据原语**。

    优先用 `segs`（渲染原文，与 `class_line` 的「原样存 segs」原则一致）；
    骨架台账只有派生字段时才合成（`not_tested` 的末段必须是 `reason:` 前缀，
    否则 `class_entry_has_substance` 读不到归因内容）。
    """
    out = []
    for kind in ("tested", "not_tested"):
        for e in ((cl or {}).get(kind) or []):
            segs = e.get("segs")
            if not segs:
                if kind == "not_tested":
                    segs = [e.get("cls", ""), e.get("playbook", "") or "",
                            "reason:" + str(e.get("reason", ""))]
                else:
                    segs = [e.get("cls", ""), e.get("playbook", "") or "",
                            str(e.get("result", ""))]
            out.append((kind, [str(x) for x in segs], False))
    return out


def class_tested_unanchored(entries):
    """类台账 `tested` 条目里**无证据锚点**的类名（E25 ↔ S28 共用判据原语）。

    `tested` 是「该类已测」的**记账声明**，且直接计入未测占比的分母
    （`cap_class_profile` 的 `universe = tested + not_tested`）——不可复核的
    「已测」会把分母撑大、把未测占比压低，于是**覆盖率虚高**：记账层承认
    「测过了」，实际无从复核（与 S27 对假设 `refuted` 的要求同源同构）。

    判据复用 `hyp_has_action_anchor`（`req#N` / 严格指纹 / curl 块）——同一
    「可重放」概念不另立词表。只看 `result` 段（`cls`/`playbook` 是标识不是证据）。

    条目形态用 `parse_class_entry` 单次解析（**不另写一遍段位猜测**：2 段行
    `<类>|<结果>` 与 3 段行 `<类>|<playbook>|<结果>` 混存，盲猜段位必然错认）。
    """
    out = []
    for kind, parts, _arrow in (entries or []):
        if kind != "tested":
            continue
        segs = [str(p) for p in (parts or []) if str(p).strip()]
        if not segs:
            continue
        rec = parse_class_entry("tested:" + "|".join(segs))
        if rec is None:
            continue
        if not hyp_has_action_anchor(rec.get("result") or ""):
            out.append(rec.get("cls") or segs[0] or "?")
    return out


def invariant_ids():
    """不变量 id 全集 = 五个资产模板里的定义行（`I-xxx` / `I<n>`）。

    真相源只在模板里（`_index.md` 的「路由总表」是 `render_routes.py` 的渲染产物，
    不是定义处）。台账矩阵行可以用 `inv` 标注「这一行在验哪条不变量」——标注就
    必须标真名，否则等于挂了个没人认的标签。
    模板缺失（外部环境）时返回空集，调用方应按「无法核验」降级而不是报错。
    """
    tpl = Path(__file__).resolve().parent.parent / "references" / "asset_templates"
    if not tpl.is_dir():
        return set()
    ids = set()
    for fn in ("web.md", "cloud.md", "mobile_special.md", "infra_services.md", "generic.md"):
        p = tpl / fn
        if not p.exists():
            continue
        try:
            txt = p.read_text(encoding="utf-8")
        except OSError:
            continue
        for ln in txt.splitlines():
            m = re.match(r"^\s*(?:\[\+v[\d.]+\]\s*)?(I-[a-z0-9\-]+|I\d+)\s+\S", ln)
            if m:
                ids.add(m.group(1))
    return ids


def known_playbooks():
    """可测实体 playbook 名集合 = ~/.workbuddy/skills 目录名（+ 路线图文件名）。"""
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


# ---------------------------------------------------------------------------
# ASVS 章节覆盖（S31）
#
# 病灶：有 44+ playbook 却没有一个映射到外部标准编号——「测了多少类」无法回答
# 「按 ASVS 章还差哪些」。而**算全集差集是不可判的**（哪一章「不适用」需要人判断，
# 机器猜一次错一次）。业界做法（Accenture MethodAtlas 一类）是**按章计数 + 对零覆盖
# 的章要求显式声明**，把「判不适用」从机器判定变回人的声明、机器只查声明有没有。
#
# 本项目的「声明」不新增字段：类台账里记了 `not_tested + reason` 的章即为已交代
# （那是已有的未测归因机制），只有**既没测、也没记未测**的章才算沉默缺口。
# 映射表固化在 `references/asvs_map.json`（**不依赖 skills 目录枚举**——换台机器
# 少装一个 playbook 就换个结论，与「可复核」冲突）。
# ---------------------------------------------------------------------------
_MAP_CACHE = {}


def load_std_map(fname):
    """`references/<fname>` → dict（模块级缓存，缺失/损坏返回空表）。

    映射表**固化在 references 里**，不依赖 skills 目录枚举——换台机器少装一个
    playbook 就换个结论，与「可复核」冲突。
    """
    if fname in _MAP_CACHE:
        return _MAP_CACHE[fname]
    p = Path(__file__).resolve().parent.parent / "references" / fname
    try:
        m = json.loads(p.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        m = {}
    _MAP_CACHE[fname] = m
    return m


def load_asvs_map():
    """`references/asvs_map.json` → `{chapters, blackbox_na, playbooks}`。"""
    return load_std_map("asvs_map.json")


def load_wstg_map():
    """`references/wstg_map.json` → `{chapters, blackbox_na, playbooks}`。"""
    return load_std_map("wstg_map.json")


def std_coverage(ledger, mapping):
    """台账 → 某外部标准的「按章/类目覆盖」读数（S31 ASVS 与 S32 WSTG 共用）。

    同一套机制服务两根标准轴（ASVS 章 / WSTG 类目）：**按章计数 + 零覆盖须显式交代**，
    刻意不判「全集差集」——哪一章不适用只能人判，机器只查「零覆盖的章有没有在类台账
    里记过 not_tested + reason」。`blackbox_na` 的章不计沉默缺口，但都在 PASS 行里
    列出章数，避免「没提」被读成「都覆盖了」。
    """
    pbmap = mapping.get("playbooks") or {}
    pbs = class_playbooks(ledger)
    n_entries = 0
    for a in (ledger or {}).get("assets") or []:
        if is_mobile_type(a.get("type")):
            continue
        n_entries += len(class_entries(a.get("class_ledger")))
    covered, explained = set(), set()
    for pb, kinds in pbs.items():
        ch = set(pbmap.get(pb) or ())
        if "tested" in kinds:
            covered |= ch
        if "not_tested" in kinds:
            explained |= ch
    all_ch = set(mapping.get("chapters") or {})
    silent = sorted(all_ch - covered - explained)
    na = set((mapping.get("blackbox_na") or {}).get("chapters") or ())
    unc = mapping.get("uncovered") or {}
    unc_items = set(unc.get("items") or {})
    return {"pbs": pbs,
            "unmapped": sorted(p for p in pbs if p not in pbmap and p not in unc_items),
            "unclassified": sorted(p for p in pbs if p in unc_items),
            "n_entries": n_entries,
            "covered": covered, "explained": explained,
            "silent_gap": [c for c in silent if c not in na],
            "silent_na": [c for c in silent if c in na],
            "chapters": all_ch}


def _emit_std(A, cov, tag, label, mapfile):
    """把 `std_coverage` 读数落成检查项（S31/S32 同一套措辞，只有标准名不同）。

    **零 playbook 不是「已覆盖」**：类台账一条都没有 playbook 名（老台账常见）时，
    覆盖率无从计算——此时必须出声，否则读者会把「没有输出」读成「没问题」。
    """
    if not cov["pbs"]:
        if cov["n_entries"]:
            A("WARN", tag, f"类台账 {cov['n_entries']} 条但无一条带 playbook 名——"
                           f"{label} 覆盖率不可算（无法判断测了哪几项、还差哪几项）；"
                           f"类台账条目按 `<中文类名> | <playbook> | <结论>` 写")
        return
    if cov["unmapped"]:
        A("WARN", tag, f"{len(cov['unmapped'])} 个 playbook 未登记 {label}"
                       f"（{'、'.join(cov['unmapped'][:5])}"
                       f"{'…' if len(cov['unmapped']) > 5 else ''}）"
                       f"——覆盖率不可算；在 `references/{mapfile}` 补映射")
    if cov["unclassified"]:
        A("WARN", tag, f"{len(cov['unclassified'])} 个类台账 playbook 属于「无专用 playbook」"
                       f"（{'、'.join(cov['unclassified'][:5])}）——这类能力没有 skill 可加载，"
                       f"须在类台账写明归入哪条真实 playbook（见 `references/{mapfile}` 的 `uncovered`）")
    if cov["silent_gap"]:
        A("WARN", tag, f"{label} 有 {len(cov['silent_gap'])} 项零覆盖且无交代："
                       f"{'、'.join(cov['silent_gap'])}"
                       f"（已覆盖 {'、'.join(sorted(cov['covered'])) or '无'}）——"
                       f"在类台账里补 tested，或记 `not_tested(reason:…)` 说明为何不适用")
    elif cov["silent_na"]:
        A("PASS", tag, f"{label} 覆盖已交代（覆盖 {len(cov['covered'])} 项、"
                       f"以 not_tested 交代 {len(cov['explained'] - cov['covered'])} 项、"
                       f"黑盒结构性不可测豁免 {len(cov['silent_na'])} 项："
                       f"{'、'.join(sorted(cov['silent_na']))}）")
    else:
        A("PASS", tag, f"{label} 覆盖已交代（覆盖 {len(cov['covered'])} 项、"
                       f"另有 {len(cov['explained'] - cov['covered'])} 项以 not_tested 交代）")


def class_playbooks(ledger):
    """台账（web 资产）→ `{playbook: {"tested","not_tested"}}`（S31 取数）。"""
    out = {}
    for a in (ledger or {}).get("assets") or []:
        if is_mobile_type(a.get("type")):
            continue                                # 移动端走 MASVS，不在 ASVS 范围
        for kind, parts, _arr in class_entries(a.get("class_ledger")):
            rec = parse_class_entry(kind + ":" + "|".join(str(x) for x in parts))
            pb = (rec or {}).get("playbook") or ""
            if not pb:
                continue
            out.setdefault(pb.lower(), set()).add(kind)
    return out



def _host_in_scope(host, toks):
    """授权域判定：仅 exact 或点号分隔的真子域（**子串包含不算**——`notcorp.example.com`
    不得因尾缀是 `corp.example.com` 而放行；`corp.example.com.evil.com` 同理）。"""
    h = (host or "").strip().lower().split()[0] if (host or "").strip() else ""
    for t in toks:
        t = (t or "").strip().lower()
        if not t:
            continue
        t0 = t.lstrip("*.").rstrip("/")
        if h == t0 or h.endswith("." + t0):
            return True
    return False


def load_ledger(d):
    """读 <sec_todo 目录>/ledger.json；不存在返回 None。"""
    f = Path(d) / LEDGER_FILE
    if not f.exists():
        return None
    return json.loads(f.read_text(encoding="utf-8"))


def save_ledger(d, ledger):
    f = Path(d) / LEDGER_FILE
    f.write_text(json.dumps(ledger, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return f


def _row_blob(row):
    """一行的可读文本（对象 + 各角色格 + 行级证据）——S3 指纹判定的比对域。"""
    parts = [row.get("obj") or ""]
    for c in (row.get("cells") or {}).values():
        if isinstance(c, dict):
            parts.append(str(c.get("state") or ""))
            if c.get("evidence"):
                parts.append(str(c["evidence"]))
        else:
            parts.append(str(c))
    if row.get("evidence"):
        parts.append(str(row.get("evidence")))
    return " ".join(parts)


def asset_text_lines(a):
    """结构化资产 → 可供行级文本判据使用的「行」列表（E23 ↔ S25 共用比对域）。

    结构化台账没有 Markdown 的原始行，若在 S 段另写一套「从字段拼文本」的规则，
    就会与 E 段（直接读原文行）判出不同结论——**同一条纪律两套实现必漂移**。
    故此处只做**行还原**（把各结构化字段按行拼回文本），判定逻辑本身仍走
    `cli_tool_candidate_lines` / `cli_browser_fp_lines`（与 E 段同一份实现）。

    还原的行 = 矩阵行（对象+格+证据）· CP5 条目 · 序列条目 · 类台账条目 · 散文
    （pre/post 各段原文 + 矩阵前后散文）· 基线原文。
    """
    lines = []
    for r in (a.get("matrix") or []):
        lines.append(_row_blob(r))
    for e in (a.get("cp5") or []):
        lines.append(" ".join(str(e.get(k) or "") for k in
                              ("obj", "source", "hypothesis", "chain", "status")))
    for s in (a.get("sequences") or []):
        lines.append(" ".join(str(s.get(k) or "") for k in ("name", "steps", "observation")))
    for e in (a.get("systemic") or []):
        lines.append(" ".join(str(e.get(k) or "") for k in
                              ("cls", "target", "conclusion", "evidence")))
    cl = a.get("class_ledger") or {}
    for e in (cl.get("tested") or []) + (cl.get("not_tested") or []):
        lines.append(class_line(e))
    for ln in (a.get("pre_matrix") or []) + (a.get("post_matrix") or []):
        lines.append(str(ln))
    for v in (a.get("sec_raw") or {}).values():
        for ln in ((v or {}).get("pre") or []) + ((v or {}).get("post") or []):
            lines.append(str(ln))
    for ln in (a.get("baseline_raw") or []):
        lines.append(str(ln))
    if a.get("revisit"):
        lines.append(str(a["revisit"]))
    if a.get("ab_test"):
        lines.append(str(a["ab_test"]))
    return lines


def _cell(row, role):
    c = (row.get("cells") or {}).get(role)
    if isinstance(c, dict):
        return c
    return parse_cell(c)


def validate(ledger, ctx=None):
    """结构化台账校验 → [{level, code, msg}]。

    S1 结构与必填 · S2 状态枚举 · S3 已判定格指纹 · S4 写端点三态出口 ·
    S5 未测原因承接 · S6 类台账 playbook · S7 授权范围 · S8 覆盖率上限 ·
    S9 靶子行为基线 · S10 系统性横向类 · S11 序列/状态机（高价值）·
    S12 假设/CP5 表外条目质量 · S13 预判凭证（通道 B 计数 + 语义启发）·
    S14 能力升级轮回访 · S15 证据交叉核验 · S16 第二身份证据 ·
    S17 写端点格方法标记 + 指纹复用矛盾 · S18 findings 结论闭环 ·
    S19 假设命中率闭环（假设 ↔ finding 双向可追）· S20 共享面簇（跨资产系统性面）·
    S21 种子包「该有而没写」（scope×tier 路由的形态覆盖 WARN）。

    （原 E0/E2/E22 在结构化后**结构性消失**：无 Markdown 结构可错、清单与段源于
      同一列表、级别只有一个字段——不是移植，是塌缩。）

    跨文件项（S15/S18）需要目录上下文：`ctx={"dir": Path, "evidence_items": [...]}`；
    未提供时按「无外部证据/无 findings 文件」处理（不静默降级为 PASS，见各项注释）。
    """
    out = []

    def A(lvl, code, msg):
        out.append({"level": lvl, "code": code, "msg": msg})

    if ledger.get("schema") != LEDGER_SCHEMA:
        A("FAIL", "S1", f"ledger.schema 应为 {LEDGER_SCHEMA}，实为 {ledger.get('schema')!r}")
    scope = ledger.get("authorized_scope") or []
    if not scope:
        A("WARN", "S1", "缺 authorized_scope（授权范围）——越界守卫 S7 无从判定")
    # A′ 分诊列（原 E2 附带项）：清单须有「优先级」列，主循环据其取资产而非按 recon
    # 输出顺序——否则测谁取决于枚举顺序，最高危面可能排最后。结构化后判据是
    # `todo_cols` 字段（不依赖 Markdown 表头），故由 S 段接手、E2 对同项不再判。
    if ledger.get("todo_cols") is not None and "优先级" not in ledger["todo_cols"]:
        A("WARN", "S1", "资产待办清单 表头无「优先级」列——A′ 分诊阶段须给跨资产排序"
                        "（高危类型×暴露面×业务价值），主循环按优先级取资产，"
                        "避免按 recon 输出顺序平均用力")
    assets = ledger.get("assets") or []
    if not assets:
        A("FAIL", "S1", "assets 为空——无资产可校验")
        return out
    seen_host = set()
    for a in assets:
        _validate_asset(a, scope, seen_host, A, ledger)
    _validate_cross(ledger, ctx or {}, A)
    return out


def _iter_strings(obj):
    """递归取 JSON 结构里的全部字符串（req# 比对域用）。"""
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _iter_strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _iter_strings(v)


def _ledger_req_ids(ledger):
    """台账内出现的全部 req#N —— **渲染域**（assets 子树 = coverage.md 的输入）口径。

    原实现只扫矩阵格的 `state`/`evidence`：落在**其他子段**的指纹全看不见（实测 src8
    CP5 行写着「req#26 vs req#29 对比」，findings 引 req#29 → 被判「挂到未入账证据」
    假 FAIL）。legacy E20 是拿 findings.md 对 **coverage.md 全文**比，故此处等价位 =
    「所有会渲染进 coverage.md 的字段」，即 assets 子树的全部字符串。
    """
    return expand_req_ids(" ".join(_iter_strings({"assets": ledger.get("assets") or []})))


def _evidence_req_ids(items):
    """证据导出的 reqId 集（含 fpLine 内嵌 req#N）。"""
    s = set()
    for it in items or []:
        if not isinstance(it, dict):
            continue
        for k in ("reqId", "reqid", "id"):
            v = it.get(k)
            if isinstance(v, int):
                s.add(v)
            elif isinstance(v, str) and v.strip().isdigit():
                s.add(int(v.strip()))
        s |= expand_req_ids(str(it.get("fpLine") or ""))
    return s


def unwrap_evidence(data):
    """解包证据导出，返回 `(items | None, inner)`。**证据读取的唯一真相源。**

    实测 secbrowser 的 `evidence.export` 有两种落盘形态，且**都在真实台账里出现过**：
      - JSON-RPC 信封 `{jsonrpc, id, result: {items: [...]}}`（src6 / src7 是这种）
      - 扁平 `{count, host, items: [...]}`（src8 / pika39 是这种）
    只认顶层 `items` 的实现对信封形态**静默返回空集**——S15/S18/S20 在 src6/src7 上
    因此整段不生效（门禁静默降级，比误报危险）。此处集中解包，`evidence_recheck` 亦复用。
    """
    if isinstance(data, dict) and isinstance(data.get("result"), (dict, list)):
        inner = data["result"]
        if isinstance(inner, dict):
            for k in ("items", "evidences", "records", "packets"):
                if isinstance(inner.get(k), list) and inner[k]:
                    return inner[k], inner
            return None, inner
        return (inner if isinstance(inner, list) else None), inner
    if isinstance(data, dict):
        for k in ("items", "evidences", "records", "packets"):
            v = data.get(k)
            if isinstance(v, list) and v:
                return v, data
        return None, data
    return (data if isinstance(data, list) else None), data


def find_evidence_items(dir_path):
    """在 `<dir>/<raw 子目录>` 扫描证据导出（.json + .txt），返回合并后的 items 列表
    （找不到返回 []）。

    只认「结构像证据导出」的文件：判定委托 `evidence_recheck.looks_like_evidence`
    （E13↔D1↔S15 单一实现——命名约定或内容结构，含 evidence/export/证据 或
    items/fpLine 结构）。json 经 `unwrap_evidence` 解包后须得非空数组且元素含
    `reqId`/`fpLine`；txt 走 `load_evidence` 逐行抽 fpLine（secbrowser fp/curl
    导出形态）。**原实现只扫 .json**：纯 txt 导出的台账（src6/src7 真形）在
    S15 判「无导出」而 E13 能对账——E⊆S 对等裂口（v20 修）。读取用 `utf-8-sig`
    ——实测 src6 的导出带 BOM，`utf-8` 直读会让 json.loads 抛错而被 except
    静默吞掉。
    """
    try:
        import evidence_recheck as _evr
    except ImportError:                                        # pragma: no cover
        _evr = None
    root = Path(dir_path)
    if not root.is_dir():
        return []
    files = sorted(root.glob("*.json")) + sorted(root.glob("*.txt"))
    if (root / "raw").is_dir():
        files += sorted((root / "raw").glob("*.json")) + sorted((root / "raw").glob("*.txt"))
    out = []
    for p in files:
        if p.name == LEDGER_FILE:
            continue
        try:
            text = p.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            continue
        if _evr is not None and not _evr.looks_like_evidence(p):
            continue
        if p.suffix.lower() == ".json":
            try:
                obj = json.loads(text)
            except Exception:                                  # noqa: BLE001
                continue
            cand, _inner = unwrap_evidence(obj)
            if cand and any(isinstance(x, dict) and ("reqId" in x or "fpLine" in x)
                            for x in cand):
                out.extend(cand)
        else:
            # txt：逐行抽 fpLine（load_evidence 已处理 utf-8-sig 与形态容错），
            # 转成与 json 分支同构的 items（reqId + fpLine），供 _evidence_req_ids 提取。
            if _evr is None:
                continue
            try:
                ev, _meta = _evr.load_evidence(p)
            except Exception:                                  # noqa: BLE001
                continue
            for rid in (ev or {}):
                out.append({"reqId": rid, "fpLine": "req#%s" % rid})
    return out


# --- 外部 recon 清单（S36「资产可追溯」的判据原语） -------------------------
# 上游纪律（§5.5 / CP0）是「资产清单只能来自 sec-recon，禁止自造猜词表」——这是
# 历史上最贵的一次漏测（自拼 `<sub>.{根域}` 结构上生成不出三级域，漏掉匿名可拉的
# 镜像仓库）。但此前它只是文字：台账里多写一个 host，与真实枚举来的 host 在结构上
# 完全同形，任何单账判据都看不出来。
# 用真实数据校准过再落判据：5 份台账 25 个 host，除本地靶场外全部命中 recon 清单
# （2963 host），故「host ∉ 清单」是强信号而非噪声源。
PRIVATE_HOST_RE = re.compile(
    r"^(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|::1)$",
    re.I)
# CP0 允许「recon 外的补充枚举」，但要求**显式**。契约型标记优先匹配（整词），
# 不被 note 里的自由叙述抢走（如「与 recon 结果一致」不该被当成豁免）。
RECON_EXEMPT_RE = re.compile(
    r"recon\s*外|recon[- ]exempt|补充枚举|手工指定|人工补充|二次枚举|"
    r"自建靶场|本地靶场|非客户(?:域|资产)")
RECON_STALE_DAYS = 30


def find_recon_hosts(start_dir, max_up=5):
    """上溯找 sec-recon 产出（`资产待办清单*.json`）→ `(hosts, scan_time, paths)`。

    落点不固定（`recon_todo/`、项目根、轮次目录同级都出现过），故按**文件名形态**找
    而不是硬编码路径；同一层找到就不再上溯（避免把上一轮项目的清单当本轮基线）。
    找不到返回 `(set(), None, [])` —— 由调用方决定报什么，**不在此处静默**。
    """
    if start_dir is None:
        return set(), None, []
    try:
        d = Path(start_dir).resolve()
    except OSError:
        return set(), None, []
    cands = []
    for _ in range(max_up + 1):
        for pat in ("recon_todo/*.json", "*资产待办清单*.json",
                    "recon*/资产待办清单*.json"):
            cands.extend(sorted(d.glob(pat)))
        if cands:
            break
        if d.parent == d:
            break
        d = d.parent
    hosts, times, paths = set(), [], []
    for p in {x.resolve() for x in cands}:
        try:
            raw = json.loads(p.read_text(encoding="utf-8-sig"))
        except Exception:                                    # noqa: BLE001
            continue
        if not isinstance(raw, dict):
            continue
        found = 0
        for k in ("high_value", "low_value", "skipped", "mobile_assets"):
            for it in raw.get(k) or []:
                h = str((it or {}).get("host") or "").strip().lower()
                if h:
                    hosts.add(h)
                    found += 1
        if not found:
            continue                                        # 不是 recon 清单，别污染时效
        paths.append(p)
        st = str((raw.get("meta") or {}).get("scan_time") or "").strip()
        if st:
            times.append(st)
    times.sort()
    return hosts, (times[-1] if times else None), paths


def recon_age_days(scan_time, now=None):
    """`scan_time` → 距今天数；解析不出返回 None（由调用方报「时效不可算」）。"""
    if not scan_time:
        return None
    txt = str(scan_time).strip().replace("/", "-")
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            t = datetime.datetime.strptime(txt, fmt)
        except ValueError:
            continue
        base = now or datetime.datetime.now()
        return (base - t).days
    return None


def evidence_url_hosts(items):
    """证据 items → 请求 host 集合（`url` 字段 + `fpLine` 里的 URL 两种形态）。

    为什么要两种形态：导出实测有三种——① JSON 带 `url` 字段（pikachu39）
    ② 指纹行 `curl "URL" → 200 req#N reqhash:…`（src6/src7/src8，四份真实台账里占多数）
    ③ 只有 `req#N` 的摘要（src9）。只认 ① 会让多数真实台账「零 host」→ 判据恒不触发
    （与「判据没执行 ≡ 判据通过」同族）。
    """
    hosts, with_host = set(), 0
    for it in items or []:
        raw = str(it.get("url") or "") or str(it.get("fpLine") or "")
        got = False
        for m in re.finditer(r"https?://[^\s\"'<>\\)]+", raw):
            h = re.sub(r"^https?://", "", m.group(0), flags=re.I).split("/")[0]
            h = h.split("@")[-1].split(":")[0].strip().lower()
            if h:
                hosts.add(h)
                got = True
        with_host += 1 if got else 0
    return hosts, with_host


def _validate_cross(ledger, ctx, A):
    """S15 证据交叉核验（原 E13）· S18 findings 结论闭环（原 E20）· S36 资产可追溯（原 CP0）。"""
    # ---- S15 台账 req# ↔ 证据导出交叉 ----
    items = ctx.get("evidence_items")
    if items is None and ctx.get("dir") is not None:
        items = find_evidence_items(ctx["dir"])
    ledger_reqs = _ledger_req_ids(ledger)
    if items:
        ev = _evidence_req_ids(items)
        orphans = sorted(ledger_reqs - ev)
        if orphans:
            A("FAIL", "S15", f"台账引用但证据导出中不存在：{orphans[:8]}"
                             f"（共 {len(orphans)} 个）——孤儿指纹，结论挂在不存在的证据上")
        else:
            A("PASS", "S15", f"台账 {len(ledger_reqs)} 个 req# 全部见于证据导出（{len(items)} 条）")
    elif ledger_reqs:
        # S15 分级（v20，与 E13 对等）：台账含 [x]（完成态）资产时无导出 = FAIL——
        # 「测透」声明的指纹必须可交叉验证（治上游 #54「path 不落盘」暴露的盲区：
        # 无门禁检查被引用证据文件是否存在，带着零对账证据即可标完成态）。
        # 非 [x] 维持 WARN（进行中资产尚未落盘属预期）；零 req# 引用不凭空索要。
        has_x = any((a.get("status") or "") == "[x]" for a in (ledger.get("assets") or []))
        if has_x:
            A("FAIL", "S15", f"台账含 [x]（完成态）资产且引用 {len(ledger_reqs)} 个 req# "
                             f"但未找到证据导出文件——完成态声明的指纹必须可对账："
                             f"evidence.export 后自行落盘 items（path 参数不落盘是上游"
                             f"已知问题），或降资产状态")
        else:
            A("WARN", "S15", f"台账引用 {len(ledger_reqs)} 个 req# 但未找到证据导出文件——"
                             f"交叉核验无法完成（缺导出时不得当 PASS，须自行落盘 items；"
                             f"标 [x] 前必须落盘，否则 FAIL）")

    # ---- S18 findings 结论闭环 ----
    fnds = ledger.get("findings") or []
    viol_hosts = []
    for a in ledger.get("assets") or []:
        rls = a.get("roles") or DEFAULT_ROLES
        if any(classify_state(_cell(row, r)["state"]) == "VIOLATED"
               for row in (a.get("matrix") or []) for r in rls):
            viol_hosts.append(a.get("host") or "?")
    for f in fnds:
        fp = " ".join([str(f.get("fingerprint") or ""), str(f.get("evidence") or "")])
        if re.search(r"req#\d+", fp) and not has_strict_fp(fp):
            A("FAIL", "S18", f"finding {f.get('id')} 引用 req# 但无 hash"
                             f"（严格指纹口径同 S3/E4/D0：须 req#N + sha256/reqhash 或 curl 块）")
        miss = sorted(expand_req_ids(fp) - ledger_reqs)
        if ledger_reqs and miss:            # 台账侧无 req# 时不判子集（与 E20 同守卫）
            A("FAIL", "S18", f"finding {f.get('id')} 引用 req# {miss} ∉ 台账 req# 集"
                             f"——结论挂到未入账证据")
    if viol_hosts and not fnds:
        # 「结论快照整份没落盘」与「落盘了但零条目」是两回事：前者是文件缺失（可能与
        # 本轮无 finding 的正常态混淆）→ WARN；后者是写了个空壳 → FAIL。缺这一区分会
        # 把「本轮没建 findings.md」判成 FAIL，与 legacy E20 的 WARN 口径冲突。
        present = ledger.get("fnd_present")
        if present is None:
            present = bool(fnds)
        if present:
            A("FAIL", "S18", f"台账有 VIOLATED 格（{'、'.join(viol_hosts[:3])}）"
                             f"但 findings 无任何条目——VIOLATED 必须对应 finding（结论快照）")
        else:
            A("WARN", "S18", f"台账有 VIOLATED 格（{'、'.join(viol_hosts[:3])}）"
                             f"但无 findings 快照——结论未落盘（跨会话必丢，须补 findings.md）")

    # ---- S29 finding 的分类坐标（CWE / CVSS 向量）----
    # 病灶：分类只以中文自由文本存在于「类型」列（实测 11 条 finding 仅 1 条带 CWE、
    # 0 条带 CVSS），报告无法被任何工具消费、跨项目不可比。判据只查**形态**（编号是否
    # 合法 / 向量是否完整），不判「该填什么」——加固项、观测事实本无对应 CWE，写 `—`
    # 即显式声明，不算缺失。列不存在时不判形态（历史台账 8 列，渲染往返保真），
    # 但仍提示迁列：缺 `CVSS向量` 列按「严重度只有中文档位」WARN；CWE 只在「类型」列
    # 里已出现编号痕迹时 WARN（有痕迹才逼迁列，无痕不索要）。
    fnd_col_fields = {FND_COL_FIELDS.get((c or "").strip()) for c in (ledger.get("fnd_cols") or [])}
    has_cwe_col = "cwe" in fnd_col_fields
    has_cvss_col = "cvss" in fnd_col_fields
    if fnds:
        if has_cwe_col:
            bad_cwe, miss_cwe = [], []
            for f in fnds:
                r = parse_cwe(f.get("cwe"))
                if r["malformed"]:
                    bad_cwe.append(f"{f.get('id')}（`{r['malformed'][0]}`）")
                elif not r["ids"] and not r["explicit_none"]:
                    miss_cwe.append(str(f.get("id") or "?"))
            if bad_cwe:
                A("FAIL", "S29", f"CWE 列形态非法：{'、'.join(bad_cwe)}——"
                                 f"须为 `CWE-<数字>`（多个用 `、` 分隔）；无对应编号写 `—` 显式声明")
            if miss_cwe:
                A("WARN", "S29", f"{len(miss_cwe)}/{len(fnds)} 条 finding 的 CWE 为空"
                                 f"（{('、'.join(miss_cwe[:5]))}{'…' if len(miss_cwe) > 5 else ''}）"
                                 f"——填编号，或写 `—` 声明无对应类（留空不等于声明）")
        else:
            legacy = [str(f.get("id") or "?") for f in fnds
                      if CWE_RE.search(str(f.get("kind") or ""))]
            if legacy:
                A("WARN", "S29", f"CWE 编号写在「类型」列自由文本里"
                                 f"（{'、'.join(legacy[:5])}{'…' if len(legacy) > 5 else ''}）"
                                 f"——机器不可消费；findings 表加 `CWE` 列后即可结构化"
                                 f"（无对应类写 `—`）")
        if has_cvss_col:
            err, miss_cvss = [], []
            for f in fnds:
                r = parse_cvss(f.get("cvss"))
                fid = str(f.get("id") or "?")
                if r["bare_score"]:
                    err.append(f"{fid} 是裸分数 `{str(f.get('cvss')).strip()[:12]}`——"
                               f"分数依赖具体环境不可审计，须给向量（`CVSS:4.0/AV:…` 或 `CVSS:3.1/…`）")
                elif r["malformed"]:
                    err.append(f"{fid} 不是合法向量（`{r['malformed'][0]}`）")
                elif r["missing"]:
                    err.append(f"{fid} 向量缺基指标 {'/'.join(r['missing'])}"
                               f"（CVSS:{r['version']} 须含 "
                               f"{'/'.join(CVSS_BASE_METRICS.get(r['version'], ())) }）")
                elif not r["vector"] and not r["explicit_none"]:
                    miss_cvss.append(fid)
            if err:
                A("FAIL", "S29", "CVSS 向量形态非法：" + "；".join(err[:4]) +
                                 (f"（共 {len(err)} 条）" if len(err) > 4 else ""))
            if miss_cvss:
                A("WARN", "S29", f"{len(miss_cvss)}/{len(fnds)} 条 finding 的 CVSS 为空"
                                 f"（{('、'.join(miss_cvss[:5]))}{'…' if len(miss_cvss) > 5 else ''}）"
                                 f"——填向量，或写 `—` 声明不打分")
        else:
            A("WARN", "S29", f"{len(fnds)} 条 finding 无 `CVSS向量` 列——严重度只有中文档位"
                             f"（跨项目不可比、无法按同环境重算）；findings 表加该列即启用形态校验")

        # ---- S29 第二层：坐标**语义**一致性（形态合法 ≠ 坐标正确）----
        # 只报**跨两档以上**的档位矛盾：严重度是「初判」，±1 档属正常误差，`中低` 这类
        # 半档写法更要容忍；报得太密会把人逼成「一路 WARN 无视」，反而失去门禁意义。
        fam_bad, score_bad = [], []
        for f in fnds:
            fid = str(f.get("id") or "?")
            if has_cwe_col:
                fam = kind_cwe_conflict(f.get("kind"), f.get("cwe"))
                if fam:
                    fam_bad.append(f"{fid} 类型落在「{fam}」族、CWE 却写 "
                                   f"{'、'.join(parse_cwe(f.get('cwe'))['ids'])}")
            if has_cvss_col:
                sc = cvss_base_score(f.get("cvss"))
                sl = severity_level(f.get("severity"))
                if sc is not None and sl is not None:
                    lv = score_level(sc)
                    if abs(lv - sl) >= 2:
                        score_bad.append(
                            f"{fid} 向量算 {sc:.1f}（{SCORE_LEVEL_NAMES[lv]}）vs 初判"
                            f"「{str(f.get('severity') or '').strip()}」")
        if fam_bad:
            A("WARN", "S29", f"{len(fam_bad)} 条 finding 的类型与 CWE 不属同一漏洞族："
                             f"{'；'.join(fam_bad[:3])}"
                             f"{f'（共 {len(fam_bad)} 条）' if len(fam_bad) > 3 else ''}"
                             f"——两者中至少一个是错的；CWE 无对应类时写 `—`（本条判据据此放行）")
        if score_bad:
            A("WARN", "S29", f"{len(score_bad)} 条 finding 的 CVSS 分值与严重度档位跨两档以上："
                             f"{'；'.join(score_bad[:3])}"
                             f"{f'（共 {len(score_bad)} 条）' if len(score_bad) > 3 else ''}"
                             f"——向量是确定函数，分值与档位必须自洽（改档位或改向量，"
                             f"两者不能各说一套）")

    # ---- S30 复测态（五态不可混 + 声称复测须有锚点）----
    # 「已修复」≠「未修复」≠「已复现」：把「因为出了别的 bug 就把原 finding 记为已修复」
    # 是记账错误，会让旧洞活过审计。「已复现」隐含历史（上轮修过），须显式指向旧轮。
    if fnds and "retest" in fnd_col_fields:
        bad_state, no_anchor, no_hist = [], [], []
        for f in fnds:
            fid = str(f.get("id") or "?")
            st = classify_retest(f.get("retest"))
            if st == "?":
                bad_state.append(f"{fid}（`{str(f.get('retest'))[:14]}`）")
                continue
            if not st or st == "未复测":
                continue
            # 锚点只看**复测单元格本身**：finding 的 `fingerprint` 是**发现时**的证据，
            # 不是复测时的证据——借用它等于「有 finding 就算复测过」，本项直接形同虚设。
            if retest_needs_anchor(st) and not hyp_has_action_anchor(str(f.get("retest") or "")):
                no_anchor.append(f"{fid}→{st}")
            if st == "已复现" and not RETEST_HISTORY_RE.search(str(f.get("retest") or "")):
                no_hist.append(fid)
        if bad_state:
            A("FAIL", "S30", f"复测态不在值域 {'/'.join(RETEST_STATES)}：{'、'.join(bad_state)}"
                             f"——五态不可混（已复现 = 上轮修过这轮又出现，不等于未修复）")
        if no_anchor:
            A("FAIL", "S30", f"复测结论无锚点：{'、'.join(no_anchor[:5])}"
                             f"（共 {len(no_anchor)} 条）——声称复测过须带 `req#N`+hash 或 curl 块，"
                             f"否则「修了/没修」不可复核")
        if no_hist:
            A("WARN", "S30", f"复测态为「已复现」但未指向旧轮：{'、'.join(no_hist[:5])}"
                             f"——「复现」须写明是哪一轮的哪次修复被推翻（写「上轮/前轮」+ 依据）")
    elif fnds:
        # 无 `复测` 列时**不静默放行**：历史上 8/10 列的表头确实没有该列（首轮也无所谓复测，
        # 加列会变成全表 `未复测` 的噪声）。但一旦有人在**状态**列里写了复测结论
        # （「已修复」「已复现」「部分修复」…），五态就被塞进了自由文本：既不可机检，
        # 也无法与「已验证」区分。此时必须要求加列——判据只在「出现了复测语义」时开火，
        # 首轮台账零噪声。
        implied = [str(f.get("id") or "?") for f in fnds
                   if RETEST_IN_STATUS_RE.search(str(f.get("status") or ""))]
        if implied:
            A("WARN", "S30", f"findings 状态列出现复测结论（{('、'.join(implied[:5]))}"
                             f"）但表无 `复测` 列——复测五态须落到独立列（"
                             f"{'/'.join(RETEST_STATES)}），写在状态列不可机检、"
                             f"且与「已验证」混为一谈")

    # ---- S19 假设命中率闭环（finding 侧 · 第 ⑤ 条重构）----
    # 命中率闭环要求「假设 ↔ finding」双向可追。假设侧（命中必须落 finding）在
    # `_validate_asset` 判；此处判 finding 侧：每条 finding 须交代它是否由某条假设命中而来
    # ——填假设 id，或显式写 `—`/`表外`（= 非假设驱动的探索性命中，合法）。**留空**才是问题：
    # 它让「命中率」的分母缺一块（既不算假设命中、也不算表外），产生无法归因的产出。
    # 与 S18 分工：S18 判 finding↔证据（结论挂在哪次请求），S19 判 finding↔假设（结论从哪条
    # 推理来）。prose 式预判无「状态」列 → 命中率不可计算，只发一条 ledger 级提示（不逐资产
    # 误报：实测 src6 会产 24 条结构性噪声）。
    hyps_all = [h for a in ledger.get("assets") or [] for h in asset_hypotheses(ledger, a)]
    if ledger.get("hyp_mode") == "prose":
        if hyps_all:
            A("WARN", "S19", "预判为散文式（无「状态」列）——假设命中率不可计算、"
                             "假设↔finding 闭链无从建立；改表格式"
                             "（假设编号|类型|URL|理由|来源(A/B)|状态）即可启用闭环")
    elif hyps_all:
        # 假设 id 全集（含簇级假设）：finding 的「关联假设」列引用不存在的编号 = **假闭链**
        # ——看着像归因了，实际没有任何假设承载这条产出，命中率分母与漏检归因两头都失真。
        known_hyp_ids = {str(h.get("id") or "").strip() for h in hyps_all}
        for c in ledger.get("clusters") or []:
            known_hyp_ids |= {str(h.get("id") or "").strip() for h in c.get("hypotheses") or []}
        known_hyp_ids.discard("")
        for f in fnds:
            kind = finding_hyp_cell_kind(f)
            if kind == "empty":
                A("WARN", "S19", f"finding {f.get('id')} 的「关联假设」列为空——"
                                 f"命中未归因（填假设 id，或显式写 `—` 表示非假设驱动的探索性命中）"
                                 f"，否则假设命中率分母缺一块、漏检无法归因到「哪条假设该有而没写」")
            elif kind == "broken":
                A("WARN", "S19", f"finding {f.get('id')} 的「关联假设」列 "
                                 f"`{str(f.get('hypotheses') or '')[:20]}` 非规范假设 id"
                                 f"（占位符未替换？）——未被纳入闭链")
            elif kind == "linked":
                dangling = sorted(r for r in finding_hyp_refs(f) if r not in known_hyp_ids)
                if dangling:
                    A("WARN", "S19", f"finding {f.get('id')} 引用的假设 "
                                     f"{'/'.join(dangling)} 在本轮假设表里不存在——"
                                     f"假闭链（看着归因了，实际没有假设承载这条产出）")

    # ---- S40 类级归因门禁（探索性命中的类级上界）----
    # S19 逐条守「finding 有没有交代归因」，但把 `—`/`表外` 当完全合法出口——于是
    # 一整类 finding 全写 `—` 也不报。靶场实测：pikachu39 召回率 100%（39/39），
    # 36 条 finding 中 17 条未归因（47.2%），brute-force/csrf/file-inclusion/ssrf
    # 四类**整类无假设**；补假设后的 pikachu_new 未归因降到 3/39（7.7%），
    # 但 file-upload 仍整类未归因。两个台账召回率完全一样，S19 一条都不报。
    # 探索性命中本身合法（playbook 枚举确实能扫到），故不禁止 `—`；但**整类**
    # 都靠枚举、没有一条假设承载，漏检时就无从归因到「哪条假设该有而没写」。
    # 无假设表时不判（S19 已有提示，避免重复噪声）。
    if ledger.get("hyp_mode") != "prose" and hyps_all and fnds:
        by_cls = {}
        for f in fnds:
            c = class_of_kind(f.get("kind"))
            n, un = by_cls.get(c, (0, 0))
            by_cls[c] = (n + 1, un + (finding_hyp_cell_kind(f) != "linked"))
        strong_hosts = {str(a.get("host") or "").strip().lower()
                        for a in (ledger.get("assets") or [])
                        if a.get("mode") == "strongest"}
        for c, (n, un) in sorted(by_cls.items()):
            # 单条未归因是探索性命中的正常形态；**整类 ≥2 条全未归因**才说明
            # 这一类从没人猜过——命中是枚举扫出来的，不是假设验证出来的。
            if n < 2 or un < n:
                continue
            fnd_hosts = {str(f.get("host") or "").strip().lower() for f in fnds
                         if class_of_kind(f.get("kind")) == c
                         and finding_hyp_cell_kind(f) != "linked"}
            hard = bool(fnd_hosts & strong_hosts)
            A("FAIL" if hard else "WARN", "S40",
              f"类 `{c}` 的 {n} 条 finding 全部未归因（—/表外/空/非规范 id）——"
              f"整类命中不是假设驱动的（枚举扫出后补账），漏检时无从归因到"
              f"「哪条假设该有而没写」；补真实假设编号，或显式登记本类为"
              f"探索性命中并写明为何提不出假设"
              f"{'；最强模式承诺全量假设覆盖，故升 FAIL' if hard else ''}")
        un_total = sum(un for _, un in by_cls.values())
        # 类级门禁守「哪一类」，配比守「整体」——某类各剩 1 条未归因时类级不报，
        # 但过半命中不在假设覆盖内仍说明假设驱动名存实亡。
        if len(fnds) >= 5 and un_total / len(fnds) > 0.5:
            A("WARN", "S40",
              f"未归因命中 {un_total}/{len(fnds)}（{un_total / len(fnds):.0%}）——"
              f"过半命中不在假设表覆盖内，假设驱动名存实亡；"
              f"这些命中靠 playbook 枚举扫出，一旦漏检无法归因到任何一条猜测")

    # ---- S31 ASVS 章节覆盖 / S32 WSTG 类目覆盖（按章计数 + 零覆盖须有交代）----
    # 诉求是「按外部标准看还差哪些章」，不是「算全集差集」——哪一章不适用只能人判，
    # 机器只查「零覆盖的章有没有在类台账里记过 not_tested + reason」。聚合一条，
    # 不逐章报（十几章里必然有多章天然不适用，逐章报会淹没真信号）。
    # 两根标准轴（ASVS 章 / WSTG 类目）走**同一份机制**，只有映射表与措辞不同——
    # 两套实现必然漂移（本项目老病），故共用 `std_coverage` + `_emit_std`。
    _emit_std(A, std_coverage(ledger, load_asvs_map()), "S31", "ASVS", "asvs_map.json")
    _emit_std(A, std_coverage(ledger, load_wstg_map()), "S32", "WSTG", "wstg_map.json")

    # ---- S38 族扫冒充逐台深测（C 项 · 与 E26 同判据，原语 `family_clusters`）----
    # 病灶：N 台 host 用同一组探针路径横扫后逐台记进台账，就完成了「逐台深测」的
    # 表演。族扫结论对整族有效，但它没有单台专属的矩阵格与本机指纹——判据从探针
    # 元数据反算「路径集合完全相同」的簇，簇内 host 不得以单台 [x] 标完成（要么落成
    # 结构化簇让成员继承，要么各给本机专属矩阵）。无探针导出时**未判 ≠ 通过**。
    _s38dir = ctx.get("dir")
    if _s38dir is not None:
        _pd = Path(_s38dir) / "probe"
        _s38pairs = []
        for _f in (sorted(Path(_s38dir).glob("*.json"))
                   + (sorted(_pd.rglob("*.json")) if _pd.is_dir() else [])):
            _s38pairs += probe_url_pairs(_f)
        _s38cl = ledger.get("clusters") or []
        _clustered = {str(m).strip() for c in _s38cl for m in (c.get("members") or [])}
        _x_hosts = {str(a.get("host") or "").strip()
                    for a in ledger.get("assets") or [] if (a.get("status") or "") == "[x]"}
        _fams, _n_hosts = family_clusters(_s38pairs) if _s38pairs else ([], 0)
        if not _fams:
            if _x_hosts:
                A("WARN", "S38", "无探针导出可反算族扫簇（未判 ≠ 通过）——[x] 单台资产若"
                                 "实际是同一组路径批量扫出来的，须降为集群行 [~] 或补本机专属指纹")
        else:
            _bad = 0
            for _f in _fams:
                _hit = sorted((set(_f["hosts"]) & _x_hosts) - _clustered)
                if not _hit:
                    continue
                _bad += 1
                A("FAIL", "S38",
                  f"族扫冒充逐台深测：{len(_f['hosts'])} 台 host 的探针路径集合完全相同"
                  f"（{_f['n_paths']} 条），其中 {len(_hit)} 台标单台 [x] 且未挂任何簇"
                  f"（{'、'.join(_hit[:6])}{'…' if len(_hit) > 6 else ''}）——"
                  f"族扫对整族有效但不是逐台深测；落成结构化簇（成员继承）"
                  f"或给本机专属矩阵与指纹")
            if not _bad:
                A("PASS", "S38", f"探针反算 {len(_fams)} 个族扫簇"
                                 f"（共 {sum(len(_f['hosts']) for _f in _fams)} 台 / "
                                 f"{_n_hosts} 台 host），均未以单台 [x] 声明逐台深测")

    # ---- S20 共享面簇（第 ③ 条重构：跨资产系统性面从结构性不可见变可见）----
    # 判据：①成员须是真实资产 ②簇结论须有证据（SAFE/VIOLATED 走严格指纹；未测须有归因）
    # ③**簇级测一次、成员须继承**（`inherit:<簇名>`）——否则同一共享面在每个成员重复测，白费预算
    # ④**从证据反推**：同一响应体哈希出现在 ≥2 个主机却未被任何簇声明 → WARN（新增检测面）。
    hosts_all = {str(a.get("host") or "").strip() for a in ledger.get("assets") or []}
    clusters = ledger.get("clusters") or []

    # ---- S20 前置：备注已用散文声明「同簇」，结构化 `clusters` 里却没有这个成员 ----
    # 判据 ④ 的反推依赖证据里的响应体哈希；只导 txt、或没抓到两侧同路径时完全不触发，
    # 于是「作者自己在备注里写过同簇」这个**最硬的促声明信号**此前无人读取
    # （实测 src9：备注写「同簇」，`clusters` 为 None，S20 零输出）。
    # 这是不依赖证据导出的第二入口：散文声明即视为「已识别共享面」，须落成结构化簇。
    declared_members = {str(m).strip()
                        for c in clusters for m in (c.get("members") or [])}
    share_declared = []
    share_reviewed = set()      # note 写了「非同簇/无共享面」＝已走 CP8、结论是不同簇
    for a in ledger.get("assets") or []:
        host = str(a.get("host") or "").strip()
        note = str(a.get("note") or "")
        m = None
        for cand in CLUSTER_NOTE_RE.finditer(note):
            lead = note[max(0, cand.start() - 3):cand.start()]
            if any(neg in lead for neg in CLUSTER_NOTE_NEG):
                if host:
                    share_reviewed.add(host)   # 否定表述是**核查结论**，不是「没核查」
                continue                      # 「非同簇」「不是同一后端」不是声明
            m = cand
            break
        if m and host and host not in declared_members:
            share_declared.append((host, m.group(0)))
    if share_declared:
        sample = "、".join(f"{h}（{w}）" for h, w in share_declared[:3])
        A("WARN", "S20", f"资产备注已声明共享面（{sample}）但 `clusters` 未登记这些成员——"
                         f"CP8 要求把共享面落成簇并让成员标 "
                         f"`{CLUSTER_INHERIT_MARK}<簇名>`；否则同一共享面在每个成员各测一遍"
                         f"（预算浪费）或各漏一遍（系统性漏洞结构性不可见）")

    for i, c in enumerate(clusters):
        cname = str(c.get("name") or "").strip() or f"<未命名簇#{i + 1}>"
        kind = str(c.get("kind") or "").strip()
        mem = [str(m).strip() for m in (c.get("members") or []) if str(m).strip()]
        if not kind:
            A("FAIL", "S20", f"共享面簇 `{cname}` 缺 kind——共享面种类须 ∈ {list(CLUSTER_KINDS)}")
        elif kind not in CLUSTER_KINDS:
            A("WARN", "S20", f"共享面簇 `{cname}` 的 kind `{kind}` 不在枚举内"
                             f"（{list(CLUSTER_KINDS)}）——自由措辞无法归并同簇")
        unknown = [m for m in mem if m not in hosts_all]
        if unknown:
            A("FAIL", "S20", f"共享面簇 `{cname}` 成员 {'、'.join(unknown)} 不在资产清单内"
                             f"——簇必须由真实资产组成（否则是凭空的检测面）")
        if len(mem) < CLUSTER_MIN_MEMBERS:
            A("WARN", "S20", f"共享面簇 `{cname}` 只有 {len(mem)} 个成员"
                             f"（<{CLUSTER_MIN_MEMBERS}）——单主机不成「共享面」，"
                             f"应写进该资产段内的系统性横向类")
        concl = str(c.get("conclusion") or "").strip()
        if not concl:
            A("FAIL", "S20", f"共享面簇 `{cname}` 无 conclusion——簇级结论必须给"
                             f"（SAFE/VIOLATED/not_tested(reason:…)/out_of_scope(…)）")
        else:
            st = classify_state(concl)
            blob = " ".join([str(c.get("surface") or ""), str(c.get("fingerprint") or ""),
                             str(c.get("note") or "")])
            if st in {"SAFE", "VIOLATED"} and not has_strict_fp(blob):
                A("FAIL", "S20", f"共享面簇 `{cname}` 结论为 {st} 但无严格指纹"
                                 f"（req#N + sha256/reqhash 或 curl 块）——簇级结论同样要可重放")
            if st in UNTESTED_STATES and not re.search(r"[（(][^）)]{2,}[）)]", concl):
                A("WARN", "S20", f"共享面簇 `{cname}` 未测态 `{concl[:24]}` 未写归因"
                                 f"（括号内说明为什么/缺什么）")
        if not str(c.get("surface") or "").strip():
            A("WARN", "S20", f"共享面簇 `{cname}` 缺 surface——须写明共享的是什么面"
                             f"（未知路径兜底 / WAF 规则 / SSO 会话域 / 桶策略 / 构建流水线）")
    # 继承闭环：簇已判定而成员 0 处标注继承
    inherit_refs = cluster_inherit_refs(ledger)
    for c in clusters:
        cname = str(c.get("name") or "").strip()
        if not cname:
            continue
        if classify_state(str(c.get("conclusion") or "")) in {"SAFE", "VIOLATED"} \
                and cname not in inherit_refs:
            A("WARN", "S20", f"共享面簇 `{cname}` 已给结论但无成员标注 `{CLUSTER_INHERIT_MARK}{cname}`"
                             f"——簇级测一次即可，成员未继承会让同一共享面在每台主机重复测"
                             f"（跨资产系统性面白花预算）")
    # 从证据反推：跨主机同路径同响应体 → 疑似共享簇未声明（新增检测面）
    #
    # **判据三条同时成立**（第 ③ 条重构的「凭空新增检测面」，须防两类伪等价）：
    #   ① **同一路径** 逐字节同哈希（只看哈希不看路径会把「各主机默认页相同」当共享层）；
    #   ② 该哈希在**每台参与主机上都只对该路径出现**——否则它就是该主机的**万能兜底页**
    #      （pcs3 对 `/css/` 与 `/nonexistent-canary-xyz.txt` 同哈希），
    #      「openresty / nginx 同款默认 404 页逐字节相同」是伪等价（跨主机比哈希无意义）；
    #   ③ 排除退化哈希（空体 `e3b0c442…`）、`failed` 未采到响应体的条目，
    #      以及**非成功状态码**（4xx/5xx/3xx）。
    #      5xx 尤其要排：同一网关对多主机齐刷刷回 502 时响应体必然逐字节相同
    #      （网关自己的错误页），那是「网关是个公共组件」的事实，不是「这些资产共享
    #      同一套后端服务」的证据——按共享面簇处理只会产生假 WARN，把人引到错误方向。
    #      4xx 同理（各站同款 404 模板）。
    #      3xx 是**仓库里已有的真实误报来源**：pikachu39 上 13 条登录页 302 的响应体
    #      是「跳网站根」的通用跳转页，只要两台主机共用同一登录框架（同一套 CMS），
    #      302 体就逐字节相同 —— 这不是共享后端漏洞面。原判据「只认 2xx」正是为此。
    #      老台账没有 `status` 键时按「未知」放行，不新增排除（避免历史结论翻盘）。
    # 判据 ② **由证据自身导出**（同一主机同一哈希命中 ≥2 条不同路径 ⇒ 兜底），
    # 不依赖 canary 词表猜路径——形态守卫优先于词表匹配。
    items = ctx.get("evidence_items")
    if items is None and ctx.get("dir") is not None:
        items = find_evidence_items(ctx["dir"])
    if items:
        # 先建每主机的「哈希 → 路径集」基线，供判据 ② 使用
        host_sha_paths = {}
        rows = []
        for it in items:
            if not isinstance(it, dict):
                continue
            sha = str(it.get("respSha256") or "").strip().lower()
            loc = evidence_host_path(it)
            if not sha or sha == EMPTY_BODY_SHA256 or it.get("failed") or not loc:
                continue
            if not _is_success_status(it.get("status")):
                continue
            h, path = loc
            if h not in hosts_all:
                continue
            host_sha_paths.setdefault(h, {}).setdefault(sha, set()).add(path)
            rows.append((path, sha, h))

        def _is_catchall(host, sha):
            """该主机是否对同一哈希返回过 ≥2 条不同路径（万能兜底页/默认页）。"""
            return len(host_sha_paths.get(host, {}).get(sha, ())) >= 2

        by_path_sha = {}
        for path, sha, h in rows:
            by_path_sha.setdefault((path, sha), set()).add(h)
        for (path, sha), hs in sorted(by_path_sha.items()):
            if len(hs) < 2:
                continue
            if any(_is_catchall(h, sha) for h in hs):
                continue                      # 判据 ②：任一方是兜底页即伪等价
            group = sorted(hs)
            same_cluster = any(
                len(set(group) & {str(m).strip() for m in (c.get("members") or [])}) >= 2
                for c in clusters)
            if same_cluster:
                continue
            A("WARN", "S20", f"疑似共享簇未声明：{'、'.join(group)} 对**同一路径** `{path}` 响应体"
                             f"逐字节同哈希（{sha[:16]}…）且该哈希在各方主机上只对该路径出现"
                             f"（非默认兜底页）——疑似同一网关/边缘/后端层服务多主机名，"
                             f"跨资产系统性漏洞**结构性不可见**；须声明 `clusters` 并标 "
                             f"`{CLUSTER_INHERIT_MARK}<簇名>`")

    # ---- S20 出口：CP8「未判」与「判过、无共享面」必须可辨 ----
    # CP8 是**清单级**检查点：清单里出现第 2 台主机时就该问一句「这几台是不是同一个
    # 网关/同一套认证/同一个桶」。但 S20 此前只有三个入口——有 `clusters`、note 写了
    # 同簇、证据里出现跨主机同路径同哈希。三者都不成立时零输出，于是「已核查、确实无
    # 共享面」与「压根没做这一步」在输出上完全等价（都是零 S20 行 + 结论 FAIL 0）。
    # 实测：src6（8 资产）/ src7（3）/ src8（6）的 `clusters` 全为空、note 无共享面
    # 表述、S20 零输出——其中 src8 的 `ipgkms` 根 302 → `ipgpassport` 的 CAS 是**白盒
    # 可见**的认证/SSO 共享面（CP8 列举的首要形态），没有一处提示。
    # 出口穷尽（合规也给输出）：
    #   公网资产 < 2 → PASS 不适用（单主机/纯私网不成「跨资产共享面」）·
    #   有簇 → PASS 已逐簇校验（前面逐簇判过）·
    #   无簇但 note 有否定声明（非同簇/无共享面）→ PASS 已核查 ·
    #   无簇且无任何核查痕迹 → WARN「未判」（不是「无共享面」）+ 两种可执行收尾。
    ext_hosts = sorted({
        str(a.get("host") or "").strip()
        for a in ledger.get("assets") or []
        if str(a.get("host") or "").strip()
        and not PRIVATE_HOST_RE.match(str(a.get("host") or "").strip())
    })
    if len(ext_hosts) < 2:
        A("PASS", "S20", f"公网资产 {len(ext_hosts)} 个——单主机不成「跨资产共享面」，"
                         f"CP8 不适用（本地/私网与单资产场景，不是跳过）")
    elif clusters:
        A("PASS", "S20", f"{len(clusters)} 个共享面簇已逐簇校验"
                         f"（{len(ext_hosts)} 个公网资产）")
    elif share_reviewed:
        A("PASS", "S20", f"{len(ext_hosts)} 个公网资产，note 已核查并判定**非同簇**"
                         f"（{'、'.join(sorted(share_reviewed)[:3])}"
                         f"{' 等' if len(share_reviewed) > 3 else ''}）——"
                         f"CP8 已走、结论是无共享面")
    else:
        A("WARN", "S20", f"{len(ext_hosts)} 个公网资产但既无 `clusters`、也无任何共享面"
                         f"核查记录——CP8 **未判**（不是「无共享面」）。多台主机常共享同一"
                         f"网关/WAF 规则、同一 SSO 会话域、同一对象存储桶或同一条构建流水线："
                         f"不核查就会「同一共享面在每台各测一遍」（预算白花）或"
                         f"「一处配置错、全部主机受影响」的系统性漏洞无处承载。"
                         f"收尾二选一：①在 `clusters` 声明簇并让成员标 "
                         f"`{CLUSTER_INHERIT_MARK}<簇名>`；②在相关资产 note 写明"
                         f"「与 X 非同簇／无共享面」及依据（响应体哈希、证书、SSO 域）")

    # ---- S19 簇级假设闭环（第 ⑤ 条：跨资产假设与资产假设同判据，按簇执行一次）----
    # 「这几台共用一个认证网关」的假设挂在簇上（`clusters[].hypotheses`）后，六条
    # 不变量一条都不能少——否则簇级假设成了**闭环豁免区**（写了不用终结、命中了
    # 不用落 finding）。编号唯一性跨作用域校：命中率合计只计一次（见
    # hyp_hitrate.analyse），簇级与资产级编号相撞会重复计入。
    if ledger.get("hyp_mode") != "prose":
        asset_ids = set()
        for a in ledger.get("assets") or []:
            for h in asset_hypotheses(ledger, a):
                hid = str(h.get("id") or "").strip()
                if hid:
                    asset_ids.add(hid)
        seen_cluster_ids = set(asset_ids)
        for i, c in enumerate(clusters):
            chyps = c.get("hypotheses") or []
            if not chyps:
                continue
            cname = str(c.get("name") or "").strip() or f"<未命名簇#{i + 1}>"
            mem = [str(m).strip() for m in (c.get("members") or [])]
            # 任一成员已标 [x] → 该簇的假设闭环按 FAIL 判（簇级结论同样要被审计）
            hard = any((a.get("status") or "") == "[x]"
                       for a in ledger.get("assets") or [] if a.get("host") in mem)
            _check_hyp_closure(chyps, f"簇 `{cname}`", hard, ledger, A,
                               seen_ids=seen_cluster_ids)

    # ---- S36 资产可追溯（CP0「资产准入」的唯一机检承担者）----
    # CP0 原文：本资产必须 ∈ sec-recon 输出清单（或经补充枚举显式入账），不在清单先枚举
    # 再测。它是八检查点里唯一「可机检却只有文字」的一条——而它挡的恰是最贵的漏测
    # （自拼子域漏三级域/漏资产类型）。判据只做一件事：台账的每个公网 host 必须能在
    # recon 产出里找到，找不到就必须有显式来源声明。
    # 出口穷尽（合规也给输出，根因：判定分支必须兜底，不许 elif 链结束即无声）：
    #   作用域外（全私网/本地）→ PASS 说明不适用 · 无 recon 产出 → WARN 不可算 ·
    #   有未声明 host → WARN 点名 · 全可追溯 → PASS · 清单超期/无日期 → WARN。
    assets_all = ledger.get("assets") or []
    ext = [(str(a.get("host") or "").strip(), a.get("note"))
           for a in assets_all
           if str(a.get("host") or "").strip()
           and not PRIVATE_HOST_RE.match(str(a.get("host") or "").strip())]
    if not ext:
        A("PASS", "S36", f"{len(assets_all)} 个资产全为本地/私网地址——外部 recon 枚举"
                         f"对其不适用（本判据作用域＝公网资产），不是跳过")
    else:
        rhosts, rstime, _rpaths = ctx.get("recon") or find_recon_hosts(ctx.get("dir"))
        if not rhosts:
            A("WARN", "S36", f"{len(ext)} 个公网资产但未找到 sec-recon 产出"
                             f"（`资产待办清单*.json`）——CP0 无法机检：资产来源不可追溯。"
                             f"这不是 PASS，是「没判」；把 recon 产出的 json 放在轮次目录"
                             f"或其上层 `recon_todo/` 即可启用，或显式给每条资产写来源")
        else:
            unknown = [(h, n) for h, n in ext if h.lower() not in rhosts]
            exempt = [(h, n) for h, n in unknown if RECON_EXEMPT_RE.search(str(n or ""))]
            hard = [(h, n) for h, n in unknown if not RECON_EXEMPT_RE.search(str(n or ""))]
            if hard:
                A("WARN", "S36", f"{len(hard)}/{len(ext)} 个资产不在 sec-recon 清单"
                                 f"（{len(rhosts)} host）且无「recon 外补充」声明："
                                 f"{'、'.join(h for h, _ in hard[:6])}"
                                 f"{'等' if len(hard) > 6 else ''}——CP0 要求先枚举再测；"
                                 f"补充枚举须在资产 note 写明来源（`recon 外补充枚举`/"
                                 f"`手工指定`），否则与「自造猜词表」在台账上不可区分")
            elif exempt:
                A("PASS", "S36", f"{len(ext)} 个资产可追溯（{len(exempt)} 个 recon 外补充"
                                 f"已显式声明：{'、'.join(h for h, _ in exempt[:4])}）")
            else:
                A("PASS", "S36", f"{len(ext)} 个资产全部可追溯至 sec-recon 清单"
                                 f"（{len(rhosts)} host）")
            # 时效：跨轮复用旧清单＝用过期地图行军（§5.5）。与可追溯性同一次扫描判，
            # 不引入第二真相源。
            age = recon_age_days(rstime)
            if age is None:
                A("WARN", "S36", "recon 清单无日期戳或不可解析——时效不可算，"
                                 "按 §5.5 一律视为过期：先重跑 sec-recon 再开工")
            elif age > RECON_STALE_DAYS:
                A("WARN", "S36", f"recon 清单已 {age} 天（阈值 {RECON_STALE_DAYS} 天）——"
                                 f"旧清单不是当前资产面（§5.5：目标方新子域/证书透明度/"
                                 f"bundle hash 全变均属变更信号），先重跑 sec-recon")

    # ---- S37 执行侧域一致性（导出证据里的请求 host 须属本轮资产 ∪ 授权域）----
    # 为什么需要它：S7 只判**台账登记**的 host 在授权域内——那是「打算测谁」；
    # 证据导出是「实际请求了谁」。实测 src7/src8 的导出前 23 条全是 127.0.0.1 的
    # pikachu 靶场请求，而本轮授权域是 corp/corp2/partner 公网域：导出混入了
    # 另一个目标的流量。后果不是抽象洁癖——req# 是**导出内全局编号**，前面多 23 条
    # 会把本轮所有 req# 锚点整体错位（S15/D1 的「可追溯」追到别人的请求上）；
    # 同一浏览器实例跨目标复用还会带串登录态。
    #
    # 判据只判**零误报区**：私网/回环 host 出现在公网授权域的轮次里 = 目标混用，
    # 无歧义。公网第三方（Web 字体 / CDN 这类页面子资源）**不判**——导出里没有
    # 「子资源 vs 顶层导航」的区分字段，硬判会把每个带 Web 字体的站都报一遍
    # （根因：判据的比对域必须与真实可判面匹配，噪声门禁比没门禁更糟）。
    # 出口穷尽：无导出 → PASS 说明不适用（S15 已判导出缺失）· 导出无 URL → WARN 不可算 ·
    # 全在域内 → PASS · 混入本地/私网 → WARN 点名 · 仅公网第三方 → PASS 说明不判。
    items_all = items or []
    if not items_all:
        A("PASS", "S37", "无证据导出——执行侧域一致性不适用（导出缺失由 S15 单独判定）")
    else:
        ev_hosts, _with = evidence_url_hosts(items_all)
        if not ev_hosts:
            A("WARN", "S37", f"{len(items_all)} 条证据均无 URL（只有 req# 摘要）——"
                             f"「实际请求了谁」不可算：执行侧越界无从判定。"
                             f"不是 PASS；改用带 URL 的导出形态（fp/curl 行或 `url` 字段）"
                             f"即可启用")
        else:
            asset_hosts = {str(a.get("host") or "").strip().lower()
                           for a in (ledger.get("assets") or [])}
            toks = ledger.get("authorized_scope") or []
            outside = sorted(h for h in ev_hosts
                             if h not in asset_hosts and not _host_in_scope(h, toks))
            local = [h for h in outside if PRIVATE_HOST_RE.match(h)]
            public = [h for h in outside if not PRIVATE_HOST_RE.match(h)]
            if local:
                A("WARN", "S37", f"证据导出混入 {len(local)} 个本地/私网 host："
                                 f"{'、'.join(local[:5])}（本轮授权域为公网）——"
                                 f"导出里含其他目标（本地靶场）的请求。req# 是导出内全局"
                                 f"编号，混入后本轮锚点整体错位（S15/D1 可追溯会追到别人的"
                                 f"请求），同实例跨目标复用还会带串登录态。处理：重开浏览器"
                                 f"实例后重新导出，勿在靶场会话里采本轮证据")
            elif public:
                A("PASS", "S37", f"证据 {len(ev_hosts)} 个 host 中无本地/私网混入；"
                                 f"{len(public)} 个公网第三方（{'、'.join(public[:4])}）"
                                 f"按页面子资源处理，不判——已知缺口：导出无「子资源 vs "
                                 f"顶层导航」字段，无法与外测越界区分")
            else:
                A("PASS", "S37", f"证据 {len(ev_hosts)} 个 host 全部落在本轮资产/授权域内"
                                 f"（{len(items_all)} 条导出）")


def _validate_asset(a, scope, seen_host, A, ledger=None):
    host = a.get("host")
    tag = host or "<缺 host>"
    # ---- S1 结构与必填 ----
    # `priority` 只在**清单里有「优先级」列**时必填：src6/src7 的清单只有 5 列
    # （资产/类型/级别/状态/备注），优先级字段结构性不存在——硬性索要会用「补一个
    # 原文没有的值」来消 FAIL（伪造数据换绿）。字段要求随原文列集合走。
    need = ["host", "type", "tier", "status"]
    if "优先级" in ((ledger or {}).get("todo_cols") or DEFAULT_TODO_COLS):
        need.append("priority")
    for k in need:
        if not a.get(k):
            A("FAIL", "S1", f"{tag}: 缺必填字段 `{k}`")
    if host:
        if host in seen_host:
            A("FAIL", "S1", f"{tag}: host 重复（结构化台账内 host 唯一）")
        seen_host.add(host)
    if a.get("status") and a["status"] not in STATUS_MARKERS:
        A("FAIL", "S1", f"{tag}: status `{a['status']}` 非规范标记（须 ∈ {STATUS_MARKERS}）")
    if a.get("tier") and a["tier"] not in TIERS:
        A("FAIL", "S1", f"{tag}: tier `{a['tier']}` 非规范（须 ∈ {TIERS}）")
    if a.get("type") and a["type"] not in ASSET_TYPES:
        A("WARN", "S1", f"{tag}: type `{a['type']}` 不在已知资产类型 {ASSET_TYPES}")
    status = a.get("status") or "[ ]"
    hw = a.get("tier") == "高价值"

    # ---- S7 授权范围（红线 #1）----
    if scope and host and not _host_in_scope(host, scope):
        lvl = "FAIL" if status != "[ ]" else "WARN"
        A(lvl, "S7", f"{tag}: host 不在授权范围 {scope} 内——越界测试违红线 #1")
    elif scope and host:
        A("PASS", "S7", f"{tag}: 授权范围内")

    # ---- 矩阵 ----
    roles = a.get("roles") or DEFAULT_ROLES
    rows = a.get("matrix") or []
    if not rows:
        A("FAIL" if status == "[x]" else "WARN", "S1", f"{tag}: matrix 为空")
    untested_rows = []
    for row in rows:
        obj = row.get("obj") or ""
        decl = row.get("decl")
        if not obj:
            A("FAIL", "S1", f"{tag}: 存在无 `obj` 的矩阵行")
            continue
        cells = row.get("cells") or {}
        # S2 状态枚举（声明行「行名即原因」，其首格是声明文本而非状态词，豁免——
        # 与 E5 的 `is_decl_row` 豁免同口径）
        if not decl:
            for r in roles:
                head = _cell(row, r)["state"]
                if not is_canonical_state(head):
                    A("FAIL", "S2", f"{tag} / `{obj}` 的 `{r}` 列状态 `{head}` 非规范表述"
                                    f"（须 ∈ SAFE/VIOLATED/四种未测态/未测）")
        # S3 已判定格须带严格指纹
        judged = [r for r in roles
                  if classify_state(_cell(row, r)["state"]) in {"SAFE", "VIOLATED"}]
        if judged and not has_strict_fp(_row_blob(row)):
            A("FAIL", "S3", f"{tag} / `{obj}` 标了 {'/'.join(judged)} 但无可重放指纹"
                            f"（须 req#N 与 sha256/reqhash 同现，或 curl 块——裸 req#/裸 hash 不算）")
        # S4 写端点三态出口
        if is_write_endpoint(obj) and not decl:
            other = _cell(row, "他人") if "他人" in roles else None
            if other:
                _ost = other["state"]
                _ocls = classify_state(_ost)
                # 「无结论」的判定域＝**全部未测态**（not_tested/blocked/
                # out_of_scope/限流暂弃/未测/空白），不是中文字面「未测」。
                # 原实现只认 `{"未测",""}`，而真实未测态是 `not_tested(...)`
                # → classify_state 返回 "not_tested"，不匹配 ⇒ 写端点他人列写
                # 纯 `not_tested` 被静默漏掉（同族根因：判据的比对域 ≠ 状态词
                # 的规范形态）。豁免：未测态**带实质归因**者与 S8/E15 同口径
                # （已交代「为什么没测」不重复报）；归因空洞者仍 FAIL。
                if _ocls in UNTESTED_FOR_CAP and not state_has_attribution(_ost):
                    A("FAIL", "S4", f"{tag} / 写端点 `{obj}` 的「他人」列无结论（`{_ost}`）"
                                    f"—— 须给结论，或声明 `无写端点（结构性不存在）` / "
                                    f"`写端点（未登录不可达·写面未知）` 并附指纹，"
                                    f"或写明实质归因（括号理由/证据指纹/≥8 字说明）")
        if decl and not has_strict_fp(_row_blob(row)):
            A("FAIL", "S4", f"{tag} / 声明行 `{obj}` 无证据指纹——声明行「行名即原因」"
                            f"但仍须附枚举证据（E3b）")
        # S5 未测覆盖（收集）——只有**显式未测态**（not_tested/blocked/限流暂弃/
        # out_of_scope，含自定义括号注）的行才需要「未测原因」条目；**空白格不计**
        # （静态资产的 低权/自己/他人/管理员 结构性 N/A，逐格索要原因即噪声）。
        # 注意：S8 覆盖率上限把空白格计入未测（与 E15 同口径）——两者语义不同：
        # S5 问「是否交代了为什么没测」，S8 问「整体测了多少」。
        if not is_decl_row(obj) and any(
                classify_state(_cell(row, r)["state"]) in UNTESTED_BUCKETS for r in roles):
            untested_rows.append(obj)

    # ---- S5 未测原因承接 ----
    reasons = a.get("untested_reasons") or []
    for rsn in reasons:
        st = rsn.get("state") or ""
        if norm_state(st) is None and st not in UNTESTED_STATES:
            A("WARN", "S5", f"{tag}: 未测原因 `{rsn.get('endpoint')}` 的态 `{st}` 不是未测态"
                            f"（须 not_tested/blocked/限流暂弃/out_of_scope 开头）")
        elif (rsn.get("state") or "").startswith("blocked") and not rsn.get("why"):
            A("FAIL", "S5", f"{tag}: blocked 项 `{rsn.get('endpoint')}` 未写缺哪种凭证（复测交接依据）")
    blob = " ".join(str(rsn.get("endpoint") or "") for rsn in reasons)
    orphans = []
    for obj in untested_rows:
        toks = re.findall(r"[A-Za-z0-9_.\-]{4,}", obj) + re.findall(r"[\u4e00-\u9fa5]{3,}", obj)
        if toks and not any(t in blob for t in toks):
            orphans.append(obj)
    if orphans:
        A("FAIL" if status == "[x]" else "WARN", "S5",
          f"{tag}: {len(orphans)} 个含未测格的对象行在「未测原因」无对应条目："
          f"{'、'.join(o[:24] for o in orphans[:4])}——未测格不得无因")

    # ---- S6 类台账 playbook ----
    cl = a.get("class_ledger") or {}
    known = known_playbooks()
    for kind in ("tested", "not_tested"):
        for ent in (cl.get(kind) or []):
            pb = (ent.get("playbook") or "").strip()
            if not ent.get("cls"):
                A("FAIL", "S6", f"{tag}: 类台账 {kind} 条目缺 `cls`")
            if kind == "not_tested" and not ent.get("reason"):
                A("FAIL", "S6", f"{tag}: not_tested `{ent.get('cls')}` 缺 reason")
            if pb and known and re.fullmatch(r"[a-z0-9][a-z0-9._-]+", pb.lower()) and pb.lower() not in known:
                A("WARN", "S6", f"{tag}: 类台账 playbook 名 `{pb}` 不在已知集"
                                f"（~/.workbuddy/skills 目录名 + 路线图文件）")
            # 派生视图 ↔ 原文 segs 一致性：`segs` 是渲染的**唯一**来源，`cls`/`playbook`/
            # `reason` 是从它派生的**门禁视图**——两处若漂移，门禁就在审判一份渲染不出的
            # 内容（与「照建议做必误报」同族）。故重解析一次并逐字段核对。
            if ent.get("segs") is not None:
                again = parse_class_entry(class_line(ent))
                if not again or any(again.get(k) != ent.get(k)
                                    for k in ("cls", "playbook", "reason")):
                    A("FAIL", "S6", f"{tag}: 类台账条目 `{ent.get('cls')}` 的派生视图与 "
                                    f"`segs` 原文不一致（渲染与门禁不同源）")

    # ---- S8 覆盖率上限 ----
    # 类维度：还原成与 E 段**同形**的条目后交给**同一个** `cap_class_profile`
    # （判据单一真相源——E 段与 S 段各写一份实现必然漂移）。还原器是模块级
    # `class_entries`（S28 也用它，同一份构造器）。

    prof_c = cap_class_profile(class_entries(cl))
    n_cls = prof_c["universe"]
    n_nt = prof_c["not_tested"]
    if n_cls >= 4:
        ratio_c = prof_c["ratio"]
        cap_c = CAP_CLASS["高价值" if hw else "标准"]
        # 类维度豁免（与 E15 同判据同边界）：未测条目全部带实质归因 且 至少一个
        # 已测类 → 免比例判定；豁免仅限非 [x] 资产（[x] 是「测透」完成态声明）。
        if prof_c["structural_only"] and status != "[x]":
            A("PASS", "S8",
              f"{tag}: 类台账未测 {n_nt}/{n_cls}={ratio_c:.0%} 全为结构性不可达"
              f"（{cap_profile_desc(prof_c)}），另 {prof_c['tested']} 类已测——"
              f"系目标属性非自查懈怠，免比例判定")
        elif ratio_c > cap_c:
            lvl = "FAIL" if status == "[x]" else "WARN"
            A(lvl, "S8", f"{tag}: 类台账未测占比 {n_nt}/{n_cls}={ratio_c:.0%} 超上限"
                          f"（{'高价值 1/4' if hw else '标准 1/3'}）")
    elif status == "[x]" and prof_c["universe"] == 0:
        # [x] 资产零类台账条目 → FAIL（与 E15 同口径：没有类覆盖声明就不算测透）
        A("FAIL", "S8", f"{tag}: [x] 资产无任何类台账条目（tested/not_tested 全空）——"
                        f"没有类覆盖声明就不算测透，须逐类记账（含未测类的 reason）")
    elif status == "[x]" and n_cls < 3:
        # [x] 资产类台账条目过少 → WARN（少记账防线，与 E15 同口径）
        A("WARN", "S8", f"{tag}: [x] 资产类台账条目仅 {n_cls} 条（<3）——"
                        f"类覆盖声明过少，疑似只记已测类（少记账会绕过未测占比门禁）")
    elif n_cls < 4 and status == "[x]":
        # 样本不足 → 免比例判定，但**显式提示**（E15 同口径）：零已测类不是
        # 「结构性不可达」而是未开工，不豁免；空壳归因也不豁免。
        A("WARN", "S8",
          f"{tag}: 类台账适用类全集仅 {n_cls} 条（<4），未测占比按样本不足免比例判定"
          f"——但请确认这不是「少记账」：漏记 not_tested 类会让未测占比门禁空转")
    # 矩阵维度：只在**可判定格**上算占比（角色不适用空白从分母剔除）；未测全部有归因
    # → 结构性不可达，免比例判定（判据见 `cap_matrix_profile`）。
    states = [_cell(row, r)["state"] for row in rows if not is_decl_row(row.get("obj") or "")
              for r in roles]
    prof = cap_matrix_profile(states)
    if prof["applicable"]:
        ratio = prof["untested"] / prof["applicable"]
        if prof["structural_only"] and status != "[x]":
            A("PASS", "S8",
              f"{tag}: 矩阵可判定格 {prof['applicable']} 中未测 {prof['untested']}"
              f"（{ratio:.0%}）全为结构性不可达（{cap_profile_desc(prof)}），"
              f"另 {prof['na']} 格角色不适用——系目标属性非自查懈怠，免比例判定")
        elif ratio > CAP_MATRIX:
            lvl = "FAIL" if status == "[x]" else "WARN"
            A(lvl, "S8", f"{tag}: 矩阵可判定格未测 {prof['untested']}/{prof['applicable']}"
                          f"（{ratio:.0%}）超 1/2 上限（角色不适用 {prof['na']} 格已从分母剔除）")

    # ---- S28 类台账「已测」须可复核（E25 的结构化路径）----
    # 病灶：`tested` 条目是「该类已测」的记账声明，**直接计入未测占比的分母**
    # （`cap_class_profile` 的 `universe = tested + not_tested`）。若这条声明
    # 无从复核，分母就被撑大、未测占比被压低 —— E15/S8 算得再准，也是在算一份
    # 自述数字（记账层的「测过=安全」幻觉）。实测 5 份真实台账 65 条 tested 中
    # **41 条（63%）零锚点**（src9 14/14、pika39 14/14、src8 9/20…），而
    # src6 的 12 条全带 `req#`+`reqhash` —— 说明这个要求本就写得出。
    # 判据与 S27「声称测过须可重放」**同一原语** `hyp_has_action_anchor`：
    # `req#N` / 严格指纹 / curl 块；只写「已排除(理由)」算不出是哪次请求。
    # `not_tested` 不在此判（归因由 S6 的 reason 管）。
    # 每资产聚合一条（逐条报会把 14 条摊成 14 行，反而不看）。
    _ents = class_entries(cl)
    _unanchored = class_tested_unanchored(_ents)
    if _unanchored:
        _n_tested = sum(1 for k, _p, _a in _ents if k == "tested")
        _names = "、".join(str(x)[:18] for x in _unanchored[:3])
        _more = f" 等 {len(_unanchored)} 类" if len(_unanchored) > 3 else ""
        A("FAIL" if status == "[x]" else "WARN", "S28",
          f"{tag}: 类台账 tested {len(_unanchored)}/{_n_tested} 条无证据锚点"
          f"（{_names}{_more}）——「已测」计入未测占比分母，无锚点则分母不可复核、"
          f"覆盖率虚高；须给 `req#N` 或严格指纹（同 S27 对「已排除」的要求，"
          f"工具阴性亦须回浏览器取 req#，§3.1）")

    # ---- S33 未测原因须可归类（报告分档的数据前提）----
    # 病灶：「未测」不是一个结论，是十几种处境。`blocked(需会话码)` 与
    # `blocked(网络不可达)` 与 `not_tested(红线内不落盘)` 在台账上都只是"未测格"，
    # 而报告 §6 第 6 项要按**原因**分档呈现、§1.2 要「暂弃 / 端点不可见 / 需凭证」
    # 三类各自逐条列出。此前这两件事只能人工读散文：状态词的括号注自由书写，
    # 消费者按枚举串精确匹配 → `not_tested(需凭证)` 被读成「端点不可见」、
    # `blocked(网络不可达)` 被读成「需凭证」（复测交接清单于是让人去要账号）。
    # 现统一走 `classify_untested_reason`；本项只管**最后一道口**：
    # 分类不出来的（`unknown`）必须显式报出来，而不是静默落进某个桶——
    # 静默落桶就是「报告分档看起来齐全、实际数字是猜的」。
    # 三处载体同判（矩阵格 / 未测原因 why / 类台账 not_tested reason）：
    # 它们是"为什么没测"的同一类事实，只是载体不同，不能只守一处。
    _unk33 = []
    for _row33 in a.get("matrix") or []:
        for _role33, _cell33 in (_row33.get("cells") or {}).items():
            _st33 = str((_cell33 or {}).get("state") or "") if isinstance(_cell33, dict) else ""
            if _st33.strip() and classify_untested_reason(_st33) == "unknown":
                _unk33.append(f"{_row33.get('obj')}/{_role33}: {_st33[:28]}")
    for _r33 in a.get("untested_reasons") or []:
        _t33 = str(_r33.get("why") or "").strip()
        if _t33 and classify_untested_reason(_t33) == "unknown":
            _unk33.append(f"{_r33.get('endpoint')}: {_t33[:28]}")
    for _e33 in (cl.get("not_tested") or []):
        _t33 = str(_e33.get("reason") or "").strip()
        if _t33 and classify_untested_reason(_t33) == "unknown":
            _unk33.append(f"{_e33.get('cls') or _e33.get('name') or '?'}: {_t33[:28]}")
    if _unk33:
        A("WARN", "S33",
          f"{tag}: {len(_unk33)} 条未测原因无法归类（{_unk33[0]}"
          f"{' 等' if len(_unk33) > 1 else ''}）——报告按原因分档时会落进「未归类」，"
          f"复测交接清单也就分不清该去要账号、查网络还是换枚举来源；"
          f"在原因里写清处境词（需凭证/不可达/无来源/红线/限流/WAF/授权外/结构性不适用）")
    elif any(x for x in (a.get("matrix"), a.get("untested_reasons"),
                         (cl.get("not_tested") or []))):
        _dist33 = untested_reason_line(count_reason_buckets(
            [str((c or {}).get("state") or "") for _r33 in (a.get("matrix") or [])
             for c in (_r33.get("cells") or {}).values() if isinstance(c, dict)]
            + [str(r.get("why") or "") for r in (a.get("untested_reasons") or [])]
            + [str(e.get("reason") or "") for e in (cl.get("not_tested") or [])]))
        if _dist33:
            A("PASS", "S33", f"{tag}: 未测原因全部可归类（{_dist33}）")

    # ---- S34 矩阵下限（防「形同虚设的矩阵」）----
    # 病根：「空格 ≠ 声明」这条纪律的本意是**不把空格当 SAFE**，但它同时让空格
    # 永远不被统计——于是「矩阵只写对象名、一格不填」在法律上也合规。S1 只查
    # `matrix 为空`，一行的矩阵就能过；上限侧（S8/E15 比例判定）又有「未测全部
    # 有归因即免判」的豁免。上下两侧都不管，中间就出现一块**门禁真空**：
    # 对象列了、角色列全空、状态 `[x]` 照样 PASS。
    # 判据刻意只用**结构下限**（不设「对象数 ≥ N」这类武断阈值——实测五份真实台账
    # 单资产对象行 1–39 行，任何绝对阈值都会误伤小资产）：
    #   ① 有矩阵但只有声明行、无任何真实对象行 → 该资产等于没建矩阵
    #   ② 有真实对象行、但所有行都没有任何一格带结论 → 矩阵形同虚设
    #   ③ 行上若标注了不变量（`inv`/`invariants`，模板「每格挂不变量」的落地口），
    #      id 必须是模板里真实存在的（拼错 = 挂了个没人认的标签）
    _rows34 = [r for r in (a.get("matrix") or []) if not r.get("decl")]
    _decl34 = [r for r in (a.get("matrix") or []) if r.get("decl")]

    def _filled34(row):
        return any(str((c or {}).get("state") or "").strip()
                   for c in (row.get("cells") or {}).values())

    if (a.get("matrix") or _decl34) and not _rows34:
        A("FAIL" if status == "[x]" else "WARN", "S34",
          f"{tag}: 矩阵只有 {len(_decl34)} 条声明行、零真实对象行——"
          f"声明行写的是「为什么整片没有对象面」，不能替代逐对象建行")
    elif _rows34 and not any(_filled34(r) for r in _rows34):
        A("FAIL" if status == "[x]" else "WARN", "S34",
          f"{tag}: {len(_rows34)} 个对象行**没有任何一格有结论**（矩阵形同虚设）——"
          f"空格按设计不算声明，但全是空格就等于这个资产没测过；"
          f"至少给每行一个角色格落四态之一")
    else:
        _empty34 = [str(r.get("obj") or "?") for r in _rows34 if not _filled34(r)]
        if _empty34:
            A("WARN", "S34",
              f"{tag}: {len(_empty34)}/{len(_rows34)} 个对象行整行未填"
              f"（{('、'.join(_empty34[:4]))}{'…' if len(_empty34) > 4 else ''}）——"
              f"其余行有结论，这几行是漏测还是不需要测要显式落账")
        else:
            A("PASS", "S34", f"{tag}: 矩阵下限成立（{len(_rows34)} 个对象行均有结论）")

    _inv_bad, _inv_noout = [], []
    _known_inv = invariant_ids()
    for _r34 in _rows34:
        _inv = _r34.get("inv") or _r34.get("invariants") or []
        if isinstance(_inv, str):
            _inv = [x for x in re.split(r"[,/\s]+", _inv) if x]
        if not _inv:
            continue
        for _i34 in _inv:
            if _known_inv and str(_i34) not in _known_inv:
                _inv_bad.append(f"{_r34.get('obj')}:{_i34}")
        if not _filled34(_r34):
            _inv_noout.append(str(_r34.get("obj") or "?"))
    if _inv_bad:
        A("FAIL", "S34", f"{tag}: 矩阵行标注了不存在的不变量 id"
                         f"（{('、'.join(_inv_bad[:5]))}）——不变量 id 的真相源是 "
                         f"`references/asset_templates/*.md` 的定义行，拼错等于挂了个没人认的标签")
    elif _inv_noout:
        A("WARN", "S34", f"{tag}: {len(_inv_noout)} 行标注了不变量却一格无结论"
                         f"（{('、'.join(_inv_noout[:4]))}）——挂了不变量就必须有对应的证伪观测")

    # ---- S9 靶子行为基线（原 E14：类型分派的「五要素落盘」）----
    # 判据与原 E14 **同一份**：`BASELINE_GROUPS`（网页流）/ `BASELINE_GROUPS_MOBILE`（安卓流）
    # 的关键词组跑在**基线原文**上（`baseline_raw`，= legacy 读到的同一批行）；无原文
    # （骨架台账只填了结构化条目）时退化为结构化合成行，语义等价。
    # 加查「结构化条目是否有值」是 S 段增量（比 E14 严），不是替代。
    mobile = is_mobile_type(a.get("type"))
    groups = BASELINE_GROUPS_MOBILE if mobile else BASELINE_GROUPS
    kind = "安卓流" if mobile else "网页流"
    bl = a.get("baseline") or []
    bl_lines = (a.get("baseline_raw") or []) or _baseline_lines(a)
    if not bl and not bl_lines:
        A("FAIL" if status == "[x]" else "WARN", "S9",
          f"{tag}: 缺「靶子行为基线」（{kind}）——C 阶段前基线须落盘，"
          f"漏写则假设可能建在错误前提上、开火因静默丢包产出假阴性")
    else:
        missing = []
        for name, kws in groups:
            if name == "登录门控":
                ok = kw_hit(bl_lines, kws) or any(
                    "门控" in ln and ("未授权" in ln or "登录态" in ln) for ln in bl_lines)
            else:
                ok = kw_hit(bl_lines, kws)
            if not ok:
                missing.append(name)
        empty = [str(e.get("label")) for e in bl if not (e.get("value") or "").strip()]
        if missing:
            A("FAIL" if status == "[x]" else "WARN", "S9",
              f"{tag}: {kind}靶子行为基线缺 {' / '.join(missing)}——C 阶段前基线须落盘，"
              f"漏写则假设可能建在错误前提上、开火因静默丢包产出假阴性")
        elif empty:
            A("FAIL" if status == "[x]" else "WARN", "S9",
              f"{tag}: 靶子行为基线缺 {' / '.join(empty)} 的值")

    # ---- S10 系统性横向类（原 E17：CP6 逐类交代 + 条数下限）----
    sys_rows = a.get("systemic") or []
    items_spec = SYSTEMIC_ITEMS_MOBILE if mobile else SYSTEMIC_ITEMS
    sys_sr = (a.get("sec_raw") or {}).get("sys") or {}
    # 比对域拆两半（治 S10↔E17 口径漂移）：
    #  - **结构化行**（cls/target 两列）判「该类是否被交代」——**不套否定句免疫**。
    #    门禁自己要求「不适用也记 not_tested+reason」，而 SKIP_NEG_RE 含「未做/未跑」，
    #    会把 `not_tested(reason:未做 … 探测)` 整行跳过 → 照门禁给的写法写反而永远清不掉
    #    WARN（自相矛盾的契约；实测 pika39 台账 CORS 行恒报缺，而 legacy E17 因用裸子串
    #    不报——两器判若两物）。故这里按 cls 命中即算已交代，结论的合法性由「非空 +
    #    该行在表体内」保证。
    #  - **散文**（sec_raw.sys pre/post）仍走 `kw_hit`（带否定句免疫）——散文里
    #    「未跑 endpoint_diff」不得算作跑过，这条守卫的原意保留在这里。
    row_lines = [f"{e.get('cls', '')} {e.get('target', '')}" for e in sys_rows
                 if (e.get("conclusion") or "").strip()]
    prose_lines = (sys_sr.get("pre") or []) + (sys_sr.get("post") or [])
    missing_it = [n for n, kws in items_spec
                  if not kw_hit(row_lines, kws) and not kw_hit(prose_lines, kws)]
    if len(sys_rows) < len(items_spec):
        A("FAIL" if status == "[x]" else "WARN", "S10",
          f"{tag}: 系统性横向类不足 {len(items_spec)} 条（{len(sys_rows)}）——CP6 须逐类交代")
    elif missing_it:
        # 关键词未覆盖一律 WARN（与 legacy E17 同强度）：类名是自由措辞，
        # 覆盖不全多为**合法换称**（如「越权读配置」写成「配置面暴露」），
        # 提到 FAIL 会把措辞差异当漏测误杀；条数下限才是硬门禁。
        A("WARN", "S10",
          f"{tag}: {kind}系统性横向类缺 {' / '.join(missing_it)}——"
          f"CP6 须逐类交代（不适用也记 not_tested+reason）")
    else:
        # 条数够 + 四类不缺 = 合规，**不论资产状态**。此前只有前两支，中间态资产
        # 「段填满」时零输出，与「本判据没执行」不可分（与 legacy E17 同源缺陷，须同口径）。
        A("PASS", "S10", f"{tag}: {kind}系统性横向类 {len(sys_rows)} 条且四类全覆盖"
                         + ("" if status == "[x]" else f"（资产为 {status}，标 [x] 前须补成实测结论）"))

    # ---- S11 序列/状态机（段内容存在性 + 「只画未测」启发）----
    # 「段存在」的判据是**段内有内容**（表体行或段内散文），不是「子段描述符里有 seq」：
    # 骨架台账无 `sections` 时 `_sections()` 会回落到默认全集，若拿描述符当存在性，
    # `seq_sec` 恒真 → 第一分支永不触发（实测：删掉高价值 [x] 资产的整段序列仍只报
    # WARN）。legacy E11 的判据本就是「段内是否有非空行」（`has_content`），此处对齐。
    # 门禁范围也对齐 legacy：不看 tier，任何 [x] 资产缺段即 FAIL（原 `hw and` 前置
    # 条件会让标准级 [x] 资产序列段为空时静默，属迁移期门禁真空）。
    seq_rows = _section_rows(a, "seq")
    seq_sr = (a.get("sec_raw") or {}).get("seq") or {}
    seq_blob_lines = ((seq_sr.get("pre") or []) + (seq_sr.get("post") or []) + seq_rows)
    if not any((l or "").strip() for l in seq_blob_lines):
        A("FAIL" if status == "[x]" else "WARN", "S11",
          f"{tag}: 无「序列/状态机」段或段为空——token 重用（CWE-640）/「先删后读」归属"
          f"篡改单请求看响应测不出，须画状态机并落盘（§1.1b CP4，高价值/多步流资产"
          f"跨 ≥2 边组合路径强制）")
    elif not any(re.search(r"req#\d+|sha256:[0-9a-f]{6,}|curl ", ln)
                 for ln in seq_blob_lines) and len(seq_rows) < 2:
        A("WARN", "S11", f"{tag}: 序列/状态机段疑似只画未测（单行、无 req#/curl 证据）——"
                         f"序列型漏洞（token 重用/先删后读归属篡改）须真连两步取参并留证据"
                         f"（§5.6 sequence.run 编排），只画状态机不发请求仍是漏检")

    # ---- S12 CP5 表外条目质量（原 E7）----
    cp5 = a.get("cp5") or []
    if not cp5:
        A("FAIL" if status == "[x]" else "WARN", "S12",
          f"{tag}: 缺「模板外对象/流」（CP5）——[x] 不得缺，否则发散门禁未过")
    else:
        for e in cp5:
            o = e.get("obj") or "?"
            chain = (e.get("chain") or "").strip()
            src = (e.get("source") or "").strip()
            if not chain or chain in DASHES:
                A("FAIL", "S12", f"{tag}: 表外条目 `{o}` 业务推理链为空（须写成因→果因果句）")
                continue
            if len(chain) < CP5_MIN_CHAIN:
                A("FAIL", "S12", f"{tag}: 表外条目 `{o}` 推理链仅 {len(chain)} 字"
                                 f"（<{CP5_MIN_CHAIN}，疑凑数）")
            if any(p.search(chain) for p, _ in E7_REJECT):
                A("FAIL", "S12", f"{tag}: 表外条目 `{o}` 推理链 `{chain[:24]}` 属占位表达")
            if src and not (src in E7_SRC_ENUM or re.fullmatch(r"[LM]-\d+", src)
                            or any(k in src for k in E7_SRC_OK_KEYS)):
                A("WARN", "S12", f"{tag}: 表外条目 `{o}` 来源 `{src[:20]}` 不在枚举内")
            if not E7_CHAIN_CAUSAL.search(chain):
                A("WARN", "S12", f"{tag}: 表外条目 `{o}` 推理链缺因果连接词（若…则…/→/导致）")
            if src == "表外" and any(g in chain for g in E7_GENERIC_VULN) \
                    and not any(b in (chain + o) for b in E7_BIZ_SCENE):
                A("WARN", "S12", f"{tag}: 表外条目 `{o}` 只含通用漏洞类名、无资产特有业务对象")

    # ---- S26 CP5「已证实」须带可追溯落点（E24 的结构化路径）----
    # 判据原语与 E24 **共用**（`cp5_trace_anchors` + `findings_index`）：E 段从
    # `findings.md` 解析出同构索引，两段喂同一份索引 → 同一判据（禁各写一遍）。
    #
    # **为什么只要「落点」不要「必须落 finding」**：CP5 的「已证实」有两类结论——
    #   目标侧缺陷（应落 finding）与**加固/低危/观测事实**（nginx 版本泄露、
    #   token 存 localStorage…）——后者本就不该被要求产生 finding。判据若绑死
    #   finding，对真实台账（src6 无 findings.md、9 条「已证实」全是加固项）
    #   会产生**结构性 FAIL**：门禁把「不是漏洞的观测」误判成「漏报漏洞」。
    # 故本门禁只判**可追溯性**（第三方能否复核这个结论），不判「是不是漏洞」。
    #
    # **与 harvest_cp5 的分层**：harvest 的升级门槛是「已落 finding」（路线图升级
    # 资格），本门禁是「可复核性」（结论可信度）——两者不同基准，不互相代偿。
    if ledger is not None:
        _fidx = findings_index(ledger)
        for e, oc in cp5_hit_entries(a.get("cp5") or []):
            o = e.get("obj") or "?"
            anchors, bound = cp5_trace_anchors(e, _fidx)
            if anchors:
                continue
            A("FAIL" if status == "[x]" else "WARN", "S26",
              f"{tag}: 表外条目 `{o}` 结论为「{oc}」但无可追溯落点——"
              "「已证实」须能追到证据：`F-NNN` 引用 / 假设列挂已落地假设 / "
              "`req#N` 可重放号 / 严格指纹或 curl 块；否则第三方无法复核，"
              "该形态也无法回流路线图（harvest 门槛=已落 finding）")

    # ---- S13 预判凭证（原 E9：假设先于工具）----
    hyps = asset_hypotheses(ledger or {}, a)
    # 通道 B 配额含**簇级假设**（第 ⑤ 条）：「这几台共用一个认证网关」写在簇上，
    # 每个成员都共享这条业务语义推理——否则跨资产假设对成员配额零贡献，
    # 写簇级反而比写资产级「吃亏」，没人愿意写。
    # 注意 S19 假设侧仍只走资产级 `hyps`：簇级假设在 `_validate_cross` 按簇判一次
    # （N 成员簇在此处判 N 遍会产 N 份重复消息）。
    hyps_all = hyps + asset_cluster_hyps(ledger or {}, host)
    if not hyps_all:
        A("FAIL" if status == "[x]" else "WARN", "S13",
          f"{tag}: 无假设条目——「假设先于工具」门禁未过"
          f"（每资产至少 1 条通道 B，高价值 ≥3；『参数像 ID 所以测 IDOR』只算通道 A）")
    else:
        nb = sum(1 for h in hyps_all if channel_of(h.get("channel") or h.get("source")) == "B")
        need = 3 if hw else 1
        if nb < need:
            A("FAIL" if status == "[x]" else "WARN", "S13",
              f"{tag}: 通道 B 假设 {nb} 条 < 要求 {need}（{'高价值' if hw else '普通'}资产）")
        for h in hyps_all:
            blob = " ".join(str(h.get(k) or "") for k in ("rationale", "reason", "url", "kind"))
            if channel_of(h.get("channel") or h.get("source")) == "B" \
                    and any(w in blob for w in B_SHALLOW_WORDS) \
                    and not any(w in blob for w in B_CAUSAL_WORDS):
                A("WARN", "S13", f"{tag}: 假设 {h.get('id')} 标通道 B 但文本似 A 式特征匹配"
                                 f"（含『参数像/自增/可猜测』却无业务因果词）")

    # ---- S21 种子包「该有而没写」（第 ③/⑧ 条：假设生产从空白页写作 → 审阅删除）----
    # 判据：按 scope×tier 路由到该资产的种子（`s21_routed_seeds`），其形态**既无假设
    # 写过、也无显式 not_tested 声明**（`seed_covered` 两通道）→ WARN。
    # 仅 WARN 不 FAIL：种子是**联想起点不是清单**——表外猜到同样有效且更值钱
    # （发散纪律），故只把「可能没想到的面」点亮，不逼人为消 WARN 硬编假设。
    # 簇级假设算成员覆盖（`asset_cluster_hyps`）：共享面的形态写在簇上即算成员想过。
    # 旧台账点亮是 honest 信号：种子包 2026-10 才建，历史台账无「来源表=种子包」
    # 的假设，全量未覆盖恰量化「此前假设生产缺一份起点数据」——不修旧账换绿。
    if ledger is not None and ledger.get("hyp_mode") != "prose":
        routed = s21_routed_seeds(a)
        if routed:
            miss = [s for s in routed
                    if not seed_covered(hyps + asset_cluster_hyps(ledger, host), s)]
            if miss:
                forms = "、".join(f"{s['id']} {s.get('form') or ''}" for s in miss[:4])
                more = f" 等 {len(miss)} 项" if len(miss) > 4 else ""
                A("WARN", "S21",
                  f"{tag}: {len(miss)}/{len(routed)} 个种子形态该有而没写"
                  f"（{forms}{more}）——`draft_hyps.py` 可按资产类型生成草稿表，"
                  f"从「审阅删除」开始而不是空白页写作；确实不适用须显式 "
                  f"not_tested(reason:…) 声明该形态（honest 覆盖）")

    # ---- S22 假设 URL ↔ 资产/授权域交叉核对（缺口 E：防 CP1 漏枚举资产）----
    # 判据用 **host 作用域**（非字面路径匹配——字面路径匹配在 src9 爆 9 假阳：
    # 假设 URL 用 glob `{robots.txt,.git/config}`、`*.js`，而端点矩阵行是描述性文本
    # 「静态站任意路径」，对不上）——沿用 E15 教训：假阳噪声比静默漏报更贵。
    # 假设 URL 的主机既非本资产、也不在台账任何资产 host、也不在 authorized_scope
    # → WARN（疑似 CP1 漏枚举的主机，须先回 CP1 补登再预判，否则假设挂在台账无主
    # 资产、S13 配额/命中率闭环失真）。
    if ledger is not None and ledger.get("hyp_mode") != "prose":
        ledger_hosts = {str(a2.get("host") or "").strip().lower()
                        for a2 in (ledger.get("assets") or []) if a2.get("host")}
        scope = ledger.get("authorized_scope") or []
        for h in hyps:
            uh = _hyp_url_host(h.get("url") or "")
            if not uh:
                continue
            if uh == (host or "").strip().lower():
                continue
            if uh in ledger_hosts:
                continue
            if _host_in_scope(uh, scope):
                continue
            A("WARN", "S22",
              f"{tag}: 假设 {h.get('id')} 的 URL 主机 `{uh}` 不在本台账资产清单也不在"
              f"授权范围——疑似 CP1 资产枚举漏掉该主机，须先回 CP1 补登记资产再预判"
              f"（否则假设挂无主资产，S13 配额/命中率闭环失真）")

    # ---- S23 近重复假设门禁（缺口 F：防重复充数）----
    # 同主机 + 归一 kind 全等 + URL 路径归一后相同/前缀 ⇒ 疑似把一条假设拆两行充数。
    # 仅 WARN 不 FAIL：同形态同路径的两行可能是对「不同通道/不同入参」的合理拆分，
    # 但多数情况是凑覆盖率，点亮由人判。实测 pika39 仅 1 对、其余台账 0。
    if ledger is not None and ledger.get("hyp_mode") != "prose" and len(hyps) >= 2:
        dups = []
        for i in range(len(hyps)):
            for j in range(i + 1, len(hyps)):
                hi, hj = hyps[i], hyps[j]
                idi, idj = str(hi.get("id") or ""), str(hj.get("id") or "")
                if not idi or not idj or idi == idj:
                    continue
                ki, kj = norm_kind(hi.get("kind") or ""), norm_kind(hj.get("kind") or "")
                if not ki or ki != kj:
                    continue
                ui, uj = _hyp_url_host(hi.get("url") or ""), _hyp_url_host(hj.get("url") or "")
                if ui and uj and ui != uj:
                    continue
                pi, pj = _norm_url_path(hi.get("url") or ""), _norm_url_path(hj.get("url") or "")
                if pi and pj and (pi == pj or pi.startswith(pj) or pj.startswith(pi)):
                    dups.append((idi, idj))
        for idi, idj in dups:
            A("WARN", "S23",
              f"{tag}: 假设 {idi} 与 {idj} 疑似近重复充数（同主机 + 同形态 + "
              f"URL 路径相近）——勿把一条假设拆两行凑覆盖率")

    # ---- S24 假设理由下限（缺口 G：逼出因果链，防关键词充数）----
    # rationale < 10 字 → WARN：单形态名/关键词（如「越权」「信息泄露」）不构成因果链，
    # 写不出因→果就说明这条假设是「套模板」而非「真想清楚要测什么」。
    if ledger is not None and ledger.get("hyp_mode") != "prose":
        for h in hyps:
            r = str(h.get("rationale") or "").strip()
            if len(r) < 10:
                A("WARN", "S24",
                  f"{tag}: 假设 {h.get('id')} 理由过短（{len(r)} 字 < 10）——"
                  f"须写出因果链（因…所以可能…），而非关键词/单形态名充数")

    # ---- S14 能力升级轮回访（原 E12）----
    if status == "[x]" and not (a.get("revisit") or "").strip():
        A("WARN", "S14", f"{tag}: 标 [x] 但无「能力升级轮回访」行——勘探能力升级后"
                        f"历史资产枚举可能已过时，须跑 endpoint_diff 回访并备注结论")

    # ---- S16 第二身份证据（原 E18）----
    viol_oth, safe_oth, untested_oth, blank_oth = [], [], [], []
    if "他人" in roles:
        for row in rows:
            if is_decl_row(row.get("obj") or ""):
                continue
            st = classify_state(_cell(row, "他人")["state"])
            obj = row.get("obj") or "?"
            if st == "VIOLATED":
                viol_oth.append(obj)
            elif st == "SAFE":
                safe_oth.append(obj)
            elif st in UNTESTED_BUCKETS:
                untested_oth.append(obj)
            elif st in ("", "未测"):
                # 只对**做过登录态实测**的行索要「他人」列：静态资源/构建产物这类行
                # 连「自己」列都没结论，本就不存在双账号概念（与 legacy E18 同口径）；
                # 「自己」列为 blocked 的行整行已被凭证阻断，也不索要。
                sst = classify_state(_cell(row, "自己")["state"]) if "自己" in roles else ""
                if sst in ("SAFE", "VIOLATED"):
                    blank_oth.append(obj)
    if viol_oth or safe_oth:
        blob2 = " ".join([a.get("ab_test") or "", a.get("revisit") or "",
                          " ".join(str(s.get("observation") or "") for s in (a.get("sequences") or [])),
                          " ".join(_row_blob(r) for r in rows)]).lower()
        if not any(k in blob2 for k in SECOND_IDENTITY_KEYS):
            if viol_oth:
                A("FAIL", "S16", f"{tag}: 「他人」列有 {len(viol_oth)} 格 VIOLATED"
                                 f"（{'、'.join(viol_oth[:3])}）但段内无第二身份证据"
                                 f"（abTest/session.save/双账号）——越权结论必须能指名两个身份")
            if safe_oth:
                A("WARN", "S16", f"{tag}: 「他人」列有 {len(safe_oth)} 格 SAFE"
                                 f"（{'、'.join(safe_oth[:3])}）但未见第二身份证据——"
                                 f"匿名会话的 403 ≠ 他人态安全（CP7）")
        else:
            # 有结论 + 有证据 = 合规，须可见（与 legacy E18 同口径；此前这支静默，
            # 「判据通过」与「判据没执行」在输出上不可分）。
            A("PASS", "S16", f"{tag}: 「他人」列 {len(viol_oth) + len(safe_oth)} 格结论"
                             f"且段内有两身份证据")
    elif blank_oth:
        # 「整列没填」与「按 CP7 正确标 blocked(需凭证)」此前同出口（都零输出）——
        # 真实台账里合规做法占多数，于是 S16 永不出声，真漏填被同一份沉默盖住。
        A("WARN", "S16", f"{tag}: 「他人」列 {len(blank_oth)} 格未填"
                         f"（{'、'.join(blank_oth[:3])}）——该行「自己」列已有实测结论，"
                         f"「他人」列须给实测结论或 `blocked(需凭证)`+缺哪种凭证")
    elif untested_oth:
        A("PASS", "S16", f"{tag}: 「他人」列 {len(untested_oth)} 格均以未测态交代"
                         f"（{'、'.join(untested_oth[:3])}），符合 CP7 无第二身份时的处理")

    # ---- S17 写端点格方法标记 + 指纹复用矛盾（原 E19）----
    fp_use, no_method, ro_only = {}, {}, {}
    for row in rows:
        o = row.get("obj") or ""
        if is_decl_row(o):
            continue
        wr = is_write_endpoint(o)
        for r in roles:
            c = _cell(row, r)
            if classify_state(c["state"]) not in {"SAFE", "VIOLATED"}:
                continue
            blob3 = " ".join([str(c.get("state") or ""), str(c.get("evidence") or ""),
                              str(row.get("evidence") or "")])
            ms = extract_methods(blob3)
            for t in re.findall(r"req#(\d+)", blob3):
                fp_use.setdefault("#" + t, []).append((o, r, ms))
            for t in re.findall(r"reqhash:([0-9a-fA-F]{6,})", blob3):
                fp_use.setdefault("h:" + t.lower()[:16], []).append((o, r, ms))
            if not wr:
                continue
            if not ms:
                no_method.setdefault(o, []).append(r)
            elif not (ms & WRITE_METHODS):
                # 「只读方法支撑写端点结论」——越权探测用 OPTIONS/HEAD/错参 GET 是合规的，
                # 但若该格意在证明**越权写**，只读方法撑不起结论。原 S17 只实现 E19 的
                # `no_method` 分支，漏了这一支 → `verify_parity` 在 pika39 上报出
                # 「E19(WARN) → S17 未同强度覆盖」2 条（E 段退役即静默丢该纪律）。
                ro_only.setdefault(o, []).append(f"{r}={'/'.join(sorted(ms))}")
    for o, rs in no_method.items():
        A("WARN", "S17", f"{tag} / 写端点 `{o}` 的 {'/'.join(rs)} 列结论未声明 HTTP 方法"
                        f"（须 `curl -X` 块或 `方法:X`）——同 URL 的 GET 指纹可冒充写结论")
    for o, cs in ro_only.items():
        A("WARN", "S17", f"{tag} / 写端点 `{o}` 的 {'、'.join(cs)} 结论仅由只读方法支撑"
                        f"——越权探测用 OPTIONS/HEAD/错参 GET 合规，但若该格意在证明越权写，"
                        f"须补写方法（DELETE/PUT/PATCH/POST）证据")
    for tok, uses in fp_use.items():
        if len(uses) < 2:
            continue
        msets = [u[2] for u in uses if u[2]]
        if len(msets) >= 2 and not set.intersection(*[set(m) for m in msets]):
            A("FAIL", "S17", f"{tag}: 指纹 {tok} 被 {len(uses)} 格引用且声明方法互斥"
                            f"（{['/'.join(sorted(m)) for m in msets]}）——同一请求不可能既读又写")
        elif len(uses) >= 4:
            A("WARN", "S17", f"{tag}: 指纹 {tok} 被 {len(uses)} 格引用（≥4）——"
                            f"疑似一格一请求原则被破")

    # ---- S19 假设命中率闭环（假设侧 · 第 ⑤ 条重构）----
    # 六条不变量见 `_check_hyp_closure`（资产级与簇级同判据的共用实现）；簇级假设
    # （第 ⑤ 条跨资产表示）在 `_validate_cross` 按簇执行一次——N 成员簇在此处执行
    # N 遍会产 N 份重复消息。
    # 散文式预判（hyp_mode=prose）无「状态」列，命中率不可计算——统一由 `_validate_cross`
    # 发一条 ledger 级提示，此处不逐资产误报（实测 src6 会产 24 条结构性噪声）。
    if ledger is not None and ledger.get("hyp_mode") != "prose" and hyps:
        _check_hyp_closure(hyps, tag, status == "[x]", ledger, A)
        # S27 第三支：假设「已排除」⇄ 类台账「该类真的记了测」（假设是否被执行）。
        # `类` 列是新台账才有的列——历史台账无列时发一条「链路不可机检」，不溯旧账。
        _check_hyp_class_link(
            hyps, class_entries(a.get("class_ledger")), tag, status == "[x]",
            any(HYP_COL_FIELDS.get((c or "").strip()) == "class"
                for c in (ledger.get("hyp_cols") or [])),
            A)

    # ---- S25 工具产出的候选须回浏览器复验（原 E23：§3.1 双轨分工的机器防线）----
    # 与 E23 **同判据**（判据原语共用，本段只把结构化资产还原成行后交给它）——
    # 两段各写一套必然漂移（E 段读原文行、S 段从字段拼文本）。
    _tool_lines = asset_text_lines(a)
    _cand = cli_tool_candidate_lines("\n".join(_tool_lines))
    if _cand:
        if cli_browser_fp_lines("\n".join(_tool_lines)):
            A("PASS", "S25", f"{tag}: 工具候选已回浏览器复验")
        else:
            A("FAIL" if status == "[x]" else "WARN", "S25",
              f"{tag}: 有工具产出的候选但无浏览器复验痕迹（`{_cand[0].strip()[:60]}`）——"
              f"工具阳性只是候选，须回 secbrowser 以登录态重放该请求并取 `req#` 指纹"
              f"才可落库（§3.1 工具择机判据第三步）")

    # ---- S39 最强模式（不计成本）的四维落盘 ----
    # 病灶：常规模式的所有门禁都在守「账有没有写对」，没有一条守「投入够不够深」。
    # 于是「不计成本」只能靠人自觉——而它恰恰是最容易被省掉的部分：把同一端点多测
    # 五十遍也算「更细致」，台账上完全看不出来（S8/S34 只看有没有结论，不看深度）。
    # 四维是**收益排序**（见 §8）：换维度 > 同维堆量。缺任一维时「最强」名不副实。
    if is_strongest(a):
        _strong_rows = a.get("strongest") or []
        _by_round = {}
        for e in _strong_rows:
            _by_round.setdefault(strong_round(e), []).append(e)
        _rounds = sorted(_by_round)
        # 轮次是时间投入的显式载体：R1 是基线，R2 起每轮须带新产出。
        # 编号必须从 1 连续——跳号说明「跑了 8 轮」只是声明，中间几轮没落盘。
        if _rounds and _rounds != list(range(1, _rounds[-1] + 1)):
            A("FAIL" if status == "[x]" else "WARN", "S39",
              f"{tag}: 最强模式轮次不连续（{'、'.join('R%d' % r for r in _rounds)}）——"
              f"从 R1 起逐轮落盘，跳号等于用声明冒充投入")
        _target = 0
        try:
            _target = int(a.get("strongest_target_rounds") or 0)
        except (TypeError, ValueError):
            _target = 0
        _all_seen_dims = []
        for _r in _rounds:
            _rows = _by_round[_r]
            _tag = f"{tag} R{_r}"
            _seen_dim = {}
            for e in _rows:
                _dim = str(e.get("dim") or "").strip()
                _st = str(e.get("state") or "").strip().lower()
                if _dim in _seen_dim:
                    A("WARN", "S39", f"{_tag}: 最强模式维度 `{_dim}` 在本轮重复出现"
                                     f"——每轮每维只应有一行（多行会让「哪行是结论」不可判）")
                    continue
                _seen_dim[_dim] = e
                if _dim not in STRONG_DIM_KEYS:
                    A("WARN", "S39", f"{_tag}: 最强模式维度 `{_dim}` 不在四维枚举"
                                     f"（{'、'.join(STRONG_DIM_KEYS)}）——自造维度无法与"
                                     f"「换维优于堆量」的收益排序对齐")
                    continue
                if _st not in STRONG_DIM_STATES:
                    A("FAIL" if status == "[x]" else "WARN", "S39",
                      f"{_tag}: 最强模式 `{_dim}` 状态 `{_st or '空'}` 非规范"
                      f"（须 ∈ {'/'.join(STRONG_DIM_STATES)}）——未测与已做必须可区分")
                    continue
                if _st == "done":
                    _blob = " ".join(str(e.get(k) or "") for k in ("evidence", "scope"))
                    if not strong_has_anchor(_blob):
                        A("FAIL" if status == "[x]" else "WARN", "S39",
                          f"{_tag}: 最强模式 `{_dim}` 标 done 但无可复核落点"
                          f"（`{str(e.get('evidence') or '空').strip()[:40]}`）——"
                          f"「做了」与「没做」在台账上必须可分辨，须给 `req#N`/严格指纹/"
                          f"假设编号/finding 号任一（同 S27/S28 的可重放概念）")
                    else:
                        # 形态合规只是第一层。第二层：落点必须指向**该维度真正产出的那类
                        # 实体**，且那些实体在台账里真实存在。否则同一个 req# 能同时充当
                        # 四维的证明，门禁退化成一次填表（`_strong_dim_check` 的 docstring
                        # 给了四维各自的产出物对照表）。
                        _ok, _why = _strong_dim_check(ledger, a, _dim, _blob)
                        if not _ok:
                            A("FAIL" if status == "[x]" else "WARN", "S39",
                              f"{_tag}: 最强模式 `{_dim}` 的落点与这一维的产出物不符——{_why}")
                if _st in ("partial", "not_tested") and not str(e.get("evidence") or "").strip():
                    A("WARN", "S39", f"{_tag}: 最强模式 `{_dim}` 标 {_st} 但未写阻在哪——"
                                     f"partial 须写剩下哪面没做，not_tested 须写为什么不适用")
            # 跨维度共用同一落点：四维产出物不同，落点理应不同。同一编号被 ≥3 维共用
            # 说明落点是为过门禁填的，不是真分四步做的。**按轮判**——跨轮复用同一锚点
            # 由下面的轮间增量判据处理，两者语义不同（前者是「四维没分开」，后者是「轮次没推进」）。
            for _tok, _dims in strong_dim_anchor_conflicts(_rows):
                A("WARN", "S39", f"{_tag}: 最强模式 {len(_dims)} 个维度共用落点 `{_tok}`"
                                 f"（{'、'.join(_dims)}）——四维产出物不同，共用同一锚点通常是"
                                 f"「为过门禁而填」，不是真按四步执行")
            _missing = [d for d in STRONG_DIM_KEYS if d not in _seen_dim]
            if _missing:
                A("FAIL" if status == "[x]" else "WARN", "S39",
                  f"{_tag}: 声明最强模式但 {len(_missing)}/4 个维度未落盘"
                  f"（{'、'.join(_missing)}）——四维是「不计成本」的兑现清单，"
                  f"缺维即名不副实；确实不适用须显式 not_tested + 理由")
            elif all(str(_seen_dim[d].get("state") or "").strip().lower() == "done"
                     for d in STRONG_DIM_KEYS):
                A("PASS", "S39", f"{_tag}: 最强模式四维均已落盘且带可复核落点")
            else:
                _nt = [d for d in STRONG_DIM_KEYS
                       if str(_seen_dim[d].get("state") or "").strip().lower() != "done"]
                A("PASS", "S39", f"{_tag}: 最强模式四维已落盘（{len(_nt)} 维非 done 已归因）")
            # 最强模式与「测透」的关系：四维有 not_tested 时不得标 [x]——
            # 「不计成本」模式下没做的维度只能是「不适用」，不适用要写理由，
            # 而写了理由也不该与「已测透」同档（否则最强模式反而不如常规模式诚实）。
            _hard_nt = [d for d in STRONG_DIM_KEYS
                        if str((_seen_dim.get(d) or {}).get("state") or "").strip().lower()
                        == "not_tested"]
            if _hard_nt and status == "[x]":
                A("FAIL", "S39", f"{_tag}: 标 [x] 但最强模式 {len(_hard_nt)} 维为 not_tested"
                                 f"（{'、'.join(_hard_nt)}）——未做的维度与「已测透」互斥；"
                                 f"要么补做，要么该资产最高只能 [~]")
            _all_seen_dims.append((_r, set(_seen_dim)))

        # ---- 轮间增量：时间换效果的兑现判据 ----
        # 单轮时完全不判（旧台账零成本）。多轮时判两件事，且**分级不同**：
        #   ①本轮证据文本整体是前序轮的**子集** → FAIL。这是不可辩解的复写：
        #     一行字都没改，说明这一轮没做任何事，与「同一端点测五十遍」同形。
        #   ②文本有变但没有新的可指实体 → WARN，不 FAIL。因为「没新增」有两种：
        #     诚实收敛（测到饱和）与敷衍。静态判据分不开这两者，而把它们一律判 FAIL
        #     会逼着 Agent 编一个新 req# 换绿——门禁把诚实判红、把造假判绿，是最坏的
        #     设计。故此处只提示复核，并把**收敛声明**作为合法出口（写了收敛 + 有
        #     请求痕，说明确实做过并已饱和）。
        if len(_rounds) >= 2:
            _ev_by_round, _tokens_by_round = {}, {}
            for _r in _rounds:
                _ev, _toks = set(), set()
                for e in _by_round[_r]:
                    for k in ("evidence", "scope"):
                        _t = str(e.get(k) or "").strip()
                        if _t:
                            _ev.add(_t)
                            _toks |= set(re.findall(
                                r"req#\d+|F-\d+|[A-Za-z]-\d+|[a-f0-9]{8,}", _t))
                _ev_by_round[_r], _tokens_by_round[_r] = _ev, _toks
            _collapsed = any(COLLAPSE_RE.search(" ".join(_ev_by_round[r]))
                             for r in _rounds)
            for _r in _rounds[1:]:
                _prior_ev = set().union(*(_ev_by_round[x] for x in _rounds if x < _r))
                _prior_tok = set().union(*(_tokens_by_round[x] for x in _rounds if x < _r))
                _cur_ev, _cur_tok = _ev_by_round[_r], _tokens_by_round[_r]
                _new = _cur_tok - _prior_tok
                if _cur_ev and _cur_ev <= _prior_ev:
                    A("FAIL" if status == "[x]" else "WARN", "S39",
                      f"{tag} R{_r}: 本轮落点文本与前序轮**逐字相同**"
                      f"（{len(_cur_ev)} 条全为复写）——这一轮没有做任何事；"
                      f"复写同一批证据不算一轮，时间换效果要求每轮真的推进")
                elif _new:
                    A("PASS", "S39", f"{tag} R{_r}: 相对前轮新增 {len(_new)} 个可指实体"
                                     f"（{'、'.join(sorted(_new))[:60]}）")
                elif COLLAPSE_RE.search(" ".join(_cur_ev)):
                    A("PASS", "S39", f"{tag} R{_r}: 声明收敛且无新可指实体"
                                     f"——测到饱和是合法结局（已写明收敛依据）")
                else:
                    A("WARN", "S39", f"{tag} R{_r}: 本轮无可指新增实体"
                                     f"（{'、'.join(sorted(_cur_tok))[:50] or '空'}）——"
                                     f"若确实测到饱和，在落点里写明「收敛」及已覆盖的面；"
                                     f"若只是复述，这一轮没有产生新信息")
            # 目标轮次未达标：收敛是合法提前结束（写清依据即可），否则视为时间未兑现。
            if _target > 0 and _rounds and _rounds[-1] < _target:
                if _collapsed:
                    A("PASS", "S39", f"{tag}: 目标 {_target} 轮，实际 {len(_rounds)} 轮后收敛"
                                     f"——提前饱和是合法结局（落点已写明收敛依据）")
                else:
                    A("FAIL" if status == "[x]" else "WARN", "S39",
                      f"{tag}: 声明目标 {_target} 轮但只落盘 {len(_rounds)} 轮"
                      f"（最高 R{_rounds[-1]}）且未声明收敛——时间预算兑现为轮次，"
                      f"未达标不得标 [x]；若已饱和请写明收敛依据，"
                      f"若时间耗尽请写交接摘要（不补造轮次）")


def _check_hyp_closure(hyps, tag, hard, ledger, A, seen_ids=None):
    """S19 假设侧四条不变量的共用实现（资产级与簇级同判据 · 第 ⑤ 条抽公用）。

    ①终结性：每条假设须给**结论**（已证实/已排除）或**归因**（not_tested(reason:…)）；
      裸「未验证/待验证」= open，既无结论也无归因 —— 就是「列了不测」。
    ②落链：结论为命中（confirmed/partial）须能指到 findings（正向 `F-NNN` 或反向
      「关联假设」列）——「验证了却无结论落地」等于白干，且命中率分母失真。
    ③无悬空：引用的 finding 必须真实存在（挂到不存在的结论 = 假闭环）。
    ④来源表可统计：`来源表` 列 ∈ 十值枚举（逐行校，含「工具」= CLI 工具铺面产出）；填了该列的台账不得有空格
      （缺失发聚合 WARN）——否则「哪张表产出最高命中」不可计算。**旧 schema 六列
      台账无此列，不溯旧账**（按 `hyp_cols` 是否含来源列判定，五份历史台账零噪声）。

    **非命中结论的可信度判据（原 ④不可测须归因 / ⑤排除须有据）已迁 S27**——本函数只管
    「结论有没有」与「命中落没落地」，S27 管「结论声称的测试动作有没有留痕」。两段各判
    一层，同一条假设不在一处被同一判据判两次。

    `hard`：未终结/落链断开/来源缺失按 FAIL（该资产或簇已标完成态）还是 WARN。
    `seen_ids`：**跨作用域**编号唯一集（簇级传入台账内全部资产假设编号——命中率
    合计只计一次，簇级与资产级编号相撞会重复计入；资产级传 None 用本地集）。
    """
    fnds_all = ledger.get("findings") or []
    fnd_ids = {str(f.get("id") or "").strip() for f in fnds_all}
    fnd_hyps = set()
    for f in fnds_all:
        fnd_hyps |= finding_hyp_refs(f)
    src_enum = "/".join(HYP_SOURCES)
    has_src_col = any(HYP_COL_FIELDS.get((c or "").strip()) == "source"
                      for c in (ledger.get("hyp_cols") or []))
    local_ids = set() if seen_ids is None else seen_ids
    for h in hyps:
        hid = str(h.get("id") or "").strip()
        if hid:
            if hid in local_ids:
                A("WARN", "S19", f"{tag}: 假设编号 {hid} 重复——命中率统计会重复计入")
            local_ids.add(hid)
        oc = hyp_outcome(h)
        if oc == "open":
            A("FAIL" if hard else "WARN", "S19",
              f"{tag}: 假设 {hid or '?'} 结论态未终结"
              f"（`{str(h.get('status') or '').strip()[:24] or '空'}`）——"
              f"标 [x] 前每条假设须给结果（已证实/已排除）或归因（not_tested(reason:…)）")
            continue
        if oc in ("confirmed", "partial"):
            refs = hyp_finding_refs(h)
            dangling = sorted(r for r in refs if r not in fnd_ids)
            if dangling:
                A("FAIL", "S19", f"{tag}: 假设 {hid or '?'} 引用 finding {'/'.join(dangling)}"
                                 f" 不存在——命中结论挂到不存在的 finding（假闭环）")
            elif not refs and hid not in fnd_hyps:
                A("FAIL" if hard else "WARN", "S19",
                  f"{tag}: 假设 {hid or '?'} 结论为命中（{oc}）但无 finding 承接"
                  f"（正向 `F-NNN` 或反向「关联假设」列）——验证了却无结论落地，"
                  f"命中率闭链断开")
        src = str(h.get("source") or "").strip()
        if src and src not in HYP_SOURCES:
            A("WARN", "S19", f"{tag}: 假设 {hid or '?'} 来源表 `{src[:16]}` 不在枚举"
                             f"（{src_enum}）——来源维度统计要求机检值域")
    if has_src_col:
        miss = sum(1 for h in hyps if not str(h.get("source") or "").strip())
        if miss:
            A("FAIL" if hard else "WARN", "S19",
              f"{tag}: {miss}/{len(hyps)} 条假设未记「来源表」——来源维度（哪张表产出"
              f"最高命中）不可计算；枚举：{src_enum}")

    # ---- S27 假设结论 ⇄ 测试动作对等（结论声称的状态须与测试动作留痕匹配）----
    # 病灶：S19 只保证「命中可追」（confirmed/partial 须有 finding 承接），对**非命中**的
    # 两种结论态只要求「写了点什么」，于是留下两条合法的「少测」通道：
    #   · `已排除（405）`：有括号理由即过「归因」判据，但**没有任何测试动作留痕**——
    #     第三方无法复核是哪次请求得出的 405（实测 src9 4/4 条 refuted 均此形，
    #     而 src8 的 4 条全带 `req#N`+响应体哈希，说明该要求本就写得出）；
    #   · 裸 `未测`：连理由都不要求（原六不变量只覆盖 untestable/refuted，not_tested 零检查）。
    # 判据按「结论声称什么」反推「须留什么」——形态守卫，不查措辞：
    #   声称**测过**（refuted）→ 须可重放锚点（`req#N` / 严格指纹 / curl 块）。理由可以
    #     凭空写，锚点不能；**工具阴性亦非结论**（§3.1：工具阳性=候选，终判权在浏览器）。
    #   声称**没测**（not_tested / untestable）→ 须写清阻在哪，否则「少测」与「业务不适用」
    #     在台账上不可区分（与 S6 类台账 `not_tested` 须 reason 同口径）。
    # confirmed/partial 不在此列：finding 侧的指纹由 S18 保证、承接由 S19② 保证——
    # 同一事实不存两处。
    for h in hyps:
        hid = str(h.get("id") or "").strip() or "?"
        oc = hyp_outcome(h)
        # asset 方言把归因/锚点拆进「证据/归因」列——归因与锚点判据合读两列
        # （`hyp_status_text`），结论态分类仍只读结论列（见该函数 docstring）。
        st = hyp_status_text(h)
        lvl = "FAIL" if hard else "WARN"
        if oc == "refuted" and not hyp_has_action_anchor(st):
            A(lvl, "S27",
              f"{tag}: 假设 {hid} 判「已排除」但无可重放的测试动作痕"
              f"（`{st.strip()[:28] or '空'}`）——已排除是「测了、被证据排除」，"
              f"须给 `req#N` 或严格指纹；只写响应码/理由无法复核是哪次请求得出的结论，"
              f"是「少测」的合法外衣（工具阴性亦须回浏览器取 req#，§3.1）")
        elif oc in ("not_tested", "untestable") and not hyp_has_attribution(st):
            what = "不测" if oc == "not_tested" else "不可测"
            A(lvl, "S27",
              f"{tag}: 假设 {hid} 判{what}但未写归因（`{st.strip()[:28] or '空'}`）——"
              f"须写明哪面阻的（网关兜底/需凭证/业务不适用/超时…）；该类结论不计入"
              f"命中率分母，裸写等于把没测成伪装成结论（同 S6 类台账 not_tested 须 reason）")

    # ---- S35 部分证实的未闭合子面（partial 是全链唯一无下游兜底的结论态）----
    # 病灶：S19 只拦 `open`（partial 直接放行）、S27 只管 refuted/not_tested 的锚点与
    # 归因、§5.1 未测四态没有 partial 的槽位、`carry_forward` 也不继承它。于是「部分
    # 证实」可以永远挂着，而它文内明说的「还有个面没测」既不留痕也不进下一轮——
    # 比 `refuted` 更隐蔽（refuted 至少被 S27 逼着交可重放锚点）。
    # 判据与 S27 同域共用这次遍历，但方向相反：partial 不索要锚点（那是「已排除」的
    # 义务），只要求**说清剩什么、为什么没测**。
    for h in hyps:
        hid = str(h.get("id") or "").strip() or "?"
        if hyp_outcome(h) != "partial":
            continue
        st = str(h.get("status") or "")
        # 子面提取合读证据列（asset 方言把「还有哪面没测」写在证据列）；
        # 一词多态检查只读结论列（证据列的叙述词不该改判结论态）。
        facets = hyp_open_facets(hyp_status_text(h))
        if not facets:
            A("FAIL" if hard else "WARN", "S35",
              f"{tag}: 假设 {hid} 判「部分证实」但没写剩下哪面没测"
              f"（`{st.strip()[:28] or '空'}`）——partial 是唯一没有下游兜底的结论态"
              f"（S19 放行 / S27 不管 / §5.1 无槽位 / 复测不继承），裸写等于把一个已知"
              f"缺口留在台账里；补「<子面>未测（因为…）」或改判 confirmed")
        elif not any(f["reason"] for f in facets):
            A("WARN", "S35",
              f"{tag}: 假设 {hid} 的未闭合子面未归因"
              f"（{'、'.join(f['facet'] for f in facets[:3])}）——须写明阻在哪"
              f"（限流/需凭证/无工具/不可达/超范围…，与 §5.1 reason 同枚举）；"
              f"否则「业务不适用」与「少测」在台账上不可区分")
        # 一词多态：两个**结论性**态并存时，优先级会静默吞掉一个（`部分证实；已排除…`）。
        # 只判 confirmed/refuted —— dropped 里若是 not_tested/untestable，那正是
        # 「还有个面没测」的正常表达，不该报。
        dropped = (hyp_outcome_hits(st) - {"partial"}) & {"confirmed", "refuted"}
        if dropped:
            A("WARN", "S35",
              f"{tag}: 假设 {hid} 同时含两个结论态（partial 与 {'/'.join(sorted(dropped))}）"
              f"——优先级静默取了 partial，另一个结论被吞；请拆条，或把次态写成归因"
              f"（`部分证实；<子面>未测（原因）`）")

    # ---- 链式假设「整链终结」（缺口 J）----
    # 任一环节 open ⇒ 整链当 open：半链不可当结论，防「拆链充数」——把一条长链拆成
    # 数段、只测能命中的那段、其余留 open，既虚增 headline 命中率又让门禁静默放行。
    # 仅对规模 ≥2 的链发消息（单点无链）。`by_id` 取首个出现避免重复 id 干扰。
    groups = _chain_groups(hyps)
    chain_seen = set()
    by_id = {str(x.get("id") or "").strip(): x for x in hyps
             if str(x.get("id") or "").strip()}
    for h in hyps:
        hid = str(h.get("id") or "").strip()
        comp = groups.get(hid)
        if not comp or len(comp) <= 1:
            continue
        key = frozenset(comp)
        if key in chain_seen:
            continue
        chain_seen.add(key)
        ocs = [(x, hyp_outcome(by_id[x])) for x in comp if x in by_id]
        open_members = [x for x, o in ocs if o == "open"]
        if open_members:
            A("FAIL" if hard else "WARN", "S19",
              f"{tag}: 链式假设 {sorted(comp)} 未整链终结"
              f"（{'、'.join(open_members)} 仍 open）——链须全环节终结，"
              f"半链不可当结论（防拆链充数）")


def class_name_index(entries):
    """类台账 → `{归一token: {"kinds": {kind...}, "raw": 原文}}`（S27 第三支与 anchor_hint 共用）。

    **两种已见于实战的写法都要能当键**：
      · 历史台账：`cors | logic_vuln | 已排除(…, req#52)`——第一段本身是 playbook 形态的
        类标识，第二段是**路线图文件名**；
      · 新台账：`SQL 注入 | sqli | …`——第一段中文类名、第二段 playbook。

    但 `logic_vuln` / `business-logic-vuln` 这类**路线图文件名会被同一资产的多个类共享**，
    拿它当类标识会让「假设 类=logic_vuln」错配到该资产全部 logic_vuln 类（一次误配 = 一条
    假矛盾）。判据：**同一资产内出现 ≥2 次的 token 不索引**——类标识按定义是唯一的，共享
    标识必然高频。这比维护一张「哪些是路线图文件名」的词表更稳（词表会随路线图增删漂移）。
    """
    cnt, idx = {}, {}
    for kind, segs, _arrow in (entries or []):
        for x in (segs or [])[:2]:
            k = _norm_class_token(x)
            if not k:
                continue
            cnt[k] = cnt.get(k, 0) + 1
            slot = idx.setdefault(k, {"kinds": set(), "raw": str(x).strip()})
            slot["kinds"].add(kind)
    return {k: v for k, v in idx.items() if cnt.get(k) == 1}


def _norm_class_token(s):
    """类名归一（判等用）：小写、去空白/连字符/下划线/斜杠/顿号/间隔号。

    只做**表面归一**，不做族归类——`sql-injection` 与 `sqlinjection` 归一后相等（同一
    命名的两种写法），`sql-injection` 与 `SQL 注入` 仍不等（不做机器猜分类，本项目已
    证伪过关键词族归类：`sqli` 撞 `sqli-blind`、`未验证` ⊃ `验证`）。
    """
    return re.sub(r"[\s\-_/·、，]+", "", str(s or "").strip().lower())


def _check_hyp_class_link(hyps, cls_entries, tag, hard, has_cls_col, A):
    """S27 第三支：假设「声称测过」⇄ 类台账「那一类真的记了测」对等。

    病灶：S27 前两支只保证「`refuted` 带可重放锚点」「`not_tested` 带归因」，而锚点可以
    是**任意一次请求**——一条「SQL 注入 已排除（req#12）」的假设，req#12 完全可能是一次
    GET 首页。锚点证明「有过测试动作」，不证明「测的是它声称的那一类」。台账此前也没有
    「这条假设对应哪一类测试」的载体，于是「假设是否被执行」只能靠人自证：一条假设写
    `not_tested(reason:…)` 就结清，而对应 playbook 从未加载过——**「不测」与「没测成」
    在台账上不可区分**（这是 S27 之外剩下的最后一条「少测」通道）。

    载体：假设表 `类` 列，值域 = 该资产类台账的**中文类名或 playbook 名**（等值匹配，
    不做族归类）。一旦有该列，`refuted` 的假设就必须在类台账里有同名条目，且该条目
    不得是 `not_tested`（一边「已排除」一边「没测」= 同一事实两处矛盾）。

    分级（不溯旧账，但也不静默——第 13 条纪律）：
      · 无 `类` 列 → 每个**有 `refuted` 假设**的资产 1 条 WARN「链路不可机检」。历史台账
        合法（它们建表时无此列），但读者必须知道「本轮只核锚点、没核类」，否则会把
        「判过没问题」读进不存在的判据里。
      · `类` 列在、该行空 → `[x]` FAIL / 非 `[x]` WARN（完成态声明必须可核）。
      · 类台账同名条目为 `not_tested` → FAIL/WARN（**强信号**：等值匹配成功，无命名差异
        误报面，只有「真矛盾」一种可能）。
      · 查无同名条目 → 仅 WARN：命名差异是常态（`sql-injection` vs `SQL 注入`），机器不猜。
    """
    lvl = "FAIL" if hard else "WARN"
    refd = [h for h in hyps if hyp_outcome(h) == "refuted"]
    if not refd:
        return
    if not has_cls_col:
        A("WARN", "S27",
          f"{tag}: 假设表无「类」列——{len(refd)} 条「已排除」假设**无法核对是否真跑过对应类**"
          f"（本轮只核可重放锚点，未核类；补列后本判据自动生效）")
        return
    # 类台账索引（与 anchor_hint 共用同一构造器）：高频 token（路线图文件名）不索引。
    idx = class_name_index(cls_entries)
    for h in refd:
        hid = str(h.get("id") or "").strip() or "?"
        raw = str(h.get("class") or "").strip()
        if not raw:
            A(lvl, "S27",
              f"{tag}: 假设 {hid} 判「已排除」但「类」列空——不该测的是哪一类（补类名/"
              f"playbook 名后可自动核对「该类在类台账里真的记了测」）")
            continue
        hit = idx.get(_norm_class_token(raw))
        if not hit:
            A("WARN", "S27",
              f"{tag}: 假设 {hid} 的「类」= `{raw}` 在类台账中查无同名条目——"
              f"「已排除」的类须落到类台账的 `tested:` 行；若只是命名不一致"
              f"（如 `sql-injection` 与 `SQL 注入`）请统一写法（本判据不做族归类猜测）")
            continue
        if hit["kinds"] == {"not_tested"}:
            A(lvl, "S27",
              f"{tag}: 假设 {hid} 判「已排除」，但类台账把 `{raw}` 记为 **not_tested**——"
              f"同一事实两处矛盾：一边说测过并排除，一边说没测")


# ============================================================================
# 三、渲染：结构化台账 → Markdown（coverage.md / 资产待办清单.md）
# ============================================================================

def _cell_str(c):
    if isinstance(c, dict):
        st = c.get("state")
        if st is None:
            st = "未测"
        ev = c.get("evidence")
        return f"{st}|{ev}" if ev else st
    return str(c)


def _md_row(cells):
    """渲染一行 markdown 表：空单元格输出 `| |`（与手写格式逐字符对齐）。

    格内**裸 `|` 必须转义为 `\\|`**——否则该行再被任何 markdown 读取方切列时会把内容
    切断/错位。实测：对象名含 `标题「Portal | Powered by BOMGAR」的 XSS` 时，渲染出的
    表被 legacy 读成「对象=`…Portal`、匿名=`Powered by BOMGAR」的 XSS`」——五列状态
    **全部错位**，而肉眼回看原文两行长得一样（错位在列里不在字面），无门禁可发现。
    """
    out = []
    for c in cells:
        s = str(c)
        out.append(" " + s.replace("|", "\\|") + " " if s else " ")
    return "|" + "|".join(out) + "|"


def _baseline_lines(a):
    """基线行渲染：**优先原文回放**（`baseline_raw`），无原文时由结构化条目合成单行。

    实战见过两种原文形态：单行 `靶子行为基线（E14）：k=v / k=v …`（src7/8/9）与
    **标题行 + bullet 列表**（src6）。结构化 `baseline` 只承担 S9 的「条目是否都有值」，
    **不承担排版**——单行里有不带 `=` 的尾段（src8 `两路基线（repeater 直连 302 与
    浏览器导航 302 一致，redirectChain 完整）`），靠结构化合成必丢，故排版一律走原文。
    """
    raw = a.get("baseline_raw") or []
    if raw:
        return list(raw)
    bl = a.get("baseline") or []
    if not bl:
        return []
    return ["靶子行为基线（E14）：" + " / ".join(
        f"{e.get('label')}={e.get('value')}" for e in bl)]


def _sub_block(parts, title, sr, header, sep, rows):
    """子段渲染：标题 + **表前散文原文回放** + 表 + **表后散文原文回放**。

    「只抓表格」会静默丢散文（实测 src7 各资产的序列段全是 `>说明` 引用行、src6 的靶子
    基线是 5 行 bullet 列表、src8 的预判是散文而非表格）——那些内容没有表格承载，不原样
    留存就会在渲染时永久消失且**无门禁可报**。故子段按「标题 + pre + 表 + post」建模：
    散文存原文回放、表由结构化字段驱动；无表行时不写空表（原文本就没有表）。
    """
    parts += [f"### {title}", ""]
    pre = (sr or {}).get("pre") or []
    post = (sr or {}).get("post") or []
    for ln in pre:
        parts.append(ln)
    if pre:
        parts.append("")
    if header and (rows or not (pre or post)):
        parts += [header, sep]
        parts += list(rows)
    if post:
        parts.append("")
        for ln in post:
            parts.append(ln)
    parts.append("")


def class_line(e):
    """类台账条目 → 回放行：**优先 `segs` 原样**，否则由结构化字段合成。

    `tested:`/`not_tested:` 行在实战里有两种形态——`<类>|<结果>`（2 段，src6）与
    `<类>|<playbook>|<结果>`（3 段，src7 起）。盲目按 3 段渲染会给 2 段行补一个尾随空段
    （实测渲染出 `tested:…|SAFE(三态同页) req#41 reqhash:…|`）。故**原样存 `segs`**、
    渲染只做拼接；`cls`/`playbook`/`reason` 是给门禁用的派生视图（形态守卫见
    `parse_class_entry`），二者由 S6 交叉核对，不许漂移。
    """
    kind = e.get("kind") or ("not_tested" if e.get("reason") else "tested")
    segs = e.get("segs")
    if segs:
        return f"{kind}:" + "|".join(segs)
    cls = e.get("cls", "")
    if kind == "not_tested":
        tail = ([e["playbook"]] if e.get("playbook") else []) + [f"reason:{e.get('reason','')}"]
    else:
        tail = [e.get("playbook", ""), e.get("result", "")]
    return f"{kind}:{'|'.join([cls] + tail)}"


def _has_revisit_prose(a):
    """资产段内是否已有「能力升级轮回访」原文行。

    该行在实战里的**位置不固定**（src7 落在类台账段后、src8/src9 落在系统性横向类段后），
    故一律按原文位置存进对应子段的散文、原样回放；`revisit` 字段只是给 S14 用的**派生视图**。
    仅当原文没有该行（骨架台账只填了 `revisit`）时才由渲染器合成，否则会渲染出两遍。
    """
    raw = a.get("sec_raw") or {}
    for v in raw.values():
        for ln in ((v or {}).get("pre") or []) + ((v or {}).get("post") or []):
            if "能力升级轮回访" in ln:
                return True
    return False


def _sections(a):
    """资产 → 子段序列 `[{key,title,pre,post}]`。

    原文无 `sections` 时用默认全集（`init_ledger` 骨架产出的台账即此路径）。原文有
    `sections` 则**完全按原文的键序/标题/有无**渲染——src6 的标题是 `序列/状态机（CP4）`
    且整段**没有「系统性横向类」**，硬套默认标题会既改题又凭空多出一张空表。

    最强模式段（`strg`）是**按 `mode` 字段补**的：它不在 `SECTION_DEFAULTS` 里
    （否则每个常规资产都多一张空表），但一旦 `mode=strongest` 就必须出现——
    该段是 S39 的落盘载体，缺段即判据无处读。
    """
    secs = a.get("sections")
    if secs:
        out = list(secs)
    else:
        out = [{"key": k, "title": t} for k, t in SECTION_DEFAULTS]
    if is_strongest(a) and not any(s.get("key") == STRONG_SECTION_KEY for s in out):
        out = out + [{"key": STRONG_SECTION_KEY, "title": STRONG_SECTION_TITLE}]
    return out


def _strong_header_tag(a):
    """段头模式标记：无目标轮次输出 `[最强模式]`，有则 `[最强模式:R8]`。"""
    try:
        target = int(a.get("strongest_target_rounds") or 0)
    except (TypeError, ValueError):
        target = 0
    return f" [最强模式:R{target}]" if target > 0 else " [最强模式]"


def is_strongest(a):
    """该资产是否声明了最强模式（`mode: strongest`）。"""
    return str((a or {}).get(STRONG_MODE_KEY) or "").strip().lower() == STRONG_MODE_VALUE


def _section_rows(a, key):
    """子段的表体行（由结构化字段驱动，与原文散文分层存放）。"""
    if key == "seq":
        return [_md_row([s.get("name", ""), s.get("steps", ""), s.get("observation", "")])
                for s in a.get("sequences") or []]
    if key == "cp5":
        return [_md_row([e.get("obj", ""), e.get("source", ""), e.get("hypothesis", ""),
                         e.get("chain", ""), e.get("status", "")])
                for e in a.get("cp5") or []]
    if key == "unt":
        return [_md_row([r.get("endpoint", ""), r.get("state", ""), r.get("why", "")])
                for r in a.get("untested_reasons") or []]
    if key == "sys":
        return [_md_row([e.get("cls", ""), e.get("target", ""), e.get("conclusion", ""),
                         e.get("evidence", "")])
                for e in a.get("systemic") or []]
    if key == STRONG_SECTION_KEY:
        rows = a.get("strongest") or []
        if any(str((e or {}).get("round") or "").strip() for e in rows):
            return [_md_row([e.get("round", ""), e.get("dim", ""), e.get("scope", ""),
                             e.get("state", ""), e.get("evidence", "")]) for e in rows]
        return [_md_row([e.get("dim", ""), e.get("scope", ""), e.get("state", ""),
                         e.get("evidence", "")]) for e in rows]
    return []


def render_coverage(ledger):
    """`ledger.json` → coverage.md（结构化真相源的渲染制品 · S0 漂移守卫的对象）。

    渲染须与手写原文**逐行同义**，故：
      · H1 只在原文有时写（src7 的 coverage 无 H1，硬加会凭空多一行）；
      · 前言整段原文回放（含 `---`）；
      · 每个资产基线按原文位置（矩阵表**前**或后）回放原文行；
      · 矩阵前后不属于基线的散文（`写端点声明（E3b）…` / `> 状态词只写字面量…`）按
        `pre_matrix` / `post_matrix` 原样回放；
      · 子段按 `sections` 的键序/标题渲染，原文没有的段不写；
      · 资产间 `---` 与文件尾注按 `coverage_sep` / `coverage_tail` 回放。
    """
    parts = []
    if ledger.get("title"):
        parts += [f"# {ledger['title']}", ""]
    for ln in (ledger.get("preamble") or []):
        parts.append(ln)
    parts.append("")
    sep = ledger.get("coverage_sep")
    for idx, a in enumerate(ledger.get("assets") or []):
        if sep and idx:
            parts += ["---", ""]
        roles = a.get("roles") or DEFAULT_ROLES
        parts += [f"### {a.get('host','')} 授权矩阵 [{a.get('type','web')}] "
                  f"[{a.get('tier','')}] [{a.get('section_note') or ''}]"
                  + (_strong_header_tag(a) if is_strongest(a) else ""), ""]
        for ln in (a.get("pre_matrix") or []):
            parts.append(ln)
        if a.get("pre_matrix"):
            parts.append("")
        bl_parts = _baseline_lines(a)
        if a.get("baseline_pos") == "before":          # 原文把基线写在矩阵表之前
            parts += bl_parts + [""]
        parts.append("| 对象\\角色 | " + " | ".join(roles) + f" | {EVIDENCE_COL} |")
        parts.append("| " + " | ".join(["---"] * (len(roles) + 2)) + " |")
        for row in a.get("matrix") or []:
            cells = [_cell_str((row.get("cells") or {}).get(r, {})) for r in roles]
            parts.append(_md_row([row.get("obj", "")] + cells + [row.get("evidence") or ""]))
        parts.append("")
        if a.get("baseline_pos") != "before":
            parts += bl_parts + [""]
        for ln in (a.get("post_matrix") or []):
            parts.append(ln)
        if a.get("post_matrix"):
            parts.append("")
        sec_raw = a.get("sec_raw") or {}
        for sec in _sections(a):
            key = sec.get("key") or ""
            title = sec.get("title") or dict(SECTION_DEFAULTS).get(key, key)
            if key == "cls":
                parts += [f"### {title}", ""]
                sr = sec_raw.get("cls") or {}
                parts += list(sr.get("pre") or [])
                cl = a.get("class_ledger") or {}
                for e in cl.get("tested") or []:
                    parts.append(class_line(e))
                for e in cl.get("not_tested") or []:
                    parts.append(class_line(e))
                if a.get("revisit") and not _has_revisit_prose(a):
                    parts.append(f"- 能力升级轮回访：{a['revisit']}")
                parts += list(sr.get("post") or [])
                parts.append("")
                continue
            header, ssep = SECTION_TABLE.get(key, ("", ""))
            _rows = _section_rows(a, key)
            if key == STRONG_SECTION_KEY:
                header, ssep = strong_table(a.get("strongest") or [])
            _sub_block(parts, title, sec_raw.get(key), header, ssep, _rows)
    # 共享面簇（第 ③ 条重构）：跨资产共享面是**清单级**实体（不属于任一资产段），
    # 故渲染为 H2 段（**不是** `### `——E0 把 `### ` 当资产/子段标题，H2 才是"非分隔符"的普通段）。
    clusters = ledger.get("clusters") or []
    cluster_pre = list(ledger.get("cluster_preamble") or [])
    # 段头 + 前言也要回放：脚手架写入的「本段何时该写」提示只有前言没有表行，
    # 若只在 `clusters` 非空时渲染，该提示导入后被丢弃 → S0 渲染漂移必 FAIL。
    if clusters or cluster_pre:
        parts += ["", "## 共享面簇（CP8 · 跨资产共享面）", ""]
        parts += cluster_pre
        if clusters:
            parts.append("| 簇 | 种类 | 成员 | 共享面 | 共享指纹 | 结论 |")
            parts.append("| --- | --- | --- | --- | --- | --- |")
            for c in clusters:
                parts.append(_md_row([c.get("name", ""), c.get("kind", ""),
                                      "、".join(c.get("members") or []), c.get("surface", ""),
                                      c.get("fingerprint", ""), c.get("conclusion", "")]))
                if str(c.get("note") or "").strip():
                    parts.append(f"> {c['note']}")
        parts.append("")
    for ln in (ledger.get("coverage_tail") or []):
        parts.append(ln)
    return re.sub(r"\n{3,}", "\n\n", "\n".join(parts)).rstrip() + "\n"


# 待办清单列名 → 结构化字段。**列集合由原文表头决定**——src6/src7 的清单只有
# 5 列（无「优先级」），src8/src9 是 6 列；写死 6 列会把状态值顶进优先级列、
# 备注列整列丢失（实测 src6/src7 全部行错位）。
TODO_COL_FIELDS = {"资产": "host", "类型": "type_label", "级别": "tier",
                   "优先级": "priority", "状态": "status", "备注": "note"}
DEFAULT_TODO_COLS = ["资产", "类型", "级别", "优先级", "状态", "备注"]


def render_todo(ledger):
    """`ledger.json` → 资产待办清单.md（前言 + 清单 + 尾注）。

    前言与尾注整体原文回放（`todo_preamble` / `todo_tail`）——授权范围行、资产来源、
    「全部标 [~] 而非 [x]」的理由都在其中；scope 的**机器判定**用 `authorized_scope`
    token 列表，与前言文本解耦。
    """
    parts = []
    if ledger.get("todo_title"):
        parts.append(f"# {ledger['todo_title']}")
    parts += list(ledger.get("todo_preamble") or [])
    parts.append("")
    cols = ledger.get("todo_cols") or DEFAULT_TODO_COLS
    parts.append("| " + " | ".join(cols) + " |")
    parts.append("| " + " | ".join(["---"] * len(cols)) + " |")
    for a in ledger.get("assets") or []:
        cells = []
        for c in cols:
            k = TODO_COL_FIELDS.get(c)
            if k == "type_label":
                v = a.get("type_label") or a.get("type") or ""
            else:
                v = (a.get(k) or "") if k else ""
            cells.append(str(v))
        parts.append(_md_row(cells))
    parts.append("")
    parts += list(ledger.get("todo_tail") or [])
    return "\n".join(parts).rstrip() + "\n"


# 假设表列名 → 字段映射（渲染按原文表头 `hyp_cols` 走，6/7/8 列三态兼容——
# 列序写死会让新增列（来源表/轮次/链）在 import→render 往返时被静默丢弃，
# 继而 S0 逐行比对必 FAIL）。通道列回放 `channel_raw` 原文（`B（业务语义：…）`）。
HYP_COL_FIELDS = {
    "假设编号": "id", "编号": "id", "ID": "id", "id": "id",
    "类型": "kind", "URL": "url", "url": "url", "组件/入口": "url", "端点": "url",
    "理由": "rationale", "依据": "rationale", "假设": "rationale",
    "假设与推理": "rationale",
    "来源(A/B)": "channel", "来源": "channel", "通道(A/B)": "channel",
    "通道": "channel", "通道A/B": "channel",
    "来源表": "source", "source": "source",
    "状态": "status", "status": "status",
    # 结论态列（新方言：`结论`/`判定` 是结论态，归因/证据拆到独立列）
    "结论": "status", "判定": "status", "结论/判定": "status",
    # 资产归属列（新方言）：一行代表哪台资产的假设
    "资产": "asset", "主机": "asset", "目标主机": "asset", "归属资产": "asset",
    # 证据/归因列（新方言）：归因与可重放锚点（req#N / 指纹 / curl）住这里
    "证据/归因": "evidence", "证据": "evidence", "归因": "evidence",
    "轮次": "round", "round": "round",
    "链": "chain", "关联链": "chain",
    # 假设 → 类（受控：类台账的中文类名或 playbook 名）——S27 第三支的载体。
    # 无此列的历史台账合法（不溯旧账，见 S27「链路不可机检」分级）。
    "类": "class", "对应类": "class", "测试类": "class",
    "playbook": "class", "Playbook": "class",
}

# 「依据」一词两义：legacy 台账里是假设正文（rationale），新方言（有「资产」列）
# 里是证据/归因（evidence）。靠**全表头组合**消歧（见 `hyp_dialect`），不靠单列名
# ——单列名猜会让同一列在两种台账里读到不同字段，S0 往返必漂移。
HYP_ASSET_DIALECT_OVERRIDES = {"依据": "evidence"}

# 新方言的识别列名：表头里出现「资产归属列」即判为新方言（行级归属）。
HYP_ASSET_HEADERS = ("资产", "资产/主机", "归属资产", "目标主机", "主机", "host", "Host")


def hyp_dialect(header):
    """假设表表头 → 方言（`"asset"` 行级归属 / `"legacy"` 段级归属）。

    两代真实台账形态：
      · **legacy**（src6/7/8/9、pika39）：`编号|类型|URL|理由|通道(A/B)|来源表|状态`
        ——主机从 `## <主机>` 段头或 URL 列推，「状态」列承载结论+归因+锚点三件事；
      · **asset**（ysrc）：`ID|资产|通道|假设|类|结论|证据/归因`（7 列）或
        `编号|资产|通道|假设|判定|依据`（6 列）——多一张「资产」列，逐行写归属；
        「结论/判定」只写结论态，归因与 `req#N` 锚点拆到「证据/归因/依据」列。
    识别判据是**表头里有没有资产归属列**——它是新方言唯一不可缺省的列（其余列名
    两种方言共用）。段头在 asset 方言下是「轮次」标题（`## 第三轮 · …`），不是
    归属来源，故归属只认列。
    """
    for h in header or []:
        s = (h or "").strip()
        if not s:
            continue
        if s in HYP_ASSET_HEADERS or s.startswith("资产") or s.endswith("资产"):
            return "asset"
    return "legacy"


def hyp_col_field(col, dialect=None):
    """列名 → 字段（方言感知）。`dialect=None` 按 legacy（历史调用点零改动）。"""
    s = (col or "").strip()
    f = HYP_COL_FIELDS.get(s)
    if dialect == "asset" and s in HYP_ASSET_DIALECT_OVERRIDES:
        f = HYP_ASSET_DIALECT_OVERRIDES[s]
    return f


def _hyp_pos_field(i, ncol, dialect="legacy"):
    """未登记列名的位置兜底字段（与 `import_ledger._hyp_entries` 的位置读**逐位镜像**）。

    legacy 方言：import 对前 4 列（id/kind/url/rationale）与通道列**无条件按位置读**
    （表头驱动只影响 5 列之后的来源/状态/轮次），故 render 侧遇到未登记列名必须按
    同一位兜底——否则手写变体表头（如 `假设与推理`）导入读到了、渲染却吐空单元格，
    S0 往返必 FAIL。5 列之后按列数歧义消解：6 列态第 5 列是状态，7/8 列态才是来源。

    asset 方言（行级归属，列序 `编号|资产|通道|假设|判定|依据` 起）：6 列态第 4 列
    是结论、第 5 列是证据；7 列态在中间插「类」列（`…|假设|类|结论|证据/归因`）。
    """
    if dialect == "asset":
        if i <= 3:
            return ("id", "asset", "channel", "rationale")[i]
        if ncol >= 7:
            return {4: "class", 5: "status", 6: "evidence",
                    7: "round" if ncol >= 8 else None,
                    8: "chain" if ncol >= 9 else None}.get(i)
        return {4: "status", 5: "evidence",
                6: "round" if ncol >= 7 else None,
                7: "chain" if ncol >= 8 else None}.get(i)
    if i <= 3:
        return ("id", "kind", "url", "rationale")[i]
    if i == 4:
        return "channel"
    if i == 5:
        return "source" if ncol >= 7 else "status"
    if i == 6:
        return "status" if ncol >= 7 else None
    if i == 7:
        return "round" if ncol >= 8 else None
    if i == 8:
        return "chain" if ncol >= 9 else None
    return None


def hyp_pos_fields(ncol, dialect="legacy"):
    """列数 + 方言 → `{字段: 首个命中列位}`（import 侧的兜底取列表，与 `_hyp_pos_field`
    同一实现——不另写一份，位置兜底漂移就没有第三处可查）。"""
    out = {}
    for i in range(ncol):
        f = _hyp_pos_field(i, ncol, dialect)
        if f and f not in out:
            out[f] = i
    return out


def _hyp_cells(h, cols=None):
    """假设条目 → 表格单元格（列序按 `cols`，未登记列名按位置兜底不静默移位）。

    方言由 `cols` 现场判（import 与 render 看到的是**同一份表头**，判出的方言必然
    一致）——「依据」在 legacy 里是假设正文、在 asset 方言里是证据列，靠列名单猜
    会读错字段，靠全表头判方言则两侧必对齐。
    """
    cols = cols or DEFAULT_HYP_COLS
    ncol = len(cols)
    dialect = hyp_dialect(cols)
    out = []
    for i, c in enumerate(cols):
        key = hyp_col_field(c, dialect) or _hyp_pos_field(i, ncol, dialect)
        if key == "channel":
            out.append(str(h.get("channel_raw") or h.get("channel") or ""))
        elif key:
            v = h.get(key)
            out.append("、".join(v) if isinstance(v, list) else str(v or ""))
        else:
            out.append("")
    return out


def render_hypotheses(ledger):
    """`ledger.json` → 逻辑漏洞预判.md（假设表 · 反转第 ⑤ 条的派生制品）。

    支持两种已见于实战的原文形态：
      · **表格式**（src7/8/9）：`a["hypotheses"]` 逐资产渲染成表；
      · **散文式**（src6）：整篇是 `## <主机> —— <说明>` + 段落/bullet，无表可抽——
        存 `hyp_mode="prose"` + `hyp_prose`（`[{head, lines}]` 原样）回放；结构化假设
        由 `asset_hypotheses()` 从 `hyp_prose` **现场派生**（不另存一份，杜绝两处原文漂移）。

    表格式/平铺式还渲染 `## 跨资产共享面假设（CP8 · 簇级预判）` 段（第 ⑤ 条）：
    簇级假设挂簇不挂成员，`### <簇名>（成员：…）` + 同列表——import 按该段头识别
    回填 `clusters[].hypotheses`（往返保真，S0 的前提）。
    """
    parts = []
    if ledger.get("hyp_title"):
        parts += [f"# {ledger['hyp_title']}", ""]
    parts += list(ledger.get("hyp_preamble") or [])
    parts.append("")
    if ledger.get("hyp_mode") == "prose":
        for blk in ledger.get("hyp_prose") or []:
            if blk.get("head"):
                parts += [blk["head"], ""]
            parts += list(blk.get("lines") or [])
            parts.append("")
    else:
        cols = ledger.get("hyp_cols") or DEFAULT_HYP_COLS
        flat = ledger.get("hyp_layout") == "flat"
        if flat:                        # 平铺式：原文是一张表、无 `## <主机>` 分段
            rows = []
            for a in ledger.get("assets") or []:
                rows += list(a.get("hypotheses") or [])
            rows += list(ledger.get("hyp_stray") or [])
            rows.sort(key=lambda h: h.get("ord", 0))
            # 平铺式**原文必有表头**（`flat` 布局的判定前提就是「读到了表」），故零行也
            # 要回放表头——否则 `init_ledger` 骨架（示例行是脚手架、导入时被剔除）在
            # `init→import→render` 往返时整张表消失，S0 判不一致却看不出差在哪。
            if rows or ledger.get("hyp_cols"):
                parts.append("| " + " | ".join(cols) + " |")
                parts.append("| " + " | ".join(["---"] * len(cols)) + " |")
                for h in rows:
                    parts.append(_md_row(_hyp_cells(h, cols)))
                parts.append("")
        else:
            for a in ledger.get("assets") or []:
                hyps = a.get("hypotheses") or []
                if not hyps:
                    continue
                note = a.get("hyp_note") or ""
                parts.append(f"## {a.get('host','')}（{note}）" if note
                             else f"## {a.get('host','')}")
                parts.append("")
                parts.append("| " + " | ".join(cols) + " |")
                parts.append("| " + " | ".join(["---"] * len(cols)) + " |")
                for h in hyps:
                    parts.append(_md_row(_hyp_cells(h, cols)))
                parts.append("")
        # 跨资产共享面假设（CP8 · 簇级预判）：簇自有假设渲染成独立段
        cl_with_hyps = [(i, c) for i, c in enumerate(ledger.get("clusters") or [])
                        if c.get("hypotheses")]
        if cl_with_hyps:
            parts.append("## 跨资产共享面假设（CP8 · 簇级预判）")
            parts.append("")
            for i, c in cl_with_hyps:
                cname = str(c.get("name") or "").strip() or f"<未命名簇#{i + 1}>"
                mem = "、".join(str(m) for m in (c.get("members") or []) if str(m).strip())
                parts.append(f"### {cname}（成员：{mem}）" if mem else f"### {cname}")
                parts.append("")
                parts.append("| " + " | ".join(cols) + " |")
                parts.append("| " + " | ".join(["---"] * len(cols)) + " |")
                for h in c.get("hypotheses") or []:
                    parts.append(_md_row(_hyp_cells(h, cols)))
                parts.append("")
    parts += list(ledger.get("hyp_tail") or [])
    return re.sub(r"\n{3,}", "\n\n", "\n".join(parts)).rstrip() + "\n"


def derive_prose_hypotheses(blocks, host):
    """散文式预判块 → 该 host 的派生假设条目（`asset_hypotheses` 与 E9 共用）。

    散文式台账**不另存**一份结构化假设——派生视图与原文同源，避免「两处原文」漂移。
    派生规则：块内 `- 假设 <字母><数字>：<文本>` → 一条；`- 通道 A/B：…` → 对应通道一条。
    """
    out = []
    for blk in blocks or []:
        if host and host not in (blk.get("head") or ""):
            continue
        for ln in blk.get("lines") or []:
            m = re.match(r"^\s*-\s*假设\s*([A-Za-z]\d+)\s*[:：]\s*(.+)$", ln)
            if m:
                out.append({"id": m.group(1), "kind": "", "url": "",
                            "rationale": m.group(2).strip(),
                            "channel": m.group(1)[0].upper(), "status": "待验证"})
        for ln in blk.get("lines") or []:
            m = re.match(r"^\s*-\s*通\s*道\s*([A-Ba-b])\s*[:：]\s*(.+)$", ln)
            if m:
                out.append({"id": f"通道{m.group(1).upper()}", "kind": "", "url": "",
                            "rationale": m.group(2).strip(),
                            "channel": m.group(1).upper(), "status": "待验证"})
    return out


def asset_hypotheses(ledger, a):
    """某资产的结构化假设条目（S13/S19/E9 读它；散文式台账从 `hyp_prose` 现场派生）。

    表格式 → `a.hypotheses`；散文式 → `derive_prose_hypotheses(hyp_prose, host)`。
    混部台账（表 + 散文两份预判文件）取**并集**——只读一份会让另一份的假设整体逃过
    S13/S19 与 E9 门禁（散文式原实现即此病灶：`hyp_mode != "prose"` 时直接 return，
    混部时第二份的假设一条都看不到）。
    """
    host = a.get("host") or ""
    out = list(a.get("hypotheses") or [])
    if ledger.get("hyp_prose"):
        out += derive_prose_hypotheses(ledger.get("hyp_prose"), host)
    return out


def render_findings(ledger):
    """`ledger.json` → findings.md（结论快照 · 派生制品）。

    与手写原文同义的要点：主表列名来自 `fnd_cols`（原文表头）；`## 未证实` 段标题来自
    `fnd_unc_head`；**其余 `##` 段**（如 src8 的「已排除（防重复投入，非 finding）」）存
    `fnd_other`（`[{head, cols, rows}]`）原样回放——只抓主表会让这些段整段消失，且其行
    **曾被误读成 finding**（实测 src8 的 6 行「排除依据」混进了 findings 表）。
    """
    parts = []
    if ledger.get("fnd_title"):
        parts += [f"# {ledger['fnd_title']}", ""]
    parts += list(ledger.get("fnd_preamble") or [])
    parts.append("")
    cols = ledger.get("fnd_cols") or DEFAULT_FND_COLS
    parts.append("| " + " | ".join(cols) + " |")
    parts.append("| " + " | ".join(["---"] * len(cols)) + " |")
    for f in ledger.get("findings") or []:
        parts.append(_md_row(_fnd_cells(f, cols)))
    parts.append("")
    # 表尾注（原文保真）：`init_ledger` 模板的填写说明就落在这里。丢了它 render 无法
    # 回放，S0 会在「表本身对得上」的情况下判不一致——静默缺尾比错列更难发现。
    parts += list(ledger.get("fnd_tail") or [])
    unc = ledger.get("unconfirmed") or []
    if unc:
        parts.append(ledger.get("fnd_unc_head") or "## 未证实候选（不入报告正文，留假设轨迹）")
        parts.append("")
        parts.append("| 候选 | 对象 | 观察 | 未证实原因 |")
        parts.append("| --- | --- | --- | --- |")
        for u in unc:
            parts.append(_md_row([str(u.get(k) or "") for k in
                                  ("candidate", "target", "observation", "why")]))
        parts.append("")
    for blk in ledger.get("fnd_other") or []:
        parts.append(blk.get("head") or "")
        parts.append("")
        bcols = blk.get("cols") or []
        if bcols:
            parts.append("| " + " | ".join(bcols) + " |")
            parts.append("| " + " | ".join(["---"] * len(bcols)) + " |")
            for r in blk.get("rows") or []:
                parts.append(_md_row(list(r)))
        parts += list(blk.get("lines") or [])
        parts.append("")
    return re.sub(r"\n{3,}", "\n\n", "\n".join(parts)).rstrip() + "\n"


def render_and_write(d, ledger=None):
    """四份制品一次性渲染落盘（S0 漂移守卫的对象集合）。

    只有**台账确实持有该制品**时才写：原件没有 coverage/预判/findings 的目录不得凭空
    生出文件（否则 S0 会拿渲染件与不存在的原件比对，制造假差异）。
    """
    d = Path(d)
    ledger = ledger or load_ledger(d)
    if ledger is None:
        raise SystemExit(f"[FATAL] {d / LEDGER_FILE} 不存在")
    if ledger.get("title") is not None or ledger.get("assets"):
        (d / "coverage.md").write_text(render_coverage(ledger), encoding="utf-8")
        (d / "资产待办清单.md").write_text(render_todo(ledger), encoding="utf-8")
    if ledger.get("hyp_title") or ledger.get("hyp_mode") \
            or any(a.get("hypotheses") for a in ledger.get("assets") or []) \
            or any(c.get("hypotheses") for c in ledger.get("clusters") or []):
        (d / (ledger.get("hyp_file") or "逻辑漏洞预判.md")).write_text(
            render_hypotheses(ledger), encoding="utf-8")
    if ledger.get("fnd_title") or ledger.get("findings") or ledger.get("fnd_other"):
        (d / (ledger.get("fnd_file") or "findings.md")).write_text(
            render_findings(ledger), encoding="utf-8")
    return d


# ============================================================================
# 四、CLI
# ============================================================================

def _cmd_validate(d):
    lg = load_ledger(d)
    if lg is None:
        print(f"[!] {Path(d) / LEDGER_FILE} 不存在——该目录走 Markdown 兼容路径")
        return 0
    rep = validate(lg)
    fails = [x for x in rep if x["level"] == "FAIL"]
    warns = [x for x in rep if x["level"] == "WARN"]
    for x in rep:
        print(f"  [{x['code']}] {x['level']:4s} {x['msg']}")
    print(f"\n结论: {'FAIL' if fails else ('WARN' if warns else 'PASS')}  "
          f"(FAIL {len(fails)} / WARN {len(warns)} / PASS {len(rep) - len(fails) - len(warns)})")
    return 1 if fails else 0


def _cmd_render(d):
    lg = load_ledger(d)
    if lg is None:
        print(f"[!] 无 {LEDGER_FILE}，跳过渲染")
        return 0
    render_and_write(d, lg)
    print(f"[+] 已由 ledger.json 渲染 coverage.md / 资产待办清单.md → {d}")
    return 0


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(2)
    cmd, d = sys.argv[1], sys.argv[2]
    if cmd == "validate":
        sys.exit(_cmd_validate(d))
    if cmd == "render":
        sys.exit(_cmd_render(d))
    if cmd == "import":
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import import_ledger                                 # noqa: PLC0415
        sys.exit(import_ledger.run(d))
    print(__doc__)
    sys.exit(2)


if __name__ == "__main__":
    main()
