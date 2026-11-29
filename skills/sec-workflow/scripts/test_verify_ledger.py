# -*- coding: utf-8 -*-
"""verify_ledger.py 故障注入测试 v1.5（常驻 · 改 verify_ledger.py 后必跑）

用法：python test_verify_ledger.py
纪律：注入样例按 references/ledger_schema.json 的**真实契约**独立构造，
不复用自己写的台账行（v1.0 的 3 个 bug 就是因为样例与解析假设恰好一致而被掩盖）。

⚠️ 历史教训（v1.0 → v1.1 → v1.2 → v1.3）：
  - v1.0 声称「8/8 注入通过」但漏掉 3 个真 bug。根因是注入样例照自己的台账写，
    与脚本解析假设**恰好一致**。故 v1.1 追加：①R9/R10 列错位回归（格内裸竖线）
    ②「合法样例必须放行」双向用例（P1/P2）——只测「该报的报了」不够，
    还须测「不该报的没报」，否则过度拦截也发现不了。
  - v1.2（门禁补强批）：E11 序列段（N8 FAIL）/ E12 回访行（N9 WARN 命中）/
    E13 孤儿指纹（N10 FAIL + N11 合法放行——导出命中时不得误报）。
    注意 E12 是 WARN 级：合法样例带 WARN 不挡放行判定（只查 FAIL 计数）。
  - v1.3（零号靶实跑反哺批）：N12 E7 无因果词 WARN / N13 E8 tested=0 收缩启发 WARN /
    N14 E7 来源非法 WARN（三处 v1.2 改了口径没补"违规必报"用例，只有合法放行间接验证）/
    N15 E6 格↔因粒度对齐 FAIL（A1）/ N16 E9 逐资产 B 归属 FAIL（A2，全局达标而本资产 0 条）/
    N17 E2 清单↔段一对一 FAIL（A3，缺段=段级检查静默跳过）/ N18 E14 基线缺 WARN（A4）/
    P3 合法全要素放行（基线+回访+因果链齐备仍 FAIL=0）。
  - v1.4（语义层门禁批）：N19 E13 json 导出孤儿 FAIL（#20 json 实装后只扫 .txt 会静默漏检）/
    N20 合法 json 命中放行 / N21 E9 通道B疑似A式特征匹配 WARN / N22 E7 表外只含通用类名 WARN /
    N23 E11 序列段单行无指纹 WARN（只画未测）/ P4 合法语义三要素齐备放行。
    v1.4 新增机检全部 WARN 级（除 E13 json 为 FAIL）：语义判据是启发式，合法写法多样，
    宁松勿误杀——WARN 提示人工确认，FAIL 只留给"结构缺失"类确定性缺陷。
  - v1.5（口径统一批）：N24 加粗 **VIOLATED** 无指纹 → E4 FAIL（证明 markdown 加粗的
    状态词被识别，治"加粗吃掉 VIOLATED 统计"）/ N25 加粗 **SAFE**+完整指纹放行 /
    N26 SAFE+裸 req#N 无 hash → E4 FAIL（E4 向 evidence_recheck D0 口径对齐）/
    N27 SAFE+req#N reqhash 完整指纹放行。
  - v1.6（铁律防线批 · 对抗夹具固化）：N28 裸 hash 无 req# → E4 FAIL（手编假指纹曾穿全链）/
    N29 小写 safe+完整指纹放行（大小写归一）/ N30 全角冒号 reqhash： 放行（标点误杀）/
    N31 E13 证据源污染（非证据 json 含 req# 不喂饱孤儿校验）/ N32 E13 URL 张冠李戴 FAIL /
    N33 E13 区间 req#32-33 展开校验（含孤儿变体）/ N34 箭头类台账 → E8 WARN 且容错解析 /
    N35 自定义标记 [R] 被跟踪不丢行 / N36 [x] note 无门禁凭证 → E2 WARN /
    P5 合法全要素（req#+hash+两路基线+竖线类台账+门禁凭证 note）放行。
  - v1.7（E3b 第三态批）：N52 写面未确认声明无证据指纹 → E3b FAIL / N53 写面未确认声明
    +证据指纹 → 不误报 E3b（治 api-mds「写端点（未登录不可达·写面未知）」诚实声明被误 WARN）/
    N54「无写端点」声明优先于未定标记（名词+标记与门，不误判为写面未确认）/
    N55 写面未确认声明但「他人」列留占位未测 → E3 FAIL（第三态不得沦为占位蒙混）。
  - v1.8（真实靶场反证批）：N63 台账 hash 与导出不符 → E13 FAIL（hash 一致性从
    evidence_recheck D2 下沉到 E13，治「只跑 verify_ledger 时手编 hash 裸奔」）/
    N64 类台账 playbook 名拼错 → E21 WARN / N65 清单级别 ↔ 段头 [tier] 不一致 → E22 WARN /
    N66 coverage 有 VIOLATED 但 findings 无 finding 条目 → E20 FAIL /
    N67 findings 引用孤儿 req# → E20 FAIL。
    同时修复夹具自身缺陷：原 `name.startswith("N6")` 会吞掉 N60–N69（N60 等静默走错
    分支，因期望恰好也被满足而未暴露）→ 改 `startswith("N6 ")`。
    期望语法：None=合法放行(FAIL=0)；"!X"=X 不出现且 FAIL=0；"E<code>"=该校验项须报出。
"""
import contextlib, io, os, re, shutil, subprocess, sys, json, tempfile
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, 'verify_ledger.py')
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import verify_ledger as _VL                                    # noqa: E402
SCHEMA = os.path.join(os.path.dirname(HERE), 'references', 'ledger_schema.json')
BASE = os.path.join(tempfile.gettempdir(), 'secwf_inject_v11')
SCH = json.load(io.open(SCHEMA, encoding='utf-8'))

HEADER = "| 对象 | " + " | ".join(SCH['matrix']['role_columns']) + " | 证据 |"
SEP = "|---|" + "---|" * (len(SCH['matrix']['role_columns']) + 1)
CHAIN = ("旧域DNS解析指向第三方CDN基础设施说明该子域已从自有服务器迁出至第三方托管平台；"
         "但TLS证书SAN仍覆盖该旧域名形成混合所有权状态；一旦第三方配置错误即可在自有域名下投放钓鱼内容")
CP5 = ["### 模板外对象/流", "", "| 对象/流 | 来源 | 业务推理链 | 状态 |", "|---|---|---|---|",
       "| 旧域CNAME移交第三方 | 表外 | " + CHAIN + " | 部分 |", ""]
SEQ = ["### 序列/状态机", "", "| 序列 | 步骤 | 观测 |", "|---|---|---|", "| S1 | 跳转 | 301 |", ""]
UNT = ["### 未测原因", "", "| 端点 | 态 | 缺什么 | 风险 |", "|---|---|---|---|"]
LEDGER = ["### 类台账", "",
          "- tested: 搜索参数注入矩阵|无注入（含 ' OR 1=1 与基准逐字节同响应；"
          "req#1 reqhash:abcd1234abcd1234）", ""]
BASELINE = ["靶子行为基线：WAF 无 / 限流无 429 / 错误页默认错误页 / 登录门控无 / "
            "两路：repeater 直连 200 与浏览器导航 200 一致", ""]
LEDGER_REVISIT = ["### 类台账", "",
                  "- tested: 搜索参数注入矩阵|无注入（含 ' OR 1=1 与基准逐字节同响应；"
                  "req#1 reqhash:abcd1234abcd1234）",
                  "- 能力升级轮回访：endpoint_diff 无新增", ""]
# 预判文件夹具按**真实契约**构造（本文件头部纪律）：带表头的 6 列假设表——
# 五份真实台账（src6–src9/pika39）只有「带表头的表」与「`- 假设 X：` 散文」两种形态，
# 历史上照旧 E9 行启发写的退化形态（无表头管道表 / `- H1 | A | …` 管道 bullet）在
# E9 塌缩到单一解析器后不再被识别为假设行 → 零校验 FAIL（21 条用例被误伤），已回改。
PRED_HEAD = ("| 假设编号 | 类型 | URL | 理由 | 来源(A/B) | 状态 |\n"
             "|---|---|---|---|---|---|\n")
# CP6 系统性横向类段（[x] 资产硬门禁，E17）——四类逐条落账
SYSTEMIC = ["### 系统性横向类（CP6）", "",
            "| 类 | 结论 | 证据/原因 |", "|---|---|---|",
            "| CORS | not_tested | reason:corsProbe 未跑 |",
            "| SSRF | not_tested | reason:无 URL 取参点 |",
            "| 越权读配置 | not_tested | reason:无 /env /actuator |",
            "| 批量枚举 | not_tested | reason:无 id 样本 |", ""]


def build(rows, unt=UNT, cp5=CP5, ledger=LEDGER, todo=None, seq=SEQ, baseline=BASELINE,
          pred=None, systemic=SYSTEMIC, evidence=True):
    m = ["# 覆盖台账", "", "### probe.example.com 授权矩阵 [测试] [标准] [注入样例]", "",
         HEADER, SEP] + rows + [""] + baseline + seq + cp5 + unt + [""] + ledger
    if systemic:
        m += systemic
    d = os.path.join(BASE, 't')
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    io.open(os.path.join(d, 'coverage.md'), 'w', encoding='utf-8').write("\n".join(m))
    io.open(os.path.join(d, '资产待办清单.md'), 'w', encoding='utf-8').write(
        todo or "| 资产 | 类型 | 级别 | 状态 | 备注 |\n|---|---|---|---|---|\n| probe.example.com | web | 标准 | [x] | 注入 |\n")
    io.open(os.path.join(d, '逻辑漏洞预判.md'), 'w', encoding='utf-8').write(
        pred or PRED_HEAD + "| H-01 | 越权 | /api/order | 若导出接口未校验归属则可遍历他人订单 | A | 已验证 |\n")
    if evidence:
        # v20 E13 分级后默认夹具自带合法导出——「合法放行」用例本就该有可对账证据
        # （[x] + 有 req# 引用 + 无导出 = E13 FAIL 是设计内门禁）。导出行按 rows 里
        # **实际出现的全部 req#** 生成（漏一个即孤儿 FAIL），hash 照抄该 req# 自带
        # 的（fpLine 请求级 reqhash: 优先，与台账惯例一致；无自带 hash 的用确定性值，
        # 无配对 hash 不参与 E13 hash 一致性比对）。自写导出的分支传 evidence=False，
        # 避免两份导出并存改变孤儿/撞号判定。
        req_hashes = {}
        for _r in rows:
            for _m in re.finditer(r"req#(\d+)(?:[^\S\n]+(?:reqhash|sha256)[:：]\s*([0-9a-fA-F]{6,64}))?",
                                  _r):
                if _m.group(2) and _m.group(1) not in req_hashes:
                    req_hashes[_m.group(1)] = _m.group(2)
        req_ids = sorted(set(re.findall(r"req#(\d+)", " ".join(rows))), key=int) or ["1"]
        exp_lines = ['curl "https://probe.example.com/a" → 200 req#%s reqhash:%s'
                     % (rid, req_hashes.get(rid, "abcd1234abcd1234")) for rid in req_ids]
        io.open(os.path.join(d, 'evidence_export.txt'), 'w', encoding='utf-8').write(
            "\n".join(exp_lines) + "\n")
    return d


def run_subprocess(d):
    """子进程跑（**只作等价哨兵的对照臂**，不是主路径）。"""
    r = subprocess.run([sys.executable, SCRIPT, d], capture_output=True, text=True,
                       encoding='utf-8', errors='replace')
    return r.stdout + r.stderr, r.returncode


def run(d):
    """**进程内**跑（主路径）：省掉每次一个 CPython 冷启动。

    成本实测：解释器启动 0.54s、import verify_ledger 再 0.27s，而一次真检查只占
    0.2s 上下——105 个注入用例里 57s/81s 全是启动开销。改为进程内调用 `run_checks`
    后同一批用例降到 20s 量级。
    「快」不能是「少判」换来的，故有两条约束：
      ① 渲染必须走 `verify_ledger.render_report`——与命令行共用同一实现（此处若各写
         一遍，「同一判决」就成了两个真相源）；
      ② 保留 `run_subprocess` 并在开头做**逐字节比对哨兵**，文本不等即整套报错。
    `run_checks` 无模块级可变状态（无 CACHE/global），每个用例的目录独立，故复用安全。
    """
    rep, sums = None, None
    # `import_ledger` 在解析预判表时会把「主机未匹配到清单资产」打到 **stdout**
    # （`import_ledger.py:320`，不是 stderr）——子进程里它在判决文本之前。进程内若
    # 不接住，判决文本就少了这一段，等价哨兵会（正确地）报不一致。
    _buf = io.StringIO()
    with contextlib.redirect_stdout(_buf):
        rep, sums = _VL.run_checks(Path(d))
    legacy_off = (Path(d) / _VL.L.LEDGER_FILE).exists()
    text, out = _VL.render_report(Path(d), rep, sums, legacy_off, False)
    return _buf.getvalue() + text, (1 if any(i["level"] == "FAIL" for i in out) else 0)


FP = 'curl "https://probe.example.com/a" → 200 req#1'
OK_ROW = "| `GET /search` | SAFE | 未测 | 未测 | 未测 | 未测 | " + FP + " |"

CASES = [
    # ---- 回归：v1.0 的 8 项 ----
    ("R1 写端点他人列未测→E3", ["| `order delete` | 未测 | 未测 | 未测 | 未测 | 未测 | x |"], "E3"),
    ("R2 SAFE无指纹→E4", ["| `GET /s` | SAFE | 未测 | 未测 | 未测 | 未测 | 200 OK |"], "E4"),
    ("R3 非四态(正常)→E5", ["| `GET /s` | 正常|req#1 sha256:ab12cd | 未测 | 未测 | 未测 | 未测 | x |"], "E5"),
    ("R4 删CP5段→E7", [OK_ROW], "E7"),
    ("R5 blocked缺凭证→E6", [OK_ROW], "E6"),
    ("R6 删未测段→E6", [OK_ROW], "E6"),
    ("R7 推理链占位→E7", [OK_ROW], "E7"),
    ("R8 not_tested无reason→E8", [OK_ROW], "E8"),
    # ---- v1.1 新增漏检（这 4 项是本轮要修的）----
    ("N1 中文写端点他人列未测→E3",
     ["| `订单取消` | 未测 | 未测 | 未测 | 未测 | 未测 | x |"], "E3"),
    ("N2 口语化安全词带指纹→E5",
     ["| `GET /s` | 通过|req#1 sha256:ab12cd | 未测 | 未测 | 未测 | 未测 | x |"], "E5"),
    ("N3 声明无写面但无证据→E3b",
     ["| 写端点（订单/账号/文件）无此攻击面 | not_tested(端点不可见) | 未测 | not_tested(端点不可见) | 未测 | 未测 | 站点无 POST |"], "E3b"),
    ("N4 out_of_scope缺边界说明→E6",
     ["| `埋点PII` | out_of_scope(超出授权范围) | 未测 | 未测 | 未测 | 未测 | " + FP + " |",
      "| 埋点PII | out_of_scope(超出授权范围) | - | PII |"], "E6"),

    ("R9 格内裸竖线不产生列错位(须无E4)",
     ["| `券兑换` | SAFE | SAFE | SAFE | SAFE|req#2 sha256:cd34ef | SAFE | " + FP + " |",
      "| `a\\|b` | SAFE | SAFE | SAFE | SAFE | 未测 | " + FP + " |",
      "| 写端点（无此攻击面） | not_tested(端点不可见) | 未测 | not_tested(端点不可见) | 未测 | 未测 | packetList req#3 全部 GET |"],
     "!E4"),
    ("N5 状态词|自由文本不切列(须无E4)",
     ["| `GET /space` | SAFE|req#2301 本人页主体区无他人PII自显 | SAFE | SAFE | SAFE | SAFE | " + FP + " |",
      "| `GET /s2` | blocked(缺手机号验证)|文本含req#2663即可定位 | SAFE | SAFE | SAFE | SAFE | " + FP + " |",
      "| 写端点（无此攻击面） | not_tested(端点不可见) | 未测 | not_tested(端点不可见) | 未测 | 未测 | packetList req#3 全部 GET |"],
     "!E4"),
    ("N6 未测原因自定义括号态→按前缀识别(须放行)",
     ["| `pm.php 他人` | blocked(需凭证) | SAFE | blocked(缺第二账号会话) | SAFE | SAFE | " + FP + " |",
      "| `GET /s` | SAFE | SAFE | SAFE | SAFE | 未测 | " + FP + " |"],
     None),
    # ---- 合法样例必须放行（防过度拦截）----
    ("P1 合规:中文写端点已测+无写面声明带证据→PASS",
     ["| `券兑换` | SAFE | SAFE | SAFE | SAFE|req#2 sha256:cd34ef | SAFE | " + FP + " |",
      "| 写端点（无此攻击面） | not_tested(端点不可见) | 未测 | not_tested(端点不可见) | 未测 | 未测 | packetList req#3 全部 GET |"],
     None),
    ("P2 合规:四态齐用+out_of_scope完整→PASS",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | blocked(需凭证) | SAFE | SAFE | 限流暂弃 | " + FP + " |",
      "| 埋点PII | out_of_scope(超出授权范围) | SAFE | SAFE | SAFE | SAFE | " + FP + " |"],
     None),
    # ---- P0-② 过程强控：高价值[x] 通道B<3 须 FAIL（门禁二硬拦截）----
    ("N7 高价值[x]通道B<3→E9 FAIL",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | 未测 | 未测 | 未测 | 未测 | " + FP + " |"], "E9"),
    # ---- v1.2 门禁补强：序列段/回访行/证据交叉/推理链因果 ----
    ("N8 [x]缺序列段→E11",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | 未测 | 未测 | 未测 | 未测 | " + FP + " |"], "E11"),
    ("N9 [x]缺回访行→E12",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | 未测 | 未测 | 未测 | 未测 | " + FP + " |"], "E12"),
    ("N10 孤儿req#(有导出)→E13",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | 未测 | 未测 | 未测 | 未测 | " + FP + " |"], "E13"),
    ("N11 合法:导出命中+序列段在→PASS",
     ["| `GET /s` | SAFE|req#1 reqhash:abcd1234abcd1234 | SAFE | SAFE | 未测 | 未测 | " + FP + " |"], None),
    # ---- v1.3 零号靶实跑反哺：口径改了就补双向用例 ----
    ("N12 E7推理链无因果词→WARN", [OK_ROW], "E7"),
    ("N13 E8 tested=0收缩启发→WARN", [OK_ROW], "E8"),
    ("N14 E7来源非法值→WARN", [OK_ROW], "E7"),
    ("N15 E6对象行缺原因→FAIL(格↔因粒度)", [OK_ROW], "E6"),
    ("N16 E9逐资产B不足→FAIL(全局达标本资产0条)",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | 未测 | 未测 | 未测 | 未测 | " + FP + " |"], "E9"),
    ("N17 E2清单host缺coverage段→FAIL(静默逃检)",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | 未测 | 未测 | 未测 | 未测 | " + FP + " |"], "E2"),
    ("N18 E14基线缺要素→WARN", [OK_ROW], "E14"),
    ("P3 合法:基线+回访+因果链齐备→PASS",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE | SAFE | 未测 | 未测 | " + FP + " |"], None),
    # ---- v1.4 语义层门禁批：A 组集成断点 + B 组语义启发 ----
    ("N19 E13 json导出孤儿req#→E13 FAIL",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | 未测 | 未测 | 未测 | 未测 | " + FP + " |"], "E13"),
    ("N20 合法:json导出命中req#1→PASS",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE | SAFE | 未测 | 未测 | " + FP + " |"], None),
    ("N21 E9通道B疑似A式特征匹配→WARN",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | 未测 | 未测 | 未测 | 未测 | " + FP + " |"], "E9"),
    ("N22 E7表外只含通用类名→WARN",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | 未测 | 未测 | 未测 | 未测 | " + FP + " |"], "E7"),
    ("N23 E11序列段单行无指纹→WARN(只画未测)",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | 未测 | 未测 | 未测 | 未测 | " + FP + " |"], "E11"),
    # ---- v1.5 口径统一批：E4/D0 指纹口径 + markdown 加粗剥离 ----
    ("N24 加粗**VIOLATED**无指纹→E4 FAIL(证明加粗状态被识别)",
     ["| `GET /s` | **VIOLATED** | 未测 | 未测 | 未测 | 未测 | 见报告 |"], "E4"),
    ("N25 加粗**SAFE**+完整指纹→放行(须无E4)",
     ["| `GET /s` | **SAFE**|req#1 sha256:ab12cd | **SAFE** | **SAFE** | 未测 | 未测 | " + FP + " |"], "!E4"),
    ("N26 SAFE+裸req#N无hash且证据列也无完整指纹→E4 FAIL(与D0口径统一)",
     ["| `GET /s` | SAFE|req#7 | 未测 | 未测 | 未测 | 未测 | 见报告 |"], "E4"),
    ("N27 SAFE+req#N reqhash完整→放行(须无E4)",
     ["| `GET /s` | SAFE|req#7 reqhash:abcdef123456 | SAFE | SAFE | 未测 | 未测 | " + FP + " |"], "!E4"),
    ("P4 合法:B业务因果+表外场景+序列多行→PASS",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE | SAFE | 未测 | 未测 | " + FP + " |"], None),
    # ---- v1.6 铁律防线批：A1 假hash / A2 大小写 / A5 全角 / #37 污染 / A3 张冠李戴 / B6 区间 / #38 箭头 / #44 标记 ----
    ("N28 裸hash无req#(手编假指纹)→E4 FAIL",
     ["| `GET /s` | SAFE|sha256:abcdef123456 | 未测 | 未测 | 未测 | 未测 | 见报告 |"], "E4"),
    ("N29 小写safe+完整指纹→放行(须无E4/E5)",
     ["| `GET /s` | safe|req#1 sha256:ab12cd | safe | safe | 未测 | 未测 | " + FP + " |"], "!E4"),
    ("N30 全角冒号reqhash：→放行(须无E4)",
     ["| `GET /s` | SAFE|req#1 reqhash：abcdef123456 | SAFE | SAFE | 未测 | 未测 | " + FP + " |"], "!E4"),
    ("N31 E13证据源污染(非证据json含req#不喂饱孤儿)→E13 FAIL",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | 未测 | 未测 | 未测 | 未测 | " + FP + " |"], "E13"),
    ("N32 E13 URL张冠李戴(格子URL≠导出URL)→E13 FAIL",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd https://probe.example.com/b 越权 | 未测 | 未测 | 未测 | 未测 | " + FP + " |"], "E13"),
    ("N33 E13区间req#32-33展开(导出含32/33)→放行(须无E13)",
     ["| `GET /s` | SAFE|req#32-33 sha256:ab12cd | SAFE | SAFE | 未测 | 未测 | "
      "curl \"https://probe.example.com/a\" → 200 req#32-33 reqhash:abcd1234abcd1234 |"], "!E13"),
    ("N33b E13区间孤儿(req#32-34导出只有32/33)→E13 FAIL",
     ["| `GET /s` | SAFE|req#32-34 sha256:ab12cd | 未测 | 未测 | 未测 | 未测 | "
      "curl \"https://probe.example.com/a\" → 200 req#32-34 reqhash:abcd1234abcd1234 |"], "E13"),
    ("N34 箭头类台账→E8 WARN(格式漂移不静默)",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | 未测 | 未测 | 未测 | 未测 | " + FP + " |"], "E8"),
    ("N35 自定义标记[R]复测中→不丢行(须无'未识别状态标记')",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE | SAFE | 未测 | 未测 | " + FP + " |"], "!未识别状态标记"),
    ("N36 [x] note无门禁凭证→E2 WARN",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | 未测 | 未测 | 未测 | 未测 | " + FP + " |"], "E2"),
    ("P5 合法:req#+hash+两路基线+竖线类台账+门禁凭证note→PASS",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE | SAFE | 未测 | 未测 | " + FP + " |"], None),
    # ---- 第九轮审计实锤批：E5 白名单 / curl 词绕过 / E2 状态列 / E15 占比 / 否定句恒真 / 同名行 ----
    ("N37 已验证安全绕过写端点闸门→E5 FAIL(白名单)",
     ["| `订单删除` | SAFE | SAFE | SAFE | 已验证安全 | SAFE | " + FP + " |"], "E5"),
    ("N38 证据列写『curl 复测过』非命令块→E4 FAIL(词绕过)",
     ["| `GET /s` | SAFE | SAFE | SAFE | SAFE | 未测 | curl 复测过没问题 |"], "E4"),
    ("N39 备注含[x]劫持状态列[~]→按[~]跟踪(须无FAIL)",
     ["| `订单列表页` | SAFE|req#1 sha256:ab12cd | 未测 | 未测 | 未测 | 未测 | " + FP + " |"], None),
    ("N40 类台账未测占比8/9超1/3([x])→E15 FAIL",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE | SAFE | 未测 | 未测 | " + FP + " |"], "E15"),
    ("N41 矩阵未测格4/5超1/2([x])→E15 FAIL",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | 未测 | 未测 | 未测 | 未测 | " + FP + " |"], "E15"),
    ("N42 『未跑endpoint_diff』否定句不得过E12→WARN",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE | SAFE | 未测 | 未测 | " + FP + " |"], "E12"),
    ("N44 矩阵同名对象第二行不静默丢弃→E4段报同名行",
     ["| `订单` | SAFE|req#1 sha256:ab12cd | SAFE | SAFE | SAFE | SAFE | " + FP + " |",
      "| `订单` | SAFE|req#2 sha256:cd34ef | SAFE | SAFE | SAFE | SAFE | " + FP + " |"], "E4"),
    ("N47 E7来源合法值(触表演/L-01/历史复刻)→不WARN",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE | SAFE | 未测 | 未测 | " + FP + " |"], "!E7"),
    ("N48 coverage有VIOLATED但预判未回填([x])→E9 FAIL(原WARN)",
     ["| `GET /s` | VIOLATED|req#1 sha256:ab12cd | SAFE | SAFE | 未测 | 未测 | " + FP + " |"], "E9"),
    # ---- 第十轮：网页+安卓预判文件聚合（混部同轮时只读第一份会让移动端假设逃过 E9）----
    ("N49 网页预判0条B+移动端预判3条B(高价值[x])→聚合后过门禁",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE | SAFE | 未测 | 未测 | " + FP + " |"], None),
    # ---- 第三轮审计 P0-2：E15 少记账防线（类台账条目过少不再静默免检）----
    ("N50 类台账条目仅2条([x])→E15少记账WARN(不再静默免检)",
     ["| `GET /s` | SAFE | SAFE | SAFE | 未测 | 未测 | " + FP + " |"], "E15"),
    ("N51 [x]资产零类台账条目→E15 FAIL(无覆盖声明不算测透)",
     ["| `GET /s` | SAFE | SAFE | SAFE | 未测 | 未测 | " + FP + " |"], "E15"),
    # ---- 第十四轮：E15 矩阵维度「角色不适用 N/A」与结构性未测豁免 ----
    # 原实现把角色不适用空白计入未测 → 占比被顶到 80–93%（src9 6 资产全触发）。
    ("N92 [~] 矩阵未测全为结构性 blocked(需凭证)→E15 免比例判定(不得报矩阵超限)",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | blocked(需凭证) | blocked(需凭证) | "
      "blocked(需凭证) | blocked(需凭证) | " + FP + " |"], "!超 1/2 上限"),
    ("N93 [~] 混入一格裸「未测」→未测不再全部有归因→E15 恢复比例门禁",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | blocked(需凭证) | 未测 | "
      "blocked(需凭证) | blocked(需凭证) | " + FP + " |"], "超 1/2 上限"),
    ("N94 [~] 类维度未测全带实质归因→免比例判定(与矩阵维度同口径)",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | blocked(需凭证) | blocked(需凭证) | "
      "blocked(需凭证) | blocked(需凭证) | " + FP + " |"], "结构性不可达"),
    ("N95 [~] 全结构性 blocked 但零已判定格→兜底不豁免(防借归因逃逸)",
     ["| `GET /t` | blocked(需凭证) | blocked(需凭证) | blocked(需凭证) | "
      "blocked(需凭证) | blocked(需凭证) | " + FP + " |"], "超 1/2 上限"),
    # ---- v20：E13 无证据导出时的状态分级（治上游 #54 暴露的「无门禁检查被引用
    # 证据文件是否存在」——带着零对账证据即可标 [x]）----
    ("N96 [x] 引用req#但无证据导出→E13 FAIL(完成态声明必须指纹可对账)",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE | SAFE | 未测 | 未测 | " + FP + " |"], "E13"),
    ("N97 [~] 引用req#但无证据导出→E13 仅WARN不FAIL(进行中尚未落盘属预期)",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE | SAFE | 未测 | 未测 | " + FP + " |"], "!E13"),
    ("N98 [~] 零req#引用且无导出→E13 不凭空索要(段不得FAIL)",
     ["| `GET /s` | 未测 | 未测 | 未测 | 未测 | 未测 |"], "!E13"),
    ("X1 类台账 tested 只有理由无 req# → E25 报出（未测占比分母不可复核，pika39 实形）",
     [OK_ROW], "E25"),
    ("X2 [合法] 类台账 tested 带 req#+reqhash → E25 段不得 FAIL（src6 实形 12/12）",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | blocked(需凭证) | SAFE | SAFE | 限流暂弃 | " + FP + " |",
      "| 埋点PII | out_of_scope(超出授权范围) | SAFE | SAFE | SAFE | SAFE | " + FP + " |"],
     "!E25"),
    # ---- 第十一轮：E3b 第三态（写面存在但未确认/不可达）——治 api-mds 诚实声明被误 WARN ----
    ("N52 写面未确认声明无证据指纹→E3b FAIL",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE | SAFE | SAFE | SAFE | " + FP + " |",
      "| `GET /t` | SAFE|req#1 sha256:ab12cd | SAFE | SAFE | SAFE | SAFE | " + FP + " |",
      "| 写端点（未登录不可达·写面未知） | not_tested(需凭证) | not_tested(需凭证) | "
      "not_tested(需凭证) | not_tested(需凭证) | not_tested(需凭证) | 未登录无枚举 oracle |"], "E3b"),
    ("N53 写面未确认声明+证据指纹→不误报E3b(须无'既无写端点行')",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE | SAFE | SAFE | SAFE | " + FP + " |",
      "| `GET /t` | SAFE|req#1 sha256:ab12cd | SAFE | SAFE | SAFE | SAFE | " + FP + " |",
      "| 写端点（未登录不可达·写面未知） | blocked(需凭证) | blocked(需凭证) | "
      "blocked(需凭证) | blocked(需凭证) | blocked(需凭证) | " + FP + " |"], "!既无写端点行"),
    ("N54 『无写端点』声明优先于未定标记(不误判为写面未确认)",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE | SAFE | SAFE | SAFE | " + FP + " |",
      "| 无写端点（未登录不可见） | not_tested(端点不可见) | not_tested(端点不可见) | "
      "not_tested(端点不可见) | not_tested(端点不可见) | not_tested(端点不可见) | " + FP + " |"],
     "!既无写端点行"),
    ("N55 写面未确认声明但『他人』列留占位未测→E3 FAIL",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE | SAFE | SAFE | SAFE | " + FP + " |",
      "| 写端点（写面未确认） | not_tested(需凭证) | not_tested(需凭证) | "
      "not_tested(需凭证) | 未测 | not_tested(需凭证) | " + FP + " |"], "E3"),
    # ---- 第十二轮：结构审计批（E16 授权范围 / E17 CP6 / E18 CP7 / E19 写方法）----
    ("N56 [x]资产无「系统性横向类(CP6)」段→E17 FAIL",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE|req#1 sha256:ab12cd | "
      "SAFE|req#1 sha256:ab12cd | SAFE|req#1 sha256:ab12cd | SAFE|req#1 sha256:ab12cd | "
      + FP + " |"], "E17"),
    ("N57 「系统性横向类」段仅1行(<4)→E17 FAIL",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE|req#1 sha256:ab12cd | "
      "SAFE|req#1 sha256:ab12cd | SAFE|req#1 sha256:ab12cd | SAFE|req#1 sha256:ab12cd | "
      + FP + " |"], "E17"),
    ("N58 『他人』列 VIOLATED 越权结论但段内无第二身份证据→E18 FAIL",
     ["| `order delete` | SAFE|req#1 sha256:ab12cd | SAFE|req#1 sha256:ab12cd | "
      "SAFE|req#1 sha256:ab12cd | VIOLATED|req#2 sha256:cd34ef | SAFE|req#1 sha256:ab12cd | "
      + FP + " |"], "E18"),
    ("N59 『他人』列 SAFE + 段内 abTest 痕迹→不误报E18（连 WARN 也无）",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE|req#1 sha256:ab12cd | "
      "SAFE|req#1 sha256:ab12cd | SAFE|req#2 sha256:cd34ef | SAFE|req#1 sha256:ab12cd | "
      + FP + " |"], "!E18"),
    ("N60 [x] host 不在授权范围行内→E16 FAIL",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE|req#1 sha256:ab12cd | "
      "SAFE|req#1 sha256:ab12cd | 未测 | SAFE|req#1 sha256:ab12cd | " + FP + " |"], "E16"),
    ("N61 无授权范围行仅 WARN 不 FAIL（历史台账不被硬伤）",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE|req#1 sha256:ab12cd | "
      "SAFE|req#1 sha256:ab12cd | 未测 | SAFE|req#1 sha256:ab12cd | " + FP + " |"], None),
    ("N62 同一指纹被两格引用且声明方法互斥→E19 FAIL",
     ["| `GET /s` | SAFE|req#2 reqhash:aa11bb22cc33dd44 方法:GET | "
      "SAFE|req#2 reqhash:aa11bb22cc33dd44 方法:DELETE | SAFE|req#2 reqhash:aa11bb22cc33dd44 | "
      "SAFE|req#2 reqhash:aa11bb22cc33dd44 | SAFE|req#2 reqhash:aa11bb22cc33dd44 | "
      + FP + " |"], "E19"),
    # ---- 第十轮（真实靶场反证批）：E13 hash 一致性 / E20 findings / E21 playbook / E22 级别一致 ----
    ("N63 台账hash与导出不符(手编/串轮)→E13 FAIL",
     ["| `GET /s` | SAFE|req#9 reqhash:deadbeefdeadbeef | SAFE | SAFE | 未测 | 未测 | " + FP + " |"], "E13"),
    ("N64 类台账playbook名拼错→E21 WARN",
     [OK_ROW], "E21"),
    ("N65 清单级别高价值↔段头[标准]不一致→E22 WARN",
     [OK_ROW], "E22"),
    ("N66 coverage有VIOLATED但findings无finding条目→E20 FAIL",
     ["| `GET /s` | VIOLATED|req#1 reqhash:abcd1234abcd1234 | 未测 | 未测 | 未测 | 未测 | " + FP + " |"], "E20"),
    ("N67 findings引用孤儿req#→E20 FAIL",
     ["| `GET /s` | VIOLATED|req#1 reqhash:abcd1234abcd1234 | 未测 | 未测 | 未测 | 未测 | " + FP + " |"], "E20"),
    # ---- 第十一轮（src9 实战反证批）：E3b 第三态豁免 / NO_SURFACE 子串守卫 ----
    ("N68 [合法] 写端点第三态声明行(未登录不可达)→E3/E5/E3b 不误报",
     ["| 写端点（未登录不可达·写面未知） | blocked(需凭证) | blocked(需凭证) | "
      "blocked(需凭证) | blocked(需凭证) | blocked(需凭证) | "
      "curl \"https://probe.example.com/x\" → 405 |"], None),
    ("N69 [合法] 对象名路径含 n/a 子串(如 cn/admin)不误判为无写面声明",
     ["| `GET /cn/admin/list` | blocked(需凭证) | blocked(需凭证) | "
      "blocked(需凭证) | blocked(需凭证) | blocked(需凭证) | 需登录态 |"], None),
    ("N90 [合法] OAuth「授权入口」不被写端点词表(授权)误判→E3 不索要他人列",
     ["| `/api 授权入口（OAuth 发起）` | VIOLATED|req#2 reqhash:abcd1234abcd1234 | 未测 | 未测 | 未测 | 未测 | " + FP + " |"], None),
    ("N91 [合法] E6 格↔因对齐豁免 E3b 第三态声明行(不自带原因不索要未测原因条目)",
     ["| 写端点（未登录不可达·写面未知） | blocked(需凭证) | blocked(需凭证) | "
      "blocked(需凭证) | blocked(需凭证) | blocked(需凭证) | "
      "curl \"https://probe.example.com/x\" → 405 |"],
     "!在「未测原因」段无对应条目"),
    # ---- 第十二轮（工具择机双轨批）：E23 工具候选须回浏览器复验 ----
    # 形态：工具痕迹写在**类台账段散文**（资产段内），`req#` 在矩阵格——两者不同行
    # 是台账常态，故判据取「资产段级」而非行级。
    # T01 的矩阵行刻意**不含 req#**（否则段内有取证痕迹，E23 就不该报），
    # 且用未测态（避开 E4 的「已判定格须带指纹」——本用例只验 E23，不掺其他门禁）。
    ("T01 工具阳性直接落库(sqlmap的--curl 能过E4但无浏览器取证)→E23 FAIL",
     ["| `GET /search` | SAFE | 未测 | 未测 | 未测 | 未测 | "
      "curl \"https://probe.example.com/s?id=1*\" |"], "E23"),
    ("T02 [合法] 工具候选 + 段内有 req# 取证→E23 不报",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE | SAFE | 未测 | 未测 | " + FP + " |"], "!E23"),
    ("T03 [合法] 「未跑 sqlmap」不算工具候选→E23 不报",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE | SAFE | 未测 | 未测 | " + FP + " |"], "!E23"),
    ("T04 [合法] 「sqlmap 未发现注入点」是否定结果→E23 不报",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE | SAFE | 未测 | 未测 | " + FP + " |"], "!E23"),
    ("T05 [合法] 工具名非独立词(hydrangea)不触发→E23 不报",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE | SAFE | 未测 | 未测 | " + FP + " |"], "!E23"),
    ("C01 [合法] 类维度未测全带实质归因→E15 类维度免比例判定(不报超限)",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE | SAFE | 未测 | 未测 | " + FP + " |"], "!E15"),
    ("C02 空壳归因(reason:需凭证)不豁免→E15 类维度仍报超限",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE | SAFE | 未测 | 未测 | " + FP + " |"], "E15"),
    ("C03 零已测类不豁免(未开工≠结构性不可达)→E15 报未测占比超限",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE | SAFE | 未测 | 未测 | " + FP + " |"], "E15"),
    ("C04 [x] 资产不豁免(测透声明不得靠结构性归因撑)→E15 仍报超限",
     ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE | SAFE | 未测 | 未测 | " + FP + " |"], "E15"),
    # ---- 判据覆盖补齐：E0/E1/E10/E24 原先零测试断言（守卫 C16 会盯这一项）----
    ("X3 coverage.md 用 H2 写资产段 → E0 报出（标题级别错会让整段资产解析漏掉）",
     [OK_ROW], "E0"),
    ("X4 缺 资产待办清单.md → E1 报出（`=E1` 精确段头断言，避免被 `[E10]` 子串蒙混）",
     [OK_ROW], "=E1"),
    ("X5 coverage.md 整份零证据指纹 → E10 报出（无指纹=结论全不可复核）",
     ["| `GET /s` | SAFE | 未测 | 未测 | 未测 | 未测 | 纯文字无指纹 |"], "E10"),
    ("X6 表外条目「已证实」无落点 → E24 报出（与 S26 同源，Markdown 兼容路径）",
     [OK_ROW], "E24"),
]

def _section_levels(out, code):
    """按 [Ecode] 段头切输出，返回该校验段的级别集合（FAIL/WARN/PASS）。

    为什么不能只看子串：`[E13]` 段头本身含 "E13"，该校验全 PASS 时子串也命中——
    "!E13" 期望会被段头误伤。段级判定才对应"该校验不得 FAIL/WARN"的语义。
    """
    levels, cur = set(), None
    for l in out.splitlines():
        m = re.match(r"\[([A-Z]+\d*[a-z]?)\]", l.strip())
        if m:
            cur = m.group(1)
            continue
        m2 = re.match(r"\s*(FAIL|WARN|PASS)\b", l)
        if m2 and cur == code:
            levels.add(m2.group(1))
    return levels


print("=" * 78)
print("注入测试：verify_ledger.py v1.8")
print("=" * 78)
fails = []
# ---- 等价哨兵：进程内 vs 子进程，判决文本必须逐字节相同 ----
# 「快」若是靠「少判」换来的，逐判据断言仍会各自通过（它们只看目标编号报没报），
# 没有任何一条会发现口径变了。故开跑前先证一次：两种调用方式给出同一份文本。
_sent_dir = build([OK_ROW])
_sent_sub, _sent_rc_sub = run_subprocess(_sent_dir)
_sent_in, _sent_rc_in = run(_sent_dir)
if _sent_in != _sent_sub or _sent_rc_in != _sent_rc_sub:
    print("MISS  | 等价哨兵：进程内调用与子进程判决不一致——「快」换了口径，"
          "整套用例的结论不可信")
    print("      子进程 %d 字节 / 进程内 %d 字节；首处差异："
          % (len(_sent_sub), len(_sent_in)))
    for _i, (_a, _b) in enumerate(zip(_sent_sub, _sent_in)):
        if _a != _b:
            print("      偏移 %d：子进程 %r / 进程内 %r"
                  % (_i, _sent_sub[max(0, _i - 40):_i + 40],
                     _sent_in[max(0, _i - 40):_i + 40]))
            break
    sys.exit(1)
print("PASS  | 等价哨兵：进程内调用与子进程判决逐字节一致（%d 字节）" % len(_sent_in))

for name, rows, expect in CASES:
    cov = None
    if name.startswith("R4"):
        cov = build(rows, cp5=["### 类台账", ""])          # 无模板外段
    elif name.startswith("R6"):
        cov = build(rows, unt=["### 类台账", ""])          # 无未测段
    elif name.startswith("R7"):
        bad = list(CP5)
        bad[5] = "| 旧域CNAME移交第三方 | 表外 | 待验证 | 部分 |"
        cov = build(rows, cp5=bad)
    elif name.startswith("R8"):
        bad = list(LEDGER)
        bad[2] = "- not_tested: 写端点越权|"
        cov = build(rows, ledger=bad)
    elif name.startswith("R5"):
        cov = build(rows, unt=UNT + ["| 写端点 | blocked(需凭证) | - | 越权删除 |"])
    elif name.startswith("N6 "):    # 带空格：原 startswith("N6") 会吞掉 N60-N69 夹具
        cov = build(rows, unt=UNT + ["| pm.php 他人 | blocked(缺第二账号会话) | 第二账号会话 | 越权读 |"])
    elif name.startswith("N7"):
        hv_todo = ("| 资产 | 类型 | 级别 | 状态 | 备注 |\n|---|---|---|---|---|\n"
                   "| probe.example.com | web | 高价值 | [x] | 注入 |\n")
        cov = build(rows, todo=hv_todo)
    elif name.startswith("N8"):
        cov = build(rows, seq=[])                      # 无序列/状态机段
    elif name.startswith("N10"):
        cov = build(rows, evidence=False)                             # 导出里只有 req#5，台账引 req#1 → 孤儿
        io.open(os.path.join(cov, 'evidence_export.txt'), 'w', encoding='utf-8').write(
            'curl "https://probe.example.com/other" → 200 req#5 reqhash:ff00ff00ff00ff00\n')
    elif name.startswith("N11"):
        cov = build(rows, evidence=False)                             # 导出含 req#1，序列段在 → 应放行
        io.open(os.path.join(cov, 'evidence_export.txt'), 'w', encoding='utf-8').write(
            'curl "https://probe.example.com/a" → 200 req#1 reqhash:abcd1234abcd1234\n')
    elif name.startswith("N12"):
        bad = list(CP5)                                # 推理链无因果词（纯陈述句）
        bad[5] = "| 旧域CNAME移交第三方 | 表外 | 该子域DNS解析指向第三方CDN且证书SAN覆盖旧域名 | 部分 |"
        cov = build(rows, cp5=bad)
    elif name.startswith("N13"):
        bad = ["### 类台账", ""] + [f"- not_tested: 类{i}|reason{i}" for i in range(5)] + [""]
        cov = build(rows, ledger=bad)                  # tested=0 且 not_tested=5 → E8 收缩启发 WARN
    elif name.startswith("N14"):
        bad = list(CP5)                                # 来源列非法值
        bad[5] = "| 旧域CNAME移交第三方 | 拍脑袋 | " + CHAIN + " | 部分 |"
        cov = build(rows, cp5=bad)
    elif name.startswith("N15"):
        # 未测原因段有有效条目（seen=1）但对象行无对应 → A1 格↔因粒度 FAIL
        cov = build(rows, unt=UNT + ["| 登录页 | blocked(需凭证) | 缺凭证 | 越权 |"])
    elif name.startswith("N16"):
        # 全局 B=3 全部指向清单外资产 → 逐资产归属 probe 的 B=0（A2）
        cov = build(rows, todo=("| 资产 | 类型 | 级别 | 状态 | 备注 |\n|---|---|---|---|---|\n"
                                "| probe.example.com | web | 高价值 | [x] | 注入 |\n"))
        io.open(os.path.join(cov, '逻辑漏洞预判.md'), 'w', encoding='utf-8').write(
            PRED_HEAD
            + "| L-01 | 越权 | https://elsewhere.example.com/a | r | B | 待验证 |\n"
            + "| L-02 | 越权 | https://elsewhere.example.com/b | r | B | 待验证 |\n"
            + "| L-03 | 越权 | https://elsewhere.example.com/c | r | B | 待验证 |\n")
    elif name.startswith("N17"):
        cov = build(rows, todo=("| 资产 | 类型 | 级别 | 状态 | 备注 |\n|---|---|---|---|---|\n"
                                "| probe.example.com | web | 标准 | [x] | 注入 |\n"
                                "| ghost.example.com | web | 标准 | [x] | 注入 |\n"))
    elif name.startswith("T01"):
        # 工具产出候选（sqlmap 命中）+ 段内**无** req# 取证 → E23 FAIL
        # （类台账段**追加**一行工具痕迹，保留原行——整体替换会连带改掉矩阵形态）
        cov = build(rows, ledger=LEDGER[:2] + [
            "- tested: 搜索参数注入矩阵|sqlmap 初筛命中 id 可注入（工具阳性）"] + LEDGER[3:])
    elif name.startswith("T02"):
        # 工具候选 + 段内有浏览器取证（req#1 在矩阵格） → E23 放行
        cov = build(rows, ledger=LEDGER[:2] + [
            "- tested: 搜索参数注入矩阵|sqlmap 初筛命中 id 可注入，浏览器 req#1 复验确认"] + LEDGER[3:])
    elif name.startswith("T03"):
        # 「未跑 sqlmap」= 工具没用上 → 不算候选
        cov = build(rows, ledger=LEDGER[:2] + [
            "- tested: 搜索参数注入矩阵|未跑 sqlmap（无此需求；req#1）"] + LEDGER[3:])
    elif name.startswith("T04"):
        # 「sqlmap 未发现注入点」= 否定结果 → 不算候选
        cov = build(rows, ledger=LEDGER[:2] + [
            "- tested: 搜索参数注入矩阵|sqlmap 未发现注入点（req#1）"] + LEDGER[3:])
    elif name.startswith("T05"):
        # 工具名非独立词 → 词边界守卫
        cov = build(rows, ledger=LEDGER[:2] + [
            "- tested: 搜索参数注入矩阵|hydrangea 是花名不是工具（req#1）"] + LEDGER[3:])
    elif name.startswith("C01"):
        # 类维度豁免：未测条目**全部带实质归因**（≥8 字自解释）+ 至少一已测类
        # → 占比超限系目标属性非自查懈怠 → 免比例判定（不报超限 WARN）。
        # 资产状态取 `[~]`——豁免**仅限非 [x]**（[x] 是「测透」完成态声明）。
        cov = build(rows,
                    todo=("> 授权范围：probe.example.com\n\n"
                          "| 资产 | 类型 | 级别 | 状态 | 备注 |\n|---|---|---|---|---|\n"
                          "| probe.example.com | web | 标准 | [~] | 注入 |\n"),
                    ledger=["### 类台账", "",
                            "- tested: 搜索参数注入矩阵|无注入",
                            "- tested: 安全响应头|已排除(CSP/HSTS 齐全)",
                            "- not_tested: 路径枚举|spa-readonly-recon|reason:SPA bundle 未解析",
                            "- not_tested: 越权/IDOR|idor-broken-object-authorization|"
                            "reason:需登录态构造他人对象标识",
                            ""])
    elif name.startswith("C02"):
        # **空壳归因不豁免**：`reason:需凭证`（4 字）不算实质归因 →
        # 未测占比超限仍须报出（防「一句 reason 免检整张台账」的门禁真空）
        cov = build(rows, ledger=["### 类台账", "",
                                  "- tested: 搜索参数注入矩阵|无注入",
                                  "- tested: 安全响应头|已排除(CSP/HSTS 齐全)",
                                  "- not_tested: 路径枚举|spa-readonly-recon|reason:需凭证",
                                  "- not_tested: 越权/IDOR|idor-broken-object-authorization|reason:需凭证",
                                  ""])
    elif name.startswith("C03"):
        # **零已测类不豁免**：全是未测条目（哪怕归因有实质）→ 未开工而非结构性不可达
        cov = build(rows, ledger=["### 类台账", "",
                                  "- not_tested: 路径枚举|spa-readonly-recon|reason:SPA bundle 未解析",
                                  "- not_tested: 越权/IDOR|idor-broken-object-authorization|"
                                  "reason:需登录态构造他人对象标识",
                                  ""])
    elif name.startswith("C04"):
        # **[x] 资产不豁免**：即使未测条目全带实质归因，`[x]` 是「测透」完成态声明
        # → 结构性未测过半仍不得标 [x]（覆盖幻觉防线，最高只能标 [~]）
        cov = build(rows, ledger=["### 类台账", "",
                                  "- tested: 搜索参数注入矩阵|无注入",
                                  "- tested: 安全响应头|已排除(CSP/HSTS 齐全)",
                                  "- not_tested: 路径枚举|spa-readonly-recon|reason:SPA bundle 未解析",
                                  "- not_tested: 越权/IDOR|idor-broken-object-authorization|"
                                  "reason:需登录态构造他人对象标识",
                                  ""])
    elif name.startswith("N18"):
        cov = build(rows, baseline=[])                  # 无基线行 → E14 WARN
    elif name.startswith("P3"):
        cov = build(rows, ledger=LEDGER_REVISIT)       # 基线(默认)+回访+因果链齐备 → FAIL=0
    elif name.startswith("N19"):
        cov = build(rows, evidence=False)                             # json 导出只有 req#5，台账引 req#1 → 孤儿
        io.open(os.path.join(cov, 'evidence_export.json'), 'w', encoding='utf-8').write(
            json.dumps({"items": [{"reqId": 5, "reqHash": "ff00ff00ff00ff00",
                                   "respSha256": "aa11bb", "fpLine": "req#5 reqhash:ff00ff00ff00ff00"}]}))
    elif name.startswith("N20"):
        cov = build(rows, evidence=False)                             # json 导出含 req#1（respSha256 形态）→ 命中放行
        io.open(os.path.join(cov, 'evidence_export.json'), 'w', encoding='utf-8').write(
            json.dumps({"items": [{"reqId": 1, "reqHash": "abcd1234abcd1234",
                                   "respSha256": "ab12cd", "fpLine": "req#1 sha256:ab12cd"}]}))
    elif name.startswith("N21"):
        cov = build(rows, pred=PRED_HEAD
                    + "| H-01 | 越权 | /api/order | 参数像ID可遍历 | B | 已验证 |\n")  # A 式特征匹配充 B
    elif name.startswith("N22"):
        bad = list(CP5)                                # 表外条目只含通用类名、无业务场景词
        bad[5] = "| 接口未授权访问 | 表外 | 未授权访问接口即可获取全量用户数据导致信息泄露 | 部分 |"
        cov = build(rows, cp5=bad)
    elif name.startswith("N23"):
        cov = build(rows, seq=["### 序列/状态机", "", "| S1 | 跳转 | 301 |"])  # 单行无指纹
    elif name.startswith("P4"):
        cov = build(rows, ledger=LEDGER_REVISIT,
                    pred=PRED_HEAD + "| H-01 | 越权 | /invite | 邀请码注册无验证则可枚举并自邀请刷取新人奖励提权 | B | 已验证 |\n")
    elif name.startswith("N31"):
        # 证据源污染：非证据 json（无 items/fpLine 结构）含 req#1 ——不得喂饱孤儿校验
        cov = build(rows, evidence=False)
        io.open(os.path.join(cov, 'api_dump.json'), 'w', encoding='utf-8').write(
            json.dumps({"note": "api dump, 曾出现 req#1 泄漏", "paths": {}}))
    elif name.startswith("N32"):
        # 张冠李戴：导出 req#1 的 URL 是 /a，台账格子把 req#1 写到 /b 的行
        cov = build(rows, evidence=False)
        io.open(os.path.join(cov, 'evidence_export.txt'), 'w', encoding='utf-8').write(
            'curl "https://probe.example.com/a" → 200 req#1 reqhash:abcd1234abcd1234\n')
    elif name.startswith("N33b"):
        cov = build(rows, evidence=False)
        io.open(os.path.join(cov, 'evidence_export.txt'), 'w', encoding='utf-8').write(
            'curl "https://probe.example.com/a" → 200 req#32 reqhash:aaaa1234aaaa1234\n'
            'curl "https://probe.example.com/a" → 200 req#33 reqhash:bbbb1234bbbb1234\n')
    elif name.startswith("N33"):
        cov = build(rows, evidence=False, ledger=LEDGER[:2] + [
            "- tested: 搜索参数注入矩阵|无注入（req#32 reqhash:aaaa1234aaaa1234）"] + LEDGER[3:])
        io.open(os.path.join(cov, 'evidence_export.txt'), 'w', encoding='utf-8').write(
            'curl "https://probe.example.com/a" → 200 req#32 reqhash:aaaa1234aaaa1234\n'
            'curl "https://probe.example.com/a" → 200 req#33 reqhash:bbbb1234bbbb1234\n')
    elif name.startswith("N34"):
        # 箭头格式类台账（schema 契约是竖线）→ E8 WARN 且容错解析
        arrow = ["### 类台账", "",
                 "- tested: 搜索参数注入矩阵→无注入",
                 "- not_tested: 越权删除→reason:需凭证", ""]
        cov = build(rows, ledger=arrow)
    elif name.startswith("N35"):
        cov = build(rows, todo=("| 资产 | 类型 | 级别 | 状态 | 备注 |\n|---|---|---|---|---|\n"
                                "| probe.example.com | web | 标准 | [R] | 复测中·等第二账号 |\n"))
    elif name.startswith("N36"):
        cov = build(rows, todo=("| 资产 | 类型 | 级别 | 状态 | 备注 |\n|---|---|---|---|---|\n"
                                "| probe.example.com | web | 标准 | [x] | 注入 |\n"))
    elif name.startswith("P5"):
        cov = build(rows, ledger=LEDGER_REVISIT,
                    todo=("| 资产 | 类型 | 级别 | 状态 | 备注 |\n|---|---|---|---|---|\n"
                          "| probe.example.com | web | 标准 | [x] | 门禁凭证：格子6 SAFE2 抽检req#1 sha256:ab12cd |\n"))
    # ---- 第九轮审计实锤批的夹具分支 ----
    elif name.startswith("N39"):
        # 状态列 [~]、备注里含历史标记 [x]——不得被劫持成 [x]（劫持则 E6 因
        # 订单列表页无原因条目而 FAIL，放行即证明按 [~] 正确跟踪）
        cov = build(rows, todo=("| 资产 | 类型 | 级别 | 状态 | 备注 |\n|---|---|---|---|---|\n"
                                "| probe.example.com | web | 标准 | [~] | 上轮已标 [x] 待复测 |\n"))
    elif name.startswith("N40"):
        # 类台账 1 tested + 8 not_tested(带 reason) → 未测占比 8/9 超 1/3
        bad = ["### 类台账", "", "- tested: 搜索参数注入矩阵|无注入"] + \
              [f"- not_tested: 类{i}|platform_mismatch" for i in range(8)] + [""]
        cov = build(rows, ledger=bad)
    elif name.startswith("N42"):
        # 跳过型否定句：「未跑 endpoint_diff」不得让 E12 恒真 PASS
        cov = build(rows, ledger=["### 类台账", "",
                                  "- tested: 搜索参数注入矩阵|无注入",
                                  "- 备注：未跑 endpoint_diff（下轮补）", ""])
    elif name.startswith("N47"):
        bad = list(CP5)                                # 来源列合法值（SKILL.md 教的口径）
        bad[5] = "| 旧域CNAME移交第三方 | 触发表 | " + CHAIN + " | 部分 |"
        cov = build(rows, cp5=bad)
    elif name.startswith("N48"):
        # coverage 有 VIOLATED 但预判文件未回填状态 → [x] 资产硬 FAIL（原仅 WARN）
        cov = build(rows, pred=PRED_HEAD
                    + "| H-01 | 越权 | /api/order | 若导出接口未校验归属则可遍历他人订单 | A | 待验证 |\n")
    elif name.startswith("N49"):
        # 混部同轮：网页预判 0 条 B（默认 H1 只算 A），移动端预判 3 条 B →
        # 聚合两份后过高价值 [x] 门禁；只读第一份会误 FAIL「通道 B 仅 0 条」
        cov = build(rows,
                    todo=("| 资产 | 类型 | 级别 | 状态 | 备注 |\n|---|---|---|---|---|\n"
                          "| probe.example.com | web | 高价值 | [x] | 注入 |\n"),
                    ledger=LEDGER_REVISIT,
                    unt=UNT + ["| `GET /s` | not_tested(端点不可见) | 枚举端点后回填 | - |"])
        io.open(os.path.join(cov, '移动端漏洞预判.md'), 'w', encoding='utf-8').write(
            PRED_HEAD
            + "| M-01 | 越权 | com.x.ExportedActivity | 导出组件未校验调用来源可被外部应用直接唤起支付确认页 | B | 待验证 |\n"
            + "| M-02 | 数据 | com.x.FileProvider | provider 暴露私有目录导致他应用可读取用户凭证文件 | B | 待验证 |\n"
            + "| M-03 | 执行 | WebView:addJavascriptInterface | JS 桥未校验域名导致注入页面可调用原生高风险能力 | B | 待验证 |\n")
    elif name.startswith("N50"):
        # 少记账：类台账仅 2 条 tested、无 not_tested → universe=2<4，
        # 原 `if universe>=4` 静默免检；现 [x] 资产须显式 WARN（面板过小疑似少记账）
        cov = build(rows, ledger=["### 类台账", "",
                                  "- tested: 搜索参数注入矩阵|无注入",
                                  "- tested: 越权删除|已排除", ""])
    elif name.startswith("N51"):
        # 零类台账条目：[x] 资产没有任何类覆盖声明 → FAIL（不是静默放行）
        cov = build(rows, ledger=["### 类台账", "", ""])
    # ---- 第十二轮：结构审计批夹具 ----
    elif name.startswith("N56"):
        cov = build(rows, systemic=None)               # 无 CP6 段
    elif name.startswith("N57"):
        cov = build(rows, systemic=["### 系统性横向类（CP6）", "",
                                    "| 类 | 结论 | 证据/原因 |", "|---|---|---|",
                                    "| CORS | not_tested | reason:corsProbe 未跑 |", ""])
    elif name.startswith("N59"):
        # 段内出现 abTest 第二身份痕迹 → E18 不误报
        cov = build(rows, ledger=["### 类台账", "",
                                  "- tested: idor-broken-object-authorization|abTest 双侧已比对（req#1）", ""])
    elif name.startswith("N60"):
        # 授权范围行只列 example.org，而 [x] host 是 probe.example.com → E16 FAIL
        cov = build(rows, todo=("> 授权范围：example.org / 203.0.113.0/24\n\n"
                                "| 资产 | 类型 | 级别 | 状态 | 优先级 | 备注 |\n"
                                "|---|---|---|---|---|---|\n"
                                "| probe.example.com | web | 标准 | [x] | P1 | 注入 |\n"))
    # ---- 第十轮夹具 ----
    elif name.startswith("N63"):
        cov = build(rows, evidence=False)                              # 台账 req#9 hash 与导出不符 → E13 FAIL
        io.open(os.path.join(cov, 'evidence_export.txt'), 'w', encoding='utf-8').write(
            'curl "https://probe.example.com/a" → 200 req#9 reqhash:1111222233334444\n')
    elif name.startswith("N64"):
        cov = build(rows, ledger=["### 类台账", "",
                                  "- tested: 搜索参数注入矩阵|sql-injection-typo|无注入", ""])
    elif name.startswith("N65"):
        cov = build(rows, todo=("| 资产 | 类型 | 级别 | 状态 | 备注 |\n|---|---|---|---|---|\n"
                                "| probe.example.com | web | 高价值 | [x] | 注入 |\n"))
    elif name.startswith("N66"):
        cov = build(rows, ledger=LEDGER_REVISIT)       # 有 VIOLATED 但 findings 无条目
        io.open(os.path.join(cov, 'findings.md'), 'w', encoding='utf-8').write(
            "# Finding 快照\n\n| 编号 | 资产 | 类型 | 端点 | 证据 | 状态 |\n|---|---|---|---|---|---|\n")
    elif name.startswith("N67"):
        cov = build(rows, ledger=LEDGER_REVISIT)       # findings 引孤儿 req#99
        io.open(os.path.join(cov, 'findings.md'), 'w', encoding='utf-8').write(
            "# Finding 快照\n\n| 编号 | 资产 | 类型 | 端点 | 证据 | 状态 |\n|---|---|---|---|---|---|\n"
            "| F-001 | probe.example.com | xss | /a | req#99 reqhash:9988776655443322 | 已验证 |\n")
    elif name.startswith("N91"):
        # E6 格↔因对齐：第三态声明行「行名即原因」，不应被当普通 orphan 行索要「未测原因」条目。
        # 未测原因段给一条**与声明行无关**的有效条目（seen≥1 避免"无有效条目"WARN 干扰判定）。
        cov = build(rows,
                    todo=("> 授权范围：probe.example.com\n\n"
                          "| 资产 | 类型 | 级别 | 状态 | 优先级 | 备注 |\n"
                          "|---|---|---|---|---|---|\n"
                          "| probe.example.com | web | 标准 | [~] | P1 | 注入 |\n"),
                    unt=["### 未测原因", "",
                         "| 端点 | 态 | 缺什么 | 风险 |",
                         "|---|---|---|---|",
                         "| /api/other | not_tested(端点不可见) | 该端点未暴露 | 低 |", ""])
    elif name.startswith(("N68", "N69", "N90")):
        # 声明/兜底行占比高 → 状态用 [~]，避免 E15 未测占比按 [x] 硬 FAIL（本用例只测 E3/E5/E3b 豁免）
        cov = build(rows, todo=("> 授权范围：probe.example.com\n\n"
                                "| 资产 | 类型 | 级别 | 状态 | 优先级 | 备注 |\n"
                                "|---|---|---|---|---|---|\n"
                                "| probe.example.com | web | 标准 | [~] | P1 | 注入 |\n"))
    elif name.startswith(("N92", "N93", "N95")):
        # 非 [x] 资产 + 一条「未测原因」有效条目（避免 E6「无有效条目」噪声干扰判定）
        cov = build(rows,
                    todo=("> 授权范围：probe.example.com\n\n"
                          "| 资产 | 类型 | 级别 | 状态 | 优先级 | 备注 |\n"
                          "|---|---|---|---|---|---|\n"
                          "| probe.example.com | web | 标准 | [~] | P1 | 注入 |\n"),
                    unt=UNT + ["| /api/other | not_tested(端点不可见) | 该端点未暴露 | 低 |"])
    elif name.startswith("N94"):
        # 矩阵维度可豁免，但类台账 1 tested + 3 not_tested → 类未测占比 3/4 超 1/3
        cov = build(rows,
                    todo=("> 授权范围：probe.example.com\n\n"
                          "| 资产 | 类型 | 级别 | 状态 | 优先级 | 备注 |\n"
                          "|---|---|---|---|---|---|\n"
                          "| probe.example.com | web | 标准 | [~] | P1 | 注入 |\n"),
                    unt=UNT + ["| /api/other | not_tested(端点不可见) | 该端点未暴露 | 低 |"],
                    ledger=["### 类台账", "",
                            "- tested: 安全响应头|已排除",
                            "- not_tested: 越权/BOLA|需有效凭证才能判定",
                            "- not_tested: IDOR|需登录态构造他人对象",
                            "- not_tested: 注入类|静态托管无服务端参数入口", ""])
    elif name.startswith("N96"):
        # v20 E13 分级：[x] 资产 + req# 引用 + 无证据导出 → FAIL（完成态声明必须指纹可对账；
        # 治上游 #54「path 不落盘」暴露的盲区——无门禁检查被引用证据文件是否存在）
        cov = build(rows, evidence=False)
    elif name.startswith("N97"):
        # v20 E13 分级：非 [x] 资产 + req# 引用 + 无导出 → WARN 不 FAIL（进行中尚未落盘属预期）
        cov = build(rows, evidence=False,
                    todo=("> 授权范围：probe.example.com\n\n"
                          "| 资产 | 类型 | 级别 | 状态 | 优先级 | 备注 |\n"
                          "|---|---|---|---|---|---|\n"
                          "| probe.example.com | web | 标准 | [~] | P1 | 注入 |\n"),
                    unt=UNT + ["| /api/other | not_tested(端点不可见) | 该端点未暴露 | 低 |"])
    elif name.startswith("X1"):
        # E25：类台账 tested 只有理由、无 `req#` 锚点（src9/pika39 实形）
        cov = build(rows, ledger=["### 类台账", "",
                                  "- tested: SQL 注入|sqli-sql-injection|已证实(10/10)",
                                  "- tested: XSS|xss-cross-site-scripting|已证实(6/6)", ""])
    elif name.startswith("X2"):
        # E25：类台账 tested 带 `req#`+`reqhash` 锚点（src6 实形）→ 段不得 FAIL
        cov = build(rows, ledger=["### 类台账", "",
                                  "- tested: 枚举 oracle|SAFE(三态同页) req#1 reqhash:abcd1234abcd1234",
                                  "- tested: 匿名列目录|SAFE(AccessDenied) req#1 reqhash:abcd1234abcd1234",
                                  ""])
    elif name.startswith("N98"):
        # v20 E13 分级：零 req# 引用 + 无导出 → 不凭空索要（E13 段不得 FAIL）
        cov = build(["| `GET /s` | 未测 | 未测 | 未测 | 未测 | 未测 |"], evidence=False,
                    todo=("> 授权范围：probe.example.com\n\n"
                          "| 资产 | 类型 | 级别 | 状态 | 优先级 | 备注 |\n"
                          "|---|---|---|---|---|---|\n"
                          "| probe.example.com | web | 标准 | [~] | P1 | 注入 |\n"),
                    unt=UNT + ["| /api/other | not_tested(端点不可见) | 该端点未暴露 | 低 |"])
    # ---- 判据覆盖补齐批（X3–X6：E0/E1/E10/E24 原先零断言）----
    elif name.startswith("X3"):
        # 资产段用 H2 写：段解析按 `###` 找资产，级别错 → 该资产全部段级检查静默跳过
        cov = build(rows)
        p = os.path.join(cov, 'coverage.md')
        t = io.open(p, encoding='utf-8').read().replace(
            "### probe.example.com", "## probe.example.com", 1)
        io.open(p, 'w', encoding='utf-8').write(t)
    elif name.startswith("X4"):
        # 清单整份缺失：无清单就无状态 → 完成度门禁全部拿不到 status
        cov = build(rows)
        os.remove(os.path.join(cov, '资产待办清单.md'))
    elif name.startswith("X5"):
        # 整份零指纹：结论全不可复核（E4 会同时报，本用例只断言 E10）
        cov = build(rows, evidence=False)
    elif name.startswith("X6"):
        # CP5 结论写「已证实」但推理链里无 F-NNN/req#/指纹 → 不可追溯
        bad = list(CP5)
        bad[4] = "| 旧域CNAME移交第三方 | 表外 | " + CHAIN + " | 已证实 |"
        cov = build(rows, cp5=bad)
    else:
        cov = build(rows)
    out, rc = run(cov)
    mfail = re.search(r"FAIL (\d+)", out)
    nfail = int(mfail.group(1)) if mfail else -1

    def _report(ok, name, bad_msg):
        print(("%s  | %s" % ("PASS" if ok else "MISS", name)))
        if not ok:
            fails.append(name)
            print("      >> " + bad_msg)

    if expect is None:      # 合法样例：FAIL 计数必须为 0（WARN 是设计内提示，不算失败）
        _report(nfail == 0, name,
                "应放行却有 %s 个 FAIL：%s" % (nfail,
                [l.strip() for l in out.splitlines() if "FAIL" in l][:3]))
    elif expect.startswith("="):
        # 精确段头断言（`=E1`）：裸子串 `in out` 会被 `[E10]` 蒙混过去——
        # `E1` 是 `E10` 的前缀，而这两项常在同一个坏夹具上一起报。
        code = expect[1:]
        _report(re.search(r"^\[%s\]" % re.escape(code), out, re.M) is not None, name,
                "期望段 `[%s]` 未出现；实际段头：%s" % (
                    code, re.findall(r"^\[([A-Z]+\d+[a-z]?)\]", out, re.M)[:8]))
    elif expect.startswith("!") and re.fullmatch(r"E\d+[a-z]?", expect[1:]):
        # 该校验段不得 FAIL（段级判定，避开段头子串误伤）
        lv = _section_levels(out, expect[1:])
        _report(nfail == 0 and "FAIL" not in lv, name,
                "`%s` 不应 FAIL 却 FAIL 了（段级别 %s）：%s" % (expect[1:], lv or "无该段",
                [l.strip() for l in out.splitlines() if expect[1:] in l][:2]))
    elif expect.startswith("!"):   # 普通子串不得出现且无 FAIL（如 !未识别状态标记）
        _report(nfail == 0 and expect[1:] not in out, name,
                "`%s` 不应出现却出现了（FAIL=%s）：%s" % (expect[1:], nfail,
                [l.strip() for l in out.splitlines() if expect[1:] in l][:2]))
    else:                   # 违规样例：期望项须报出（E3/E4/E6b/E7/E8 为 FAIL；E6 部分场景为 WARN）
        # 判定：该校验编号出现在输出中，且该档整体非 PASS。
        _report(expect in out and "结论: PASS" not in out, name,
                "期望 %s 未报出；实际 FAIL=%s" % (expect, nfail))

print("=" * 78)
print("结果：%d/%d 命中" % (len(CASES) - len(fails), len(CASES)))
if fails:
    print("失败用例：", fails)
    sys.exit(1)
print("全部通过 ✅")

# ---- 补充：--quick 快速模式（审计 P0：原 --quick 跳过 E4/E5，假证据不设防）----
print("=" * 78)
print("补充用例：--quick 快速模式")
qrows = ["| `GET /s` | SAFE | SAFE | SAFE | SAFE | SAFE | 无指纹纯文字 |",
         "| `/api/x` | 已验证安全 | 未测 | 未测 | 未测 | 未测 | " + FP + " |",
         "| 写端点（无此攻击面） | not_tested(端点不可见) | 未测 | not_tested(端点不可见) | 未测 | 未测 | 站点无 POST |"]
cov = build(qrows)
r = subprocess.run([sys.executable, SCRIPT, cov, "--quick"], capture_output=True, text=True,
                   encoding='utf-8', errors='replace')
qout = r.stdout + r.stderr
checks = [
    ("E3b 在快速模式仍开火（声明无写面但无证据）", "[E3b]" in qout and "FAIL" in qout),
    ("E4 假证据在快速模式被拦截（审计 P0：原 --quick 跳过 E4）",
     "[E4]" in qout and "FAIL" in qout),
    ("E5 非规范态在快速模式被拦截（状态逃逸不因快速模式放行）",
     "[E5]" in qout and "FAIL" in qout),
    ("快速模式不跑段级 E6/E7/E11/E12/E14/E15 检查",
     all(("[%s]" % c) not in qout for c in ("E6", "E7", "E11", "E12", "E14", "E15"))),
    ("快速模式保留 E9/E10/E13", "[E9]" in qout and "[E10]" in qout and "[E13]" in qout),
    ("快速模式结论标注不得作为交付门禁", "不得作为交付门禁结论" in qout),
]
qok = True
for label, ok in checks:
    print(("%s  | %s" % ("PASS" if ok else "MISS", label)))
    qok = qok and ok
print("=" * 78)
print("快速模式：%d/%d 命中" % (sum(1 for _l, o in checks if o), len(checks)))
if not qok:
    sys.exit(1)
print("全部通过 ✅")

# ---- 补充：E17 类型分派（安卓 [x] 资产查移动端系统性面，不套 CORS/SSRF）----
print("=" * 78)
print("补充用例：E17 类型分派")
_SYS_M = ["### 系统性横向类（CP6）", "",
          "| 类 | 结论 | 证据/原因 |", "|---|---|---|",
          "| 组件暴露系统性 | not_tested | reason:audit_apk 待跑 |",
          "| WebView/JSBridge 系统性 | not_tested | reason:无 WebView |",
          "| 存储系统性 | not_tested | reason:待审计 |",
          "| 网络明文/pinning 系统性 | not_tested | reason:未抓包 |", ""]
_BASE_M = ["靶子行为基线：Root 无越狱 / 明文传输 无 cleartext / "
           "组件暴露 无导出组件 / 存储 无明文 |", ""]
_mrow = ("| `exported Activity` | not_tested(端点不可见) | not_tested(端点不可见) | "
         "not_tested(端点不可见) | not_tested(端点不可见) | not_tested(端点不可见) | "
         "audit_apk 待跑 |")
_mtodo = ("| 资产 | 类型 | 级别 | 优先级 | 状态 | 备注 |\n|---|---|---|---|---|---|\n"
          "| probe.example.com | mobile_special | 标准 | P2 | [x] | req#7 抽检 |\n")
mout, mrc = run(build([_mrow], todo=_mtodo, systemic=_SYS_M, baseline=_BASE_M))
# 反例：同一安卓资产套网页系统性面 → 应 WARN 未覆盖移动端四类（证明分派真的分流）
mout2, mrc2 = run(build([_mrow], todo=_mtodo, systemic=SYSTEMIC, baseline=_BASE_M))
checks3 = [
    ("安卓 [x] 资产用移动端系统性面→E17 安卓流四类已落盘，不索求 CORS/SSRF",
     "安卓流系统性横向类四类已落盘" in mout and "CORS" not in mout),
    ("安卓 [x] 资产套网页系统性面→E17 WARN 未覆盖移动端类（分派真的分流）",
     "未覆盖" in mout2 and "组件暴露系统性" in mout2),
]
mok = True
for label, ok in checks3:
    print(("%s  | %s" % ("PASS" if ok else "MISS", label)))
    mok = mok and ok
print("=" * 78)
print("E17 类型分派补充：%d/%d 命中" % (sum(1 for _l, o in checks3 if o), len(checks3)))
if not mok:
    sys.exit(1)
print("全部通过 ✅")

# ---- 补充：E19 写端点方法标记 / 指纹复用（须 WARN 不 FAIL）----
print("=" * 78)
print("补充用例：E19 写端点方法标记 / 指纹复用")
_w = "SAFE|req#3 reqhash:bb11cc22dd33ee44"
_wd = "SAFE|req#3 reqhash:bb11cc22dd33ee44 方法:DELETE"
wrows = ["| `order delete` | %s | %s | %s | %s | %s | %s |" % (_w, _w, _w, _w, _w, FP)]
wout, wrc = run(build(wrows))
wrows2 = ["| `order delete` | %s | %s | %s | %s | %s | %s |" % (_wd, _wd, _wd, _wd, _wd, FP)]
wout2, wrc2 = run(build(wrows2))
checks2 = [
    ("写端点格未声明方法→E19 WARN 且不 FAIL（避免硬伤既有台账）",
     "[E19]" in wout and "未声明方法" in wout and wrc == 0),
    ("同一指纹被 ≥4 格引用→E19 WARN（一格一请求原则）",
     "格引用" in wout and wrc == 0),
    ("写端点格已声明写方法→无「未声明方法」告警",
     "未声明方法" not in wout2 and wrc2 == 0),
]
wok = True
for label, ok in checks2:
    print(("%s  | %s" % ("PASS" if ok else "MISS", label)))
    wok = wok and ok
print("=" * 78)
print("E19 补充：%d/%d 命中" % (sum(1 for _l, o in checks2 if o), len(checks2)))
if not wok:
    sys.exit(1)
print("全部通过 ✅")

# ---- 补充：CP 判据「不再静默」（E17 / E18 / E3b 的被动分支必须可见）----
# 这三条判据此前在真实台账上零产出，但不是「判据给出 PASS」，而是**一个分支都没命中**：
#   E17 只有 `elif hard:`（仅 [x]）一个 PASS 出口 → [~] 资产段填满时三支全不命中；
#   E18 `if not viol and not safe: return` → 「整列没填」与「正确标 blocked」同一个出口；
#   E3b 声明行带证据时静默 → 有证据的声明与「忘写声明」在输出上无法区分。
# 断言形态与 CASES 相反：这里要证明的是**有输出**，不是「会报红」。
print("=" * 78)
print("补充用例：CP 判据不再静默（被动分支须可见）")
_TODO_SOFT = ("| 资产 | 类型 | 级别 | 状态 | 备注 |\n|---|---|---|---|---|\n"
              "| probe.example.com | web | 标准 | [~] | 登录门控（注入用） |\n")
_R_OK = ("| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE|req#1 sha256:ab12cd | "
         "SAFE|req#1 sha256:ab12cd | SAFE|req#1 sha256:ab12cd | SAFE|req#1 sha256:ab12cd | "
         + FP + " |")
_R_BLANK = ("| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE|req#1 sha256:ab12cd | "
            "SAFE|req#1 sha256:ab12cd | - | SAFE|req#1 sha256:ab12cd | " + FP + " |")
_R_DECL = ("| 写端点（结构性不存在） | not_tested | not_tested | not_tested | "
           "not_tested | not_tested | " + FP + " |")

sout_ok, _ = run(build([_R_OK], todo=_TODO_SOFT))                       # [~] + CP6 段完整
sout_blank, _ = run(build([_R_BLANK], todo=_TODO_SOFT))                 # [~] + 他人列留空
sout_decl, _ = run(build([_R_DECL], todo=_TODO_SOFT))                   # 声明行带指纹
sout_miss, _ = run(build([_R_OK], todo=_TODO_SOFT, systemic=None))      # 反例：CP6 段缺失
checks4 = [
    ("[~] 资产 CP6 段完整→E17 报 PASS（此前三支全不命中、零输出）",
     "[E17]" in sout_ok and "四类已落盘" in sout_ok and "标 [x] 前须补成实测" in sout_ok),
    ("[~] 资产 CP6 段缺失→E17 仍 WARN（新分支没吞掉被动告警）",
     "[E17]" in sout_miss and "系统性横向类（CP6）" in sout_miss),
    ("『他人』列整列留空→E18 报 WARN 点名未填（此前与『标 blocked』同出口）",
     "[E18]" in sout_blank and "未填" in sout_blank),
    ("无写面声明带指纹→E3b 报 PASS 可见（此前豁免静默）",
     "[E3b]" in sout_decl and "均带证据指纹" in sout_decl),
]
cok = True
for label, ok in checks4:
    print(("%s  | %s" % ("PASS" if ok else "MISS", label)))
    cok = cok and ok
print("=" * 78)
print("CP 判据可见性补充：%d/%d 命中" % (sum(1 for _l, o in checks4 if o), len(checks4)))
if not cok:
    sys.exit(1)
print("全部通过 ✅")


# ---- 补充：CR0（跨轮段未开启的主动出口）----
# 为什么单独测：`--auto-prev` 不默认开（单账校验不该扫历史目录），于是「多轮目标忘加参数」
# 与「首测无历史」在输出上完全等价——都是零 CR 行 + FAIL 0，而 CR1–CR6 正是发现「两轮结论
# 互斥 / finding 修了又回来」的唯一机制。CR0 存在的全部意义就是让前者不再伪装成后者，因此
# **四个分支必须能互相区分**：错一个，就有两种情形重新变成不可辨。
print("=" * 78)
print("补充用例：CR0 跨轮段未开启的主动出口")


def _mkroot(tag, layout):
    """layout: {相对路径: ledger dict 或 None}；None ＝ 该目录只有 Markdown 台账。"""
    root = Path(tempfile.mkdtemp(prefix="secwf_cr0_%s_" % tag))
    for rel, lg in layout.items():
        d = root / rel
        d.mkdir(parents=True, exist_ok=True)
        if lg is None:
            (d / "coverage.md").write_text("# 覆盖台账\n", encoding="utf-8")
        else:
            (d / "ledger.json").write_text(json.dumps(lg, ensure_ascii=False), encoding="utf-8")
    return root


def _cr0_items(d, **kw):
    """**一律走 `run_checks`**，不直接调 `hint_cross_unchecked`。

    直接调函数测的是「函数会不会报」，测不到「它有没有被接进主路径」——把 else 分支
    删掉（回归静默）时，直调版本仍全绿（实测 7/7），而真实运行早已零 CR0。判据的
    接线本身也要有断言，否则「写进代码」不等于「会报」。
    """
    rep, _s = _VL.run_checks(Path(d), **kw)
    return [i for i in rep.items if i["id"] == "CR0"]


_HOST_A = {"schema": "x", "assets": [{"host": "shared.example.com"}]}
_HOST_B = {"schema": "x", "assets": [{"host": "other.example.com"}]}

_r_shared = _mkroot("shared", {"sec_todo/2026-01-01/a": _HOST_A,
                               "sec_todo/2026-01-02/b": _HOST_A})
_r_disjoint = _mkroot("disjoint", {"sec_todo/2026-01-01/a": _HOST_A,
                                  "sec_todo/2026-01-02/b": _HOST_B})
_r_first = _mkroot("first", {"solo": _HOST_A})
_r_nolg = _mkroot("nolg", {"solo": None})

_it = _cr0_items(_r_shared / "sec_todo/2026-01-02/b")
_shared_level = _it[0]["level"] if _it else "无该段"
_shared_msg = _it[0]["msg"] if _it else ""

_it2 = _cr0_items(_r_disjoint / "sec_todo/2026-01-02/b")
_disjoint_msg = _it2[0]["msg"] if _it2 else ""
_disjoint_level = _it2[0]["level"] if _it2 else "无该段"

_it3 = _cr0_items(_r_first / "solo")
_first_msg = _it3[0]["msg"] if _it3 else ""
_first_level = _it3[0]["level"] if _it3 else "无该段"

_it4 = _cr0_items(_r_nolg / "solo")
_nolg_msg = _it4[0]["msg"] if _it4 else ""
_nolg_level = _it4[0]["level"] if _it4 else "无该段"

# 开启跨轮段后不得再出现 CR0：否则「已经判了」还提示「没判」，两条信号互相抵消
_it5 = _cr0_items(_r_shared / "sec_todo/2026-01-02/b", cross=True, auto_prev=True)

checks5 = [
    ("有共同资产且未开跨轮段→WARN「未判」（不是 PASS、更不是沉默）",
     _shared_level == "WARN" and "未判" in _shared_msg),
    ("该 WARN 点名共同资产的台账与重合数（人能据此判断该不该开跨轮）",
     "a(1 个)" in _shared_msg),
    ("该 WARN 给出可执行动作（`--auto-prev`），只说「未判」等于把问题原样退回",
     "--auto-prev" in _shared_msg),
    ("有更早台账但无共同 host→PASS 且说明「无从对照」（不是静默跳过）",
     _disjoint_level == "PASS" and "无共同资产" in _disjoint_msg),
    ("纯首测→PASS「首测」（真的不适用，不能报 WARN 制造噪声）",
     _first_level == "PASS" and "首测" in _first_msg),
    ("无 ledger.json→PASS「不适用」（Markdown 台账没有可对照的结构）",
     _nolg_level == "PASS" and "不适用" in _nolg_msg),
    ("开了 --auto-prev→不再出现 CR0（判过的不能同时提示「没判」）",
     len(_it5) == 0),
]
cok2 = True
for label, ok in checks5:
    print(("%s  | %s" % ("PASS" if ok else "MISS", label)))
    cok2 = cok2 and ok
for _d in (_r_shared, _r_disjoint, _r_first, _r_nolg):
    shutil.rmtree(_d, ignore_errors=True)
print("=" * 78)
print("CR0 出口补充：%d/%d 命中" % (sum(1 for _l, o in checks5 if o), len(checks5)))
if not cok2:
    sys.exit(1)
# ---- 补充：清单「行类型」（单台 / 集群 / 维度）——族扫不得冒充单台测透 ----
print("=" * 78)
print("补充用例：清单行类型（集群禁 [x]）")
_HR = ["| `GET /s` | SAFE|req#1 sha256:ab12cd | SAFE | SAFE | 未测 | 未测 | " + FP + " |"]


def _todo(*rows):
    return ("| 资产 | 类型 | 级别 | 优先级 | 状态 | 行类型 | 备注 |\n"
            "|---|---|---|---|---|---|---|\n" + "".join(rows))


# 反例：集群行标 [x] —— 一次批量探针冒充整批资产测透
_t_cluster_x = _todo("| api 集群 5 台 | web | 标准 | P2 | [x] | 集群 | 12 条路径批量探针 |\n")
# 正例：同一行改成 [~]，集群行为合法（批量结论不宣称单台覆盖）
_t_cluster_t = _todo("| api 集群 5 台 | web | 标准 | P2 | [~] | 集群 | 批量探针不可作单台结论 |\n")
# 正例：单台资产标 [x]（默认行类型=资产，不受集群约束）
_t_asset_x = _todo("| probe.example.com | web | 标准 | P2 | [x] | 资产 | 矩阵 6 格 req#1 |\n")

_txt_cl_x, _ = run(build(_HR, todo=_t_cluster_x))
_txt_cl_t, _ = run(build(_HR, todo=_t_cluster_t))
_txt_as_x, _ = run(build(_HR, todo=_t_asset_x))
_txt_old, _ = run(build(_HR))


def _lvl_of(txt, needle):
    """返回包含 needle 的那条判决的级别（FAIL/WARN/PASS/无该条）。"""
    for ln in txt.splitlines():
        if needle in ln:
            head = ln.strip().split(None, 1)[0]
            if head in ("FAIL", "WARN", "PASS"):
                return head
    return "无该条"


checks6 = [
    ("集群行标 [x]→E2 FAIL（批量结论不得计入单台覆盖）",
     _lvl_of(_txt_cl_x, "集群行标 [x]") == "FAIL"),
    ("该 FAIL 说清为什么不行（无单台矩阵格/证据/假设），不是只报一句违规",
     "矩阵格" in _txt_cl_x and "证据指纹" in _txt_cl_x and "专属假设" in _txt_cl_x),
    ("集群行标 [~]→E2 不报 FAIL（合法：批量结论就写批量）",
     _lvl_of(_txt_cl_t, "集群行标 [x]") == "无该条"),
    ("单台资产标 [x]→E2 不因集群规则误伤",
     _lvl_of(_txt_as_x, "集群行标 [x]") == "无该条"),
    ("无「行类型」列的旧清单→WARN 提示而不是静默按资产处理",
     _lvl_of(_txt_old, "表头无「行类型」列") == "WARN"),
]
cok3 = True
for label, ok in checks6:
    print(("%s  | %s" % ("PASS" if ok else "MISS", label)))
    cok3 = cok3 and ok
print("=" * 78)
print("行类型补充：%d/%d 命中" % (sum(1 for _l, o in checks6 if o), len(checks6)))
if not cok3:
    sys.exit(1)
print("全部通过 ✅")


# ---------------------------------------------------------------------------
# 行类型补充（E26 · 族扫冒充逐台深测）
#
# 病灶：N 台 host 用同一组探针路径横扫后逐台记进台账，就成了「逐台深测」的表演。
# 判据从探针元数据反算「路径集合完全相同」的簇，簇内 host 不得以单台 [x] 标完成。
# ---------------------------------------------------------------------------
import json as _json

_FAM_HOSTS = ["probe.example.com", "a.example.com", "b.example.com",
              "c.example.com", "d.example.com", "e.example.com"]


def _write_probe(d, hosts=_FAM_HOSTS, paths=("/", "/api/a", "/api/b")):
    """probe/ 族扫导出：{host, recs:[{path}]} 形态（本仓 probe/*.py 产物口径）。"""
    pd = os.path.join(d, "probe")
    os.makedirs(pd, exist_ok=True)
    io.open(os.path.join(pd, "fam.json"), "w", encoding="utf-8").write(_json.dumps(
        [{"host": h, "recs": [{"path": p, "status": 404, "reqId": i}
                              for i, p in enumerate(paths)]} for h in hosts],
        ensure_ascii=False))


_t_fam_x = _todo("| probe.example.com | web | 标准 | P2 | [x] | 资产 | 矩阵 6 格 req#1 |\n"
                 "| a.example.com | web | 标准 | P2 | [~] | 维度 | 族扫成员，批量结论 |\n")
_t_fam_none = _todo("| probe.example.com | web | 标准 | P2 | [~] | 维度 | 未标完成 |\n")

# build() 复用同一临时目录并 rmtree——必须「建一个、补探针、跑一个」，不能先建三个再跑
_d = build(_HR, todo=_t_fam_x); _write_probe(_d)
_txt_fam_x, _ = run(_d)
_d = build(_HR, todo=_t_fam_none); _write_probe(_d)
_txt_fam_ok, _ = run(_d)
_d = build(_HR, todo=_t_fam_x)          # 无 probe 导出 → 判据不可达
_txt_fam_no, _ = run(_d)
del _d

checks7 = [
    ("单台 [x] 落在 6 台×3 路径族扫簇内→E26 FAIL",
     _lvl_of(_txt_fam_x, "族扫冒充逐台深测") == "FAIL"),
    ("该 FAIL 点名了簇内被冒充的单台（probe.example.com）与路径数",
     "probe.example.com" in _txt_fam_x and "3 条" in _txt_fam_x),
    ("该 FAIL 说清处置（集群行聚合 / 本机专属矩阵与指纹），不是只报违规",
     "集群" in _txt_fam_x and "指纹" in _txt_fam_x),
    ("族扫成员均未标单台 [x]→E26 PASS（族扫按集群承载，口径正确）",
     _lvl_of(_txt_fam_ok, "族扫冒充逐台深测") == "无该条"
     and _lvl_of(_txt_fam_ok, "均未以单台 [x] 标完成") == "PASS"),
    ("无探针导出→E26 WARN「判据不可达」（未判 ≠ 通过，不凭空 FAIL）",
     _lvl_of(_txt_fam_no, "族扫判据不可达") == "WARN"),
]


def _seg(txt, eid):
    """取渲染文本里 `[eid]` 段的判决行——核对判决归属，防「消息命中但出自别的判据」。"""
    out, cur = [], None
    for ln in txt.splitlines():
        s = ln.strip()
        m = re.match(r"^\[([A-Z]\d+b?)\]$", s)
        if m:
            cur = m.group(1)
            continue
        if s.startswith("=" * 20):
            cur = None
            continue
        if cur == eid and s:
            out.append(s)
    return out


# 判决归属核对：上面按消息文本匹配的断言，须确认判决确实出自 "E26" 段
# （否则换成任何判据冒出同款消息也能骗过——编号与判据须一一对应）。
checks7 += [
    ('归属核对："E26" 段内出现族扫 FAIL（判决出自 E26 而非同款消息的他判据）',
     any(x.startswith("FAIL") for x in _seg(_txt_fam_x, "E26"))),
    ('归属核对："E26" 段内出现无导出 WARN（不可达态同样归属 E26）',
     any(x.startswith("WARN") for x in _seg(_txt_fam_no, "E26"))),
    ('归属核对："E26" 段内出现口径正确 PASS（有簇无单台 [x] 的合法态归属 E26）',
     any(x.startswith("PASS") for x in _seg(_txt_fam_ok, "E26"))),
]
cok4 = True
for label, ok in checks7:
    print(("%s  | %s" % ("PASS" if ok else "MISS", label)))
    cok4 = cok4 and ok
print("=" * 78)
print("E26 族扫补充：%d/%d 命中" % (sum(1 for _l, o in checks7 if o), len(checks7)))
if not cok4:
    sys.exit(1)


# ---------------------------------------------------------------------------
# S38 结论复核·重放触发型探针（治「门禁信任自记 status、对假阴性失明」盲区）
#
# 实测背景：P8 把 sqli_str 错标「靶场状态变更-未复现」，下游 verify_ledger /
# verify_parity / score_range 全程 PASS/WARN，无任何步骤发现——S38 的 --replay
# 实弹重放正是为抓这类假阴性而生。本组用例用**注入假探针**（不依赖活靶场/网络），
# 确定性覆盖四态：① 未复现 缺规格 → 静态 WARN；② 带规格 + 重放仍复现（假阴性）
# → 动态 FAIL；③ 带规格 + 重放未复现（一致）→ 动态 PASS；④ SAFE 缺规格 → 静态
# WARN；⑤ replay 关（默认）→ 不实弹、仅静态复核 PASS。
def _fake_probe(return_body):
    def _p(spec):
        return True, return_body, None
    return _p


def _lg38(status, with_spec=True, absent=("You have an error in your SQL syntax",)):
    f = {"id": "F-38", "host": "127.0.0.1", "kind": "sqli",
         "endpoint": "vul/sqli/sqli_str.php", "status": status}
    if with_spec:
        f["replay"] = {"method": "GET",
                       "url": "http://127.0.0.1/pikachu/vul/sqli/sqli_str.php?name=kobe'",
                       "absent": list(absent)}
    return {"findings": [f]}


checks8 = []
# ① 静态：未复现 缺规格 → WARN（强制记录"怎么验证的"）
_rep = _VL.Report()
_VL.check_replay(Path(tempfile.gettempdir()) / "s38a", _rep, _lg38("靶场状态变更-未复现", with_spec=False),
                 replay=False)
checks8 += [("S38 静态：未复现 缺 replay 规格 → WARN",
             any(i["level"] == "WARN" and i["id"] == "S38" for i in _rep.items))]
# ② 动态：带规格 + 重放仍复现（假阴性）→ FAIL（核心抓漏）
_rep = _VL.Report()
_VL.check_replay(Path(tempfile.gettempdir()) / "s38b", _rep, _lg38("靶场状态变更-未复现"),
                 replay=True, probe_fn=_fake_probe("...You have an error in your SQL syntax..."))
checks8 += [("S38 动态：重放仍复现 → FAIL 疑似假阴性",
             any(i["level"] == "FAIL" and i["id"] == "S38" for i in _rep.items))]
# ③ 动态：带规格 + 重放未复现（一致）→ PASS
_rep = _VL.Report()
_VL.check_replay(Path(tempfile.gettempdir()) / "s38c", _rep, _lg38("靶场状态变更-未复现"),
                 replay=True, probe_fn=_fake_probe("normal page rendered, no vuln"))
checks8 += [("S38 动态：重放未复现 → PASS 一致（无 FAIL）",
             any(i["level"] == "PASS" and i["id"] == "S38" for i in _rep.items)
             and not any(i["level"] == "FAIL" and i["id"] == "S38" for i in _rep.items))]
# ④ 静态：SAFE 缺规格 → WARN（覆盖另一需重放类）
_rep = _VL.Report()
_VL.check_replay(Path(tempfile.gettempdir()) / "s38d", _rep, _lg38("SAFE(确认无注入)", with_spec=False),
                 replay=False)
checks8 += [("S38 静态：SAFE 缺 replay 规格 → WARN",
             any(i["level"] == "WARN" and i["id"] == "S38" for i in _rep.items))]
# ⑤ 默认（replay 关）：带规格也不实弹，仅静态复核 PASS，无动态 FAIL
_rep = _VL.Report()
_VL.check_replay(Path(tempfile.gettempdir()) / "s38e", _rep, _lg38("靶场状态变更-未复现"),
                 replay=False)
checks8 += [("S38 默认（replay 关）：不实弹，仅静态复核 PASS（无 FAIL）",
             any(i["level"] == "PASS" and "静态复核" in i["msg"] for i in _rep.items)
             and not any(i["level"] == "FAIL" for i in _rep.items))]

cok8 = True
for label, ok in checks8:
    print(("%s  | %s" % ("PASS" if ok else "MISS", label)))
    cok8 = cok8 and ok
print("=" * 78)
print("S38 结论复核·重放触发型探针：%d/%d 命中" % (sum(1 for _l, o in checks8 if o), len(checks8)))
if not cok8:
    sys.exit(1)

