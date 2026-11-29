# -*- coding: utf-8 -*-
"""AI 推理 / 降噪层（智能层 · 顶层）

对外接口：
  ai_triage(findings, sources_dir=None, llm_call=None, options=None)
        -> 对 orchestrator 产出的 findings 做降噪/可达性研判，输出 triaged findings
           （含 confidence: high/medium/low/info、reachable、exploit_note、dedup_key）
           + 同包"入口+sink"组合的 attack_path 聚合。
  ai_summarize(report, options=None)
        -> 一句话风险摘要 + 下一步建议（供上层 agent 决策）。

边界：
  - 可达性由离线确定性污点扫描 _taint_scan(source->sink) 得出，不再写死 True；
    无 sources_dir / 无链路时不伪造可达性。
  - 不自己实现 LLM；llm_call(prompt)->str 由上层注入，且会附带相关源码片段以便真正推理。
    缺失 LLM 时走离线启发式兜底，保证无 LLM / 无网络也能跑（不阻塞 CI）。
  - 所有返回统一三字段，异常 wrap_call 包裹。
"""

import json
import os
import re

from secdroid.core.io import read_text_limited
from secdroid.core.logger import get_logger
from secdroid.core.result import fail, ok, wrap_call
from secdroid.core.scan_skips import ScanSkips

_log = get_logger("intelligence.ai_triage")

# 入口源（不可信输入）
_SRC = ("getIntent", "getExtra", "getStringExtra", "getIntExtra", "getBundleExtra",
        "getQueryParameter", "Uri.parse", "getData", "getArguments", "getDataString")
# 危险 sink（按类归类）：sink 类 -> 触发该类的特征词
_SINK = {
    "android.webkit.WebView": ("loadUrl", "evaluateJavascript", "loadData", "addJavascriptInterface"),
    "java.lang.Runtime": ("exec",),
    "java.lang.ProcessBuilder": ("command",),
    "android.database.sqlite.SQLiteDatabase": ("rawQuery", "execSQL", "insert", "update", "delete"),
    "java.io.File": ("<init>",),
    "android.content.ContentProvider": ("openFile", "query", "openAssetFile"),
}

# 污点扫描的"同文件"判定窗口：只看文件头 50 行是否出现类名
# （反编译文件的 package/import/class 声明集中在前部，无需全文搜）
_CLASS_HEAD_LINES = 50
# 方法级近似窗口：入口源出现行 ±7 行内若有 sink 词，视为强可达信号
_SINK_WINDOW_RADIUS = 7
# 污点扫描的源码后缀
_TAINT_SUFFIXES = (".java", ".kt", ".smali")
# DEX 字符串/源码读取上限（16MB；超大生成文件按截断读，避免 OOM）
_SRC_READ_LIMIT = 16 * 1024 * 1024

# 入口型 / 危险 sink 型分类（用于 attack_path 精确关联）
ENTRY_TYPES = {"exported_component", "deeplink_surface", "fuzz_intent", "fuzz_deeplink"}
SINK_TYPES = {"webview_risk", "crypto_misuse", "insecure_storage",
              "cleartext_traffic", "sensitive_data_egress", "provider_traversal"}

SEV_ORDER = ["info", "low", "medium", "high", "critical"]
CONF_ORDER = ["info", "low", "medium", "high"]

# 还原 component 末段类名（去方法后缀）
_METHOD_SUFFIX_RE = re.compile(r"\.(addJavascriptInterface|evaluateJavascript|loadUrl|loadData)$")



def _try_json(s):
    try:
        return json.loads(s)
    except Exception:
        m = re.search(r"\{.*\}", s, re.S)
        if m:
            try:
                return json.loads(m.group(0))
            except Exception:
                return None
    return None


def _iter_source_files(sources_dir, skips=None, want="both"):
    """遍历源码目录，逐个 yield (文件名, 路径, 文本, 行列表)。

    文本按 _SRC_READ_LIMIT 上限截断读取；不可读文件跳过并计入 skips。

    want="text" 时不做按行切分（tlines 为 None），供只需要子串判定的调用方
    省掉一次切分开销；默认 "both" 同时给出文本与 splitlines() 结果。
    """
    for root, _d, files in os.walk(sources_dir):
        for fn in files:
            if not fn.lower().endswith(_TAINT_SUFFIXES):
                continue
            path = os.path.join(root, fn)
            try:
                txt = read_text_limited(path, _SRC_READ_LIMIT)
            except OSError as e:
                if skips is not None:
                    skips.skip(path, e)
                continue
            yield fn, path, txt, None if want == "text" else txt.splitlines()


def _component_class_name(component, strip_dot=False):
    """取 component 末段类名（兼容 "type:com.x/.Cls" / "com.x.Cls.loadUrl" / "com.x.Cls"）。

    strip_dot: 是否先剥掉 `/` 后的前导点。_taint_scan 需要（否则 ".Cls" 取末段得空），
               _grep_snippet 历史上没有这一步，保持原样以免改变已有 snippet 输出。
    """
    cls = component.split(":")[-1].split("/")[-1]
    if strip_dot:
        cls = cls.lstrip(".")
    return _METHOD_SUFFIX_RE.sub("", cls.split(".")[-1])


def _class_matches(cls, fn, tlines):
    """类归属判定：类名出现在文件名，或出现在文件头 _CLASS_HEAD_LINES 行内。"""
    if not cls:
        return True
    if cls in fn:
        return True
    return any(cls in line for line in tlines[:_CLASS_HEAD_LINES])


def _file_level_sink_hits(cls, fn, txt):
    """A 级：类名命中文件 + 入口源词 + sink 词 -> 弱可达信号。

    语义与原实现逐字一致：先算一次"本文件是否有入口源词"，再对每个 sink 类
    判断（触发即 break，故每个文件至多记一条 sink 类）。
    """
    if cls and cls not in txt:
        return []
    has_src = any(s in txt for s in _SRC)
    for klass, methods in _SINK.items():
        if any(m in txt for m in methods):
            return [f"{cls or fn}->{klass}"] if has_src else []
    return []


def _window_level_sink_hits(cls, fn, tlines):
    """B 级：文件属于该类，且入口源行 ±_SINK_WINDOW_RADIUS 行内有 sink 词 -> 强可达信号。

    与原实现一致：某个入口行一旦命中，只记该行遇到的第一批 sink 类（对应原来的 break），
    随后继续看下一个入口行，因此同一文件可能产出多条记录。
    """
    if not _class_matches(cls, fn, tlines):
        return []
    out = []
    for i, line in enumerate(tlines):
        if not any(src in line for src in _SRC):
            continue
        lo = max(0, i - _SINK_WINDOW_RADIUS)
        window = tlines[lo: i + _SINK_WINDOW_RADIUS + 1]
        line_hits = [f"{cls or fn}->{klass}(line {i + 1})"
                     for klass, methods in _SINK.items()
                     if any(mth in w for w in window for mth in methods)]
        if line_hits:
            out.append(line_hits[0])
    return out


def _taint_scan(component, sources_dir, skips=None):
    """离线确定性污点扫描：在 sources_dir 内查找 component 类名所在文件，
    若同文件/同方法体内同时存在入口源词与危险 sink 词，判定存在疑似可达数据流。
    返回 (reachable:bool, sink_kind:str, note:str)。

    两级判定（与原实现语义一致，A 级整体优先于 B 级）：
      A 文件级：类名与入口源词、sink 词同文件出现 -> 该文件记一条（不要求方法相邻）；
      B 方法级：仅在 A 级未命中时才看——文件确实属于该类，且入口源行 ±7 行内有 sink 词，
                命中时带上行号，更利于人工复核。
    同一遍遍历里同时收集 A、B 两级证据（原实现为此各 walk 两遍），
    A 级一旦命中就不再继续找 B 级（原实现 A 命中后跳过整轮 B 级）。

    skips 为 ScanSkips 实例时，不可读文件的跳过会计入覆盖度告警。
    """
    if not sources_dir or not os.path.isdir(sources_dir):
        return None, "", "无 sources_dir，可达性未知(标记待验证)"
    cls = _component_class_name(component, strip_dot=True)

    hits = []          # A 级累计：跨文件收集，每个文件至多一条
    window_hits = []   # B 级累计：仅在 A 级始终为空时才可能取值
    for fn, _path, txt, tlines in _iter_source_files(sources_dir, skips):
        hits += _file_level_sink_hits(cls, fn, txt)
        if not window_hits:
            window_hits = _window_level_sink_hits(cls, fn, tlines)

    hits = hits or window_hits
    if hits:
        return True, ";".join(hits), "源码发现入口->sink 链路: " + ";".join(hits)
    return False, "", "源码未见入口->sink 链路，可达性待运行期验证"


def _grep_snippet(component, sources_dir, limit=1500, skips=None):
    cls = _component_class_name(component)
    if not cls or not sources_dir or not os.path.isdir(sources_dir):
        return ""
    lines = []
    for _fn, _path, txt, _tlines in _iter_source_files(sources_dir, skips, want="text"):
        if cls and cls not in txt:
            continue
        for ln in txt.splitlines():
            if any(k in ln for k in _SRC + ("loadUrl", "addJavascriptInterface", "evaluateJavascript")):
                lines.append(ln.strip())
        if len("\n".join(lines)) > limit:
            break
    return "\n".join(lines[:40])


def _read_location_snippets(f, sources_dir, context=20, skips=None):
    """P1-1：按 evidence.locations 的 文件:行号 取 ±context 行源码片段，供 LLM 真实推理可达性。"""
    if not sources_dir or not os.path.isdir(sources_dir):
        return ""
    ev = f.get("evidence")
    locs = ev.get("locations") if isinstance(ev, dict) else None
    if not locs:
        return ""
    out = []
    for loc in locs[:5]:
        try:
            path_part, _, line_part = str(loc).partition(":")
            lineno = int(line_part.split(":")[0]) if line_part else 0
        except ValueError:
            # location 形如 "file:line"；line 非数字时跳过该位置
            continue
        full = os.path.join(sources_dir, path_part)
        if not os.path.isfile(full):
            # 兼容 location 已经是相对 sources_dir 的路径
            continue
        try:
            src = read_text_limited(full, 16 * 1024 * 1024).splitlines()
        except OSError as e:
            if skips is not None:
                skips.skip(full, e)
            continue
        lo = max(0, lineno - context - 1)
        hi = min(len(src), lineno + context)
        snippet = "\n".join(f"{i + 1:>5}: {src[i]}" for i in range(lo, hi))
        out.append(f"# {path_part}:{lineno}\n{snippet}")
        if len("\n".join(out)) > 4000:
            break
    return "\n\n".join(out)


def _heuristic(f):
    """返回 (confidence, reachable, note)。"""
    t = f.get("type")
    ev = f.get("evidence") if isinstance(f.get("evidence"), dict) else {}
    kind = ev.get("kind")
    comp = f.get("component", "")
    conf, reachable, note = "low", False, ""

    if t == "crypto_misuse":
        if kind in ("hardcoded_key", "weak_algorithm", "ecb_mode"):
            conf, reachable, note = "high", True, "源码实锤弱密码学用法"
        else:
            conf = "medium"
    elif t == "webview_risk":
        if "addJavascriptInterface" in comp or "evaluateJavascript" in comp:
            conf, reachable, note = "high", True, "JS 桥接暴露，需核查暴露方法是否被不可信输入打到"
        elif "loadUrl(file://)" in comp:
            conf, reachable, note = "high", True, "file:// 加载可被越权读应用内文件"
        else:
            conf = "medium"
    elif t == "insecure_storage":
        conf, reachable, note = "high", True, "明文敏感数据落盘"
    elif t in ("cleartext_traffic", "sensitive_data_egress"):
        conf, reachable, note = "high", True, "运行时证据(抓包/日志)实锤"
    elif t == "provider_traversal":
        conf = "high" if f.get("severity") == "high" else "medium"
        reachable = False  # 默认不可达，由污点扫描/运行期确认
    elif t == "exported_component":
        conf, reachable, note = "medium", False, "组件导出，需核查是否可被不可信输入调用"
    elif t == "deeplink_surface":
        conf, reachable = "medium", False
    else:
        conf = "low"

    # setJavaScriptEnabled 单发：仅开 JS 未见桥接/文件访问，风险低
    if t == "webview_risk" and "setJavaScriptEnabled" in comp:
        conf, note = "info", "仅开启 JS，未见桥接/文件访问，风险低"
    return conf, reachable, note


def _pkg_key(component):
    """从 component 提取完整包名（机械规则，按形态分派）：
      - "type:com.pkg.Cls"（编排层全限定形态）-> 冒号后 FQN 去掉末段类名；
      - "com.pkg:Cls.api"（WebView 形态）-> 冒号前段即包名；
      - "com.pkg.Cls"（裸 FQN）-> 去掉末段；
      - "com.pkg"（应用级发现，本身即包名，>=2 段）-> 原样。
    注意：纯字符串无法 100% 区分"末段是类名还是三段包名"，
    上层应优先通过 finding 的显式 pkg 字段关联（见 _pkg_of）。"""
    if not component:
        return ""
    s = str(component)
    if ":" in s:
        left, right = s.split(":", 1)
        # 冒号左段含点 = 包名（WebView 形态 "com.pkg:Cls.api"）；
        # 左段无点 = 类型标签（编排层 "type:FQN"），取右段 FQN
        cand = left if "." in left else right
        cand = cand.split("/", 1)[0]
    else:
        cand = s.split("/", 1)[0]
    if not re.match(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_$]+)+$", cand):
        return ""
    if "." in cand:
        head, tail = cand.rsplit(".", 1)
        # 末段以大写开头视为类名（Java 惯例）-> 去掉；否则整段当作包名
        if tail[:1].isupper() or "$" in tail:
            return head
    return cand


def _pkg_of(f):
    """跨模块关联键：优先用编排层显式标注的完整包名（f["pkg"]，精确）；
    无显式字段时按 component 形态机械反推（见 _pkg_key），
    仍失败再回退到证据源码路径。"""
    pk = f.get("pkg")
    if pk:
        return str(pk)
    pk = _pkg_key(f.get("component", ""))
    if pk:
        return pk
    ev = f.get("evidence")
    if isinstance(ev, dict):
        for loc in (ev.get("locations") or []):
            m = re.search(r"com[./\\][A-Za-z0-9_]+", str(loc))
            if m:
                return m.group(0).replace("/", ".").replace("\\", ".")
    return ""


def ai_triage(findings, sources_dir=None, llm_call=None, options=None):
    return wrap_call(_ai_triage, findings, sources_dir, llm_call, options)


def _ai_triage(findings, sources_dir, llm_call, options):
    if not isinstance(findings, list):
        return fail("findings 必须是 list")
    out = []
    by_pkg = {}
    degraded = []
    for f in findings:
        nf = _triage_one(f, sources_dir, llm_call, degraded)
        out.append(nf)
        pk = _pkg_of(f)
        if pk:
            by_pkg.setdefault(pk, []).append(nf)

    # P0-2：attack_path 仅在同包下"入口 + 危险 sink"同时出现时生成（防导出+deeplink 误判高危）
    attack_paths = _build_attack_paths(by_pkg)
    return ok({"findings": out, "attack_paths": attack_paths, "count": len(out),
               "degraded": degraded})


class _LLMFailure(Exception):
    """LLM 研判失败的内部信号：保留原始异常，由 _triage_one 转成 degraded 条目。"""


def _triage_one(f, sources_dir, llm_call, degraded):
    """单条发现研判：启发式起底 -> 污点扫描覆写可达性 -> 可选 LLM 增强。

    degraded 由调用方持有；LLM 失败时追加一条原因（不静默吞异常，也不中断整批）。
    """
    conf, reachable, note = _heuristic(f)
    t = f.get("type")

    # P0-1：入口型发现用源码污点扫描覆写可达性（不写死）
    skips = ScanSkips(degraded, label=f"ai_triage:{t}")
    if t in ENTRY_TYPES and t not in SINK_TYPES:
        rc, sink_kind, n = _taint_scan(f.get("component", ""), sources_dir, skips=skips)
        if rc is not None:  # 有 sources_dir 才覆写
            reachable = rc
            note = n or note
            if not reachable and conf == "medium":
                conf = "low"
                note = (note + "；静态未证实数据流，需运行期 fuzz 确认").strip("；")
    skips.flush()

    # 可选 LLM 增强（失败回退启发式）
    parsed = {}  # 无 LLM/解析失败时为空 dict（dynamic_gap/src_verdict 走默认值）
    if callable(llm_call):
        try:
            parsed, conf, reachable, note = _llm_triage(f, sources_dir, llm_call,
                                                        conf, reachable, note, skips)
        except _LLMFailure as e:
            # LLM 增强失败回退启发式，但把失败显式记入 degraded（不静默）
            err = e.__cause__ or e
            degraded.append(f"LLM 研判失败(type={t}): {type(err).__name__}: {err}")
            _log.warning("LLM 研判异常，回退启发式 type=%s", t, exc_info=True)
            parsed = {}

    nf = dict(f)
    nf["confidence"] = conf
    nf["reachable"] = bool(reachable)
    nf["exploit_note"] = note
    nf["dedup_key"] = (f.get("type"), f.get("component"))
    # 动态缺口与 SRC 判定透传（无 LLM 时为空串，不影响三字段结构）
    nf["dynamic_gap"] = parsed.get("dynamic_gap", "")
    nf["src_verdict"] = parsed.get("src_verdict", "")
    return nf


def _llm_triage(f, sources_dir, llm_call, conf, reachable, note, skips=None):
    """LLM 研判单条发现，返回 (parsed, conf, reachable, note)。

    有源码时附来源位置 ±20 行片段供真实推理可达性；无源码时只给元数据。
    任何异常都以 _LLMFailure 抛出，由调用方记录（此处不吞错）。
    """
    try:
        snippet = _read_location_snippets(f, sources_dir, skips=skips) or _grep_snippet(
            f.get("component", ""), sources_dir, skips=skips)
        base = {k: f.get(k) for k in ("type", "component", "severity", "evidence")}
        if snippet:
            prompt = (
                "对以下安全发现做真实研判（已附相关源码片段）：\n"
                "①【误报排除】若源码位置位于 R.java / BuildConfig.java / 资源生成类 / 壳 smali(StubApp,tianyu) / "
                "系统广播过滤器(PACKAGE_REMOVED,BOOT_COMPLETED)，直接判定为误报："
                "confidence=\"info\", reachable=false, note=\"资源表/壳误报，已剔除\"，不再研判。\n"
                "②【可达性判定】仅当满足任一条才可置 reachable=true：\n"
                "  - 源码中入口参数(getIntent/getExtra/Uri.parse/getQueryParameter)存在明确数据流流向危险 sink"
                "(loadUrl/addJavascriptInterface/execSQL/Runtime.exec)；或\n"
                "  - 已有动态证据(抓包命中/崩溃复现/frida hook)。\n"
                "  严禁仅凭\"源码出现 sink 调用\"就判 reachable=true；区分\"源码风险\"与\"运行时实际危害\"。\n"
                "③【动态缺口】reachable=false 时必须填 dynamic_gap（缺哪段：业务流量未捕获/无 frida/无登录态/无 root）。\n"
                "④【聚合】同类弱算法/弱哈希命中过多的，输出一条聚合结论(附数量+典型位置)，不要逐条。\n"
                "⑤【SRC 判定】给出 src_verdict：依据 ISRC/通用 SRC 标准，输出建议等级+是否收录+一句话依据。\n"
                f"源码片段：\n{snippet}\n"
                "仅返回 JSON {\"confidence\":\"high|medium|low|info\",\"reachable\":true|false,"
                "\"exploit_note\":\"...\",\"poc\":\"...\",\"dynamic_gap\":\"...\",\"src_verdict\":\"...\"}: "
            )
        else:
            prompt = (
                "对以下安全发现做研判（无源码片段，仅元数据）：\n"
                "①【误报排除】若 component/evidence 指向 R.java/BuildConfig/资源表/壳 smali/系统广播，"
                "直接 confidence=\"info\", reachable=false。\n"
                "②【可达性】无源码且无动态证据时，默认 reachable=false，dynamic_gap 填\"无源码且无动态证据\"，"
                "不得臆测为 true。\n"
                "③【聚合】同类弱算法/弱哈希过多请聚合为一条。\n"
                "④【SRC 判定】src_verdict 给出建议等级+收录与否+依据。\n"
                "仅返回 JSON {{\"confidence\":\"high|medium|low|info\",\"reachable\":true|false,"
                "\"exploit_note\":\"...\",\"poc\":\"...\",\"dynamic_gap\":\"...\",\"src_verdict\":\"...\"}}: "
            ) + json.dumps(base, ensure_ascii=False)[:1200]
        resp = llm_call(prompt)
    except Exception as e:
        raise _LLMFailure(e) from e

    parsed = _try_json(resp) or {}
    if isinstance(parsed, dict):
        c = parsed.get("confidence")
        if c in ("high", "medium", "low", "info"):
            conf = c
        if "reachable" in parsed:
            reachable = bool(parsed["reachable"])
        note = parsed.get("exploit_note", note)
    return parsed, conf, reachable, note


def _build_attack_paths(by_pkg):
    """按包聚合成 attack_path：入口与危险 sink 同包共存才组链。"""
    attack_paths = []
    for pkg, items in by_pkg.items():
        entries = [i for i in items if i["type"] in ENTRY_TYPES]
        sinks = [i for i in items if i["type"] in SINK_TYPES]
        # 末端 sink 真实校验：被误报排除(confidence==info)的 sink 不参与组链，防误报 sink 虚增高危链
        real_sinks = [i for i in sinks if i.get("confidence") != "info"]
        if not entries or not real_sinks:
            continue
        sinks = real_sinks  # 后续用 real_sinks 计算 severity / sink_conf
        sev = max((i.get("severity", "info") for i in entries + sinks), key=lambda s: SEV_ORDER.index(s))
        sink_conf = max((i.get("confidence", "low") for i in sinks), key=lambda c: CONF_ORDER.index(c))
        attack_paths.append({
            "type": "attack_path",
            "component": pkg,
            "severity": sev,
            "confidence": sink_conf,
            "evidence": {"entry_types": [i["type"] for i in entries],
                         "sink_types": [i["type"] for i in sinks]},
            "exploit_note": "同包入口与危险 sink 共存，存在可达利用链，建议优先验证",
            "suggest_fix": "核查入口参数校验与 sink 调用是否受不可信输入控制",
        })
    return attack_paths


def ai_summarize(report, options=None):
    return wrap_call(_ai_summarize, report, options)


def _ai_summarize(report, options):
    findings = report.get("findings", []) if isinstance(report, dict) else []
    if not findings:
        return ok({"summary": "未发现安全风险", "next_steps": [],
                   "confidence_distribution": {}, "top_attack_paths": []})
    # P1-3：按置信度去噪（忽略 info 噪声），优先 high + 含 poc 的链
    effective = [f for f in findings if f.get("confidence") not in ("info", None)]
    highs = [f for f in findings if f.get("severity") in ("critical", "high")]
    types = {}
    for f in effective:
        types[f.get("type")] = types.get(f.get("type"), 0) + 1
    top = sorted(types.items(), key=lambda x: -x[1])[:3]
    summary = "共 {} 项有效发现(已去 info 噪声)，高危 {} 项；主要类型: {}".format(
        len(effective), len(highs), ", ".join(f"{t}({c})" for t, c in top))
    next_steps = []
    # attack_paths 既可能在 report.attack_paths，也可能是 findings 内的 type==attack_path
    chains = list(report.get("attack_paths", []) or [])
    chains += [f for f in findings if f.get("type") == "attack_path"]
    for ch in chains:
        if ch.get("confidence") == "high":
            next_steps.append("优先验证同包利用链({}): 入口+{}".format(
                ch.get("component"), "/".join(ch.get("evidence", {}).get("sink_types", []))))
    if any(f.get("type") == "exported_component" for f in findings):
        next_steps.append("对导出组件做权限/参数校验与 fuzz")
    if any(f.get("type") == "webview_risk" for f in findings):
        next_steps.append("核查 WebView 桥接暴露方法并构造 PoC")
    if any(f.get("type") in ("crypto_misuse", "insecure_storage") for f in findings):
        next_steps.append("复核密钥/存储实现，替换硬编码与明文存储")
    if any(f.get("type") in ("cleartext_traffic", "sensitive_data_egress") for f in findings):
        next_steps.append("全站启用 HTTPS 并校验证书锁定，脱敏敏感外发")
    # P1-3：置信度分布 + 高severity 攻击链TopN
    conf_dist = {}
    for f in findings:
        c = f.get("confidence") or "unknown"
        conf_dist[c] = conf_dist.get(c, 0) + 1
    top_attack_paths = [ch for ch in chains
                        if ch.get("severity") in ("high", "critical")][:5]
    return ok({
        "summary": summary,
        "next_steps": next_steps,
        "confidence_distribution": conf_dist,
        "top_attack_paths": top_attack_paths,
    })
