# -*- coding: utf-8 -*-
"""支撑层：版本/CVE 关联（智能层）

对外接口：
    match_cve(fingerprint=None, frameworks=None, online=False)
        -> 用 fingerprint_apk 的结果（或显式 frameworks）关联已知版本漏洞

边界：
    内置一个小型知识库（_CVE_KB），条目带 source 标注：
      "real"    = 真实 CVE（版本范围核对自 NVD/OSV/GHSA，勿改动前先复核）
      "example" = 演示条目（无真实 CVE 编号，仅示意，online=True 走 OSV 查权威编号）
    仅做"指纹 -> CVE"映射，判定与利用交给上层。
    online=True 走 OSV API（惰性 import requests，缺失即 fail）。
"""

import json
import os
import re
import time

from secdroid.core.logger import get_logger
from secdroid.core.result import ok, wrap_call

_log = get_logger("intelligence.cve_match")

# ---------------------------------------------------------------------------
# 常量：版本比较
# ---------------------------------------------------------------------------
_OSV_CACHE_TTL = 86400 * 7  # 7 天

_FRAMEWORK_ALIASES = {
    "jackson": "jackson_databind",
    "jackson_databind": "jackson_databind",
}

# ---------------------------------------------------------------------------
# 常量：CVSS 3.x 基础分估算向量权重表
# ---------------------------------------------------------------------------
_CVSS_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_CVSS_AC = {"L": 0.77, "H": 0.44}
_CVSS_UI = {"N": 0.85, "R": 0.62}
_CVSS_PR = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.5},
}
_CVSS_CIA = {"H": 0.56, "L": 0.22, "N": 0}

# 严重度排序权重（v6 新增，用于 matches 降序）
_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "unknown": -1}

# 知识库：source=real 的条目版本范围已核对（NVD/OSV/GHSA）
#        source=example 仅为演示
# 注：framework 字段保留原始名用于 desc 展示；_norm() 预计算存入 _KB_NORM 供匹配用
_CVE_KB = [
    # ---- 真实条目（source=real）----
    {"framework": "log4j", "min": (0, 0, 0), "max": (2, 15, 0),
     "cve": "CVE-2021-44228", "severity": "critical", "source": "real",
     "desc": "Apache Log4j2 <2.15.0 JNDI 查找远程代码执行(Log4Shell)"},
    {"framework": "spring_framework", "min": (0, 0, 0), "max": (5, 3, 18),
     "cve": "CVE-2022-22965", "severity": "critical", "source": "real",
     "desc": "Spring Framework <5.3.18 RCE(Spring4Shell)"},
    {"framework": "okhttp", "min": (0, 0, 0), "max": (4, 9, 2),
     "cve": "CVE-2021-0341", "severity": "high", "source": "real",
     "desc": "OkHttp <4.9.2 OkHostnameVerifier 证书主机名校验缺陷，可接受错误域名证书"
             "(CVSS 7.5; NVD/GHSA-3cqm-mf7h-prrj，修复于 4.9.2)"},
    {"framework": "gson", "min": (0, 0, 0), "max": (2, 8, 9),
     "cve": "CVE-2022-25647", "severity": "high", "source": "real",
     "desc": "Gson <2.8.9 writeReplace 反序列化不可信数据可致拒绝服务(修复于 2.8.9)"},
    {"framework": "okio", "min": (0, 0, 0), "max": (1, 17, 6),
     "cve": "CVE-2023-3635", "severity": "medium", "source": "real",
     "desc": "Okio 1.x <1.17.6 GzipSource 解析畸形 gzip 缓冲触发未处理异常致 DoS"
             "(GHSA-w33c-445m-f8w7)"},
    {"framework": "okio", "min": (2, 0, 0), "max": (3, 4, 0),
     "cve": "CVE-2023-3635", "severity": "medium", "source": "real",
     "desc": "Okio 2.x-3.x <3.4.0 GzipSource 畸形 gzip 缓冲解析 DoS"
             "(GHSA-w33c-445m-f8w7，修复于 3.4.0)"},
    {"framework": "jackson-databind", "min": (0, 0, 0), "max": (2, 12, 6, 1),
     "cve": "CVE-2020-36518", "severity": "high", "source": "real",
     "desc": "jackson-databind <2.12.6.1 深层嵌套对象致 StackOverflow 拒绝服务"
             "(OSV/GHSA-57j2-w4cx-62h2；2.13.0-2.13.2.0 同样受影响)"},
    # ---- 示例条目（source=example，无真实 CVE）----
    {"framework": "flutter", "min": (0, 0, 0), "max": (2, 0, 0),
     "cve": "", "severity": "low", "source": "example",
     "desc": "示例：早期 Flutter 引擎若干本地漏洞（建议接入 OSV/NVD 核对）"},
    {"framework": "react_native", "min": (0, 0, 0), "max": (0, 60, 0),
     "cve": "", "severity": "info", "source": "example",
     "desc": "示例：React Native 旧版本调试桥暴露（建议接入 OSV/NVD 核对）"},
    {"framework": "firebase", "min": (0, 0, 0), "max": (99, 0, 0),
     "cve": "", "severity": "info", "source": "example",
     "desc": "示例：使用 Firebase：核查实时数据库规则是否公开可读写"},
    # ---- Native 底层库 CVE ----
    {"framework": "openssl", "min": (0, 0, 0), "max": (1, 0, 1, 7),
     "cve": "CVE-2014-0160", "severity": "critical", "source": "real",
     "fixed": "1.0.1g",
     "desc": "OpenSSL <1.0.1g Heartbleed TLS 心跳扩展越界读，泄露内存(私钥/会话)"},
    {"framework": "openssl", "min": (0, 0, 0), "max": (1, 1, 0),
     "cve": "CVE-2016-6304", "severity": "medium", "source": "real",
     "desc": "OpenSSL <1.1.0 OCSP Status Request 扩展 DoS"},
    {"framework": "openssl", "min": (3, 0, 0), "max": (3, 0, 7),
     "cve": "CVE-2022-3602", "severity": "high", "source": "real",
     "desc": "OpenSSL 3.0.x <3.0.7 X.509 邮箱地址 punycode 栈溢出"},
    {"framework": "sqlite", "min": (0, 0, 0), "max": (3, 26, 0),
     "cve": "CVE-2018-20346", "severity": "high", "source": "real",
     "desc": "SQLite <=3.25.2 Magellan FTS 越界写（止于 3.26.0）"},
    {"framework": "sqlite", "min": (0, 0, 0), "max": (3, 28, 0),
     "cve": "CVE-2019-8457", "severity": "high", "source": "real",
     "desc": "SQLite FTS3 <3.28.0 分割点整数溢出越界读"},
    {"framework": "libpng", "min": (0, 0, 0), "max": (1, 6, 35),
     "cve": "CVE-2018-13785", "severity": "high", "source": "real",
     "desc": "libpng <1.6.35 超大 iCCP 块堆溢出"},
    {"framework": "libwebp", "min": (0, 0, 0), "max": (1, 3, 2),
     "cve": "CVE-2023-4863", "severity": "critical", "source": "real",
     "desc": "libwebp <1.3.2 WebP 解码堆缓冲区溢出（0day 级广泛影响）"},
    {"framework": "zlib", "min": (0, 0, 0), "max": (1, 2, 12),
     "cve": "CVE-2018-25032", "severity": "medium", "source": "real",
     "desc": "zlib <1.2.12 deflate 压缩内存损坏"},
    {"framework": "freetype", "min": (0, 0, 0), "max": (2, 10, 3),
     "cve": "CVE-2020-15999", "severity": "high", "source": "real",
     "desc": "FreeType <2.10.3 嵌入 PNG 堆缓冲区溢出"},
    {"framework": "expat", "min": (0, 0, 0), "max": (2, 4, 8),
     "cve": "CVE-2022-40674", "severity": "high", "source": "real",
     "desc": "Expat <2.4.8 破坏的 XML 解析 DoS"},
    # ---- 新增（v6）：常见网络/XML 原生库 CVE（范围已核对 NVD/Snyk）----
    {"framework": "libcurl", "min": (7, 69, 0), "max": (8, 4, 0),
     "cve": "CVE-2023-38545", "severity": "critical", "source": "real",
     "desc": "libcurl <8.4.0 SOCKS5 代理握手堆溢出 (CVSS 9.8; CERT-EU/Snyk GHSA，"
             "修复于 8.4.0；仅当使用 socks5h:// 且主机名>255B 时可触发)"},
    {"framework": "libxml2", "min": (0, 0, 0), "max": (2, 10, 3),
     "cve": "CVE-2022-40303", "severity": "high", "source": "real",
     "desc": "libxml2 <2.10.3 XML_PARSE_HUGE 多 GB 文档整数计数器溢出越界读 (CVSS 7.5; 修复于 2.10.3)"},
    # ---- Web 前端框架 CVE ----
    {"framework": "jquery", "min": (0, 0, 0), "max": (1, 12, 0),
     "cve": "CVE-2020-11022", "severity": "medium", "source": "real",
     "desc": "jQuery <1.12.0/3.5.0 XSS（DOM 操作未转义，CVE-2020-11022/11023）"},
    {"framework": "angular", "min": (0, 0, 0), "max": (1, 6, 0),
     "cve": "CVE-2024-21490", "severity": "medium", "source": "real",
     "desc": "AngularJS <=1.8.3 $resource/$http 潜在 XSS（EOL 框架，建议迁移）"},
]


# ---------------------------------------------------------------------------
# 内部工具函数
# ---------------------------------------------------------------------------

def _ver(v):
    """将版本字符串转为可比较元组（支持尾部字母/+/ -/ _/ v 前缀等后缀）。"""
    s = str(v).strip().lstrip("vV").replace(" ", "")
    out = []
    for p in re.split(r"[.\-_+]", s):
        if not p:
            continue
        m = re.match(r"^(\d+)([a-z]?)$", p)
        if not m:
            break
        out.append(int(m.group(1)))
        if m.group(2):
            out.append(ord(m.group(2)) - 96)
    return tuple(out)


def _norm(name):
    """名称归一化：小写 + 非字母数字转下划线。"""
    return re.sub(r"[^a-z0-9]+", "_", str(name).lower()).strip("_")


# 预计算：KB 框架名 -> 归一化名（避免每次 _match_one 重复调用 _norm）
# KB 条目是异构 dict（部分条目带 fixed 键），元素类型推断为 dict[str, object]，
# 故此处显式转 str 后再归一化。
_KB_NORM = {id(e): _norm(e["framework"]) for e in _CVE_KB}  # type: ignore[index]


def _norm_pkg(name):
    """OSV 包名归一化：小写 + 空格/下划线转连字符。"""
    return (name or "").strip().lower().replace(" ", "-").replace("_", "-")


# ---------------------------------------------------------------------------
# 匹配引擎
# ---------------------------------------------------------------------------

def _match_one(name, version):
    """单框架离线 KB 匹配。"""
    n = _norm(name)
    v = _ver(version) if version else (0,)
    kb_key = _FRAMEWORK_ALIASES.get(n, n)
    return [
        {**e, "matched_version": version,
         "fixed_version": e.get("fixed") or ".".join(str(x) for x in e["max"])}
        for e in _CVE_KB
        if _KB_NORM[id(e)] in (kb_key, n)
        and e["min"] <= v < e["max"]
    ]


def match_cve(fingerprint=None, frameworks=None, online=False):
    """公开接口：包装 _match_cve。"""
    return wrap_call(_match_cve, fingerprint, frameworks, online)


# ---------------------------------------------------------------------------
# OSV 查询 + TTL 缓存
# ---------------------------------------------------------------------------

def _osv_cache_path():
    """返回 OSV 缓存文件路径。"""
    try:
        from secdroid import config
        d = getattr(config, "CACHE_DIR", None) or os.path.join(os.getcwd(), ".cache")
    except Exception:
        d = os.path.join(os.getcwd(), ".cache")
    return os.path.join(d, "osv_query_cache.json")


def _osv_cache_load():
    """加载 OSV 缓存（失败返回空 dict）。"""
    p = _osv_cache_path()
    if not os.path.isfile(p):
        return {}
    try:
        with open(p, encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        _log.warning("OSV 缓存读取失败，按空缓存处理 %s: %s", p, e)
        return {}


def _osv_cache_save(cache):
    """持久化 OSV 缓存（失败不阻断查询，但记录日志）。"""
    try:
        os.makedirs(os.path.dirname(_osv_cache_path()), exist_ok=True)
        with open(_osv_cache_path(), "w", encoding="utf-8") as f:
            json.dump(cache, f, ensure_ascii=False)
    except Exception as e:
        _log.warning("OSV 缓存写入失败 %s: %s", _osv_cache_path(), e)


def _ecosystem_for(name):
    """根据框架名选择 OSV ecosystem。"""
    n = (name or "").lower()
    if any(k in n for k in ("react_native", "flutter", "react-native", "expo")):
        return "npm"
    if any(k in n for k in ("okhttp", "okio", "glide", "retrofit", "gson", "log4j",
                             "spring", "androidx", "jackson")):
        return "Maven"
    if any(k in n for k in ("python", "django", "flask", "requests", "numpy")):
        return "PyPI"
    return "Maven"


def _osv_pkg_name(name, eco):
    """把检测到的框架名归一化为 OSV 真实包名。"""
    n = _norm_pkg(name)
    if eco == "npm":
        return n
    if eco == "Maven":
        table = {
            "jackson-databind": "com.fasterxml.jackson.core:jackson-databind",
            "okhttp": "com.squareup.okhttp3:okhttp",
            "okio": "com.squareup.okio:okio",
            "glide": "com.github.bumptech.glide:glide",
            "retrofit": "com.squareup.retrofit2:retrofit",
            "gson": "com.google.code.gson:gson",
            "log4j": "org.apache.logging.log4j:log4j-core",
            "spring": "org.springframework:spring-core",
        }
        return table.get(n, name)
    return name


def _osv_query(name, version):
    """查询 OSV API（带 TTL 缓存）。返回 (results, error)。"""
    cache = _osv_cache_load()
    ckey = f"{_norm_pkg(name)}/{version}"
    hit = cache.get(ckey)
    if hit and (time.time() - hit.get("ts", 0)) < _OSV_CACHE_TTL:
        return hit.get("data"), None

    try:
        import requests
    except ImportError:
        return None, "requests 未安装，无法在线查询（pip install requests）"

    primary = _ecosystem_for(name)
    candidates = [primary]
    for eco in ("Maven", "npm"):
        if eco != primary and eco not in candidates:
            candidates.append(eco)

    last_err = None
    for eco in candidates:
        pkg = _osv_pkg_name(name, eco)
        try:
            r = requests.post(
                "https://services.osv.dev/v1/query",
                json={"package": {"name": pkg, "ecosystem": eco}, "version": version},
                timeout=10,
            )
            vulns = r.json().get("vulns", [])
            if vulns:
                results = [
                    {
                        "cve": _extract_cve_from_vuln(v),
                        "summary": v.get("summary"),
                        "aliases": v.get("aliases"),
                        "ecosystem": eco,
                        "package": pkg,
                        "severity": _extract_severity_from_vuln(v),
                    }
                    for v in vulns
                ]
                cache[ckey] = {"ts": time.time(), "data": results}
                _osv_cache_save(cache)
                return results, None
            last_err = f"OSV 无匹配（{eco}/{pkg}）"
        except Exception as e:
            last_err = f"OSV 查询失败: {e}"

    cache[ckey] = {"ts": time.time(), "data": []}
    _osv_cache_save(cache)
    return None, last_err


# ---------------------------------------------------------------------------
# CVE / 严重度提取
# ---------------------------------------------------------------------------

def _extract_cve_from_vuln(vuln):
    """从 OSV vuln 的 aliases 中提取 CVE 编号，取不到退回 id。"""
    for a in (vuln.get("aliases") or []):
        if isinstance(a, str) and a.startswith("CVE-"):
            return a
    return vuln.get("id", "")


def _cvss_vector_severity(vector):
    """从 CVSS:3.x 向量字符串估算基础分等级。"""
    try:
        parts = dict(p.split(":") for p in vector.split("/") if ":" in p)
        if "CVSS" not in parts:
            return "unknown"

        scope = parts.get("S", "U")
        if scope not in ("U", "C"):
            return "unknown"

        av = _CVSS_AV.get(parts.get("AV"))
        ac = _CVSS_AC.get(parts.get("AC"))
        ui = _CVSS_UI.get(parts.get("UI"))
        pr = _CVSS_PR.get(scope, {}).get(parts.get("PR"))
        c = _CVSS_CIA.get(parts.get("C"))
        ci = _CVSS_CIA.get(parts.get("I"))
        a = _CVSS_CIA.get(parts.get("A"))

        if None in (av, ac, ui, pr, c, ci, a):
            return "unknown"

        iss = 1 - (1 - c) * (1 - ci) * (1 - a)
        if scope == "U":
            impact = 6.42 * iss
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15

        expl = 8.22 * av * ac * pr * ui
        if impact <= 0:
            base = 0.0
        elif scope == "U":
            base = min(impact + expl, 10.0)
        else:
            base = min(1.08 * (impact + expl), 10.0)

        if base == 0:
            return "info"
        if base >= 9.0:
            return "critical"
        if base >= 7.0:
            return "high"
        if base >= 4.0:
            return "medium"
        return "low"
    except Exception:
        return "unknown"


def _extract_severity_from_vuln(vuln):
    """从 OSV vuln 中提取 severity 映射为 critical/high/medium/low/info/unknown。"""
    sev_field = vuln.get("severity")

    # 字符串直出
    if isinstance(sev_field, str):
        return _normalize_severity(sev_field)

    # CVSS 向量 / 列表
    if isinstance(sev_field, list) and sev_field:
        for s in sev_field:
            if isinstance(s, dict):
                score = str(s.get("score") or s.get("type") or "")
                if score.startswith("CVSS:"):
                    cvss_sev = _cvss_vector_severity(score)
                    if cvss_sev != "unknown":
                        return cvss_sev
                return _normalize_severity(score)

    # fallback: database_specific.severity
    db_sev = (vuln.get("database_specific") or {}).get("severity")
    if db_sev:
        return _normalize_severity(str(db_sev))

    return "unknown"


def _normalize_severity(sev_str):
    """把各种严重度字符串归一为 critical/high/medium/low/info/unknown。"""
    s = sev_str.lower().strip()
    if "critical" in s:
        return "critical"
    if "high" in s:
        return "high"
    if "medium" in s or "moderate" in s:
        return "medium"
    if "low" in s:
        return "low"
    if "info" in s:
        return "info"
    return "unknown"


# ---------------------------------------------------------------------------
# 核心匹配逻辑
# ---------------------------------------------------------------------------

def _extract_frameworks_from_fingerprint(fingerprint):
    """从 fingerprint dict 中提取 frameworks 列表（兼容多种输入格式）。"""
    if isinstance(fingerprint, str):
        return [{"name": fingerprint}], []

    if not isinstance(fingerprint, dict):
        return [], []

    # 兼容 {success, data:{...}} 包装结构
    src = fingerprint
    if isinstance(src.get("data"), dict):
        src = src["data"]

    frameworks = list(src.get("detected_frameworks", []) or [])

    # 合并 libraries（去重）
    libs = src.get("libraries")
    if isinstance(libs, list):
        seen = {(f.get("name"), f.get("version")) for f in frameworks if isinstance(f, dict)}
        for lib in libs:
            if isinstance(lib, dict):
                key = (lib.get("name"), lib.get("version"))
                if key not in seen:
                    frameworks.append(lib)
                    seen.add(key)

    # 兼容 fingerprint_apk 的 layers 输出
    if not frameworks:
        for l in (src.get("layers") or []):
            if (isinstance(l, dict) and l.get("version")
                    and l["version"] != "unknown"
                    and l.get("type") in ("framework", "native_lib",
                                          "sdk", "hardening", "webview_h5")):
                frameworks.append({"name": l.get("name"), "version": l.get("version")})

    return frameworks, []


def _normalize_frameworks_input(frameworks):
    """将 frameworks 参数统一为 list[dict]。"""
    if isinstance(frameworks, str):
        return [{"name": frameworks}]
    if isinstance(frameworks, dict):
        return [frameworks]
    if isinstance(frameworks, list):
        norm = []
        for x in frameworks:
            if isinstance(x, str):
                norm.append({"name": x})
            elif isinstance(x, (tuple, list)) and len(x) >= 1:
                norm.append({"name": x[0],
                             "version": x[1] if len(x) > 1 else ""})
            else:
                norm.append(x)
        return norm
    return []


def _dedup_matches(matches):
    """按 CVE 编号去重（KB 优先 / 带编号优先）。"""
    deduped = []
    seen_cves = set()
    for m in matches:
        cve_id = m.get("cve") or ""
        key = (m.get("framework", ""), cve_id)
        if cve_id and cve_id in seen_cves:
            continue
        if key in seen_cves:
            continue
        seen_cves.add(key)
        if cve_id:
            seen_cves.add(cve_id)
        deduped.append(m)
    return deduped


def _match_cve(fingerprint=None, frameworks=None, online=False):
    """内部核心：离线 KB 匹配 + 可选在线 OSV 查询 + 去重。"""
    if frameworks is None:
        frameworks, _ = _extract_frameworks_from_fingerprint(fingerprint)
    else:
        frameworks = _normalize_frameworks_input(frameworks)

    matches = []
    for fw in frameworks:
        if isinstance(fw, str):
            fw = {"name": fw}
        name = fw.get("name", "")
        version = fw.get("version", "")

        # 离线 KB 匹配
        matches.extend(_match_one(name, version))

        # 在线 OSV 查询
        if online:
            osv, _err = _osv_query(name, version)
            if osv:
                for o in osv:
                    matches.append({
                        "framework": name,
                        "matched_version": version,
                        "cve": o.get("cve") or "",
                        "severity": o.get("severity") or "unknown",
                        "desc": o.get("summary") or "OSV: {}".format(o.get("cve") or name),
                        "source": "osv",
                        "ecosystem": o.get("ecosystem"),
                        "package": o.get("package"),
                        "aliases": o.get("aliases"),
                    })

    matches = _dedup_matches(matches)

    # v6: 按严重度降序，critical/high 优先暴露（稳定排序保持原序）
    matches.sort(
        key=lambda m: _SEV_RANK.get((m.get("severity") or "unknown").lower(), -1),
        reverse=True,
    )

    data = {
        "matches": matches,
        "count": len(matches),
        "checked": [f.get("name") for f in frameworks],
        "online": bool(online),
    }

    # 离线模式仅命中示例条目时给出提示
    if matches and not online and all(not m.get("cve") for m in matches):
        data["warning"] = ("知识库仅命中示例条目(source=example，无真实 CVE 编号)；"
                           "建议 online=True 走 OSV 查询权威编号")

    return ok(data)
