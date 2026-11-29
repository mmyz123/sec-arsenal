# -*- coding: utf-8 -*-
"""Manifest / 组件暴露分析（智能层 · 纯静态）

对外接口（均返回统一 {success,data,error}）：
  get_manifest(pkg)                       -> 取 manifest 文本（apk 文件走 jadx；包名走 adb pull + jadx）
  analyze_exported(pkg|manifest_text, sources_dir=?, pkg_name=?)   -> 解析 exported 组件清单
  list_deeplinks(pkg|manifest_text, sources_dir=?, pkg_name=?)     -> 解析 deeplink（scheme://host/path）
  find_provider_traversal(pkg|manifest_text, ...) -> 标记可导遍历的 exported provider

包名补全（B1）：现代 Gradle 工程 manifest 无 package 属性（包名在 build.gradle 的
namespace/applicationId），相对组件名(.Main)默认拿不到包名、下游无法做同包关联。
公开函数会自动按 manifest package 属性 -> sources_dir 及父目录的 build.gradle ->
pkg 形参 的顺序解析包名，并把相对组件名补全为全限定名(com.x.Main)；
也可用 pkg_name 显式指定。全链解析失败时保留相对名并正常返回（降级不报错）。

边界：本模块只做"解析 + 标记"，severity 判定交给上层/编排层；不采集、不联网、不依赖外部库。
解析优先用标准库 xml.etree；对设备/APK 的获取走底座 m8 / core.adb（惰性，不顶层 import 第三方）。
"""

import os
import re
import xml.etree.ElementTree as ET

import secdroid.detection.static as m8
from secdroid import config
from secdroid.core import adb
from secdroid.core.finding import make_finding
from secdroid.core.logger import get_logger
from secdroid.core.result import fail, ok, wrap_call

_log = get_logger("detection.manifest")

NS = "{http://schemas.android.com/apk/res/android}"
COMPONENT_TAGS = (
    "application/activity",
    "application/activity-alias",
    "application/service",
    "application/receiver",
    "application/provider",
)

# 合法包名：至少两段、每段字母数字下划线（用于校验 pkg 形参，排除 *.apk 文件路径）
_PKG_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$", re.I)
# build.gradle(.kts) 中的 namespace / applicationId（兼容 groovy `ns 'x'` 与 kts `ns = "x"` 两种写法）
_GRADLE_NS_RE = re.compile(r"namespace\s*=?\s*[\"']([^\"'\n]+)[\"']", re.I)
_GRADLE_APPID_RE = re.compile(r"applicationId\s*=?\s*[\"']([^\"'\n]+)[\"']", re.I)
# 找 build.gradle 时跳过的产物/无关目录（避免深入 app/build 等大目录）
_GRADLE_WALK_SKIP = {"build", ".gradle", ".git", ".svn", "node_modules"}


def _strip_ns(tag):
    return tag.split("}")[-1]


def _find_gradle_files(root, limit=6):
    """查找 root 下的模块级 build.gradle / build.gradle.kts。
    只做【直接命中】检查（root 本身及其一级子目录），不递归深挖——
    祖先目录深递归会误拾取无关工程的 gradle（实测 %TEMP% 里残留的
    pytest 临时工程导致包名误判），此处宁缺毋滥。"""
    hits = []
    candidates = [root]
    try:
        candidates += [os.path.join(root, d) for d in os.listdir(root)
                       if os.path.isdir(os.path.join(root, d))
                       and d not in _GRADLE_WALK_SKIP]
    except OSError:
        return hits
    for base in candidates:
        for g in ("build.gradle", "build.gradle.kts"):
            cand = os.path.join(base, g)
            if os.path.isfile(cand):
                hits.append(cand)
                if len(hits) >= limit:
                    return hits
    return hits


def resolve_package_name(manifest_text, pkg=None, sources_dir=None):
    """解析 app 包名（机械降级链，全失败返回 ""，不报错）：
      1) manifest 的 package 属性（旧式工程；二进制反编译出的 manifest 恒有该属性）；
      2) sources_dir 及其最多 4 层父目录内 build.gradle(.kts) 的 namespace / applicationId
         （现代 Gradle 工程把包名挪到这里，源码 manifest 无 package 属性）；
      3) pkg 形参本身是合法包名（形如 com.x.y；*.apk 文件路径不视为包名）。
    """
    m = re.search(r'package="([^"]+)"', manifest_text or "")
    if m and _PKG_NAME_RE.match(m.group(1)):
        return m.group(1)
    roots = []
    if sources_dir and os.path.isdir(sources_dir):
        roots.append(sources_dir)
        p = os.path.dirname(os.path.abspath(sources_dir))
        for _ in range(4):
            if p and os.path.isdir(p):
                roots.append(p)
                p = os.path.dirname(p)
            else:
                break
    for r in roots:
        for cand in _find_gradle_files(r):
            try:
                with open(cand, encoding="utf-8", errors="ignore") as fh:
                    txt = fh.read()
            except OSError as e:
                # 读不到某个 build.gradle 只是少一个候选，继续找；
                # 但记 debug，避免"明明有 namespace 却没解析出来"无法定位
                _log.debug("读取 gradle 文件失败 %s: %s", cand, e)
                continue
            nm = _GRADLE_NS_RE.search(txt) or _GRADLE_APPID_RE.search(txt)
            if nm:
                return nm.group(1)
    if pkg and not str(pkg).lower().endswith(".apk") and _PKG_NAME_RE.match(str(pkg)):
        return pkg
    return ""


# 历史内部名（带下划线）保留为别名，便于跨模块既有调用方平稳过渡。
_resolve_package_name = resolve_package_name


def _el_attrs(el):
    """元素属性 -> {去命名空间前缀的 k: v}（与 detection/static._el_attrs 同义）。"""
    return {k.replace(NS, "android:"): v for k, v in el.attrib.items()}


def _qualify_component_name(name, pkg_name):
    """把 manifest 里的相对组件名补全为全限定名。

    现代 Gradle 工程 manifest 无 package 属性，包名由调用方经 resolve_package_name
    解析后注入；补全遵循 Android 规则（相对名以 manifest 包名为前缀），
    下游跨模块关联（ai_triage 的同包聚合）依赖全限定名。

    只在两者都非空且 name 不是以 pkg 开头时才动它。
    """
    if not (name and pkg_name and not name.startswith(pkg_name)):
        return name
    if name.startswith("."):
        return pkg_name + name
    if "." not in name.split(".")[0]:
        # 极少数只写末段类名的写法，按 Android 规则同样补全前缀
        return pkg_name + "." + name
    return name


def _exported_state(el, attrs):
    """-> (exported: bool, explicit: bool)。

    显式 android:exported 优先；未声明或取值非法时按 Android 12+ 规则回落到
    "带 <intent-filter> 视为导出"。explicit 判据是**属性是否存在**（不是值是否合法），
    因此 exported="maybe" 这类非法取值仍记为显式声明。
    """
    exported_attr = attrs.get("android:exported")
    if exported_attr == "true":
        return True, True
    if exported_attr == "false":
        return False, True
    return any(_strip_ns(c.tag) == "intent-filter" for c in el), exported_attr is not None


_INTENT_FILTER_FIELDS = {"action": "actions", "category": "categories", "data": "data"}


def _parse_intent_filters(el):
    """抽取组件下的全部 <intent-filter> -> list[dict]。"""
    intent_filters = []
    for child in el:
        if _strip_ns(child.tag) != "intent-filter":
            continue
        f = {"actions": [], "categories": [], "data": []}
        for sub in child:
            field = _INTENT_FILTER_FIELDS.get(_strip_ns(sub.tag))
            if field is None:
                continue
            if field == "data":
                f["data"].append(_el_attrs(sub))
            else:
                f[field].append(sub.attrib.get(NS + "name", ""))
        intent_filters.append(f)
    return intent_filters


def _parse_component(el, pkg_name):
    """单个组件元素 -> component dict（名称补全 + 导出判定 + intent-filter）。"""
    attrs = _el_attrs(el)
    exported, explicit = _exported_state(el, attrs)
    return {
        "type": _strip_ns(el.tag),
        "name": _qualify_component_name(attrs.get("android:name", ""), pkg_name),
        "exported": bool(exported),
        "exported_explicit": explicit,
        "permission": attrs.get("android:permission"),
        "read_permission": attrs.get("android:readPermission"),
        "write_permission": attrs.get("android:writePermission"),
        "intent_filters": _parse_intent_filters(el),
    }


def _iter_component_elements(root):
    """遍历 COMPONENT_TAGS 声明的四类组件，逐个 yield 元素。"""
    for path in COMPONENT_TAGS:
        parent, child_tag = path.split("/", 1)
        for app in root.findall(parent):
            yield from app.findall(child_tag)


def _parse_manifest(manifest_text, pkg_name=""):
    """返回 (components, error)。components 为 list[dict]。

    pkg_name 非空时把相对组件名补全为全限定名（.Main -> com.x.Main）；
    补全规则见 _qualify_component_name。
    """
    if not manifest_text or not manifest_text.strip():
        return [], "manifest 文本为空"
    try:
        root = ET.fromstring(manifest_text)
    except ET.ParseError as e:
        return [], f"Manifest 解析失败: {e}"
    return [_parse_component(el, pkg_name) for el in _iter_component_elements(root)], ""


def _resolve_manifest(pkg=None, manifest_text=None, serial=None):
    """优先用传入文本；否则尝试从 apk 文件 / 已安装包获取 manifest 文本。"""
    if manifest_text is not None and manifest_text.strip():
        return manifest_text, ""
    if not pkg:
        return "", "pkg 与 manifest_text 不能同时为空"
    config.ensure_dirs()
    if pkg.endswith(".apk") and os.path.isfile(pkg):
        r = m8.decompile_raw(pkg, scan_strings=False)
        if not r["success"]:
            return "", "反编译失败: {}".format(r["error"])
        return r["data"].get("manifest_xml", ""), ""
    # 已安装包：pm path 取 apk 路径 -> pull -> 反编译
    code, out, err = adb.shell(f"pm path {pkg}", serial=serial)
    lines = [l for l in out.splitlines() if l.startswith("package:")]
    if not lines:
        return "", f"无法获取已安装包 apk 路径(pm path 无输出): {err[-500:]}"
    apk_path = lines[0].split(":", 1)[1].strip()
    tmp = os.path.join(str(config.LOG_DIR), "pulled_apk")
    os.makedirs(tmp, exist_ok=True)
    local = os.path.join(tmp, pkg.replace("/", "_") + ".apk")
    c2, o2, e2 = adb.pull(apk_path, local, serial=serial)
    if not os.path.isfile(local):
        return "", f"adb pull 失败: {e2[-500:]}"
    r = m8.decompile_raw(local, scan_strings=False)
    if not r["success"]:
        return "", "反编译失败: {}".format(r["error"])
    return r["data"].get("manifest_xml", ""), ""


def get_manifest(pkg, serial: str | None = None):
    return wrap_call(_get_manifest, pkg, serial)


def _get_manifest(pkg, serial=None):
    text, err = _resolve_manifest(pkg=pkg, serial=serial)
    if err:
        return fail(err)
    return ok({"manifest_text": text, "source": "jadx"})


def analyze_exported(pkg=None, manifest_text=None, sources_dir=None, pkg_name=None,
        serial: str | None = None):
    return wrap_call(_analyze_exported, pkg, manifest_text, sources_dir, pkg_name, serial)


def _analyze_exported(pkg=None, manifest_text=None, sources_dir=None, pkg_name=None,
         serial=None):
    text, err = _resolve_manifest(pkg=pkg, manifest_text=manifest_text, serial=serial)
    if err:
        return fail(err)
    if pkg_name is None:
        pkg_name = resolve_package_name(text, pkg=pkg, sources_dir=sources_dir)
    comps, perr = _parse_manifest(text, pkg_name=pkg_name)
    if perr:
        return fail(perr)
    exporteds = [c for c in comps if c["exported"]]
    # 统一 finding schema（T2）：导出组件 -> 标准 finding（增量字段，不改既有键）
    findings = []
    for c in exporteds:
        protected = bool(c.get("permission") or c.get("read_permission") or c.get("write_permission"))
        findings.append(make_finding(
            check="exported_component",
            severity="medium" if not protected else "low",
            cwe="CWE-926",
            masvs_control="MASVS-PLATFORM-1",
            evidence="exported={} permission={}".format(c["exported"], c.get("permission")),
            suggest_fix="若不需对外暴露，应显式设置 android:exported=false 或加权限保护",
            component="{}:{}".format(c["type"], c["name"]),
            pkg=pkg_name or "",
            name=c["name"],
            exported=True,
        ))
    return ok({
        "components": comps,
        "count_exported": len(exporteds),
        "exported": exporteds,
        "findings": findings,
    })


def list_deeplinks(pkg=None, manifest_text=None, sources_dir=None, pkg_name=None,
        serial: str | None = None):
    return wrap_call(_list_deeplinks, pkg, manifest_text, sources_dir, pkg_name, serial)


def _list_deeplinks(pkg=None, manifest_text=None, sources_dir=None, pkg_name=None,
         serial=None):
    text, err = _resolve_manifest(pkg=pkg, manifest_text=manifest_text, serial=serial)
    if err:
        return fail(err)
    if pkg_name is None:
        pkg_name = resolve_package_name(text, pkg=pkg, sources_dir=sources_dir)
    comps, perr = _parse_manifest(text, pkg_name=pkg_name)
    if perr:
        return fail(perr)
    links = []
    for c in comps:
        for flt in c["intent_filters"]:
            datas = flt["data"]  # list[dict]，每个 dict 是一段独立 <data>
            if not datas:
                continue
            # 主逻辑：按每个 <data> 整体枚举（避免 scheme 错配到别的 host）
            for d in datas:
                s = d.get("android:scheme", "")
                if not s:
                    continue
                h = d.get("android:host", "") or ""
                p = (d.get("android:path") or d.get("android:pathPrefix")
                     or d.get("android:pathPattern") or "")
                link = f"{s}://{h}{p}"
                if link not in links:
                    links.append(link)
            # 兜底：当多个 <data> 拆开写 scheme/host（一个只 scheme，一个只 host）时做笛卡尔
            only_scheme = [d["android:scheme"] for d in datas
                           if d.get("android:scheme") and not d.get("android:host")]
            only_host = [d["android:host"] for d in datas
                         if d.get("android:host") and not d.get("android:scheme")]
            if only_scheme and only_host and not links:
                for s in only_scheme:
                    for h in only_host:
                        link = f"{s}://{h}"
                        if link not in links:
                            links.append(link)
    return ok({"deeplinks": links, "count": len(links)})


def find_provider_traversal(pkg=None, manifest_text=None, sources_dir=None, pkg_name=None,
        serial: str | None = None):
    return wrap_call(_find_provider_traversal, pkg, manifest_text, sources_dir, pkg_name, serial)


def _find_provider_traversal(pkg=None, manifest_text=None, sources_dir=None, pkg_name=None,
         serial=None):
    text, err = _resolve_manifest(pkg=pkg, manifest_text=manifest_text, serial=serial)
    if err:
        return fail(err)
    if pkg_name is None:
        pkg_name = resolve_package_name(text, pkg=pkg, sources_dir=sources_dir)
    comps, perr = _parse_manifest(text, pkg_name=pkg_name)
    if perr:
        return fail(perr)
    risky = []
    for c in comps:
        if c["type"] != "provider" or not c["exported"]:
            continue
        rp = c.get("read_permission") or c.get("permission")
        wp = c.get("write_permission") or c.get("permission")
        fully_protected = bool(rp and wp) or bool(c.get("permission"))
        if fully_protected:
            # 已完整权限保护，不标记
            continue
        broad_path = True
        for flt in c["intent_filters"]:
            for d in flt["data"]:
                pat = d.get("android:pathPattern", "")
                if pat and ".*" not in pat and "*" not in pat:
                    broad_path = False
        missing = []
        if not c.get("permission"):
            missing.append("permission")
        if not rp:
            missing.append("readPermission")
        if not wp:
            missing.append("writePermission")
        # 已设置部分权限(read/write 之一) -> 中危；完全无保护 -> 高危
        severity = "medium" if (rp or wp) else "high"
        reason = []
        if missing:
            reason.append("缺失权限保护: " + "/".join(missing))
        if broad_path:
            reason.append("路径暴露宽泛(pathPattern 缺省/含通配)")
        reason_text = "; ".join(reason)
        # 统一 finding schema（T2）：走 make_finding，保留 name/exported/reason 扩展键
        entry = make_finding(
            check="provider_traversal",
            severity=severity,
            cwe="CWE-22",
            masvs_control="MASVS-PLATFORM-2",
            evidence=reason_text,
            suggest_fix="限制 exported provider 的读写权限与路径匹配规则",
            component=c["name"],
            pkg=pkg_name or "",
        )
        entry.update({"name": c["name"], "exported": True, "reason": reason_text})
        risky.append(entry)
    return ok({"risky_providers": risky, "count": len(risky)})


# ---------------------------------------------------------------------------
# N2：Content Provider SQL 注入检测（静态 + 源码扫描）
# ---------------------------------------------------------------------------
_SQLI_SINK_RE = re.compile(r"(rawQuery|execSQL|db\.query|\.query\()")
_SQLI_CONCAT_RE = re.compile(r"(\+|\bconcat\b|String\.format|StringBuilder)", re.I)


def _scan_provider_sqli(sources_dir, cls_name):
    """在 sources_dir 内查找 provider 类中 selection/selectionArgs 被拼接进 SQL 的危险写法。
    匹配规则（机械）：sink 行（rawQuery/execSQL/query 调用）本身或其前后 8 行内出现
    字符串拼接 —— 真实代码普遍把 `sql = "... WHERE " + selection` 与 `db.rawQuery(sql)`
    分行书写（实测 VulnProvider 相距 8 行），单行同现匹配会漏报。
    """
    if not sources_dir or not os.path.isdir(sources_dir):
        return None
    for root, _d, files in os.walk(sources_dir):
        for fn in files:
            if not fn.lower().endswith((".java", ".kt", ".smali")):
                continue
            try:
                with open(os.path.join(root, fn), encoding="utf-8", errors="ignore") as fh:
                    txt = fh.read()
            except OSError as e:
                _log.debug("SQLi 扫描读取失败 %s: %s", fn, e)
                continue
            if cls_name and cls_name not in txt:
                continue
            lines = txt.splitlines()
            for i, ln in enumerate(lines):
                if not _SQLI_SINK_RE.search(ln):
                    continue
                window = lines[max(0, i - 8): i + 9]
                if any(_SQLI_CONCAT_RE.search(w) for w in window):
                    snippet = "; ".join(w.strip()[:90] for w in window if w.strip())[:200]
                    return {"class": cls_name, "snippet": snippet,
                            "match": "sink 行 ±8 行窗口内出现字符串拼接"}
    return None


def find_provider_sqli(pkg=None, manifest_text=None, sources_dir=None, pkg_name=None,
        serial: str | None = None):
    return wrap_call(_find_provider_sqli, pkg, manifest_text, sources_dir, pkg_name, serial)


def _find_provider_sqli(pkg=None, manifest_text=None, sources_dir=None, pkg_name=None,
         serial=None):
    text, err = _resolve_manifest(pkg=pkg, manifest_text=manifest_text, serial=serial)
    if err:
        return fail(err)
    if pkg_name is None:
        pkg_name = resolve_package_name(text, pkg=pkg, sources_dir=sources_dir)
    comps, perr = _parse_manifest(text, pkg_name=pkg_name)
    if perr:
        return fail(perr)
    risky = []
    for c in comps:
        if c["type"] != "provider" or not c["exported"]:
            continue
        cls_name = c["name"].split(".")[-1]
        hit = _scan_provider_sqli(sources_dir, cls_name)
        if hit:
            # 统一 finding schema（T2）：走 make_finding，保留 name/exported 扩展键
            entry = make_finding(
                check="provider_sqli",
                severity="high",
                cwe="CWE-89",
                masvs_control="MASVS-PLATFORM-2",
                evidence=hit,
                suggest_fix="对 query/rawQuery/execSQL 的 selection 参数做白名单/参数化绑定，"
                            "禁止把外部 URI 参数拼接到 SQL 语句",
                component=c["name"],
                pkg=pkg_name or "",
            )
            entry.update({"name": c["name"], "exported": True})
            risky.append(entry)
    return ok({"provider_sqli": risky, "count": len(risky)})


# ---------------------------------------------------------------------------
# N3：Broadcast Receiver 越权检测（导出且缺权限保护）
# ---------------------------------------------------------------------------
def find_broadcast_risk(pkg=None, manifest_text=None, sources_dir=None, pkg_name=None,
        serial: str | None = None):
    return wrap_call(_find_broadcast_risk, pkg, manifest_text, sources_dir, pkg_name, serial)


def _find_broadcast_risk(pkg=None, manifest_text=None, sources_dir=None, pkg_name=None,
         serial=None):
    text, err = _resolve_manifest(pkg=pkg, manifest_text=manifest_text, serial=serial)
    if err:
        return fail(err)
    if pkg_name is None:
        pkg_name = resolve_package_name(text, pkg=pkg, sources_dir=sources_dir)
    comps, perr = _parse_manifest(text, pkg_name=pkg_name)
    if perr:
        return fail(perr)
    risky = []
    for c in comps:
        if c["type"] != "receiver" or not c["exported"]:
            continue
        if c.get("permission"):
            continue  # 已有权限保护
        actions = []
        for flt in c["intent_filters"]:
            actions.extend(flt.get("actions", []))
        # 有序广播(Ordered broadcast)缺权限危害更大，标注粒度
        ordered = any("ORDERED" in a.upper() for a in actions)
        evidence = {"actions": actions, "ordered": ordered}
        fix = "对敏感 receiver 加 permission 或签名权限保护" + \
              ("（有序广播被劫持可拦截/篡改广播）" if ordered else "")
        # 统一 finding schema（T2）：走 make_finding，保留 name/exported 扩展键
        entry = make_finding(
            check="broadcast_risk",
            severity="medium",
            cwe="CWE-926",
            masvs_control="MASVS-PLATFORM-1",
            evidence=evidence,
            suggest_fix=fix,
            component=c["name"],
            pkg=pkg_name or "",
        )
        entry.update({"name": c["name"], "exported": True})
        risky.append(entry)
    return ok({"broadcast_exposed": risky, "count": len(risky)})


# ---------------------------------------------------------------------------
# Manifest 基线检查（allowBackup / debuggable / networkSecurityConfig）
# ---------------------------------------------------------------------------
def manifest_baseline(manifest_text=None, pkg=None, sources_dir=None, pkg_name=None,
                      serial: str | None = None):
    return wrap_call(_manifest_baseline, manifest_text, pkg, sources_dir, pkg_name, serial)


def _manifest_baseline(manifest_text, pkg, sources_dir, pkg_name, serial=None):
    text, err = _resolve_manifest(pkg=pkg, manifest_text=manifest_text, serial=serial)
    if err:
        return fail(err)
    if pkg_name is None:
        pkg_name = resolve_package_name(text, pkg=pkg, sources_dir=sources_dir)

    checks = []
    # allowBackup：未显式关闭 = 可通过 adb backup 提取应用私有数据（Android 12+ 收紧但属性仍生效）
    if 'android:allowBackup="true"' in text:
        checks.append({"check": "allow_backup", "severity": "medium", "value": "true",
                       "cwe": "CWE-530", "masvs_control": "MASVS-STORAGE-2",
                       "suggest_fix": "设置 android:allowBackup='false' 或配置 backup 规则，防私有数据被备份提取"})
    elif "android:allowBackup" not in text:
        checks.append({"check": "allow_backup", "severity": "low", "value": "未显式声明（默认 true）",
                       "cwe": "CWE-530", "masvs_control": "MASVS-STORAGE-2",
                       "suggest_fix": "显式设置 android:allowBackup='false'"})
    # debuggable：生产包可调试 = 任意代码执行 / 内存读取
    if 'android:debuggable="true"' in text:
        checks.append({"check": "debuggable", "severity": "high", "value": "true",
                       "cwe": "CWE-489", "masvs_control": "MASVS-AUTH-1",
                       "suggest_fix": "发布包必须移除 android:debuggable 或设为 false"})
    # networkSecurityConfig：未配置 = 网络安全策略全靠默认
    if "android:networkSecurityConfig" not in text:
        checks.append({"check": "network_security_config", "severity": "low", "value": "未配置",
                       "cwe": "CWE-693", "masvs_control": "MASVS-NETWORK-1",
                       "suggest_fix": "配置 networkSecurityConfig 精确控制明文流量与证书信任"})
    if 'android:usesCleartextTraffic="true"' in text:
        checks.append({"check": "uses_cleartext_traffic", "severity": "medium", "value": "true",
                       "cwe": "CWE-319", "masvs_control": "MASVS-NETWORK-1",
                       "suggest_fix": "移除全局明文放行，改用 networkSecurityConfig 按域控制"})

    sev_rank = {"high": 3, "medium": 2, "low": 1}
    worst = max((c["severity"] for c in checks), key=lambda x: sev_rank.get(x, 0), default="info")
    return ok({"pkg": pkg_name or "", "checks": checks, "count": len(checks),
               "worst_severity": worst if checks else "info",
               "note": "基线检查为机械属性核对，均附修复建议"})
