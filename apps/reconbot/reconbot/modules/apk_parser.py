"""
APK manifest 解析与源码线索提取（纯函数，无外部命令、无网络）

从 `modules/mobile.py` 拆出。这里只放"拿到文本后怎么分析"的逻辑：
- 组件暴露面（exported / permission / activity-alias 继承 / Provider 读写权限）
- deeplink（action=VIEW 且 scheme=http/https）
- WebView 危险配置
- 端点线索与第三方库指纹

不碰外部工具（aapt/jadx/apkanalyzer/adb）、不碰网络 —— 那些仍在 mobile.py。
好处: 这部分逻辑最绕（三种 manifest 文本形态 + 大量去噪），单独成文件后
可以放心重构；且因为全是纯函数，测试不需要 mock 任何东西。

三种 manifest 文本形态都要认：
1. 明文 XML（`<activity android:name=".A" ...>`）
2. 明文 XML 折行（apkanalyzer `manifest print` 把属性拆到多行）
3. aapt xmltree（`E: activity` + 下一级缩进的 `A: android:name(...)="..."`）
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote

from reconbot.core.constants import MOBILE_MAX_ENDPOINTS

COMPONENT_TYPES = ("activity", "activity-alias", "service", "receiver", "provider")

# Provider 被读取/写入时是否受权限保护（permission 为读写共用的兜底）
PROVIDER_READ_ATTRS = ("readPermission", "permission")
PROVIDER_WRITE_ATTRS = ("writePermission", "permission")

WEBVIEW_RISK_PATTERNS = (
    ("JS桥", re.compile(r"addJavascriptInterface")),
    ("FileAccess", re.compile(r"setAllowFileAccess\s*\(\s*true")),
    ("UniversalAccess", re.compile(r"setAllowUniversalAccessFromFileURLs\s*\(\s*true")),
    ("FileScheme", re.compile(r"setJavaScriptEnabled\s*\(\s*true", re.I)),
)

_URL_RE = re.compile(r"(?:https?|wss?)://[A-Za-z0-9._~:/?#@!$&*+,;=%\-]+")
_HOST_HINT_RE = re.compile(r"([A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+\.[A-Za-z]{2,24})")

# 端点是噪音而非线索的后缀
_ENDPOINT_NOISE = (
    "w3.org", "schemas.android.com", "xmlpull.org", "apache.org/licenses",
    "opensource.org/licenses", "json-schema.org", "google.com/apis",
    "gnu.org/licenses", "mozilla.org", "ns.adobe.com", "purl.org",
    "gstatic.com", "googleapis.com/oauth",
)

_SCHEME_RE = re.compile(r'scheme(?:\(0x[0-9a-fA-F]+\))?="([^"]+)"')
_HOST_ATTR_RE = re.compile(r'(?:host|authorities)(?:\(0x[0-9a-fA-F]+\))?="([^"]+)"')
_PREFIX_RE = re.compile(
    r'(?:path|pathPrefix|pathPattern)(?:\(0x[0-9a-fA-F]+\))?="([^"]+)"'
)


# ============================================================
# 一、块切分与属性提取
# ============================================================

def _attrs_of(block: str) -> dict[str, str]:
    """取一个 XML 标签块上的 android:* 属性

    明文 XML 形如 android:name="..."；aapt xmltree 形如
    `A: http://schemas.android.com/apk/res/android:name(0x01010003)="..."`，
    两种写法都要认。
    """
    attrs: dict[str, str] = {}
    for m in re.finditer(r"android:([A-Za-z]+)(?:\(0x[0-9a-fA-F]+\))?=\"([^\"]*)\"", block):
        attrs.setdefault(m.group(1), m.group(2))
    # aapt xmltree 把属性值写成 `android:exported(0x01010010)=(type 0x12)0xffffffff`
    # （不是引号字符串），布尔值只能单独补采
    for m in re.finditer(
        r"android:([A-Za-z]+)(?:\(0x[0-9a-fA-F]+\))?=\((?:type\s+0x[0-9a-fA-F]+)?\)\s*(0x[0-9a-fA-F]+)",
        block,
    ):
        attrs.setdefault(m.group(1), m.group(2))
    return attrs


def _component_blocks(text: str) -> list[tuple[str, str]]:
    """
    从 xmltree 文本中切出组件块

    aapt xmltree 的层级形如:
        E: activity (line=20)
          A: http://schemas.android.com/apk/res/android:name(0x01010003)="...Activity"
          A: ...:exported(0x01010010)=(type 0x12)0xffffffff
    组件块 = 从 `E: <type>` 到下一个 `E: <type>` 之前
    """
    blocks: list[tuple[str, str]] = []
    marker = re.compile(r"E:\s*(activity-alias|activity|service|receiver|provider)\b")
    hits = list(marker.finditer(text))
    for i, m in enumerate(hits):
        start = m.start()
        end = hits[i + 1].start() if i + 1 < len(hits) else len(text)
        blocks.append((m.group(1).lower(), text[start:end]))
    return blocks


def _plain_element_blocks(text: str) -> list[tuple[str, str, int]]:
    """明文 manifest：切出每个组件元素（含嵌套的同名子元素配对）

    只在出现真实 XML 标签（`<activity` 而非 `E: activity`）时生效；
    `E: activity (line=20)` 这类 xmltree 行必须排除，否则会把 xmltree 当成明文解析。
    """
    out: list[tuple[str, str, int]] = []
    tag_re = re.compile(
        r"<(activity-alias|activity|service|receiver|provider)\b([^<>]*?)(/?)>",
        re.I,
    )
    for m in tag_re.finditer(text):
        ctype = m.group(1).lower()
        start = m.start()
        if m.group(3) == "/":
            out.append((ctype, m.group(0), start))
            continue
        depth = 1
        pos = m.end()
        pat = re.compile(rf"</?{re.escape(m.group(1))}\b[^<>]*>", re.I)
        for inner in pat.finditer(text, pos):
            if inner.group(0).startswith("</"):
                depth -= 1
                if depth == 0:
                    out.append((ctype, text[start:inner.end()], start))
                    break
            else:
                depth += 1
    out.sort(key=lambda x: x[2])
    return out


def _head_of(block: str) -> str:
    """
    取组件块的"起始标签"部分，用于提取组件自身属性

    两种形态:
    - 明文 XML: `<activity android:name=".A" ...>` → 切到第一个 `>`
      （apkanalyzer 会把属性折行，起始标签可能跨多行，需按括号深度配对）
    - aapt xmltree: 起始行 `E: activity (line=20)` 本身不带属性，属性都在紧随其后的
      缩进更深的 `A: ...:name(...)="..."` 行上 → 取到下一个子元素 `E:` 行之前
    """
    if re.match(r"\s*E:\s", block):
        lines = block.splitlines()
        head = [lines[0]]
        for line in lines[1:]:
            if re.match(r"\s*E:\s", line):
                break
            head.append(line)
        return "\n".join(head)
    # 明文 XML: 从 '<' 起按引号内的 > 不计、按括号配对找真正的标签结束符
    start = block.index("<") if "<" in block else 0
    depth = 0
    in_quote = ""
    for pos in range(start, len(block)):
        ch = block[pos]
        if in_quote:
            if ch == in_quote:
                in_quote = ""
            continue
        if ch in ("\"", "'"):
            in_quote = ch
        elif ch == "<":
            depth += 1
        elif ch == ">":
            depth -= 1
            if depth == 0:
                return block[start:pos + 1]
    return block


def _bool_attr(attrs: dict[str, str], name: str) -> bool | None:
    """按 android:xxx 属性值判定布尔；值可能是 true/0xffffffff/(type 0x12)0x1"""
    raw = attrs.get(name)
    if raw is None:
        return None
    low = raw.strip().lower()
    if low in ("true", "0xffffffff", "0x1", "1", "(type 0x12)0xffffffff", "(type 0x12)0x1"):
        return True
    if low in ("false", "0x0", "0", "(type 0x12)0x0"):
        return False
    return None


def _exported_value(attrs: dict[str, str], alias: dict[str, str] | None = None) -> bool | None:
    """组件是否导出；activity-alias 缺省 exported 时，以它 targetActivity 指向的真实组件的值兜底

    注意: alias 只能是自身块上的属性，不能反向套用别人；调用方只在 ctype 为
    activity-alias 且自身缺省时传入（见 parse_components）。
    """
    direct = _bool_attr(attrs, "exported")
    if direct is not None or not alias:
        return direct
    return _bool_attr(alias, "exported")


def _provider_permission(attrs: dict[str, str], names: tuple[str, ...]) -> str:
    """Provider 读/写权限：任一相关属性非空即视为受保护"""
    for name in names:
        value = attrs.get(name, "").strip()
        if value:
            return value
    return ""


def _full_name(name: str, package: str) -> str:
    """把 manifest 里的相对类名补全为全限定名（.A / A / com.x.A）"""
    if not name:
        return ""
    if name.startswith(".") and package:
        return package + name
    if "." not in name and package:
        return f"{package}.{name}"
    return name


# ============================================================
# 二、组件暴露面
# ============================================================

def parse_components(
    manifest_text: str,
    package: str = "",
) -> list[dict[str, Any]]:
    """
    解析组件暴露面

    :return: [{type, name, exported, permission, high_value, entry, risk}]
    """
    # 一个组件可能同时出现多个 `<intent-filter>`，deeplink 从块内整体提取
    comps: list[dict[str, Any]] = []
    alias_attrs: dict[str, dict[str, str]] = {}

    # xmltree（aapt/androguard 重建）与明文 manifest（apkanalyzer/jadx）两种形态
    plain = _plain_element_blocks(manifest_text)
    raw: list[tuple[str, str]] = (
        [(ctype, block) for ctype, block, _ in plain]
        if plain
        else _component_blocks(manifest_text)
    )
    # activity-alias 的 target 信息用于继承判定，先收集（键 = alias 自身名）
    for ctype, block in raw:
        if ctype != "activity-alias":
            continue
        attrs = _attrs_of(_head_of(block))
        alias_name = _full_name(attrs.get("name", ""), package)
        if alias_name:
            alias_attrs[alias_name] = attrs

    for ctype, block in raw:
        # 只取"起始行/起始标签上的属性"，子元素里的 android:name（如 action/category）不能算组件名
        head = _head_of(block)
        attrs = _attrs_of(head)
        name = _full_name(attrs.get("name", ""), package)
        if not name:
            continue

        alias_ref: dict[str, str] | None = None
        if ctype == "activity-alias" and _bool_attr(attrs, "exported") is None:
            target = _full_name(attrs.get("targetActivity", ""), package)
            alias_ref = next(
                (
                    a for c2, b in raw if c2 != "activity-alias"
                    for a in [_attrs_of(_head_of(b))]
                    if _full_name(a.get("name", ""), package) == target
                ),
                None,
            )
        exported = _exported_value(attrs, alias_ref)
        permission = attrs.get("permission") or attrs.get("readPermission") or ""
        deeplinks = _extract_deeplinks(block)

        risks: list[str] = []
        high = False
        if exported is True and not permission:
            high = True
            risks.append("导出且无权限限制")
        if exported is True and deeplinks:
            risks.append(f"deeplink入口×{len(deeplinks)}")
        if ctype == "provider" and exported is not False:
            read_open = not _provider_permission(attrs, PROVIDER_READ_ATTRS)
            write_open = not _provider_permission(attrs, PROVIDER_WRITE_ATTRS)
            if read_open or write_open:
                high = True
                faces = "/".join(
                    [f for f, opened in (("读", read_open), ("写", write_open)) if opened]
                )
                risks.append(f"Provider {faces}无权限→路径遍历/SQL注入嫌疑")

        comps.append({
            "type": ctype,
            "name": name,
            "exported": exported,
            "permission": permission,
            "entry": bool(deeplinks),
            "deeplinks": deeplinks,
            "high_value": high,
            "risk": risks,
        })

    comps.sort(key=lambda c: (not c["high_value"], c["type"], c["name"]))
    return comps


# ============================================================
# 三、入口面：deeplink
# ============================================================

def _extract_deeplinks(block: str) -> list[dict[str, str]]:
    """从组件块里的 <data> 标签抽 deeplink；只保留 action=VIEW 且 scheme=http(s)

    三种来源都要覆盖:
    - 明文 XML 单行: `<data android:scheme="https" android:host="h" android:pathPrefix="/x"/>`
    - 明文 XML 折行（apkanalyzer 的 `manifest print`）: `<data` 之后属性各占一行
    - aapt xmltree: `E: data (line=21)` 之后，属性在下一级缩进的 `A:` 行上
    """
    if "VIEW" not in block.upper():
        return []
    links: list[dict[str, str]] = []
    attr_line = re.compile(r"^\s*A:\s*android:")
    lines = block.splitlines()
    for idx, line in enumerate(lines):
        # 起始可能是 `<data ...>`（单行自带属性）或裸 `<data`（属性在后续行）
        m = re.search(r"<data\b", line)
        is_xmltree = re.search(r"E:\s*data\b", line, re.I)
        if not (m or is_xmltree):
            continue
        chunk_lines = [line]
        # 折行 XML / xmltree 的 A: 行都紧随其后，且缩进更深
        for follow in lines[idx + 1:]:
            if attr_line.match(follow) or re.match(r"^\s+android:", follow):
                chunk_lines.append(follow)
            else:
                break
        chunk = unquote("\n".join(chunk_lines))
        scheme_m = _SCHEME_RE.search(chunk)
        if not scheme_m:
            continue
        scheme = scheme_m.group(1).strip().lower()
        if scheme not in ("http", "https"):
            continue
        host_m = _HOST_ATTR_RE.search(chunk)
        prefix_m = _PREFIX_RE.search(chunk)
        host = (host_m.group(1) if host_m else "").strip()
        prefix = (prefix_m.group(1) if prefix_m else "").strip()
        url = f"{scheme}://{host}{prefix}" if host else f"{scheme}://*/{prefix.lstrip('/')}"
        if url not in [d["url"] for d in links]:
            links.append({"scheme": scheme, "host": host, "path": prefix, "url": url})
    return links


def extract_deeplinks(components: list[dict[str, Any]]) -> list[dict[str, str]]:
    """把所有组件的 deeplink 摊平（附所属组件名）"""
    out: list[dict[str, str]] = []
    for c in components:
        for d in c.get("deeplinks", []):
            item = dict(d)
            item["component"] = c["name"]
            item["component_type"] = c["type"]
            out.append(item)
    out.sort(key=lambda d: d["url"])
    return out


def extract_package_info(manifest_text: str) -> dict[str, str]:
    """从 manifest 文本抽包名 / versionName / minSdk / targetSdk（aapt 不可用时兜底）"""
    info: dict[str, str] = {}
    m = re.search(r'package="([^"]+)"', manifest_text)
    if m:
        info["package"] = m.group(1)
    for key, name in (
        ("version_name", "versionName"),
        ("version_code", "versionCode"),
        ("min_sdk", "minSdkVersion"),
        ("target_sdk", "targetSdkVersion"),
    ):
        mm = re.search(rf'android:{name}="([^"]+)"', manifest_text)
        if mm:
            info[key] = mm.group(1)
    return info


# ============================================================
# 四、源码线索：WebView 面 + 端点 + 库指纹
# ============================================================

def scan_webview(source_lines: list[str]) -> list[dict[str, str]]:
    """grep WebView 危险配置，返回 [{file, line, kind, snippet}]"""
    findings: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for raw in source_lines:
        line = raw.strip()
        if not line:
            continue
        for kind, pattern in WEBVIEW_RISK_PATTERNS:
            hit = pattern.search(line)
            if hit:
                key = (kind, line[:120])
                if key in seen:
                    continue
                seen.add(key)
                findings.append({
                    "kind": kind,
                    "matched": hit.group(0),
                    "snippet": line[:200],
                })
    return findings


# host 形状但其实是 Java 包名/类名/Android 常量前缀（不是可访问的域名）
_HOST_CLASS_PREFIXES = (
    "android.", "androidx.", "com.google.android.", "java.", "javax.", "kotlin.",
    "org.jetbrains.", "dalvik.", "libcore.", "sun.", "com.android.",
)

_CLASS_SUFFIX_NOISE = frozenset({
    "gson", "builder", "client", "activity", "service", "provider", "receiver",
    "main", "default", "launcher", "browsable", "view", "users", "config",
    "read", "write", "admin", "webview", "internal", "impl", "util", "utils",
    "base", "core", "model", "data", "ui", "app", "api", "call", "request",
    "response", "handler", "manager", "listener", "adapter", "helper", "network",
    "http", "log", "logger", "json", "event", "exception", "error", "token",
    "string", "strings", "context", "application", "fragment", "component",
    "module", "inject", "dagger", "okhttp", "retrofit", "gsonfactory",
    "annotation", "annotations", "classes", "clinit", "each",
})


def _looks_like_domain(host: str, package: str = "") -> bool:
    """排除 Java 包名与类名（com.google.gson.gson / retrofit2.retrofit.builder）

    域名 TLD 不可能是 gson / builder / action 这类小写类名后缀；
    用"末段是否在已知类名黑名单 + 是否含 android/厂商包前缀"双重判断。
    自身包名（com.reconbot.vulnlab）出现在源码里只是类引用，不是端点。
    """
    if package and host.startswith(package):
        return False
    if host.startswith(_HOST_CLASS_PREFIXES):
        return False
    last = host.rsplit(".", 1)[-1]
    # TLD 通常 2-24 位且多为短词；类名后缀常见单数/动词，直接按黑名单剔除
    return last not in _CLASS_SUFFIX_NOISE


def extract_endpoints(source_lines: list[str], package: str = "") -> list[dict[str, str]]:
    """从源码/字符串提取 URL 与 api host 线索（去噪、去重、限量）"""
    urls: list[str] = []
    hosts: list[str] = []
    for raw in source_lines:
        if len(raw) > 2000:
            continue
        for m in _URL_RE.finditer(raw):
            url = m.group(0).rstrip(".,;)\"'")
            if any(noise in url for noise in _ENDPOINT_NOISE):
                continue
            if url not in urls:
                urls.append(url)
        for m in _HOST_HINT_RE.finditer(raw):
            host = m.group(1).lower()
            if any(noise in host for noise in _ENDPOINT_NOISE):
                continue
            if not _looks_like_domain(host, package):
                continue
            if host not in hosts:
                hosts.append(host)

    out: list[dict[str, str]] = []
    for url in urls[:MOBILE_MAX_ENDPOINTS]:
        host = re.sub(r"^\w+://", "", url).split("/")[0].split(":")[0]
        out.append({"kind": "url", "value": url, "host": host})
    room = MOBILE_MAX_ENDPOINTS - len(out)
    for host in hosts[:max(0, room)]:
        out.append({"kind": "host", "value": host, "host": host})
    return out


# 常见第三方库 → OSV 生态名
_LIB_HINTS: tuple[tuple[str, str, str], ...] = (
    ("com.squareup.okhttp3", "OkHttp", "Maven"),
    ("okhttp3", "OkHttp", "Maven"),
    ("okhttp", "OkHttp", "Maven"),
    ("retrofit2", "Retrofit", "Maven"),
    ("com.google.gson", "gson", "Maven"),
    ("com.fasterxml.jackson", "jackson-databind", "Maven"),
    ("org.apache.commons", "commons-lang3", "Maven"),
    ("com.facebook.react", "react-native", "npm"),
    ("io.flutter", "flutter", "Pub"),
    ("org.bouncycastle", "bcprov-jdk18on", "Maven"),
    ("com.google.firebase", "firebase-admin", "Maven"),
    ("org.apache.log4j", "log4j-core", "Maven"),
    ("ch.qos.logback", "logback-classic", "Maven"),
    ("io.netty", "netty-handler", "Maven"),
    ("com.squareup.retrofit", "retrofit", "Maven"),
    ("okio", "okio", "Maven"),
    ("androidx.webkit", "androidx.webkit", "Maven"),
    ("org.json", "json", "Maven"),
)


def fingerprint_libraries(source_lines: list[str]) -> list[dict[str, str]]:
    """按字符串命中识别第三方库（只做指纹，不做版本断言）"""
    haystack = "\n".join(source_lines[:50000])
    low = haystack.lower()
    found: list[dict[str, str]] = []
    seen: set[str] = set()
    for marker, name, ecosystem in _LIB_HINTS:
        if marker.lower() in low and name not in seen:
            seen.add(name)
            found.append({"name": name, "ecosystem": ecosystem, "marker": marker})
    return found
