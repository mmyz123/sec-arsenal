"""
移动端辅助模块（§7 APK 攻击面枚举）

除既有 ADB/aapt/Frida 辅助函数外，本模块提供 APK 攻击面枚举能力：
- 包名/版本：aapt badging（`analyze_apk`）
- 组件暴露面：Activity/Service/Receiver/Provider 的 exported / permission
- 入口面：deeplink（action=VIEW 且 scheme=http/https）
- 数据面：Provider 无读写权限 → 路径遍历 / SQL 注入嫌疑
- WebView 面：addJavascriptInterface / setAllowFileAccess(true)
- 库指纹与已知 CVE：OSV API
- 端点线索：反编译源码/字符串里的 URL 与 host

工具三级降级（每级失败自动下沉，并记录实际使用的级别）:
1. apkanalyzer / aapt / jadx（官方构建工具链）
2. androguard（纯 Python 解析）
3. 字符串提取（zip 解压 + 纯正则，零外部依赖）

全部外部命令统一走 `core/util.run_cmd`（已含工具目录 PATH 注入），
网络查询统一走 `core/http.build_session` 且经 `core/rate_limiter` 限速。
只读：不写目标、不执行下载、不做利用。

模块分工（`mobile.py` 曾把这四类混在 1066 行里，现按职责拆开）:
- `apk_parser.py`   manifest 解析与源码线索提取（纯函数，无外部命令）
- `mobile.py`（本文件）设备交互 + 外部工具调用 + 编排入口
"""
from __future__ import annotations

import logging
import os
import re
import zipfile
from pathlib import Path
from typing import Any

from reconbot.core.config import get_tool_dir
from reconbot.core.constants import (
    MOBILE_ADB_TIMEOUT,
    MOBILE_APK_PARSE_TIMEOUT,
    MOBILE_FRIDA_TIMEOUT,
    MOBILE_JADX_TIMEOUT,
    MOBILE_MAX_CVES,
    MOBILE_STRING_SCAN_BYTES,
    OSV_API_TIMEOUT,
    OSV_API_URL,
    OSV_BATCH_SIZE,
    REQUEST_HEADERS,
)
from reconbot.core.rate_limiter import AdaptiveRateLimiter
from reconbot.core.util import run_cmd

# 以下符号从 apk_parser 拆出来后 re-export，一是本模块编排入口要用，
# 二是既有测试与调用方按 mobile_mod.X 引用（facade，勿删）。
from reconbot.modules.apk_parser import (  # noqa: F401
    COMPONENT_TYPES,
    MOBILE_MAX_ENDPOINTS,
    PROVIDER_READ_ATTRS,
    PROVIDER_WRITE_ATTRS,
    WEBVIEW_RISK_PATTERNS,
    _bool_attr,
    _exported_value,
    _extract_deeplinks,
    _head_of,
    extract_deeplinks,
    extract_endpoints,
    extract_package_info,
    fingerprint_libraries,
    parse_components,
    scan_webview,
)

# 枚举级别（降级顺序即声明顺序）
LEVEL_PLAIN_XML = "明文manifest"
LEVEL_APKANALYZER = "apkanalyzer"
LEVEL_AAPT = "aapt"
LEVEL_JADX = "jadx"
LEVEL_ANDROGUARD = "androguard"
LEVEL_STRINGS = "字符串提取"


def check_adb() -> bool:
    """检查 ADB 是否可用"""
    result = run_cmd(["adb", "version"], timeout=MOBILE_ADB_TIMEOUT)
    return result.returncode == 0


def list_devices() -> list[dict[str, str]]:
    """列出已连接设备"""
    result = run_cmd(["adb", "devices", "-l"], timeout=MOBILE_ADB_TIMEOUT)
    devices = []
    for line in result.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            devices.append({"serial": parts[0], "info": " ".join(parts[2:])})
    return devices


def pull_apk(package_name: str, output_dir: str = ".") -> str | None:
    """从设备拉取 APK"""
    result = run_cmd(
        ["adb", "shell", "pm", "path", package_name],
        timeout=MOBILE_ADB_TIMEOUT,
    )
    if result.returncode != 0 or not result.stdout.strip():
        return None

    apk_path = result.stdout.strip().split(":")[-1]
    output_path = f"{output_dir}/{package_name}.apk"
    result = run_cmd(
        ["adb", "pull", apk_path, output_path],
        timeout=MOBILE_ADB_TIMEOUT,
    )
    return output_path if result.returncode == 0 else None


def analyze_apk(apk_path: str, aapt_bin: str = "") -> dict[str, str]:
    """分析 APK 基本信息（aapt dump badging）"""
    result = run_cmd(
        [aapt_bin or "aapt", "dump", "badging", apk_path],
        timeout=MOBILE_APK_PARSE_TIMEOUT,
    )
    info: dict[str, str] = {}
    if result.returncode == 0:
        for line in result.stdout.splitlines():
            if line.startswith("package:"):
                # aapt badging 形如: package: name='x' versionCode='42' versionName='1.2.3'
                # 按引号切分会得到交替的 key=/value，故必须用命名正则取值
                for key, pattern in (
                    ("package", r"name='([^']*)'"),
                    ("version_code", r"versionCode='([^']*)'"),
                    ("version_name", r"versionName='([^']*)'"),
                ):
                    m = re.search(pattern, line)
                    if m:
                        info[key] = m.group(1)
            elif line.startswith("application-label:"):
                info["label"] = line.split(":")[-1].strip().strip("'")
            elif line.startswith("sdkVersion:"):
                info["min_sdk"] = line.split(":")[-1].strip().strip("'")
            elif line.startswith("targetSdkVersion:"):
                info["target_sdk"] = line.split(":")[-1].strip().strip("'")
            elif line.startswith("launchable-activity:"):
                m = re.search(r"name='([^']*)'", line)
                if m:
                    info["launchable_activity"] = m.group(1)
    return info


def check_frida() -> bool:
    """检查 Frida 是否可用"""
    result = run_cmd(["frida", "--version"], timeout=MOBILE_FRIDA_TIMEOUT)
    return result.returncode == 0


def frida_listProcesses(device_serial: str | None = None) -> list[dict[str, str]]:
    """列出 Frida 可见进程"""
    cmd = ["frida-ps"]
    if device_serial:
        cmd.extend(["-U", "-D", device_serial])
    else:
        cmd.append("-U")
    result = run_cmd(cmd, timeout=MOBILE_FRIDA_TIMEOUT)
    processes = []
    for line in result.stdout.splitlines()[1:]:
        parts = line.split(None, 1)
        if len(parts) == 2:
            processes.append({"pid": parts[0].strip(), "name": parts[1].strip()})
    return processes


# ============================================================
# 一、入参定位：APK 路径 or 已安装包名
# ============================================================

def resolve_apk_target(target: str, output_dir: str | Path = ".", logger: Any = None) -> tuple[str, str]:
    """
    把 `--apk` 入参解析成真实 APK 路径

    :param target: APK 文件路径，或已安装包名（经 adb 定位并拉取）
    :return: (apk_path, 来源说明)；无法定位时抛 FileNotFoundError
    """
    p = Path(target).expanduser()
    if p.is_file():
        # 必须回绝对路径: run_cmd 以 HOME 为 cwd，相对路径下外部工具
        # （aapt/jadx/apkanalyzer）会拿到"不存在的文件"而整条降级链失效
        return str(p.resolve()), "本地文件"

    if p.exists():
        raise FileNotFoundError(f"{target} 不是文件（目录无法解析）")

    # 看起来像路径而不是包名 → 直接报错，不去连 adb
    looks_like_path = any(sep in target for sep in ("/", "\\")) or target.lower().endswith(".apk")
    if looks_like_path:
        raise FileNotFoundError(f"APK 文件不存在: {target}")

    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+", target):
        raise FileNotFoundError(f"既不是存在的 APK 文件，也不是合法包名: {target}")

    if logger:
        logger.info(f"  {target} 视为已安装包名，尝试经 adb 定位...")
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    pulled = pull_apk(target, str(output_dir))
    if not pulled or not Path(pulled).is_file():
        raise FileNotFoundError(
            f"无法通过 adb 拉取包名 {target}（设备未连接 / 未安装 / adb 缺失）"
        )
    return str(Path(pulled).resolve()), "adb pull"


# ============================================================
# 二、Manifest / 资源证据采集（三级降级）
# ============================================================

def _plain_manifest(apk_path: str) -> str:
    """APK 内的 AndroidManifest.xml 若本身是明文 XML（未编译），直接读取

    真实 APK 一律是二进制 AXML，但调试包 / 自建 fixture 可能是明文。此时
    apkanalyzer 与 androguard 都会报 "Unknown chunk type" 而落到字符串提取，
    组件面直接归零 —— 先按魔数判断明文能省掉整条降级链。
    """
    try:
        with zipfile.ZipFile(apk_path) as zf:
            raw = zf.read("AndroidManifest.xml")
    except (zipfile.BadZipFile, KeyError, OSError):
        return ""
    head = raw[:512].lstrip()
    if not (head.startswith(b"<?xml") or head.startswith(b"<manifest")):
        return ""
    return raw.decode("utf-8", errors="replace")


def _apkanalyzer_manifest(apk_path: str, apkanalyzer_bin: str = "") -> str:
    """apkanalyzer: 解析二进制 manifest 并输出可读 XML"""
    bin_name = apkanalyzer_bin or "apkanalyzer"
    for args in (
        [bin_name, "manifest", "print", apk_path],
        [bin_name, "manifest", "xml", apk_path],
    ):
        result = run_cmd(args, timeout=MOBILE_APK_PARSE_TIMEOUT)
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout
    return ""


def _aapt_xmltree(apk_path: str, aapt_bin: str = "") -> str:
    """aapt dump xmltree: 输出带缩进层级的二进制 XML 反解结果"""
    bin_name = aapt_bin or "aapt"
    result = run_cmd(
        [bin_name, "dump", "xmltree", apk_path, "AndroidManifest.xml"],
        timeout=MOBILE_APK_PARSE_TIMEOUT,
    )
    return result.stdout if result.returncode == 0 else ""


def _jadx_manifest(jadx_bin: str, apk_path: str, out_dir: Path) -> str:
    """jadx: 反编译并读回 AndroidManifest.xml"""
    res_dir = out_dir / "jadx"
    result = run_cmd(
        [jadx_bin, "-d", str(res_dir), "--no-res", apk_path],
        timeout=MOBILE_JADX_TIMEOUT,
    )
    if result.returncode != 0:
        return ""
    for candidate in (
        res_dir / "resources" / "AndroidManifest.xml",
        # --no-res 时部分版本把 manifest 放在根目录
        res_dir / "AndroidManifest.xml",
    ):
        if candidate.is_file():
            try:
                return candidate.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return ""
    return ""


def _androguard_manifest(apk_path: str) -> str:
    """androguard（纯 Python）解析，重建为可正则的伪 xmltree 文本"""
    try:  # pragma: no cover - 依赖可选，缺失时自动下沉到下一级
        # androguard 在导入/解析时会往 root logger 打彩色 DEBUG，污染 CLI 输出
        logging.getLogger("androguard").setLevel(logging.CRITICAL)
        from androguard.core.apk import APK  # type: ignore[import-not-found]

        raw = APK(apk_path).get_android_manifest_xml()
    except Exception:  # pragma: no cover - 同上
        return ""
    # 把 ElementTree 还原成 "E: <tag>\n  A: android:<attr>=\"<val>\"" 形式
    lines: list[str] = []

    def walk(node: Any, depth: int) -> None:  # pragma: no cover - 依赖可选
        tag = node.tag.split("}")[-1]
        lines.append("  " * depth + f"E: {tag}")
        for key, value in node.attrib.items():
            lines.append("  " * (depth + 1) + f'A: android:{key.split("}")[-1]}="{value}"')
        for child in node:
            walk(child, depth + 1)

    walk(raw, 0)  # pragma: no cover
    return "\n".join(lines)  # pragma: no cover


def _string_manifest(out_dir: Path, apk_path: str) -> str:
    """字符串提取: 直接从 APK 的字符串池捞组件名与 exported/permission 线索"""
    strings = collect_apk_strings(apk_path)
    if not strings:
        return ""
    joined = "\n".join(strings)
    lines: list[str] = []
    for m in re.finditer(
        r'android:name="([^"]+)"|android:exported="([^"]*)"|'
        r'android:(?:permission|readPermission|writePermission)="([^"]*)"',
        joined,
    ):
        if m.group(1):
            lines.append(f'android:name="{m.group(1)}"')
        elif m.group(2):
            lines.append(f'android:exported="{m.group(2)}"')
        else:
            lines.append(f'android:permission="{m.group(3)}"')
    return "\n".join(lines)


# Android SDK build-tools 的常见安装位置（Windows / macOS / Linux）
# SDK 装全了但没把 build-tools/<ver> 加进 PATH 是常态，只查 PATH 会白白
# 把 aapt 级判成"缺失"并连降两级
_SDK_BUILD_TOOLS_ROOTS = (
    ("ANDROID_HOME", "build-tools"),
    ("ANDROID_SDK_ROOT", "build-tools"),
    ("ANDROID_HOME", "cmdline-tools"),
    ("ANDROID_SDK_ROOT", "cmdline-tools"),
)


def _candidate_bin_dirs() -> list[str]:
    """可能的可执行文件目录: PATH 工具目录 + SDK build-tools / cmdline-tools 版本目录"""
    dirs = [str(get_tool_dir())]
    for env_key, sub in _SDK_BUILD_TOOLS_ROOTS:
        root = os.environ.get(env_key)
        if not root:
            continue
        base = Path(root) / sub
        if not base.is_dir():
            continue
        dirs.append(str(base))
        # build-tools/<ver>/ 与 cmdline-tools/<ver>/bin/ 都可能是真实位置
        for child in sorted(base.glob("*"), reverse=True):
            if child.is_dir():
                dirs.append(str(child))
                nested = child / "bin"
                if nested.is_dir():
                    dirs.append(str(nested))
    return dirs


def _find_executable(name: str) -> str:
    """返回可执行文件的完整路径；PATH 与 SDK 工具目录都找不到时返回空串

    Windows 上 SDK 里的可执行文件常带 `.bat` / `.cmd` / `.exe` 后缀
    （apkanalyzer.bat、d8.bat），逐个后缀试，避免"明明装了却找不到"。
    """
    import shutil

    suffixes = ("", ".bat", ".cmd", ".exe") if os.name == "nt" else ("",)
    for suffix in suffixes:
        hit = shutil.which(f"{name}{suffix}")
        if hit:
            return hit
    for directory in _candidate_bin_dirs():
        for suffix in suffixes:
            candidate = Path(directory) / f"{name}{suffix}"
            if candidate.is_file():
                return str(candidate)
    return ""


def _locate_apk_tools() -> dict[str, str]:
    """定位 APK 枚举要用的外部工具，全部按绝对路径回填（SDK 未入 PATH 也能用）"""
    return {
        "apkanalyzer": _find_executable("apkanalyzer"),
        "aapt": _find_executable("aapt"),
        "aapt2": _find_executable("aapt2"),
        "jadx": _find_executable("jadx"),
    }


def obtain_manifest(
    apk_path: str,
    jadx_bin: str,
    out_dir: Path,
    tools: dict[str, str] | None = None,
) -> tuple[str, str]:
    """
    取 AndroidManifest 证据文本，按 明文直读 → apkanalyzer → aapt → jadx → androguard → 字符串提取降级

    :param tools: `_locate_apk_tools()` 的结果（绝对路径，SDK 未入 PATH 也能用）
    :return: (文本, 实际级别)
    """
    resolved = tools or {}
    apkanalyzer_bin = resolved.get("apkanalyzer", "")
    aapt_bin = resolved.get("aapt", "")
    for level, fn in (
        (LEVEL_PLAIN_XML, lambda: _plain_manifest(apk_path)),
        (LEVEL_APKANALYZER, lambda: _apkanalyzer_manifest(apk_path, apkanalyzer_bin)),
        (LEVEL_AAPT, lambda: _aapt_xmltree(apk_path, aapt_bin)),
        (LEVEL_JADX, lambda: (
            _jadx_manifest(jadx_bin, apk_path, out_dir) if jadx_bin else manifest_from_jadx(out_dir)
        )),
        (LEVEL_ANDROGUARD, lambda: _androguard_manifest(apk_path)),
    ):
        try:
            text = fn()
        except Exception as e:
            # 降级是有意的（外部工具崩了要往下沉），但不能静默：真 bug 也会落进
            # 这里，没有这行日志时只能看到"降级到字符串提取"，无从判断原因。
            logging.getLogger("reconbot").debug(
                f"  manifest 降级 {level}: {type(e).__name__}: {e}"
            )
            text = ""
        if text.strip():
            return text, level

    text = _string_manifest(out_dir, apk_path)
    return (text, LEVEL_STRINGS) if text.strip() else ("", "")


def manifest_from_jadx(out_dir: Path) -> str:
    """复用 jadx 已有反编译产物中的 AndroidManifest.xml（避免重复反编译）"""
    res_dir = out_dir / "jadx"
    for candidate in (
        res_dir / "resources" / "AndroidManifest.xml",
        res_dir / "AndroidManifest.xml",
    ):
        if candidate.is_file():
            try:
                return candidate.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return ""
    return ""


# ============================================================
# 三、Manifest 解析：组件 / deeplink / Provider 权限
# ============================================================

def collect_apk_strings(apk_path: str, limit: int = MOBILE_STRING_SCAN_BYTES) -> list[str]:
    """从 APK（zip）里提取可打印字符串；每个成员最多读前 limit 字节"""
    strings: list[str] = []
    try:
        with zipfile.ZipFile(apk_path) as zf:
            for info in zf.infolist():
                if info.is_dir() or info.file_size == 0:
                    continue
                with zf.open(info) as f:
                    blob = f.read(limit)
                if b"\x00" in blob[:4096] and not info.filename.endswith(".xml"):
                    # 二进制（dex/so/资源）先剔 NUL 再切
                    blob = blob.replace(b"\x00", b" ")
                text = blob.decode("utf-8", errors="ignore")
                strings.extend(text.splitlines())
    except (zipfile.BadZipFile, OSError):
        return strings
    return strings


def collect_source_text(apk_path: str, jadx_bin: str, out_dir: Path) -> tuple[list[str], str]:
    """
    取"源码级证据"文本行，降级链: jadx 反编译源码 → APK 内字符串提取

    :return: (文本行, 实际级别)
    """
    if jadx_bin:
        res_dir = out_dir / "jadx"
        result = run_cmd(
            [jadx_bin, "-d", str(res_dir), "--no-res", apk_path],
            timeout=MOBILE_JADX_TIMEOUT,
        )
        if result.returncode == 0 and res_dir.is_dir():
            lines: list[str] = []
            for f in res_dir.rglob("*.java"):
                try:
                    lines.extend(f.read_text(encoding="utf-8", errors="replace").splitlines())
                except OSError:
                    continue
            if not lines:
                for f in res_dir.rglob("*.smali"):
                    try:
                        lines.extend(f.read_text(encoding="utf-8", errors="replace").splitlines())
                    except OSError:
                        continue
            if lines:
                return lines, LEVEL_JADX
    return collect_apk_strings(apk_path), LEVEL_STRINGS


def query_osv(
    packages: list[dict[str, str]],
    logger: logging.Logger | None = None,
    rate_limiter: AdaptiveRateLimiter | None = None,
    session: Any = None,
) -> list[dict[str, Any]]:
    """
    批量查询 OSV（只读）。无版本号时查询"该包是否有任何已知漏洞"，命中即高价值线索。

    全部网络请求经 rate_limiter 限速；失败只记录、不中断。
    """
    if not packages:
        return []

    if session is None:
        from reconbot.core.http import build_session

        session = build_session(retries=1, backoff=0.5)
    if session is None:
        if logger:
            logger.warning("  OSV 查询跳过: requests 不可用")
        return []

    limiter = rate_limiter or AdaptiveRateLimiter()
    results: list[dict[str, Any]] = []
    for start in range(0, len(packages), OSV_BATCH_SIZE):
        batch = packages[start:start + OSV_BATCH_SIZE]
        queries = [
            {"package": {"name": p["name"], "ecosystem": p.get("ecosystem", "Maven")}}
            for p in batch
        ]
        limiter.wait_if_needed()
        try:
            resp = session.post(
                OSV_API_URL,
                json={"queries": queries},
                headers=REQUEST_HEADERS,
                timeout=OSV_API_TIMEOUT,
            )
            if getattr(resp, "status_code", 0) != 200:
                if logger:
                    logger.warning(f"  OSV 查询失败: HTTP {getattr(resp, 'status_code', '?')}")
                continue
            payload = resp.json()
        except Exception as e:
            if logger:
                logger.warning(f"  OSV 查询失败: {e}")
            continue

        vulns = payload.get("results", []) if isinstance(payload, dict) else []
        for pkg, item in zip(batch, vulns, strict=False):
            ids = [v.get("id", "") for v in (item.get("vulns") or []) if isinstance(v, dict)]
            if ids:
                results.append({
                    "library": pkg["name"],
                    "ecosystem": pkg.get("ecosystem", "Maven"),
                    "vulnerabilities": ids[:20],
                    "count": len(ids),
                })
    return results[:MOBILE_MAX_CVES]


# ============================================================
# 六、编排入口
# ============================================================

def enumerate_apk_attack_surface(
    apk_path: str,
    output_dir: str | Path,
    logger: Any = None,
    osv: bool = True,
    rate_limiter: AdaptiveRateLimiter | None = None,
) -> dict[str, Any]:
    """
    一次性产出 APK 攻击面清单（只读）

    :return: {"apk", "package_info", "components", "deeplinks", "providers",
              "webview", "libraries", "cves", "endpoints", "levels", "degraded"}
    """
    # 必须转绝对路径: run_cmd 以 HOME 为 cwd 执行外部工具，相对路径下
    # jadx 会把反编译产物写到 HOME 而不是这里，随后 is_dir() 判空整条降级
    out_dir = Path(output_dir).expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    levels: dict[str, str] = {}
    degraded: list[str] = []

    # 工具定位一次贯穿全程: SDK 装全但没进 PATH 时，绝对路径仍能命中
    tools = _locate_apk_tools()
    jadx_bin = tools.get("jadx", "")
    aapt_bin = tools.get("aapt", "")
    if logger and aapt_bin:
        logger.info(f"  外部工具: aapt={aapt_bin}")

    # 1) 包信息：aapt badging 优先，manifest 兜底
    info = analyze_apk(apk_path, aapt_bin)
    if info:
        levels["package_info"] = LEVEL_AAPT
    else:
        degraded.append("aapt badging 不可用，包信息改由 manifest 解析")

    # 2) 源码证据（jadx 只跑一次，manifest 与 WebView 都从这次产物取）
    source_lines, source_level = collect_source_text(apk_path, jadx_bin, out_dir)
    levels["source"] = source_level
    if source_level != LEVEL_JADX:
        degraded.append("jadx 反编译不可用，WebView/端点/库指纹改用 APK 字符串提取")

    # 3) Manifest 证据 + 组件/deeplink/provider
    manifest_text, manifest_level = obtain_manifest(apk_path, jadx_bin, out_dir, tools)
    if manifest_level:
        levels["manifest"] = manifest_level
        for level in (LEVEL_PLAIN_XML, LEVEL_APKANALYZER, LEVEL_AAPT, LEVEL_ANDROGUARD):
            if level != manifest_level:
                degraded.append(f"manifest 未使用 {level}（已由 {manifest_level} 解析）")
    else:
        degraded.append("AndroidManifest 完全无法解析（组件/入口面缺失）")

    if not info:
        info = extract_package_info(manifest_text)
    package = info.get("package", "")

    components = parse_components(manifest_text, package) if manifest_text else []
    deeplinks = extract_deeplinks(components)
    providers = [c for c in components if c["type"] == "provider"]

    # 4) 源码线索：WebView 面 / 端点 / 库指纹
    webview = scan_webview(source_lines)
    endpoints = extract_endpoints(source_lines, package)
    libraries = fingerprint_libraries(source_lines)

    # 5) 库 CVE
    cves: list[dict[str, Any]] = []
    if osv and libraries:
        cves = query_osv(libraries, logger=logger, rate_limiter=rate_limiter)
        levels["osv"] = "OSV API"
    elif osv:
        degraded.append("未识别到可查询的第三方库，OSV 未查询")

    # 高价值 = 导出无权限组件 + Provider 无权限 + WebView 危险配置 + 已知 CVE
    high_components = [c for c in components if c["high_value"]]
    if logger:
        logger.info(
            f"  APK 攻击面: 组件 {len(components)}（高风险 {len(high_components)}），"
            f"deeplink {len(deeplinks)}，Provider {len(providers)}，"
            f"WebView 风险 {len(webview)}，库 {len(libraries)}，"
            f"CVE {sum(c['count'] for c in cves)}，端点 {len(endpoints)}"
        )

    return {
        "apk": apk_path,
        "package_info": info,
        "components": components,
        "deeplinks": deeplinks,
        "providers": providers,
        "webview": webview,
        "libraries": libraries,
        "cves": cves,
        "endpoints": endpoints,
        "levels": levels,
        "degraded": degraded,
    }
