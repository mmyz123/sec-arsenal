# -*- coding: utf-8 -*-
"""加固/混淆识别（P6 拆分产物，L6 层）。

两级策略：
  1. APKiD 子进程（`apkid -j`）——命中即高置信度；
  2. 静态特征兜底（apkid 缺失/失败时）：加固厂商签名表 + 短包名/proguard/mapping
     统计判混淆。

对外接口：
    detect_hardening(apk_path, zf, names, dex_strs=None, scan_dex=True) -> (layers, obfuscated)
    run_apkid(apk_path) -> list[layer] | None

兼容：`detection.fingerprint_apk` 保留 `_detect_hardening` / `_run_apkid` /
`_PACKER_STATIC_SIGS` 别名并转发到本模块（既有测试与调用方零改动）。
"""

import json
import re
import shutil
import subprocess

from secdroid.core.logger import get_logger
from secdroid.detection.fingerprint_layers import err_layer

__all__ = ["detect_hardening", "run_apkid", "PACKER_STATIC_SIGS"]

_log = get_logger("detection.fingerprint_hardening")

# 常量：加固厂商特征
PACKER_STATIC_SIGS = {
    "bangcle":      ["libDexHelper", "libSecShell", "com.secneo.apkwrapper"],
    "ijiami":       ["libexecmain", "ijiami", "com.shell.SuperApplication"],
    "jiagu_360":    ["libjiagu", "com.stub.StubApp"],
    "tencent_legu": ["libshellx", "libshella", "com.tencent.StubShell"],
    "baidu":        ["libbaiduprotect"],
    "alibaba":      ["libmobisec"],
    "netease":      ["libnesec"],
}

# 混淆短包名判定：命中数超过该阈值认为经过了 proguard/R8 重命名
SHORT_PKG_OBFUSCATION_THRESHOLD = 50
# 短包名形态："a.b" / "Lx/y" 这类 1~2 字母包名（混淆重命名后的典型产物）
_SHORT_PKG_RE = re.compile(r'^(?:L)?[a-z]{1,2}[./]')
# 只扫描主/分包 dex
_DEX_NAME_RE = re.compile(r'classes\d*\.dex$')
# 每条证据最多保留几条
_EVIDENCE_LIMIT = 3


def _count_short_pkgs(frags):
    """统计"疑似混淆重命名"的短包名片段数。"""
    return sum(1 for frag in frags if _SHORT_PKG_RE.match(frag))


def _collect_dex_fragments(zf, names):
    """从 dex 条目里抽取 ASCII 片段（6~100 字节），用于静态兜底匹配。"""
    frags = []
    for n in names:
        if not _DEX_NAME_RE.match(n):
            continue
        data = zf.read(n)
        frags.extend(f.decode("ascii", "ignore")
                     for f in re.findall(rb'[\x20-\x7e]{6,100}', data))
    return frags


def _static_haystack(zf, names, dex_strs, scan_dex, layers):
    """构造静态兜底的搜索空间：zip 条目名 + dex 字符串。

    返回 (haystack, short_pkg_count)。dex 读取失败时追加降级层并继续（不中断 L6）。
    dex_strs 已由调用方共享时不再自读 dex（v6：避免二次全量扫描）。
    """
    haystack = list(names)
    if dex_strs is not None:
        decoded = [s for s in dex_strs if isinstance(s, str)]
        haystack.extend(decoded)
        return haystack, _count_short_pkgs(decoded)
    if not scan_dex:
        return haystack, 0
    try:
        decoded = _collect_dex_fragments(zf, names)
    except Exception as e:
        # 静态兜底扫描失败：记录为降级层，避免误判"未加固"
        layers.append(err_layer("hardening_dex_scan", e))
        _log.warning("加固静态 dex 扫描异常", exc_info=True)
        return haystack, 0
    haystack.extend(decoded)
    return haystack, _count_short_pkgs(decoded)


def _packer_layers(haystack):
    """加固厂商签名表匹配：命中任一签名即产出一条 high 置信度 layer。"""
    layers = []
    for packer, sigs in PACKER_STATIC_SIGS.items():
        hits = [sig for sig in sigs if any(sig in h for h in haystack)]
        if hits:
            layers.append({"type": "hardening", "name": packer, "version": "",
                           "confidence": "high", "evidence": hits[:_EVIDENCE_LIMIT]})
    return layers


def _obfuscation_layers(names, short_pkg_count):
    """混淆静态判定：短包名统计 + META-INF/proguard + mapping.txt。

    返回 (hints, obfuscated)。三个信号任一命中即认为混淆。
    """
    hints = []
    if short_pkg_count > SHORT_PKG_OBFUSCATION_THRESHOLD:
        hints.append(f"short_pkg_hits:{short_pkg_count}")
    if any("META-INF" in n and "proguard" in n.lower() for n in names):
        hints.append("META-INF/proguard found")
    if any(n == "mapping.txt" or n.endswith("/mapping.txt") for n in names):
        hints.append("mapping.txt found")
    return hints, bool(hints)


def _apkid_layers_and_obfuscated(apk_path):
    """APKiD 链路：命中即返回 (layers, obfuscated)；不可用/无结果返回 None 走兜底。"""
    apkid_result = run_apkid(apk_path)
    if not apkid_result:
        return None
    obfuscated = any(
        l.get("type") == "hardening" and "obfuscator" in (l.get("evidence") or [""])[0]
        for l in apkid_result)
    return apkid_result, obfuscated


def detect_hardening(apk_path, zf, names, dex_strs=None, scan_dex=True):
    """APKiD 子进程 + 静态特征兜底识别加固/混淆。返回 (layers, obfuscated)。"""
    # 1. APKiD 命中即返回（高置信度，不再走静态兜底）
    apkid = _apkid_layers_and_obfuscated(apk_path)
    if apkid is not None:
        return apkid

    # 2. 静态兜底：构造搜索空间（条目名 + dex 字符串）
    layers = []
    haystack, short_pkg_count = _static_haystack(zf, names, dex_strs, scan_dex, layers)

    # 3. 加固厂商签名
    layers.extend(_packer_layers(haystack))

    # 4. 混淆判定
    hints, obfuscated = _obfuscation_layers(names, short_pkg_count)
    if hints:
        layers.append({"type": "hardening", "name": "r8_proguard_static", "version": "",
                       "confidence": "medium", "evidence": hints[:_EVIDENCE_LIMIT]})

    if not layers:
        layers.append({"type": "hardening", "name": "none_detected", "version": "",
                       "confidence": "medium",
                       "evidence": ["no packer signatures found (static scan)"]})

    return layers, obfuscated


def run_apkid(apk_path):
    """调用 APKiD 子进程；返回失败/缺失时返回 None（由调用方降级）。"""
    apkid = None
    for cmd in ("apkid", "apkid.bat"):
        which = shutil.which(cmd)
        if which:
            apkid = which
            break
    if not apkid:
        return None

    try:
        r = subprocess.run([apkid, "-j", apk_path],
                           capture_output=True, text=True,
                           encoding="utf-8", errors="replace",
                           timeout=120)
    except Exception:
        return None

    if r.returncode != 0:
        return None

    try:
        data = json.loads(r.stdout)
    except Exception:
        return None

    files = data if isinstance(data, list) else data.get("files", [])
    if not files:
        return None

    file_info = files[0] if isinstance(files, list) else files
    results = file_info.get("results", {}) if isinstance(file_info, dict) else {}

    category_map = {
        "compiler": "compiler",
        "packer": "packer",
        "protector": "protector",
        "obfuscator": "obfuscator",
    }
    layers = []
    for cat, _label in category_map.items():
        items = results.get(cat) or []
        if isinstance(items, str):
            items = [items]
        for item in items:
            if isinstance(item, dict):
                name = item.get("name", str(item))
                version = item.get("version", "")
            else:
                name = str(item)
                version = ""
            layers.append({"type": "hardening", "name": name, "version": version,
                           "confidence": "high", "evidence": [f"apkid:{cat}={name}"]})

    return layers if layers else None
