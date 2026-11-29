# -*- coding: utf-8 -*-
"""反编译引擎调度（jadx / apktool / fernflower）——P10 拆分产物。

从 ``detection/static.py`` 原样迁出，函数体一字未改。职责边界：
把 APK/XAPK/APKS 变成"原料"（Manifest 原文 / 权限 / 组件 / 字符串 /
源码目录），不做任何安全判定。

依赖方向（单向、无环）：
    static_decompile -> static_manifest（解析 Manifest）
                     -> static_strings（抽字符串与字面量）

对外面（``detection.static`` 转发，既有调用方与测试零改动）：
    decompile_raw / _decompile_raw / _is_zip_container
    _decompile_single / _run_apktool / _run_jadx / _run_fernflower
"""

import os
import re
import tempfile
import zipfile

from secdroid import config
from secdroid.core import runner
from secdroid.core.logger import get_logger
from secdroid.core.result import SecResult, fail, ok, wrap_call
from secdroid.detection.static_manifest import _extract_manifest_structs
from secdroid.detection.static_strings import _extract_java_literals, _extract_strings_xml

__all__ = [
    "_decompile_raw",
    "_decompile_single",
    "_is_zip_container",
    "_run_apktool",
    "_run_fernflower",
    "_run_jadx",
    "decompile_raw",
]

_log = get_logger("detection.static")


def decompile_raw(apk_path: str, output_dir: str = "", deobf: bool = False,
                   scan_strings: bool = True, timeout: int | None = None,
                   engine: str = "jadx") -> SecResult:
    """
    反编译 APK/XAPK/APKS 并抽取全部原始静态数据（纯执行，不做分析）。

    :param apk_path: APK 绝对路径；也支持 .xapk / .apks 容器（自动解包并对每个内部 APK 反编译）
    :param output_dir: 反编译输出根目录；留空 = data/static/<apk名>_<时间戳>
    :param deobf: True = jadx --deobf（混淆名重建）
    :param scan_strings: True = 扫描源码字符串字面量（大 APK 较慢，可关）
    :param timeout: 反编译超时秒数（默认 config.JADX_TIMEOUT=1800）
    :param engine: 反编译引擎
        - "jadx"（默认）：完整抽取 Manifest/权限/组件/字符串（见返回结构）
        - "fernflower" / "vineflower"：仅反编译出 Java 源码到 code_dir（不解析 Manifest）
        - "both"：先 jadx 再 fernflower，分别落在 <out>/jadx 与 <out>/fernflower
    注：fernflower/vineflower 与 dex2jar 非内置；需通过 A2_FERNFLOWER_PATH / A2_DEX2JAR_PATH
        显式指定，本底座不自动安装工具链（缺失时返回明确 error）。
    :return data: 见模块 docstring（单 APK 见下方结构；容器见 per_apk）
    """
    return wrap_call(_decompile_raw, apk_path, output_dir, deobf, scan_strings, timeout, engine)


def _decompile_raw(apk_path, output_dir, deobf, scan_strings, timeout, engine) -> SecResult:
    config.ensure_dirs()
    import time
    apk_path = os.path.abspath(apk_path)
    if not os.path.isfile(apk_path):
        return fail(f"APK 文件不存在: {apk_path}")

    # 完整性哈希（T3 证据链）：拿到路径后立即计算一次，附加到返回 data
    try:
        _h = config.file_hashes(apk_path)
    except OSError as e:
        return fail(f"APK 完整性哈希计算失败: {e}")
    apk_hash_fields = {"apk_md5": _h["md5"], "apk_sha256": _h["sha256"], "apk_size": _h["size"]}

    engine = (engine or "jadx").lower()
    if engine not in ("jadx", "fernflower", "vineflower", "both"):
        return fail(f"未知 engine: {engine}（支持 jadx/fernflower/vineflower/both）")

    if not output_dir:
        base = os.path.splitext(os.path.basename(apk_path))[0]
        output_dir = os.path.join(str(config.STATIC_DIR),
                                  "{}_{}".format(re.sub(r"[^\w.-]", "_", base),
                                                 time.strftime("%Y%m%d_%H%M%S") + f"_p{os.getpid()}"))
    output_dir = os.path.abspath(output_dir)
    os.makedirs(output_dir, exist_ok=True)

    # ---- XAPK / APKS 容器：解包后对每个内部 APK 反编译 ----
    lower = apk_path.lower()
    if lower.endswith(".xapk") or lower.endswith(".apks") or _is_zip_container(apk_path):
        extract_dir = tempfile.mkdtemp(prefix="secdroid_xapk_")
        try:
            with zipfile.ZipFile(apk_path) as zf:
                zf.extractall(extract_dir)
        except Exception as e:
            return fail(f"解包 XAPK/APKS 失败: {e}")
        apks = sorted({os.path.join(dp, f) for dp, _d, fs in os.walk(extract_dir)
                       for f in fs if f.lower().endswith(".apk")})
        if not apks:
            return fail("XAPK/APKS 内未发现任何 .apk")
        per_apk = {}
        for apk in apks:
            name = os.path.splitext(os.path.basename(apk))[0]
            sub = os.path.join(output_dir, name)
            os.makedirs(sub, exist_ok=True)
            r = _decompile_single(apk, sub, deobf, scan_strings, timeout, engine)
            # 富结果：标准 success/data/error 之外动态补充定位键（非 TypedDict 定义）
            r["apk"] = apk  # type: ignore[typeddict-unknown-key]
            per_apk[name] = r
        return ok({
            "container": apk_path,
            "output_dir": output_dir,
            "apk_count": len(apks),
            "per_apk": per_apk,
            **apk_hash_fields,
        })

    # ---- 单个 APK ----
    result = _decompile_single(apk_path, output_dir, deobf, scan_strings, timeout, engine)
    if result.get("success") and isinstance(result.get("data"), dict):
        result["data"].update(apk_hash_fields)
    return result


def _is_zip_container(apk_path):
    """粗略判断一个 zip 是否为多 APK 容器（含 .apk 且自身非标准 apk）。"""
    try:
        with zipfile.ZipFile(apk_path) as zf:
            n = zf.namelist()
    except Exception:
        return False
    lower = [x.lower() for x in n]
    has_apk = any(x.endswith(".apk") for x in lower)
    has_dex = any(x == "classes.dex" for x in lower)
    return has_apk and not has_dex


def _decompile_single(apk_path, output_dir, deobf, scan_strings, timeout, engine) -> SecResult:
    """对单个 APK 用指定 engine 反编译，返回该 APK 的结果字典。
    jadx 缺失时自动降级 apktool（C4）：产出 smali + 解码后的 Manifest/资源，
    无 Java 源码；两者都缺失时返回带安装指引的明确 error，不静默退化。"""
    if engine in ("jadx", "both"):
        r = _run_jadx(apk_path,
                      os.path.join(output_dir, "jadx") if engine == "both" else output_dir,
                      deobf, scan_strings, timeout)
        if engine == "both":
            r2 = _run_fernflower(apk_path, os.path.join(output_dir, "fernflower"), timeout)
            # 富结果：在标准三字段外动态补充引擎明细键
            r["fernflower"] = r2  # type: ignore[typeddict-unknown-key]
            r["engines"] = ["jadx", "fernflower"]  # type: ignore[typeddict-unknown-key]
            return r
        if not r["success"] and "未找到 jadx" in (r.get("error") or ""):
            r2 = _run_apktool(apk_path, output_dir, timeout)
            if r2["success"]:
                r2["data"]["fallback"] = "jadx 缺失，已自动降级 apktool：输出为 smali（无 Java 源码）" \
                                         " + 解码后的 Manifest/资源；组件/字符串能力保持可用"
                return r2
            return fail("jadx 与 apktool 均不可用。{} | {}（安装指引：jadx 见 "
                        "https://github.com/skylot/jadx/releases，需 Java 17+；apktool 见 "
                        "https://apktool.org/，放入 PATH 或设置 A2_APKTOOL_PATH）"
                        .format(r["error"], r2["error"]))
        return r
    return _run_fernflower(apk_path, output_dir, timeout, engine_name=engine)


def _run_apktool(apk_path, output_dir, timeout) -> SecResult:
    """apktool 降级反编译：产出 AndroidManifest.xml + smali + 资源（无 Java 源码）。
    返回结构与 _run_jadx 对齐（缺失字段如实留空），供 orchestrator/m9 直接消费。"""
    apktool = config.resolve_apktool_cmd()
    if not apktool:
        return fail("未找到 apktool（安装：https://apktool.org/ 下载 apktool.bat/apktool.jar"
                    " 放入 PATH 或 C:\\Tools\\，或设置环境变量 A2_APKTOOL_PATH）")
    cmd = [apktool, "d", "-f", "-o", output_dir, apk_path]
    code, out, err = runner.run_text(cmd, timeout=timeout or config.JADX_TIMEOUT)
    manifest_path = os.path.join(output_dir, "AndroidManifest.xml")
    if code != 0 or not os.path.isfile(manifest_path):
        return fail(f"apktool 反编译失败(code={code}): {(err or out)[-1500:]}",
                    data={"command": cmd, "output_dir": output_dir})
    with open(manifest_path, encoding="utf-8", errors="replace") as f:
        manifest_xml = f.read()
    permissions, components, manifest_error = _extract_manifest_structs(manifest_xml)
    smali_dir = os.path.join(output_dir, "smali")
    file_count = 0
    for _root, _dirs, files in os.walk(output_dir):
        file_count += sum(1 for fn in files if fn.endswith((".smali", ".xml")))
    return ok({
        "apk_path": apk_path,
        "engine": "apktool",
        "apktool_command": cmd,
        "manifest_xml": manifest_xml,
        "manifest_path": manifest_path,
        "code_dir": smali_dir if os.path.isdir(smali_dir) else output_dir,
        "resources_dir": os.path.join(output_dir, "res"),
        "output_dir": output_dir,
        "permissions": permissions,
        "components": components,
        "strings_xml": [],
        "strings_xml_truncated": False,
        "java_string_literals": [],
        "java_literals_truncated": False,
        "manifest_parse_error": manifest_error,
        "stats": {
            "smali_xml_files": file_count,
            "permissions_count": len(permissions),
            "components_count": len(components),
            "strings_xml_count": 0,
            "java_literals_count": 0,
        },
        "note": "apktool 降级：无 Java 源码与字符串字面量抽取；组件/Manifest 能力可用",
    })


def _run_jadx(apk_path, output_dir, deobf, scan_strings, timeout) -> SecResult:
    jadx = config.resolve_jadx_path()
    if not jadx:
        return fail("未找到 jadx。请设置环境变量 A2_JADX_PATH 指向 jadx.bat / jadx 可执行文件"
                    "（下载：https://github.com/skylot/jadx/releases ，需 Java 17+）。")

    cmd = [jadx, "--show-bad-code", "-d", output_dir]
    if deobf:
        cmd.append("--deobf")
    cmd.append(apk_path)
    code, out, err = runner.run_text(cmd, timeout=timeout or config.JADX_TIMEOUT)
    manifest_path = os.path.join(output_dir, "resources", "AndroidManifest.xml")
    sources_dir = os.path.join(output_dir, "sources")

    # jadx 对个别类反编译失败也会以非零码退出（"finished with errors, count: N"），
    # 产物（Manifest/源码）完整时按成功处理，错误数如实透出（不静默、不重跑）
    jadx_errors = -1
    if code != 0:
        m_err = re.search(r'finished with errors, count:\s*(\d+)', out or "")
        if m_err:
            jadx_errors = int(m_err.group(1))
    if not os.path.isfile(manifest_path) or (code != 0 and jadx_errors < 0):
        return fail(f"jadx 反编译失败(code={code})。stderr 尾部: {err[-2000:]} | stdout 尾部: {out[-1000:]}"
                    ,
                    data={"command": cmd, "output_dir": output_dir})

    with open(manifest_path, encoding="utf-8", errors="replace") as f:
        manifest_xml = f.read()

    permissions, components, manifest_error = _extract_manifest_structs(manifest_xml)

    strings_xml, strings_truncated = [], False
    java_literals, literals_truncated = [], False
    if scan_strings:
        strings_xml, strings_truncated = _extract_strings_xml(output_dir)
        java_literals, literals_truncated = _extract_java_literals(sources_dir)

    java_count = 0
    for _root, _dirs, files in os.walk(sources_dir):
        java_count += sum(1 for fn in files if fn.endswith(".java"))

    return ok({
        "apk_path": apk_path,
        "engine": "jadx",
        "jadx_command": cmd,
        "jadx_errors": jadx_errors if jadx_errors >= 0 else 0,
        "manifest_xml": manifest_xml,
        "manifest_path": manifest_path,
        "code_dir": sources_dir,
        "resources_dir": os.path.join(output_dir, "resources"),
        "output_dir": output_dir,
        "permissions": permissions,
        "components": components,
        "strings_xml": strings_xml,
        "strings_xml_truncated": strings_truncated,
        "java_string_literals": java_literals,
        "java_literals_truncated": literals_truncated,
        "manifest_parse_error": manifest_error,
        "stats": {
            "java_files": java_count,
            "permissions_count": len(permissions),
            "components_count": len(components),
            "strings_xml_count": len(strings_xml),
            "java_literals_count": len(java_literals),
        },
    })


def _run_fernflower(apk_path, output_dir, timeout, engine_name="fernflower") -> SecResult:
    ff = config.resolve_fernflower_path()
    if not ff:
        return fail(f"未找到 {engine_name}。请设置 A2_FERNFLOWER_PATH（或 A2_VINEFLOWER_PATH）指向 fernflower.jar（需 Java）。"
                    "本底座不自动安装工具链。")
    os.makedirs(output_dir, exist_ok=True)
    jar_path = apk_path
    if apk_path.lower().endswith(".apk"):
        d2j = config.resolve_dex2jar_path()
        if not d2j:
            return fail("反编译 APK 需 dex2jar（设置 A2_DEX2JAR_PATH）。本底座不自动安装工具链。")
        jar_dir = tempfile.mkdtemp(prefix="secdroid_d2j_")
        code, out, err = runner.run_text([d2j, apk_path, "-o", jar_dir],
                                         timeout=timeout or config.JADX_TIMEOUT)
        jars = [os.path.join(jar_dir, f) for f in os.listdir(jar_dir) if f.endswith(".jar")]
        if code != 0 or not jars:
            return fail(f"dex2jar 转换失败(code={code}): {err[-1500:]}")
        jar_path = jars[0]
    cmd = ["java", "-jar", ff, jar_path, output_dir]
    code, out, err = runner.run_text(cmd, timeout=timeout or config.JADX_TIMEOUT)
    file_count = 0
    for _root, _dirs, files in os.walk(output_dir):
        file_count += sum(1 for fn in files if fn.endswith((".java", ".class")))
    if code != 0 and file_count == 0:
        return fail(f"{engine_name} 反编译失败(code={code})。stderr: {err[-2000:]}",
                    data={"command": cmd})
    return ok({
        "apk_path": apk_path,
        "engine": engine_name,
        "command": cmd,
        "code_dir": output_dir,
        "output_dir": output_dir,
        "stats": {"files": file_count},
        "note": "fernflower 不解码 AndroidManifest，故未抽取权限/组件；如需清单请用 engine=jadx",
    })
