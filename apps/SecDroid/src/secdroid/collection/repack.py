# -*- coding: utf-8 -*-
"""APK 重打包 + 重签名（改包的另一形态：改应用本体）
==================================================

对外接口：
    repack_apk(apk_path, patches=None, out_dir=None, sign=True)
        1) apktool d 反编译到工作目录；
        2) 机械应用 patches（[{path, find, replace}] 相对工作目录的文本替换，
           典型用途：AndroidManifest 加 android:debuggable="true"、smali 注入日志）；
        3) apktool b 回编；
        4) 签名：优先 apksigner（v1+v2，Android 11+ 必需），缺失回退 jarsigner
           （自动生成调试 keystore；v1-only 签名在 Android 11+ 可能拒绝安装，note 如实标注）。

依赖：apktool（config.resolve_apktool_cmd）、JDK 的 keytool/jarsigner、可选 apksigner。
边界：补丁内容与合规性由调用方负责，仅用于授权靶机。
"""

import os
import time

from secdroid import config
from secdroid.core import runner
from secdroid.core.result import SecResult, fail, ok, wrap_call


def _find_apksigner() -> str:
    import shutil
    path = os.environ.get("A2_APKSIGNER_PATH", "").strip()
    if path and os.path.isfile(path):
        return path
    which = shutil.which("apksigner") or shutil.which("apksigner.bat")
    if which:
        return which
    sdk = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk", "build-tools")
    if os.path.isdir(sdk):
        vers = sorted((d for d in os.listdir(sdk) if d[0].isdigit()), reverse=True)
        for v in vers:
            for name in ("apksigner.bat", "apksigner"):
                cand = os.path.join(sdk, v, name)
                if os.path.isfile(cand):
                    return cand
    for cand in (r"C:\Tools\apksigner.bat", r"C:\Tools\apksigner.jar"):
        if os.path.isfile(cand):
            return cand
    return ""


def _find_keytool() -> str:
    import shutil
    which = shutil.which("keytool")
    if which:
        return which
    java = shutil.which("java")
    if java:
        cand = os.path.join(os.path.dirname(java), "keytool.exe")
        if os.path.isfile(cand):
            return cand
    return ""


def _ensure_keystore(ks_path: str) -> str:
    if os.path.isfile(ks_path):
        return ""
    keytool = _find_keytool()
    if not keytool:
        return "未找到 keytool（需 JDK）"
    os.makedirs(os.path.dirname(ks_path), exist_ok=True)
    cmd = [keytool, "-genkeypair", "-keystore", ks_path, "-alias", "secdroid",
           "-keyalg", "RSA", "-keysize", "2048", "-validity", "10000",
           "-storepass", "android", "-keypass", "android",
           "-dname", "CN=SecDroid,O=SecDroid,C=US"]
    code, _out, err = runner.run_text(cmd, timeout=120)
    if code != 0 or not os.path.isfile(ks_path):
        return "调试 keystore 生成失败: {} | {}".format((err or "").strip()[:200],
                                                      (_out or "").strip()[:200])
    return ""


def repack_apk(apk_path: str, patches=None, out_dir: str | None = None, sign: bool = True) -> SecResult:
    return wrap_call(_repack_apk, apk_path, patches, out_dir, sign)


def _repack_apk(apk_path, patches, out_dir, sign) -> SecResult:
    apktool = config.resolve_apktool_cmd()
    if not apktool:
        return fail("未找到 apktool（重打包必需）：https://apktool.org/ 或设置 A2_APKTOOL_PATH")
    apk_path = os.path.abspath(apk_path)
    if not os.path.isfile(apk_path):
        return fail(f"APK 文件不存在: {apk_path}")

    base = os.path.splitext(os.path.basename(apk_path))[0]
    work_root = os.path.abspath(out_dir) if out_dir else os.path.join(
        str(config.DATA_DIR), "repack", "{}_{}".format(base, time.strftime("%Y%m%d_%H%M%S")))
    workdir = os.path.join(work_root, "decoded")
    os.makedirs(workdir, exist_ok=True)

    # 1) 反编译
    code, out, err = runner.run_text([apktool, "d", "-f", "-o", workdir, apk_path],
                                     timeout=config.JADX_TIMEOUT)
    manifest_path = os.path.join(workdir, "AndroidManifest.xml")
    if code != 0 or not os.path.isfile(manifest_path):
        return fail(f"apktool 反编译失败(code={code}): {(err or out)[-1200:]}")

    # 2) 机械补丁：{path(相对工作目录), find, replace} 文本替换；path 不存在或 find 未命中如实记录
    patch_report = _apply_patches(workdir, patches)

    # 3) 回编
    unsigned = os.path.join(work_root, "repacked_unsigned.apk")
    code, out, err = runner.run_text([apktool, "b", "-f", "-o", unsigned, workdir],
                                     timeout=config.JADX_TIMEOUT)
    if code != 0 or not os.path.isfile(unsigned):
        return fail(f"apktool 回编失败(code={code}): {(err or out)[-1500:]}",
                    data={"workdir": workdir, "patch_report": patch_report})

    result = {"workdir": workdir, "unsigned_apk": unsigned, "patch_report": patch_report}

    # 4) 签名
    if not sign:
        result["note"] = "sign=False，未签名（设备默认拒绝安装未签名 APK）"
        return ok(result)

    config.ensure_dirs()
    ks_path = os.path.join(str(config.DATA_DIR), "keys", "debug.keystore")
    ks_err = _ensure_keystore(ks_path)
    if ks_err:
        result["sign_error"] = ks_err
        return ok(result)

    sign_error = _sign_apk(unsigned, os.path.join(work_root, "repacked_signed.apk"),
                           ks_path, result)
    if sign_error:
        result["sign_error"] = sign_error
    return ok(result)


def _apply_patches(workdir, patches):
    """机械应用文本补丁，返回逐条 report（缺失/未命中如实记录，不静默跳过）。"""
    patch_report = []
    for i, patch in enumerate(patches or []):
        if not isinstance(patch, dict) or not patch.get("path"):
            patch_report.append({"patch": i, "applied": False, "reason": "缺少 path"})
            continue
        target = os.path.join(workdir, str(patch["path"]))
        if not os.path.isfile(target):
            patch_report.append({"patch": i, "path": patch["path"], "applied": False,
                                 "reason": "文件不存在"})
            continue
        try:
            with open(target, encoding="utf-8", errors="ignore") as fh:
                content = fh.read()
        except OSError as e:
            patch_report.append({"patch": i, "applied": False, "reason": str(e)})
            continue
        find, replace = str(patch.get("find", "")), str(patch.get("replace", ""))
        if find and find not in content:
            patch_report.append({"patch": i, "path": patch["path"], "applied": False,
                                 "reason": "find 未命中"})
            continue
        content = content.replace(find, replace)
        with open(target, "w", encoding="utf-8") as fh:
            fh.write(content)
        patch_report.append({"patch": i, "path": patch["path"], "applied": True})
    return patch_report


def _sign_apk(unsigned, signed, ks_path, result):
    """签名产物；成功时写入 result[signed_apk]/[signer]，失败返回错误文本（不抛错）。"""
    signer = _find_apksigner()
    if signer:
        code, out, err = runner.run_text(_apksigner_cmd(signer, ks_path, signed, unsigned),
                                         timeout=300)
        if code != 0 or not os.path.isfile(signed):
            return f"apksigner 签名失败: {(err or out).strip()[:300]}"
        result.update({"signed_apk": os.path.abspath(signed), "signer": "apksigner(v1+v2)"})
        return ""

    jarsigner = _find_jarsigner()
    if not jarsigner:
        return "未找到 apksigner / jarsigner，无法签名"
    code, _out, err = runner.run_text(
        [jarsigner, "-keystore", ks_path, "-storepass", "android",
         "-keypass", "android", "-signedjar", signed, unsigned, "secdroid"],
        timeout=300)
    if code != 0 or not os.path.isfile(signed):
        return "jarsigner 签名失败: {}".format((err or "").strip()[:300])
    result.update({"signed_apk": os.path.abspath(signed), "signer": "jarsigner(v1)",
                   "note": "v1-only 签名在 Android 11+ 可能被拒绝安装；建议安装 apksigner（build-tools）"})
    return ""


def _apksigner_cmd(signer, ks_path, signed, unsigned):
    """apksigner 既可能是可执行文件，也可能是 .jar（需经 java -jar 调用）。"""
    args = ["sign", "--ks", ks_path, "--ks-pass", "pass:android",
            "--key-pass", "pass:android", "--out", signed, unsigned]
    if signer.endswith(".jar"):
        return ["java", "-jar", signer] + args
    return [signer] + args


def _find_jarsigner():
    """定位 jarsigner：PATH 优先，其次与 keytool 同目录（JDK bin）。"""
    import shutil
    which = shutil.which("jarsigner")
    if which:
        return which
    keytool = _find_keytool()
    if keytool:
        cand = os.path.join(os.path.dirname(keytool), "jarsigner.exe")
        if os.path.isfile(cand):
            return cand
    return ""
