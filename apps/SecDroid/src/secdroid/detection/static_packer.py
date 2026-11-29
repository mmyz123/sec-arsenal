# -*- coding: utf-8 -*-
"""加固识别（静态特征：so 库 / 类名 / 文件名）——P10 拆分产物。

从 ``detection/static.py`` 原样迁出，函数体一字未改。职责边界：
只做静态特征命中登记，并在 note 里如实声明"未检出不等于未加固"。

对外面（``detection.static`` 全部转发，既有调用方与测试零改动）：
    _PACKER_SIGS / detect_packer / _detect_packer
"""

import os
import zipfile

from secdroid.core.logger import get_logger
from secdroid.core.result import SecResult, fail, ok, wrap_call

# 用【模块引用】而非 `from ... import _scan_dex_strings`：跨模块调用保持
# "查模块属性"的语义，测试打补丁到 static_strings 即可生效（名字拷贝则
# 补丁打不进来，因为本模块已持有独立绑定）。
from secdroid.detection import static_strings

__all__ = ["_PACKER_SIGS", "detect_packer", "_detect_packer"]

_log = get_logger("detection.static")

_PACKER_SIGS = {
    "bangcle": ["libDexHelper", "libSecShell", "com.secneo.apkwrapper"],
    "ijiami": ["libexecmain", "ijiami", "com.shell.SuperApplication"],
    "jiagu_360": ["libjiagu", "com.stub.StubApp"],
    "tencent_legu": ["libshellx", "libshella", "com.tencent.StubShell"],
    "baidu": ["libbaiduprotect"],
    "alibaba": ["libmobisec"],
}


def detect_packer(apk_path: str) -> SecResult:
    return wrap_call(_detect_packer, apk_path)


def _detect_packer(apk_path) -> SecResult:
    apk_path = os.path.abspath(apk_path)
    if not os.path.isfile(apk_path):
        return fail(f"APK 文件不存在: {apk_path}")
    try:
        zf = zipfile.ZipFile(apk_path)
        names = zf.namelist()
    except Exception as e:
        return fail(f"无法读取 APK(zip): {e}")
    haystack = list(names)
    degraded = []
    if "classes.dex" in names:
        try:
            haystack += list(static_strings._scan_dex_strings(zf, names, max_strings=50000))
        except Exception as e:
            degraded.append(f"dex 字符串扫描失败: {type(e).__name__}: {e}")
            _log.warning("detect_packer dex 字符串扫描失败", exc_info=True)
    detected = []
    for packer, sigs in _PACKER_SIGS.items():
        hit = [sig for sig in sigs if any(sig in h for h in haystack)]
        if hit:
            detected.append({"packer": packer, "hits": hit[:5]})
    return ok({
        "apk_path": apk_path,
        "detected": detected,
        "count": len(detected),
        "degraded": degraded,
        "note": "静态特征识别；未检出不等于未加固（自定义壳/新一代方案无法保证覆盖）",
    })
