# -*- coding: utf-8 -*-
"""
APK 静态原始解析（只出原料，不分析漏洞）
========================================

对外接口：
    decompile_raw(apk_path, ...) 返回：
      - 完整 AndroidManifest.xml 原文
      - 全部权限列表
      - 全部组件列表（Activity/Service/Receiver/Provider + 原始属性 + intent-filter）
      - 所有硬编码字符串（strings.xml 全量 + 反编译源码中的字符串字面量）
      - 反编译代码目录路径

工具链（基于本仓库 android-reverse-engineering 技能的 jadx 方案，Windows 适配）：
  - jadx：一键反编译出 sources/（Java 源码）+ resources/（含解码后的 Manifest）。
    可执行文件定位顺序：环境变量 A2_JADX_PATH -> PATH 中的 jadx/jadx.bat。
  - 没装 jadx 时返回明确 error（下载见 README），不装 Java 也不自动装。

"不分析"的边界说明：
  - 权限/组件/字符串的提取是【格式化】：把 Manifest 的 XML 属性逐条搬进 JSON、
    把源码里带引号的字面量逐条列出 —— 没有任何"哪个组件有风险/哪个字符串是
    秘钥"之类的判断，判定全部留给上层 Agent。

模块组织（P10 拆分）
--------------------
本模块原为 837 行单文件，现按主题拆为 7 个子模块，**本文件只做命名空间聚合**：

    static_decompile.py   反编译引擎调度（jadx / apktool / fernflower）
    static_manifest.py    Manifest XML 结构化（权限 / 组件 / intent-filter）
    static_strings.py     strings.xml 与源码字面量、DEX ASCII 串
    static_api.py         API 调用点扫描 + 指纹兼容壳
    static_kotlin.py      Kotlin 元数据类名恢复
    static_packer.py      加固特征识别
    static_endpoints.py   URL / Retrofit 端点汇总

依赖方向单向无环：static_decompile -> {static_manifest, static_strings}，
其余各自独立。

为什么本文件要把这些名字 import 回来？
    既有测试与调用方大量以 `static._xxx` / `static.Xxx` 形式访问（全仓实测
    22 个名字，其中 16 个是私有名；另有 `st.config`、`st.ScanSkips` 用于
    patch 与构造）。若改成"子模块属性"会把这些引用全部打断，故这里是
    **刻意物化转发**（同 config/__init__.py 的模式），不是冗余导入。
    noqa: F401 = 这些名字在此只做再导出，不在本文件直接使用。
"""

# config 必须保留在 static 命名空间：tests 用
# mock.patch.object(st.config, "MAX_STRING_LITERALS") 打补丁（4 处）。
# ruff 看不到"通过模块属性访问"，会误报 F401。
from secdroid import config  # noqa: F401
from secdroid.core.logger import get_logger

# ScanSkips 在此只做再导出：tests 通过 `static.ScanSkips(...)` 构造它
# （test_static_extraction.py 2 处），删掉会直接打断测试。
# config 同理：tests 用 mock.patch.object(st.config, "MAX_STRING_LITERALS")。
from secdroid.core.scan_skips import ScanSkips  # noqa: F401
from secdroid.detection.static_api import (  # noqa: F401
    _API_PATTERNS,
    _extract_api_calls,
    _meta_inf_libs,
    extract_api_calls,
    fingerprint_apk,
)
from secdroid.detection.static_decompile import (  # noqa: F401
    _decompile_raw,
    _decompile_single,
    _is_zip_container,
    _run_apktool,
    _run_fernflower,
    _run_jadx,
    decompile_raw,
)
from secdroid.detection.static_endpoints import (  # noqa: F401
    _URL_SKIP,
    _collect_endpoints,
    _extract_urls_from_text,
    collect_endpoints,
)
from secdroid.detection.static_kotlin import (  # noqa: F401
    _C_RE,
    _CLASS_DECL_RE,
    _D2_ENTRY_RE,
    _D2_RE,
    _DEBUG_META_RE,
    _META_RE,
    _PKG_RE,
    _recover_kotlin_names,
    recover_kotlin_names,
)
from secdroid.detection.static_manifest import (  # noqa: F401
    _DECLARED_PERMISSION_TAG,
    _INTENT_FILTER_CHILDREN,
    _PERMISSION_TAGS,
    COMPONENT_TAGS,
    NS_ANDROID,
    _android_name,
    _el_attrs,
    _extract_components,
    _extract_manifest_structs,
    _extract_permissions,
    _local_tag,
    _parse_intent_filter,
)
from secdroid.detection.static_packer import (  # noqa: F401
    _PACKER_SIGS,
    _detect_packer,
    detect_packer,
)
from secdroid.detection.static_strings import (  # noqa: F401
    _ASCII_STR_RE,
    _JAVA_STRING_RE,
    _extract_java_literals,
    _extract_strings_xml,
    _scan_dex_strings,
)

_log = get_logger("detection.static")
