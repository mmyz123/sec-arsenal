# -*- coding: utf-8 -*-
"""硬编码字符串抽取（纯字面量收集，无判断）——P10 拆分产物。

从 ``detection/static.py`` 原样迁出，函数体一字未改。职责边界：
把 strings.xml 的 name/value 与源码里的带引号字面量逐条列出，不做任何
"哪个字符串是秘钥"之类的判断。

对外面（``detection.static`` 全部转发，既有调用方与测试零改动）：
    _JAVA_STRING_RE / _ASCII_STR_RE
    _extract_strings_xml / _extract_java_literals / _scan_dex_strings
"""

import os
import re
import xml.etree.ElementTree as ET

from secdroid import config

# read_text_limited 用【模块引用】调用（而非 `from ... import read_text_limited`）：
# 文件读取是本模块唯一的外部 IO，保持"每次查模块属性"的语义，测试打补丁到
# secdroid.core.io 即可生效；名字拷贝会让 patch 打不进来（本模块已独立绑定）。
from secdroid.core import io as core_io
from secdroid.core.logger import get_logger

__all__ = [
    "_ASCII_STR_RE",
    "_JAVA_STRING_RE",
    "_extract_java_literals",
    "_extract_strings_xml",
    "_scan_dex_strings",
]

_log = get_logger("detection.static")

_JAVA_STRING_RE = re.compile(r'"((?:[^"\\\n]|\\.)*)"')


def _extract_strings_xml(output_dir: str):
    """收集 resources/**/values*/strings.xml 中全部 <string name> -> (list, truncated)。"""
    results, truncated = [], False
    res_dir = os.path.join(output_dir, "resources")
    for root_dir, _dirs, files in os.walk(res_dir):
        if not os.path.basename(root_dir).startswith("values"):
            continue
        for fn in files:
            if fn != "strings.xml":
                continue
            path = os.path.join(root_dir, fn)
            try:
                root = ET.parse(path).getroot()
            except ET.ParseError as e:
                # strings.xml 语法损坏：跳过该文件（资源名收集是尽力而为，
                # 不能因一个坏文件让整个 decompile_raw 失败）
                _log.debug("解析 strings.xml 失败 %s: %s", path, e)
                continue
            for el in root.findall("string"):
                results.append({"file": path, "name": el.get("name", ""),
                                "value": (el.text or "").strip()})
                if len(results) >= config.MAX_STRING_LITERALS:
                    return results, True
    return results, truncated


def _extract_java_literals(sources_dir: str, skips=None):
    """收集反编译源码中的全部字符串字面量（原样，含转义序列，不解读）。"""
    results: list[dict] = []
    truncated = False
    for root_dir, _dirs, files in os.walk(sources_dir):
        for fn in files:
            if not fn.endswith(".java"):
                continue
            path = os.path.join(root_dir, fn)
            try:
                text = core_io.read_text_limited(path, 16 * 1024 * 1024)
            except OSError as e:
                if skips is not None:
                    skips.skip(path, e)
                continue
            for m in _JAVA_STRING_RE.finditer(text):
                lit = m.group(1)
                if lit:
                    if len(results) < config.MAX_STRING_LITERALS:
                        results.append({"file": path, "literal": lit})
                    elif not truncated:
                        truncated = True
    return results, truncated


_ASCII_STR_RE = re.compile(rb'[\x20-\x7e]{4,}')


def _scan_dex_strings(zf, names, max_strings: int = 200000):
    """从 classes*.dex 中抽取可打印 ASCII 串（去重集合），上限 max_strings 防爆内存。"""
    out = set()
    for n in names:
        if not re.match(r'classes\d*\.dex$', n):
            continue
        try:
            data = zf.read(n)
        except Exception as e:
            _log.debug("读取 dex 条目失败 %s: %s", n, e)
            continue
        for m in _ASCII_STR_RE.finditer(data):
            out.add(m.group().decode("ascii", "ignore"))
            if len(out) >= max_strings:
                return out
    return out
