# -*- coding: utf-8 -*-
"""Kotlin 元数据类名恢复（纯机械解析，不判定）——P10 拆分产物。

从 ``detection/static.py`` 原样迁出，函数体一字未改。职责边界：
从 @DebugMetadata / @Metadata 注解里机械恢复"混淆类名 -> 真名"映射，
只返回原始映射，正确性判定交给上层。

对外面（``detection.static`` 全部转发，既有调用方与测试零改动）：
    _DEBUG_META_RE / _META_RE / _D2_RE / _D2_ENTRY_RE / _C_RE
    _CLASS_DECL_RE / _PKG_RE
    recover_kotlin_names / _recover_kotlin_names
"""

import json
import os
import re

from secdroid import config

# read_text_limited 用【模块引用】调用，理由同 static_strings.py（可 patch）。
from secdroid.core import io as core_io
from secdroid.core.result import SecResult, fail, ok, wrap_call
from secdroid.core.scan_skips import ScanSkips

__all__ = [
    "recover_kotlin_names",
    "_CLASS_DECL_RE",
    "_C_RE",
    "_D2_ENTRY_RE",
    "_D2_RE",
    "_DEBUG_META_RE",
    "_META_RE",
    "_PKG_RE",
    "_recover_kotlin_names",
]

# Kotlin 元数据恢复相关正则
_DEBUG_META_RE = re.compile(r'@DebugMetadata\s*\((.*?)\)', re.S)
_META_RE = re.compile(r'@(?:kotlinx\.serialization\.)?Metadata\s*\((.*?)\)', re.S)
_D2_RE = re.compile(r'd2\s*=\s*\{([^}]*)\}', re.S)
_D2_ENTRY_RE = re.compile(r'"([^"]*)"')
_C_RE = re.compile(r'c\s*=\s*"([^"]*)"')
_CLASS_DECL_RE = re.compile(r'(?:public\s+|final\s+|abstract\s+)*class\s+(\w+)')
_PKG_RE = re.compile(r'package\s+([\w.]+)\s*;')


def recover_kotlin_names(sources_dir: str, out_dir: str = "") -> SecResult:
    """
    从 Kotlin 元数据（@DebugMetadata / @Metadata 的 d2 数组）恢复混淆类名 -> 真名映射。
    纯机械解析反编译源码中的注解字符串，**返回原始映射供上层使用**；不保证 100%（R8 可能剥离部分元数据）。

    :param sources_dir: decompile_raw 返回的 code_dir
    :param out_dir: 非空则把映射落盘 mapping.tsv / mapping.json
    :return data: { recovered_count, mapping, evidence:[{obfuscated,real,source}] }
    """
    return wrap_call(_recover_kotlin_names, sources_dir, out_dir)


def _recover_kotlin_names(sources_dir, out_dir) -> SecResult:
    config.ensure_dirs()
    sources_dir = os.path.abspath(sources_dir)
    if not os.path.isdir(sources_dir):
        return fail(f"源码目录不存在: {sources_dir}")
    mapping: dict[str, str] = {}
    evidence: list[dict] = []
    degraded: list[str] = []
    skips = ScanSkips(degraded, label="recover_kotlin_names")
    for root, _dirs, files in os.walk(sources_dir):
        for fn in files:
            if not fn.endswith(".java"):
                continue
            path = os.path.join(root, fn)
            try:
                text = core_io.read_text_limited(path, 16 * 1024 * 1024)
            except OSError as e:
                skips.skip(path, e)
                continue
            pkg_m = _PKG_RE.search(text)
            pkg = pkg_m.group(1) if pkg_m else ""
            cd = _CLASS_DECL_RE.search(text)
            obf_simple = cd.group(1) if cd else os.path.splitext(fn)[0]
            obf_fqn = (pkg + "." + obf_simple) if pkg else obf_simple

            # 优先：@DebugMetadata(c="real.Fqn") 直接给出真名
            handled = False
            for dm in _DEBUG_META_RE.finditer(text):
                cm = _C_RE.search(dm.group(1))
                if cm:
                    real = cm.group(1).replace("/", ".")
                    mapping[obf_fqn] = real
                    evidence.append({"obfuscated": obf_fqn, "real": real, "source": "DebugMetadata.c"})
                    handled = True
                    break
            if handled:
                continue

            # 次选：@Metadata(d2=[...]) 中用最后一个非空条目作为候选真名
            for mm in _META_RE.finditer(text):
                d2m = _D2_RE.search(mm.group(1))
                if not d2m:
                    continue
                entries = [e.replace("/", ".") for e in _D2_ENTRY_RE.findall(d2m.group(1)) if e]
                if not entries:
                    continue
                candidate = entries[-1]
                mapping[obf_fqn] = candidate
                evidence.append({"obfuscated": obf_fqn, "real": candidate, "source": "Metadata.d2(last)"})
                break

    # 机械上限
    if len(mapping) > config.MAX_STRING_LITERALS:
        items = dict(list(mapping.items())[:config.MAX_STRING_LITERALS])
        mapping = items
        evidence = evidence[:config.MAX_STRING_LITERALS]
    skips.flush()

    saved = None
    if out_dir:
        out_dir = os.path.abspath(out_dir)
        os.makedirs(out_dir, exist_ok=True)
        tsv = os.path.join(out_dir, "mapping.tsv")
        jsonp = os.path.join(out_dir, "mapping.json")
        with open(tsv, "w", encoding="utf-8") as f:
            for k, v in mapping.items():
                f.write(f"{k}\t{v}\n")
        with open(jsonp, "w", encoding="utf-8") as f:
            json.dump(mapping, f, ensure_ascii=False, indent=2)
        saved = {"tsv": tsv, "json": jsonp}

    return ok({
        "sources_dir": sources_dir,
        "recovered_count": len(mapping),
        "mapping": mapping,
        "evidence": evidence,
        "degraded": degraded,
        "note": "启发式恢复：DebugMetadata.c 高可信；仅 @Metadata 无 DebugMetadata 时取 d2 末项，可能不准。判定交给上层。",
        "saved_to": saved,
    })
