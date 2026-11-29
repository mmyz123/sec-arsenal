# -*- coding: utf-8 -*-
"""有界文件读取辅助（P1-1 流式 IO）

大文件（.ab 备份、反编译产物、日志）不允许整体 f.read() 进内存；
本模块提供带上限/流式的读取原语，供各模块替换裸 read()。
"""

import os

__all__ = ["iter_lines", "read_tail_bytes", "read_text_limited"]


def read_text_limited(path: str, max_bytes: int = 4 * 1024 * 1024,
                      encoding: str = "utf-8", errors: str = "replace") -> str:
    """读取文本，最多 max_bytes 字节；超限截断（尾部追加标记注释）。"""
    with open(path, "rb") as f:
        raw = f.read(max_bytes)
        more = f.read(1)
    text = raw.decode(encoding, errors)
    if more:
        text += f"\n/* [secdroid: 文件超过 {max_bytes} 字节，已截断] */"
    return text


def read_tail_bytes(path: str, nbytes: int = 65536) -> bytes:
    """只读文件尾部 nbytes 字节（seek 实现，与文件大小无关）。"""
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        f.seek(max(0, size - nbytes))
        return f.read()


def iter_lines(path: str, encoding: str = "utf-8", errors: str = "replace"):
    """逐行生成器（内部带缓冲，不整文件载入内存）。"""
    with open(path, encoding=encoding, errors=errors) as f:
        yield from f
