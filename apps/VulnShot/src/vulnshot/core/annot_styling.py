"""Shared constants + compat aliases (P2-6 split of core/annotator.py)."""
from __future__ import annotations

from vulnshot.core.utils import child_env

_child_env = child_env


DEFAULT_COLOR = "#FF0000"


DEFAULT_FONT_SIZE = 22


DEFAULT_STROKE = 3


DEFAULT_OPACITY = 0.9


DEFAULT_MOSAIC_BLOCK = 10


DEFAULT_MOSAIC_STRENGTH = 12


SAFE_GAP = 8


MAX_ZOOM_PIXELS = 24_000_000


def _conflicts_with_line(test_box: object, pl: object) -> object:
    """Safety gap check: does test_box conflict with probe line pl?"""
    tx0, ty0, tx1, ty1 = test_box
    px0, py0 = pl["x"][0], pl["y"][0]
    px1, py1 = pl["x"][1], pl["y"][1]
    x_clear = (tx1 + SAFE_GAP <= px0) or (tx0 >= px1 + SAFE_GAP)
    y_clear = (ty1 + SAFE_GAP <= py0) or (ty0 >= py1 + SAFE_GAP)
    return not (x_clear or y_clear)


DEFAULT_LABEL_POS = "auto"


DEFAULT_PADDING = 6


DEFAULT_LABEL_BG = "halo"        # T1: 标签背景 halo(透明+描边,默认)|light40(白40%)|solid(旧实心黑)|none


DEFAULT_LABEL_FONT_SIZE = 18     # T1: 标签默认字号降一档（原 22→18；显式 font_size 仍原义）


LABEL_MAX_CHARS = 24             # T1: 超长 desc 显示层截断（ann["desc"] 不改）

