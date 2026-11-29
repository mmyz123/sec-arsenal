"""Font discovery (P0-2): single place to find a usable CJK/message font.

Avoids the previous situation where `msyh.ttc`, `simhei.ttf`, etc. were
hardcoded in three different files. Falls back to a built-in PIL font so the
tools never crash on a machine without a CJK font installed.
"""
from __future__ import annotations

import os

from vulnshot.infra.paths import FONTS_DIR

# Preferred fonts, in order. Windows ships these; other platforms may have
# Noto/Droid. The list is intentionally broad so `discover_cjk_font()` finds
# something reasonable on most systems.
_CANDIDATES: tuple[str, ...] = (
    "C:/Windows/Fonts/msyh.ttc",
    "C:/Windows/Fonts/simhei.ttf",
    "C:/Windows/Fonts/simsun.ttc",
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttf",
    "/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf",
    "/System/Library/Fonts/PingFang.ttc",
    "/System/Library/Fonts/STHeiti Light.ttc",
)

# A font that ships with the repository (optional). Dropped into fonts/ so a
# known-good CJK font can be bundled (useful once frozen without system fonts).
_BUNDLED = (
    os.path.join(FONTS_DIR, "msyh.ttc"),
    os.path.join(FONTS_DIR, "NotoSansSC-Regular.otf"),
)


def candidate_fonts() -> list[str]:
    """Return existing font paths from candidates + bundled, in preference order."""
    seen: set[str] = set()
    out: list[str] = []
    for p in (*_CANDIDATES, *_BUNDLED):
        ap = os.path.abspath(p)
        if ap in seen:
            continue
        seen.add(ap)
        if os.path.isfile(p):
            out.append(p)
    return out


def discover_cjk_font() -> str:
    """Return the first available CJK font path, or '' if none found.

    Callers should pass the result to ``core.utils.load_font`` which also
    falls back to PIL's default font, so an empty string is safe.
    """
    fonts = candidate_fonts()
    return fonts[0] if fonts else ""


def is_cjk_font_available() -> bool:
    """Whether any bundled/system CJK font is present (for `doctor` reporting)."""
    return bool(candidate_fonts())
