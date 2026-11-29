# -*- coding: utf-8 -*-
"""ui.screenshot — 截图与像素观测（exec-out screencap 二进制通道 + PIL 可选）。

（S6 拆分自 modules/device/ui.py；函数体原样迁移。）
"""
import os
import time

from secdroid import config
from secdroid.core import adb
from secdroid.core.result import SecResult, fail, ok, wrap_call


def take_screenshot(serial: str | None = None) -> SecResult:
    """
    截图并保存到本地。返回 PNG 绝对路径（路径本身即交付物）。
    文件名含毫秒时间戳，连续截图互不覆盖。
    """
    return wrap_call(_take_screenshot, serial)


def _take_screenshot(serial=None) -> SecResult:
    config.ensure_dirs()
    code, png_bytes, err = adb.exec_out("screencap -p", timeout=config.ADB_SLOW_TIMEOUT,
                                          binary=True, serial=serial)
    if code != 0:
        return fail(f"screencap 失败(code={code}): {err.strip()}")
    if not png_bytes:
        return fail("screencap 返回空数据（设备未就绪或 adb 传输中断）")
    filename = "shot_{}.png".format(time.strftime("%Y%m%d_%H%M%S")) + f"_{int(time.time() * 1000) % 1000}".zfill(3)
    if serial:
        filename = filename[:-4] + "_{}.png".format(str(serial).replace(":", "_"))
    path = os.path.join(str(config.SCREENSHOT_DIR), filename)
    with open(path, "wb") as f:
        f.write(png_bytes)
    return ok({"path": os.path.abspath(path), "size_bytes": len(png_bytes)})


def _require_pil():
    try:
        from PIL import Image, ImageChops  # noqa: F401
        return True
    except Exception:
        return False


def _shot_png(serial=None) -> str:
    """截图落盘并返回本地路径（复用 take_screenshot 的通道）。"""
    r = _take_screenshot(serial=serial)
    if not r.get("success"):
        raise RuntimeError(r.get("error") or "截图失败")
    data = r.get("data") or {}
    path = data.get("local_path") or data.get("path")
    # 成功却拿不到路径属异常态（调用方契约要求 str），fail-fast 而非静默返回 None
    if not path:
        raise RuntimeError("截图成功但未返回本地路径")
    return path


def snapshot_delta(before_png: str, after_png: str,
                   region: "tuple[int, int, int, int] | None" = None,
                   min_change: float = 0.001) -> SecResult:
    """
    比较两张截图，返回**纯数值**差异摘要（不返回图片本体）。

    :param before_png / after_png: 本地 png 路径
    :param region: 可选 [x1,y1,x2,y2] 只比该区域（坐标为设备坐标）
    :param min_change: 变化率低于此值视为「无变化」
    :return {"success", "data": {"changed", "change_ratio", "diff_bbox"}}
    """
    if not _require_pil():
        return ok({"changed": None, "change_ratio": None, "diff_bbox": None,
                   "skipped": True, "reason": "未安装 Pillow，跳过像素比对"})
    from PIL import Image, ImageChops
    try:
        a = Image.open(before_png).convert("RGB")
        b = Image.open(after_png).convert("RGB")
        if region:
            box: tuple[float, float, float, float] = tuple(
                int(v) for v in region)  # type: ignore[assignment]
            a, b = a.crop(box), b.crop(box)
        if a.size != b.size:
            b = b.resize(a.size)
        diff = ImageChops.difference(a, b)
        bbox = diff.getbbox()
        # 变化率：非零像素占比（灰度阈值化，容忍压缩噪声）
        gray = diff.convert("L").point(lambda p: 255 if p > 8 else 0)
        total = gray.size[0] * gray.size[1] or 1
        ratio = sum(gray.histogram()[255:]) / float(total)
        return ok({"changed": bool(bbox) and ratio > min_change,
                   "change_ratio": round(ratio, 6),
                   "diff_bbox": [int(v) for v in bbox] if bbox else None})
    except Exception as e:
        return fail(f"截图比对失败: {e}")


def _check_color_at(png: str, point, expect=None, tol: int = 18) -> dict:
    """取像素颜色，可选断言接近期望色（RGB 元组或 #RRGGBB）。"""
    if not _require_pil():
        return {"skipped": True, "reason": "未安装 Pillow"}
    from PIL import Image
    try:
        im = Image.open(png).convert("RGB")
        x, y = int(point[0]), int(point[1])
        pixel = im.getpixel((x, y))
        rgb: tuple = tuple(pixel)[:3]  # type: ignore[arg-type]
        out: dict[str, object] = {"point": [x, y], "rgb": list(rgb),
                                  "hex": "#{:02X}{:02X}{:02X}".format(*rgb)}
        if expect is None:
            return out
        if isinstance(expect, str):
            expect = expect.lstrip("#")
            exp = tuple(int(expect[i:i + 2], 16) for i in (0, 2, 4))
        else:
            exp = tuple(int(v) for v in expect)
        near = all(abs(rgb[i] - exp[i]) <= tol for i in range(3))
        out.update({"expect": list(exp), "matched": bool(near)})
        return out
    except Exception as e:
        return {"error": str(e)}


def _element_center_x(png: str, y: int, x_from: int = 0, x_to: int | None = None) -> dict:
    """
    在扫描线 y 上求非背景像素的水平中心，用于「按钮内图标是否居中」类断言。
    返回 {"center_x", "left", "right", "pixels"}。纯像素计算，不需要 LLM 读图。
    """
    if not _require_pil():
        return {"skipped": True, "reason": "未安装 Pillow"}
    from PIL import Image
    try:
        im = Image.open(png).convert("RGB")
        W, _ = im.size
        x_to = W if x_to is None else min(x_to, W)
        px = im.load()
        xs = [x for x in range(max(0, x_from), x_to)
              if sum(px[x, y][:3]) < 700]  # type: ignore[index]
        if not xs:
            return {"pixels": 0, "center_x": None, "left": None, "right": None}
        left, right = min(xs), max(xs)
        return {"pixels": len(xs), "left": left, "right": right,
                "center_x": (left + right) / 2.0}
    except Exception as e:
        return {"error": str(e)}
