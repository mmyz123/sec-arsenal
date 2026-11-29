"""DevTools 子区域 rect 解析（secbrowser 联动）。

跨工具字段契约（与 secbrowser 逐字一致，不得改名/改坐标系）：
    requestRect / detailRect / previewRect
    - 坐标系：withDevTools 合成截图左上角为原点
    - 单位：像素（已含 deviceScaleFactor，无需再乘）
    - 含义：requestRect = Network 列表区；detailRect = 请求详情区；previewRect = Preview 子标签内容区
    - 缺失：任一为 null 时表示不可得，调用方禁止猜测 / 硬编码兜底

zero-assumption 原则：位置只认 rect，rect 只来自 secbrowser debug 或 --rects-json；
rect 缺失一律报错退出（REGION_NOT_AVAILABLE），禁止任何比例硬编码兜底。
"""
from __future__ import annotations

import json
import os
import re
from typing import Any

from vulnshot.core.utils import (
    load_json_arg,
)

# region 名 → secbrowser 字段名
REGION_FIELDS = {
    "request": "requestRect",
    "detail": "detailRect",
    "preview": "previewRect",
}

# region 名 → 标注/输出里显示的标签词（验收要求标签含 "Preview"）
REGION_LABELS = {
    "request": "Request",
    "detail": "Detail",
    "preview": "Preview",
}

REGION_ORDER = ("request", "detail", "preview")

ERR_NOT_AVAILABLE = "REGION_NOT_AVAILABLE"


def parse_region_spec(spec: str) -> list[str]:
    """解析 --devtools-region 值为 region 列表，保持给定顺序并去重。"""
    out: list[str] = []
    for part in re.split(r"[,\s]+", (spec or "").strip()):
        if not part:
            continue
        key = part.strip().lower()
        if key not in REGION_FIELDS:
            raise ValueError(
                f"未知子区域 {part!r}；可选: {', '.join(REGION_ORDER)}")
        if key not in out:
            out.append(key)
    if not out:
        raise ValueError("--devtools-region 需要至少一个子区域名")
    return out


def _looks_like_debug(d: dict) -> bool:
    return any(k in d for k in REGION_FIELDS.values())


def extract_debug_rects(payload: object) -> dict[str, Any]:
    """从 secbrowser 返回体抽取 rect 表，宽容三种包法。

    ① RPC 完整响应 {"ok":..,"result":{..,"debug":{..}}}
    ② result 本体 {"debug":{..}}（或直接就是 debug 本体）
    ③ 裸 debug 对象 {"requestRect":..,"detailRect":..,"previewRect":..}
    """
    node = payload
    # ① RPC 完整响应
    if isinstance(node, dict) and isinstance(node.get("result"), dict):
        node = node["result"]
    # ② result 内嵌 debug
    if isinstance(node, dict) and isinstance(node.get("debug"), dict):
        node = node["debug"]
    # ③ 已是 debug 本体
    if not isinstance(node, dict):
        raise ValueError("debug 载荷既不是对象也不是可解析的 JSON")
    if not _looks_like_debug(node):
        # 再兜一层：{"data":{"debug":{...}}} 之类的一层嵌套
        for key in ("data", "payload", "value", "response"):
            sub = node.get(key)
            if isinstance(sub, dict):
                if isinstance(sub.get("debug"), dict):
                    return extract_debug_rects(sub)
                if _looks_like_debug(sub):
                    return extract_debug_rects(sub)
        raise ValueError(
            "debug 载荷缺少 requestRect / detailRect / previewRect 字段")
    return {name: node.get(field) for name, field in REGION_FIELDS.items()}


def load_rects_source(from_debug: str | None = None,
                      rects_json: str | None = None) -> dict[str, Any]:
    """按 --from-debug / --rects-json 载入 rect 表（两者只能给一个）。"""
    if from_debug and rects_json:
        raise ValueError("--from-debug 与 --rects-json 只能二选一")
    if from_debug:
        payload = _load_json_arg(from_debug)
        return extract_debug_rects(payload)
    if rects_json:
        payload = _load_json_arg(rects_json)
        return _normalize_rects_payload(payload)
    raise ValueError("需要 --from-debug 或 --rects-json 之一提供 rect 来源")


def _normalize_rects_payload(payload: object) -> dict[str, Any]:
    """--rects-json 允许两种写法：debug 同字段名，或 region→rect 直接映射。"""
    if isinstance(payload, list):
        # 按 REGION_ORDER 顺序的 rect 列表
        if len(payload) > len(REGION_ORDER):
            raise ValueError(f"rect 列表过长: {len(payload)} > {len(REGION_ORDER)}")
        return {name: payload[i] for i, name in enumerate(REGION_ORDER) if i < len(payload)}
    if not isinstance(payload, dict):
        raise ValueError("--rects-json 必须是 JSON 对象或数组")
    if _looks_like_debug(payload):
        return {name: payload.get(field) for name, field in REGION_FIELDS.items()}
    out: dict[str, Any] = {}
    for key, val in payload.items():
        k = str(key).strip().lower()
        if k in REGION_FIELDS:
            out[k] = val
            continue
        # 允许 "previewRect" 之类的原字段名
        for name, field in REGION_FIELDS.items():
            if k == field.lower():
                out[name] = val
                break
    if not out:
        raise ValueError(
            "--rects-json 未包含任何已知子区域键: "
            + "/".join(REGION_FIELDS.values()))
    return out


def _load_json_arg(s: str) -> object:
    """文件路径或内联 JSON（复用 core.utils 的精确语义）。"""
    return load_json_arg(s)


def validate_rect(rect: object, region: str) -> list[float]:
    """校验 rect 为 [x, y, w, h] 合法像素值，返回整数坐标列表。"""
    if not isinstance(rect, (list, tuple)) or len(rect) != 4:
        raise ValueError(f"{REGION_FIELDS[region]} 不是 [x,y,w,h]: {rect!r}")
    try:
        x, y, w, h = (float(v) for v in rect)
    except (TypeError, ValueError):
        raise ValueError(f"{REGION_FIELDS[region]} 含非数值: {rect!r}") from None
    if w <= 0 or h <= 0:
        raise ValueError(f"{REGION_FIELDS[region]} 宽高必须为正: {rect!r}")
    return [int(round(x)), int(round(y)), int(round(w)), int(round(h))]


def resolve_regions(regions: list[str], from_debug: str | None = None,
                    rects_json: str | None = None) -> list[dict[str, Any]]:
    """解析并校验所需子区域，返回带 bbox(对角点) 的标注片段。

    任一 region 的 rect 缺失 → 抛 RegionNotAvailableError（调用方非零退出）。
    """
    table = load_rects_source(from_debug, rects_json)
    missing = [r for r in regions if table.get(r) is None]
    if missing:
        raise RegionNotAvailableError(missing, table)
    out = []
    for region in regions:
        x, y, w, h = validate_rect(table[region], region)
        out.append({
            "region": region,
            "rect": [x, y, w, h],
            "bbox": [x, y, x + w, y + h],
        })
    return out


def region_bbox(resolved: list[dict[str, Any]]) -> list[int]:
    """多个子区域的并集对角点 bbox（单区域时即该区域 bbox）。"""
    boxes = [r["bbox"] for r in resolved]
    return [
        min(b[0] for b in boxes),
        min(b[1] for b in boxes),
        max(b[2] for b in boxes),
        max(b[3] for b in boxes),
    ]


def build_annotations(resolved: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """转为 annotate 可直接渲染的标注（与 --devtools-panel 同款：region:true 不计遮挡）。"""
    anns = []
    for item in resolved:
        region = item["region"]
        x, y, w, h = item["rect"]
        anns.append({
            "type": "rect",
            "locate": "coord",
            "bbox": item["bbox"],
            "desc": f"DevTools {REGION_LABELS[region]}({w}x{h} @ {x},{y})",
            "region": True,
        })
    return anns


class RegionNotAvailableError(Exception):
    """rect 缺失：不可猜测兜底，必须报错退出。"""

    def __init__(self, missing: list[str], table: dict[str, Any]) -> None:
        self.missing = missing
        self.table = table
        fields = [REGION_FIELDS[m] for m in missing]
        super().__init__(
            f"{ERR_NOT_AVAILABLE}: 子区域 rect 不可得: {', '.join(missing)}"
            f"（对应字段 {', '.join(fields)} 为 null）")


def error_payload(exc: RegionNotAvailableError) -> dict[str, Any]:
    """REGION_NOT_AVAILABLE 的结构化错误输出。"""
    return {
        "ok": False,
        "error": ERR_NOT_AVAILABLE,
        "message": str(exc),
        "missing_regions": exc.missing,
        "missing_fields": [REGION_FIELDS[m] for m in exc.missing],
        "available": {k: v for k, v in exc.table.items() if v is not None},
        "hint": "禁止猜测/比例兜底；请先在 secbrowser 侧让该子区域可得，"
                "或改用 --rects-json 显式提供 rect。",
    }


def read_json_file(path: str) -> object:
    """调试用：读 JSON 文件（路径必存在）。"""
    if not os.path.isfile(path):
        raise FileNotFoundError(path)
    with open(path, encoding="utf-8-sig") as f:
        return json.load(f)