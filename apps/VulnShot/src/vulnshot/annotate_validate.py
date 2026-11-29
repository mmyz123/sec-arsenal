#!/usr/bin/env python3
"""annotate_validate.py - split from annotate.py (R20): annotation schema validation.

validate_annotations + coordinate field checks + type/locate whitelists.
Re-exported by annotate.py (annotate.validate_annotations is public API).
"""
# ── P1-14: schema 前置校验 ──
_VALID_TYPES = {
    "rect", "ellipse", "arrow", "line", "highlight", "mosaic", "blur",
    "text", "badge", "crop", "pointer", "freeform", "zoom",
}
_VALID_LOCATE = {"coord", "line", "text"}
# 任务 A：可用于渲染的几何字段（缺 locate 时至少要有一个，否则渲染器静默跳过）
_GEOMETRY_FIELDS = ("bbox", "point", "points", "tail", "tip", "rect",
                    "x0", "y0", "x1", "y1", "y", "line")
# 任务 T4：坐标系几何字段（有其一即可把 locate 自动定为 coord，渲染器 _resolve_bbox 按 coord 直读）
_COORD_GEOM_FIELDS = ("bbox", "point", "points", "tail", "tip", "rect")
# 任务 T4：最近一次 validate_annotations 的自动修复记录（info 级，annotate 注入结果 JSON）
AUTO_FIXES: list[dict[str, str]] = []


def _has_geometry(ann):
    return any(k in ann for k in _GEOMETRY_FIELDS)


def _auto_fix_locate(ann, old, line_num):
    """T4: 含坐标几何但缺/错 locate → 自动补 coord（记 info，不报错）。"""
    ann["locate"] = "coord"
    AUTO_FIXES.append({"line": line_num, "field": "locate", "from": old,
                       "to": "coord", "problem": "含几何字段但缺/错 locate，已自动补 coord"})


def validate_annotations(annotations):
    """校验 annotations 每项的必填字段与枚举值。

    T4 语义：缺 locate 或 locate 非法但带坐标几何 → 自动补 locate:"coord"（info 记入
    AUTO_FIXES，不报错）；仅当既无 locate 也无任何几何字段才报错。
    Returns:
        list: [{"line":N, "field":str, "problem":str}] 空列表=通过
    """
    del AUTO_FIXES[:]
    errors = []
    if not isinstance(annotations, list):
        return [{"line": 0, "field": "root", "problem": "annotations 不是数组"}]

    for idx, ann in enumerate(annotations):
        line_num = idx + 1
        if not isinstance(ann, dict):
            errors.append({"line": line_num, "field": "root", "problem": "元素不是对象"})
            continue

        # type 必填且合法
        ann_type = ann.get("type")
        if not ann_type:
            errors.append({"line": line_num, "field": "type", "problem": "缺少 type 字段"})
        elif ann_type not in _VALID_TYPES:
            errors.append({"line": line_num, "field": "type", "problem": f"无效类型: {ann_type}"})

        # locate 可选：缺省不强制（向后兼容老标注）。
        # T4：带坐标几何 → 缺/错 locate 自动补 "coord"（info 级）；
        #     无坐标几何的非法 locate 仍报错（保持任务 A 对纯笔误的拦截）；
        #     仅当既无 locate 也无任何几何字段才 block（任务 A 原语义）。
        locate = ann.get("locate")
        if isinstance(locate, dict):
            pass  # A7: declarative selector dict - validated at render time
        elif locate is not None and locate not in _VALID_LOCATE:
            if ann_type in _VALID_TYPES and any(k in ann for k in _COORD_GEOM_FIELDS):
                _auto_fix_locate(ann, locate, line_num)
                locate = ann["locate"]
            else:
                errors.append({"line": line_num, "field": "locate", "problem": f"无效 locate: {locate}"})
        elif locate is None and ann_type in _VALID_TYPES and any(k in ann for k in _COORD_GEOM_FIELDS):
            _auto_fix_locate(ann, None, line_num)
            locate = ann["locate"]

        # 任务 A（P0）：既无 locate 也无任何几何字段 → 校验阶段 block
        # （T4 后：带坐标几何的缺 locate 已在上方自动补 coord，不再落到这里）
        if locate is None and ann_type in _VALID_TYPES and not _has_geometry(ann):
            errors.append({"line": line_num, "field": "locate", "problem": "缺少 locate 或坐标字段"})

        # coord mode validation (skip for dict locate - resolved at render time)
        if locate == "coord":
            _validate_coord_fields(ann, ann_type, line_num, errors)

        # line 模式必填 y 或 line
        if locate == "line" and "y" not in ann and "line" not in ann:
            errors.append({"line": line_num, "field": "y/line", "problem": "line 模式缺少 y 或 line"})

        # text 模式必填 target
        if locate == "text" and "target" not in ann:
            errors.append({"line": line_num, "field": "target", "problem": "text 模式缺少 target"})

        # text/badge 类型必填 content/num
        if ann_type == "text" and "content" not in ann:
            errors.append({"line": line_num, "field": "content", "problem": "text 类型缺少 content"})
        if ann_type == "badge" and "num" not in ann:
            errors.append({"line": line_num, "field": "num", "problem": "badge 类型缺少 num"})

        # color 格式校验
        if "color" in ann:
            c = ann["color"]
            if not isinstance(c, str) or not c.startswith("#") or len(c) != 7:
                errors.append({"line": line_num, "field": "color", "problem": f"color 格式非 #RRGGBB: {c}"})

    return errors


def _validate_coord_fields(ann, ann_type, line_num, errors):
    """coord 模式各类型的必填字段校验。"""
    if ann_type in ("rect", "ellipse", "highlight", "mosaic", "blur"):
        if "bbox" not in ann:
            errors.append({"line": line_num, "field": "bbox", "problem": f"{ann_type}(coord) 缺少 bbox"})
        elif not isinstance(ann["bbox"], list) or len(ann["bbox"]) != 4:
            errors.append({"line": line_num, "field": "bbox", "problem": "bbox 需要 [x0,y0,x1,y1]"})
    elif ann_type == "arrow":
        if "point" not in ann and "tail" not in ann:
            errors.append({"line": line_num, "field": "point/tail", "problem": "arrow(coord) 缺少 point 或 tail/tip"})
    elif ann_type in ("text", "badge"):
        if "point" not in ann:
            errors.append({"line": line_num, "field": "point", "problem": f"{ann_type}(coord) 缺少 point"})
    elif ann_type == "crop":
        if "rect" not in ann:
            errors.append({"line": line_num, "field": "rect", "problem": "crop(coord) 缺少 rect"})
    elif ann_type == "pointer":
        if "point" not in ann:
            errors.append({"line": line_num, "field": "point", "problem": "pointer(coord) 缺少 point"})
    elif ann_type == "freeform":
        if "points" not in ann or not isinstance(ann["points"], list) or len(ann["points"]) < 3:
            errors.append({"line": line_num, "field": "points", "problem": "freeform 需要至少3个点"})
    elif ann_type == "line":
        if "bbox" not in ann and "point" not in ann and "y" not in ann and "line" not in ann:
            errors.append({"line": line_num, "field": "bbox/point/y/line",
                           "problem": "line(coord) 缺少 bbox/point/y/line"})
    elif ann_type == "zoom":
        if "bbox" not in ann:
            errors.append({"line": line_num, "field": "bbox", "problem": "zoom(coord) 缺少 bbox"})
        elif not isinstance(ann["bbox"], list) or len(ann["bbox"]) != 4:
            errors.append({"line": line_num, "field": "bbox", "problem": "zoom bbox 需要 [x0,y0,x1,y1]"})
