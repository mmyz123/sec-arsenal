# -*- coding: utf-8 -*-
"""ui.util — 叶子几何/文本工具（无 ui 内部依赖，input/nodes 共用）。

（S6 拆分自 modules/device/ui.py；函数体原样迁移。）
"""

def _parse_bounds(bounds) -> tuple:
    """
    机械解析 bounds 参数 -> (x1, y1, x2, y2)。
    接受 list/tuple [x1,y1,x2,y2]；也可接受 uiautomator 字符串 "[x1,y1][x2,y2]"。
    非法输入直接抛 ValueError（转成标准 error 返回）。
    """
    if isinstance(bounds, str):
        s = bounds.replace("][", ",").strip("[]")
        vals = [int(v) for v in s.split(",")]
        if len(vals) != 4:
            raise ValueError(f"bounds 字符串格式非法: {bounds}")
        return tuple(vals)
    vals = list(bounds)
    if len(vals) != 4:
        raise ValueError(f"bounds 必须是 [x1,y1,x2,y2] 四元组，收到: {bounds}")
    return tuple(int(v) for v in vals)


def _center_of(x1, y1, x2, y2) -> tuple:
    """机械计算矩形中心点（向下取整，与 uiautomator dump 的坐标系一致）。"""
    return (x1 + x2) // 2, (y1 + y2) // 2
