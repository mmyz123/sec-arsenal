# -*- coding: utf-8 -*-
"""fingerprint layer 的公共构造原语（P6 拆分产物）。

`err_layer` 被多个检测层共用（L1/L2/L3/L4/L5/L6/L7），单独成模块避免
"检测层互相 import 只为拿一个错误层构造函数"的循环依赖。
"""

__all__ = ["err_layer", "ERR_CONFIDENCE"]

# 单层扫描异常时错误层的置信度：异常不代表"没有这个东西"，只代表"没测出来"
ERR_CONFIDENCE = "low"


def err_layer(layer_type, exception):
    """构造扫描异常错误层（单层异常不中断整体）。"""
    return {"type": layer_type, "name": "_error", "version": "",
            "confidence": ERR_CONFIDENCE, "evidence": [str(exception)]}
