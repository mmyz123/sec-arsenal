# -*- coding: utf-8 -*-
"""编排层（智能层核心）—— M4-S7 由单文件 orchestrator.py 拆分为 orchestration 子包。

对外（全部返回统一标准结构 {"success","data","error"}）：
    plan_target / audit_apk / audit_apk_dynamic / auto_audit / batch_audit

模块布局：
    common.py         共享原语（severity/去重/组件归一/next-steps/串槽/授权登记）
    static_audit.py   静态编排（plan_target + audit_apk）
    dynamic_audit.py  动态编排（audit_apk_dynamic + 动态覆盖 + logcat）
    batch.py          批量/自动编排（batch_audit 多设备分槽 + auto_audit 串联）

兼容性：
    - 兼容入口 modules.orchestrator 为 shim（显式含私有名），旧导入全部可用；
    - 被测试替换的 `_audit_apk` 规范定义点 = static_audit 模块；batch 内经
      `_st._audit_apk` 活引用（模块属性），替换定义模块全局即对
      batch_audit / auto_audit 生效。
"""

from .batch import (  # noqa: F401
    _auto_audit,
    _batch_audit,
    auto_audit,
    batch_audit,
)
from .common import (  # noqa: F401
    _SEV_ORDER,
    _SRC_PKG_RE,
    SEVERITY,
    _anti_critical_warnings,
    _apply_saved_serial,
    _coverage_fields,
    _dedup,
    _derive_next_steps,
    _finding,
    _norm_component,
    _register_authorized_target,
)
from .dynamic_audit import (  # noqa: F401
    _audit_apk_dynamic,
    _dynamic_coverage,
    _m_logcat,
    audit_apk_dynamic,
)
from .static_audit import (  # noqa: F401
    _audit_apk,
    _plan_target,
    audit_apk,
    plan_target,
)

__all__ = [
    "audit_apk",
    "audit_apk_dynamic",
    "auto_audit",
    "batch_audit",
    "plan_target",
]
