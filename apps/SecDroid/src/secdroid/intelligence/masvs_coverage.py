# -*- coding: utf-8 -*-
"""MASVS 控制覆盖矩阵（coverage spine · T1 · 智能层）

对外接口（统一 {success,data,error} 三字段）：
  build_coverage_matrix(findings=None, pkg=None)
        -> 输入一轮 findings（每条可带 masvs_control），或 pkg（机械拉 manifest 事实
           再对齐），输出
           {<category>: {control_id: {"covered","findings","base_functions", ...}}, "uncovered": [...]}
  coverage_summary(matrix)
        -> 各控制域覆盖数/总数、整体覆盖率、未覆盖且非 agent_owned 的控制清单
  load_controls(path=None)
        -> 读取 MASVS 控制清单（resources/ 随包发布；带错误文本，不抛异常）

边界：
  - 只做"对齐与统计"，不判定漏洞、不改写 findings、不联网；
  - 覆盖判定纯机械：findings 里 masvs_control == 控制 id 即视为 covered；
  - 控制清单文件缺失/解析失败时如实返回 error，不伪造空矩阵。
"""

import os

from secdroid import config
from secdroid.core import runtime
from secdroid.core.result import fail, ok, wrap_call


def _default_controls_path() -> str:
    """解析顺序（P0-6）：A2_MASVS_CONTROLS_PATH > resources/（随包发布） > data/（旧位置兼容）。"""
    env = os.environ.get("A2_MASVS_CONTROLS_PATH", "").strip()
    if env:
        return env
    bundled = runtime.resource_path("masvs_controls.yaml")
    if bundled.is_file():
        return str(bundled)
    return os.path.join(str(config.DATA_DIR), "masvs_controls.yaml")


DEFAULT_CONTROLS_PATH = _default_controls_path()


def load_controls(path=None):
    """读取控制清单。返回 (controls, error)：失败时 controls=[]、error 为可读文本。"""
    path = path or _default_controls_path()
    if not os.path.isfile(path):
        return [], f"MASVS 控制清单不存在: {path}"
    try:
        import yaml  # 懒加载：缺失时给出明确安装指引，不静默降级
    except ImportError:
        return [], "缺少 PyYAML 依赖，无法解析 MASVS 控制清单（pip install PyYAML）"
    try:
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
    except Exception as e:
        return [], f"MASVS 控制清单解析失败: {type(e).__name__}: {e}"
    if not isinstance(data, dict) or not isinstance(data.get("controls"), list):
        return [], f"MASVS 控制清单结构非法（需 {{controls: [...]}}）: {path}"
    controls = [c for c in data["controls"] if isinstance(c, dict) and c.get("id")]
    if not controls:
        return [], f"MASVS 控制清单为空（无有效 id 条目）: {path}"
    return controls, ""


def load_control_weights(path=None):
    """返回 {control_id: severity_weight}（供批量分诊 risk_score 用）。"""
    controls, err = load_controls(path)
    if err:
        return {}, err
    weights = {}
    for c in controls:
        try:
            w = int(c.get("severity_weight", 1))
        except (TypeError, ValueError):
            w = 1
        weights[str(c.get("id"))] = max(1, min(3, w))
    return weights, ""


def build_coverage_matrix(findings=None, controls_path=None, pkg=None):
    """入参 findings 或 pkg（路由 §T1 约定）：
      - findings: 直接对齐；
      - pkg: 机械组合 get_manifest(pkg) -> manifest_baseline + analyze_exported 的
        事实类 findings 再对齐（无设备/无反编译工具时如实返回 error，不伪造矩阵）；
      - 两者都给: pkg 作为过滤条件（只取该包的条目）。
    """
    return wrap_call(_build_coverage_matrix, findings, controls_path, pkg)


def _manifest_fact_findings(pkg):
    """pkg -> manifest 事实 findings（复用现有底座函数，不新增采集逻辑）。"""
    import secdroid.detection.manifest as m9  # 懒加载，避免包循环
    gm = m9.get_manifest(pkg=pkg)
    if not gm["success"]:
        return [], "get_manifest(pkg={}): {}".format(pkg, gm.get("error", ""))
    mtext = gm["data"].get("manifest_text", "")
    out = []
    bl = m9.manifest_baseline(manifest_text=mtext)
    if bl["success"]:
        out.extend(bl["data"].get("checks", []))
    ex = m9.analyze_exported(manifest_text=mtext)
    if ex["success"]:
        out.extend(ex["data"].get("findings", []))
    for f in out:
        if isinstance(f, dict):
            f.setdefault("pkg", pkg)
    if not out:
        return [], f"manifest 事实为空，无法对齐控制矩阵（pkg={pkg}）"
    return out, ""


def _build_coverage_matrix(findings, controls_path=None, pkg=None):
    if findings is None:
        if not pkg:
            return fail("缺少参数：需提供 findings 或 pkg")
        findings, err = _manifest_fact_findings(pkg)
        if err:
            return fail(err)
    if not isinstance(findings, list):
        return fail(f"findings 必须是 list，实际: {type(findings).__name__}")
    if pkg:
        findings = [f for f in findings if isinstance(f, dict) and f.get("pkg") == pkg]
        if not findings:
            return fail(f"findings 中无 pkg={pkg} 的条目（不做伪造矩阵）")
    controls, err = load_controls(controls_path)
    if err:
        return fail(err)

    # 控制 id -> 该控制命中的 findings（纯机械对齐，不改写 finding 本身）
    by_control = {}
    for f in findings:
        if not isinstance(f, dict):
            continue
        cid = str(f.get("masvs_control") or "").strip()
        if cid:
            by_control.setdefault(cid, []).append(f)

    matrix = {}
    uncovered = []
    for c in controls:
        cid = str(c.get("id"))
        node = {
            "covered": cid in by_control,
            "findings": by_control.get(cid, []),
            "base_functions": list(c.get("base_functions") or []),
            "title": c.get("title", ""),
            "severity_weight": c.get("severity_weight", 1),
            "agent_owned": bool(c.get("agent_owned", False)),
        }
        matrix.setdefault(str(c.get("category", "V?")), {})[cid] = node
        if not node["covered"]:
            uncovered.append(cid)
    # 顶层结构按提示词约定：{category: {control_id: {...}}, "uncovered": [...]}
    matrix["uncovered"] = uncovered
    return ok(matrix)


def coverage_summary(matrix):
    return wrap_call(_coverage_summary, matrix)


def _coverage_summary(matrix):
    if not isinstance(matrix, dict):
        return fail("matrix 必须是 dict（build_coverage_matrix 的输出）")
    by_category = {}
    covered_total = 0
    control_total = 0
    uncovered_ids = [str(x) for x in matrix.get("uncovered", [])]
    nodes = {}
    for key, value in matrix.items():
        if key == "uncovered" or not isinstance(value, dict):
            continue
        if not all(isinstance(v, dict) and "covered" in v for v in value.values()):
            continue  # 跳过非控制域键（防御：分类值必须是 control 节点字典）
        covered = sum(1 for v in value.values() if v.get("covered"))
        by_category[str(key)] = {"covered": covered, "total": len(value)}
        covered_total += covered
        control_total += len(value)
        for cid, node in value.items():
            nodes[str(cid)] = node
    uncovered_agent_owned = [cid for cid in uncovered_ids
                             if nodes.get(cid, {}).get("agent_owned")]
    uncovered_not_agent = [cid for cid in uncovered_ids
                           if not nodes.get(cid, {}).get("agent_owned")]
    rate = round(covered_total / control_total, 4) if control_total else 0.0
    return ok({
        "by_category": by_category,
        "covered_total": covered_total,
        "control_total": control_total,
        "coverage_rate": rate,
        "uncovered": uncovered_not_agent,
        "agent_owned_pending": uncovered_agent_owned,
        "note": "覆盖率 = 有 finding 对齐的控制数 / 控制总数；"
                "uncovered 不含 agent_owned（由上层 Agent 人工处理）",
    })
