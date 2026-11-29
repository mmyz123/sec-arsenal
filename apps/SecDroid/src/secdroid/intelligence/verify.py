# -*- coding: utf-8 -*-
"""主动验证闭环（智能层 · v4 顶层）

对外接口：
  verify_entry(entry, options=None)
        -> 对单个入口型发现(exported_component/deeplink_surface)做 detect->fuzz->observe->confirm：
           1) 用 m15.fuzz_intent / fuzz_deeplink 生成载荷（纯函数已就绪）
           2) 经 m3.send_intent 真实下发（需设备）
           3) 采集 m7.get_logcat / m6.get_traffic / 崩溃信号
           4) 若日志/流量出现敏感数据外发或异常 => confirmed=True + 证据
  verify_findings(findings, options=None)
        -> 批量对 confidence>=medium 的入口做主动确认，回写 confirmed 字段。

边界：无设备时跳过并记 info（不伪造 success）；外部依赖惰性 import；统一三字段。
"""

from secdroid.core.logger import get_logger
from secdroid.core.result import fail, ok, wrap_call

_log = get_logger("intelligence.verify")

ENTRY_TYPES = {"exported_component", "deeplink_surface", "fuzz_intent", "fuzz_deeplink"}
_OBS_KEYWORDS = ("password", "token", "secret", "auth_token", "cookie",
                 "session", "authorization", "pin", "imei", "android_id")


def _device_ready(serial=None):
    """机械探测设备就绪：adb 能确定 serial 即就绪，无法确定（无设备）则不就绪。
    （原实现检查 get_device_status 的 data.adb_connected 字段——该字段并不存在，
    导致主动验证闭环恒被跳过，属静默失效，已修复。）"""
    try:
        from secdroid.core import adb as _adb
        return bool(_adb.get_serial(serial))
    except Exception:
        return False


def _gen_payloads(entry):
    """返回 [(kind, payload_dict)]。"""
    t = entry.get("type")
    comp = entry.get("component", "")
    out = []
    try:
        import secdroid.intelligence.explore as m15
        if t in ("exported_component", "fuzz_intent"):
            # 兼容编排层组件形态："type:com.pkg.Cls"（B1 全限定名）/ "com.pkg/.Cls"（旧形态）
            # 先剥离 type: 前缀（避免相对类名形态 "type:pkg/.Cls" 把前缀泄漏进 pkg 段）
            base = comp.split(":", 1)[1] if (comp and ":" in comp) else (comp or "")
            comp_name = base.split("/")[-1] if base else ""
            if "/" in base and comp_name.startswith("."):
                pkg = base.split("/")[0]
                comp_name = pkg + comp_name
            # am -n 只接受 pkg/cls 斜杠形态（裸 FQN 会 "Bad component name"）：
            # 统一补成 "pkg_head/FQN"（如 com.x.Main -> com.x/com.x.Main）
            if comp_name and "/" not in comp_name and "." in comp_name:
                comp_name = "{}/{}".format(comp_name.rsplit(".", 1)[0], comp_name)
            for cfg in m15.fuzz_intent(comp_name).get("data", {}).get("intents", []):
                out.append(("intent", cfg))
        if t in ("deeplink_surface", "fuzz_deeplink"):
            dl = (entry.get("evidence") or [])
            if isinstance(dl, list):
                dl = dl[0] if dl else ""
            elif isinstance(dl, dict):
                dl = dl.get("deeplink", "")
            for u in m15.fuzz_deeplink(str(dl)).get("data", {}).get("deeplinks", []):
                out.append(("deeplink", {"action": "android.intent.action.VIEW",
                                         "data": u, "categories": ["android.intent.category.BROWSABLE"]}))
    except Exception as e:
        # 载荷生成失败时返回已生成部分；记录日志，避免"0 载荷"被误读为无需验证
        _log.warning("验证载荷生成异常 type=%s component=%s: %s", t, comp, e)
    return out


def _observe(serial=None):
    """采集日志/流量，返回 (leak:bool, evidence:list, degraded:list)。"""
    evidence = []
    degraded = []
    try:
        import secdroid.collection.traffic as m6
        tr = m6.get_traffic(incremental=True, serial=serial)
        if tr.get("success"):
            for e in tr["data"].get("entries", [])[:50]:
                blob = json_blob(e)
                if any(k in blob.lower() for k in _OBS_KEYWORDS):
                    evidence.append("traffic:{}".format(e.get("url", "")[:80]))
        else:
            degraded.append("流量采集失败: {}".format(tr.get("error", "")))
    except Exception as e:
        degraded.append(f"流量采集异常: {type(e).__name__}: {e}")
        _log.warning("主动验证流量采集异常", exc_info=True)
    try:
        import secdroid.collection.logcat as m7
        lc = m7.get_logcat(incremental=True, serial=serial)
        if lc.get("success"):
            for line in lc["data"].get("lines", [])[:200]:
                if any(k in line.lower() for k in _OBS_KEYWORDS):
                    evidence.append(f"logcat:{line.strip()[:80]}")
                    break
        else:
            degraded.append("日志采集失败: {}".format(lc.get("error", "")))
    except Exception as e:
        degraded.append(f"日志采集异常: {type(e).__name__}: {e}")
        _log.warning("主动验证日志采集异常", exc_info=True)
    return bool(evidence), evidence, degraded


def json_blob(e):
    try:
        import json as _j
        return _j.dumps(e, ensure_ascii=False)
    except Exception:
        return str(e)


def verify_entry(entry, options=None):
    return wrap_call(_verify_entry, entry, options)


def _verify_entry(entry, options):
    if entry.get("type") not in ENTRY_TYPES:
        return ok({"confirmed": None, "skipped": True,
                   "note": "非入口型发现，无需主动验证"})
    serial = (options or {}).get("serial")
    if not _device_ready(serial=serial):
        return ok({"confirmed": False, "skipped": True,
                   "note": "无设备/adb 不可达，跳过主动验证（不伪造结果）"})
    try:
        import secdroid.device.intent as m3
        payloads = _gen_payloads(entry)
        sent = 0
        for _kind, cfg in payloads:
            r = m3.send_intent(cfg, serial=serial)
            sent += 1 if r.get("success") else 0
        leak, ev, obs_degraded = _observe(serial=serial)
        note = "下发 {} 个载荷，{}".format(
            sent, "观测到疑似敏感数据外发" if leak else "未见确认性泄漏")
        if obs_degraded:
            note += "；观测降级: {}".format("; ".join(obs_degraded))
        return ok({
            "confirmed": leak,
            "skipped": False,
            "sent": sent,
            "evidence": ev[:5],
            "degraded": obs_degraded,
            "note": note,
        })
    except Exception as e:
        return ok({"confirmed": False, "skipped": True,
                   "note": f"主动验证异常(已跳过): {e}"})


def verify_findings(findings, options=None):
    return wrap_call(_verify_findings, findings, options)


def _verify_findings(findings, options):
    if not isinstance(findings, list):
        return fail("findings 必须是 list")
    out = []
    for f in findings:
        if f.get("type") in ENTRY_TYPES and f.get("confidence") in ("medium", "high", None):
            r = verify_entry(f, options)
            if r.get("success"):
                f = dict(f)
                f["confirmed"] = r["data"].get("confirmed")
                # 闭环可观测性：把载荷下发情况与观测证据回写到 finding（供上层报告引用）
                f["verify_sent"] = r["data"].get("sent")
                f["verify_note"] = r["data"].get("note", "")
                f["verify_evidence"] = r["data"].get("evidence", [])
                if r["data"].get("degraded"):
                    f["verify_degraded"] = r["data"]["degraded"]
                if r["data"].get("confirmed") is True and f.get("severity") not in ("critical", "high"):
                    f["severity"] = "high"  # true positive 升级
                if r["data"].get("confirmed") is False and f.get("confidence") == "low":
                    f["confidence"] = "low"
        out.append(f)
    return ok({"findings": out, "count": len(out)})
