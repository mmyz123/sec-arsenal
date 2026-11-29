# -*- coding: utf-8 -*-
"""
A2 底座工具 —— 全部底层模块统一出口
====================================

import secdroid 后即可直接调用全部底层函数（Python 函数模式）：

    from secdroid import modules
    r = modules.get_device_status()
    r = modules.install_apk(r"D:\\apps\\demo.apk")
    r = modules.get_ui_tree()

所有函数返回统一标准结构 {"success": bool, "data": any, "error": "文本"}。
"""

# S9 后本文件即包 secdroid 的 __init__（绝对导入 secdroid.*）；
import secdroid.intelligence.ai_triage as m16_ai  # 别名，避免与 ai_triage 函数名冲突
from secdroid import orchestration as orchestrator
from secdroid.collection import backup as collection_backup
from secdroid.collection import filesystem, frida, logcat, traffic
from secdroid.collection import filesystem as collection_filesystem
from secdroid.collection import provider_probe as testing_provider_probe
from secdroid.collection import repack as collection_repack
from secdroid.detection import crypto, manifest, network, privacy, static, storage, webview
from secdroid.detection import manifest as detection_manifest
from secdroid.detection import masvs_checks as _masvs_checks
from secdroid.detection import patterns as detection_patterns
from secdroid.detection import secrets as detection_secrets
from secdroid.detection import static as detection_static
from secdroid.detection import webview as detection_webview
from secdroid.device import intent, lifecycle, ui
from secdroid.intelligence import batch_triage as _batch_triage
from secdroid.intelligence import custom_rules as _custom_rules
from secdroid.intelligence import cve_match, explore, verify
from secdroid.intelligence import explore as intelligence_explore
from secdroid.intelligence import masvs_coverage as _masvs_cov

# ---- 模拟器与 APP 生命周期 ----
install_apk = lifecycle.install_apk
reset_app = lifecycle.reset_app
start_app = lifecycle.start_app
stop_app = lifecycle.stop_app
get_device_status = lifecycle.get_device_status

# ---- UI 交互与视觉采集 ----
get_ui_tree = ui.get_ui_tree
take_screenshot = ui.take_screenshot
click = ui.click
input_text = ui.input_text
press_back = ui.press_back
press_home = ui.press_home
swipe = ui.swipe
gesture_start = ui.gesture_start
gesture_move = ui.gesture_move
gesture_end = ui.gesture_end
long_press_drag = ui.long_press_drag
wait_for = ui.wait_for
wait_for_text = ui.wait_for_text
wait_for_idle = ui.wait_for_idle
find_nodes = ui.find_nodes
get_node_text = ui.get_node_text
assert_no_text = ui.assert_no_text
tap_text = ui.tap_text
dump_flutter_semantics = ui.dump_flutter_semantics

# ---- IPC 组件攻击接口 ----
send_intent = intent.send_intent
build_am_args = intent.build_am_args
build_am_command = intent.build_am_command

# ---- 应用文件系统采集 ----
list_app_files = filesystem.list_app_files
read_file = filesystem.read_file

# ---- Frida 动态运行时 ----
frida_exec_script = frida.frida_exec_script
frida_stop = frida.frida_stop
frida_get_logs = frida.frida_get_logs
frida_status = frida.frida_status

# ---- 网络流量抓包 / 改包 / 重放 ----
proxy_start = traffic.proxy_start
proxy_stop = traffic.proxy_stop
get_traffic = traffic.get_traffic
set_device_proxy = traffic.set_device_proxy
clear_device_proxy = traffic.clear_device_proxy
get_proxy_status = traffic.get_proxy_status
push_ca_cert = traffic.push_ca_cert
proxy_rewrite_start = traffic.proxy_rewrite_start
set_rewrite_rules = traffic.set_rewrite_rules
get_rewrite_rules = traffic.get_rewrite_rules
replay_request = traffic.replay_request
replay_flow = traffic.replay_flow

# ---- 日志采集 ----
get_logcat = logcat.get_logcat
clear_logcat = logcat.clear_logcat

# ---- APK 静态原始解析（含扩展：指纹/多引擎/XAPK/API扫描/Kotlin恢复） ----
decompile_raw = static.decompile_raw
fingerprint_apk = static.fingerprint_apk
extract_api_calls = static.extract_api_calls
recover_kotlin_names = static.recover_kotlin_names

# ---- Manifest / 组件暴露分析（智能层） ----
get_manifest = manifest.get_manifest
analyze_exported = manifest.analyze_exported
list_deeplinks = manifest.list_deeplinks
find_provider_traversal = manifest.find_provider_traversal
find_provider_sqli = manifest.find_provider_sqli
find_broadcast_risk = manifest.find_broadcast_risk

# ---- 不安全存储检测（智能层 · P1） ----
detect_insecure_storage = storage.detect_insecure_storage

# ---- WebView / JSBridge 检测（智能层 · P1） ----
detect_webview_issues = webview.detect_webview_issues

# ---- 明文传输/证书缺失检测（智能层 · P1） ----
detect_cleartext = network.detect_cleartext

# ---- 加密误用检测（智能层 · P1） ----
detect_crypto_misuse = crypto.detect_crypto_misuse
frida_cipher_hook_script = crypto.frida_cipher_hook_script

# ---- 权限与隐私合规检测（智能层 · P1） ----
detect_overprivilege = privacy.detect_overprivilege

# ---- 自动探索与绕过脚本库（智能层 · P2） ----
ui_crawl = explore.ui_crawl
fuzz_intent = explore.fuzz_intent
fuzz_deeplink = explore.fuzz_deeplink
frida_ssl_pinning_bypass_script = explore.frida_ssl_pinning_bypass_script
frida_root_bypass_script = explore.frida_root_bypass_script
frida_ssl_pinning_bypass = explore.frida_ssl_pinning_bypass
frida_root_bypass = explore.frida_root_bypass
deeplink_param_injection = explore.deeplink_param_injection

# ---- 新增检测/实测能力（按功能挂载） ----
detect_hardcoded_secrets = detection_secrets.detect_hardcoded_secrets
manifest_baseline = detection_manifest.manifest_baseline
detect_packer = detection_static.detect_packer
collect_endpoints = detection_static.collect_endpoints
provider_query = testing_provider_probe.provider_query
provider_injection_test = testing_provider_probe.provider_injection_test
repack_apk = collection_repack.repack_apk
dump_sqlite = collection_filesystem.dump_sqlite
fuzz_crash_monitor = intelligence_explore.fuzz_crash_monitor
broadcast_leak_test = intelligence_explore.broadcast_leak_test
watch_sensitive_logcat = logcat.watch_sensitive_logcat
frida_secrets_dump_script = crypto.frida_secrets_dump_script
scan_vuln_patterns = detection_patterns.scan_vuln_patterns
webview_deep_audit = detection_webview.webview_deep_audit
backup_extract = collection_backup.backup_extract
enumerate_jni_symbols = detection_webview.enumerate_jni_symbols

# ---- 设备自愈与模拟器管理 ----
from secdroid.core import adb as _core_adb
from secdroid.core import emulator as _core_emulator

reconnect_adb = _core_adb.reconnect
mumu_status = _core_emulator.mumu_status
mumu_launch = _core_emulator.mumu_launch

# ---- 支撑层：CVE 关联 / AI 推理 ----
match_cve = cve_match.match_cve
ai_triage = m16_ai.ai_triage
ai_summarize = m16_ai.ai_summarize
verify_entry = verify.verify_entry
verify_findings = verify.verify_findings

# ---- MASVS 覆盖矩阵 / 目录批量分诊（T1/T4） ----
build_coverage_matrix = _masvs_cov.build_coverage_matrix
coverage_summary = _masvs_cov.coverage_summary
load_control_weights = _masvs_cov.load_control_weights
scan_directory = _batch_triage.scan_directory

# ---- MASVS 补齐检查 / 自定义规则引擎（T5） ----
detect_ui_privacy = _masvs_checks.detect_ui_privacy
detect_log_leaks = _masvs_checks.detect_log_leaks
detect_code_injection = _masvs_checks.detect_code_injection
detect_network_security = _masvs_checks.detect_network_security
run_custom_rules = _custom_rules.run_custom_rules

# ---- 反分析姿态检测（anti_analysis · T1） ----
from secdroid.detection import anti_analysis as _anti_analysis  # noqa: E402

detect_anti_analysis = _anti_analysis.detect_anti_analysis
collect_anti_signals = _anti_analysis.collect_anti_signals  # T3 设备侧只读采集

# ---- 编排层（智能层核心） ----
plan_target = orchestrator.plan_target
audit_apk = orchestrator.audit_apk
audit_apk_dynamic = orchestrator.audit_apk_dynamic
auto_audit = orchestrator.auto_audit
batch_audit = orchestrator.batch_audit

# 显式导出清单（P1-8）：白名单取代动态 globals() 扫描——
# 可被静态审计、被 S9 src 迁移与打包 hidden-import 机械引用；
# 新增导出必须同步此表（tests/test_perf_guards.py::TestSecdroidAllPinned 钉住一致性）。
__all__ = sorted([
    # 模拟器与 APP 生命周期
    "install_apk", "reset_app", "start_app", "stop_app", "get_device_status",
    # UI 交互与视觉采集
    "get_ui_tree", "take_screenshot", "click", "input_text", "press_back",
    "press_home", "swipe", "gesture_start", "gesture_move", "gesture_end",
    "long_press_drag", "wait_for", "wait_for_text", "wait_for_idle",
    "find_nodes", "get_node_text", "assert_no_text", "tap_text",
    "dump_flutter_semantics",
    # IPC 组件攻击接口
    "send_intent", "build_am_args", "build_am_command",
    # 应用文件系统采集
    "list_app_files", "read_file",
    # Frida 动态运行时
    "frida_exec_script", "frida_stop", "frida_get_logs", "frida_status",
    # 网络流量抓包 / 改包 / 重放
    "proxy_start", "proxy_stop", "get_traffic", "set_device_proxy",
    "clear_device_proxy", "get_proxy_status", "push_ca_cert",
    "proxy_rewrite_start", "set_rewrite_rules", "get_rewrite_rules",
    "replay_request", "replay_flow",
    # 日志采集
    "get_logcat", "clear_logcat",
    # APK 静态原始解析
    "decompile_raw", "fingerprint_apk", "extract_api_calls", "recover_kotlin_names",
    # Manifest / 组件暴露分析
    "get_manifest", "analyze_exported", "list_deeplinks",
    "find_provider_traversal", "find_provider_sqli", "find_broadcast_risk",
    # 不安全存储 / WebView / 明文传输 / 加密误用 / 权限合规
    "detect_insecure_storage", "detect_webview_issues", "detect_cleartext",
    "detect_crypto_misuse", "frida_cipher_hook_script", "detect_overprivilege",
    # 自动探索与绕过脚本库
    "ui_crawl", "fuzz_intent", "fuzz_deeplink",
    "frida_ssl_pinning_bypass_script", "frida_root_bypass_script",
    "frida_ssl_pinning_bypass", "frida_root_bypass", "deeplink_param_injection",
    # 新增检测/实测能力
    "detect_hardcoded_secrets", "manifest_baseline", "detect_packer",
    "collect_endpoints", "provider_query", "provider_injection_test",
    "repack_apk", "dump_sqlite", "fuzz_crash_monitor", "broadcast_leak_test",
    "watch_sensitive_logcat", "frida_secrets_dump_script", "scan_vuln_patterns",
    "webview_deep_audit", "backup_extract", "enumerate_jni_symbols",
    # 设备自愈与模拟器管理
    "reconnect_adb", "mumu_status", "mumu_launch",
    # CVE 关联 / AI 推理 / 验证
    "match_cve", "ai_triage", "ai_summarize", "verify_entry", "verify_findings",
    # MASVS 覆盖矩阵 / 目录批量分诊
    "build_coverage_matrix", "coverage_summary", "load_control_weights",
    "scan_directory",
    # MASVS 补齐检查 / 自定义规则引擎
    "detect_ui_privacy", "detect_log_leaks", "detect_code_injection",
    "detect_network_security", "run_custom_rules",
    # 反分析姿态检测
    "detect_anti_analysis", "collect_anti_signals",
    # 编排层
    "plan_target", "audit_apk", "audit_apk_dynamic", "auto_audit", "batch_audit",
])


def _ensure_secars_on_path():
    """Make the shared secars core importable from a source checkout."""
    import os as _os
    import sys as _sys
    _cur = _os.path.dirname(_os.path.abspath(__file__))
    for _ in range(8):
        _cand = _os.path.join(_cur, "src")
        if _os.path.isdir(_os.path.join(_cand, "secars")):
            if _cand not in _sys.path:
                _sys.path.insert(0, _cand)
            return
        _parent = _os.path.dirname(_cur)
        if _parent == _cur:
            break
        _cur = _parent


_ensure_secars_on_path()
