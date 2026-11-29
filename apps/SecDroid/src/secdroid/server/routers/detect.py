# -*- coding: utf-8 -*-
"""检测类路由集合（S5 拆分自 app.py）：存储/WebView/网络/加密/隐私/模式/secrets/JNI/反分析。"""
from typing import Any

from fastapi import APIRouter, Body

from secdroid.collection import provider_probe as m_probe
from secdroid.detection import anti_analysis as m_anti
from secdroid.detection import crypto as m13
from secdroid.detection import masvs_checks as m_checks
from secdroid.detection import network as m12
from secdroid.detection import patterns as m_patterns
from secdroid.detection import privacy as m14
from secdroid.detection import secrets as m_secrets
from secdroid.detection import storage as m10
from secdroid.detection import webview as m11
from secdroid.server.deps import _call

router = APIRouter()


# --- 不安全存储 ---
@router.post("/detect/insecure_storage", summary="扫描明文 token/密码/PII（files 离线注入 或 pkg 走设备采集）")
def insecure_storage(body: dict[str, Any] = Body(default={})):
    """body: {pkg?|files?:[{path,content, serial?}]}"""
    return _call(m10.detect_insecure_storage, body)


# --- WebView / JSBridge ---
@router.post("/detect/webview_issues", summary="扫描源码里的 WebView 风险 API（addJavascriptInterface 等）")
def webview_issues(body: dict[str, Any] = Body(default={})):
    """body: {pkg?|sources_dir?|files?:[{path,content}]}"""
    return _call(m11.detect_webview_issues, body)


@router.post("/detection/webview_deep", summary="WebView 深化：JS桥方法枚举/PoC生成/onReceivedSslError")
def detection_webview_deep(body: dict[str, Any] = Body(default={})):
    """body: {sources_dir, gen_poc?}"""
    return _call(m11.webview_deep_audit, body)


@router.post("/detection/jni_symbols", summary="JNI 导出符号枚举（lib/*.so 内 Java_ 符号）")
def detection_jni(body: dict[str, Any] = Body(default={})):
    """body: {apk_path}"""
    return _call(m11.enumerate_jni_symbols, body)


# --- 明文传输 ---
@router.post("/detect/cleartext", summary="明文传输/证书缺失：抓包(HTTP)+静态(usesCleartextTraffic/HostnameVerifier)")
def cleartext(body: dict[str, Any] = Body(default={})):
    """body: {pkg?, traffic?, sources_dir?, manifest_text?}"""
    return _call(m12.detect_cleartext, body)


# --- 加密误用 ---
@router.post("/detect/crypto_misuse", summary="扫描弱算法/ECB/硬编码密钥/弱随机")
def crypto_misuse(body: dict[str, Any] = Body(default={})):
    """body: {pkg?, sources_dir?}"""
    return _call(m13.detect_crypto_misuse, body)


@router.post("/detect/crypto_hook_script", summary="返回 Frida 加密 hook 脚本模板（不直接执行）")
def crypto_hook_script(body: dict[str, Any] = Body(default={})):
    """body: {}"""
    return _call(m13.frida_cipher_hook_script, body)


@router.post("/detect/secrets_dump_script", summary="返回 Frida 密钥抓取脚本模板（纯函数）")
def secrets_dump_script(body: dict[str, Any] = Body(default={})):
    """body: {}"""
    return _call(m13.frida_secrets_dump_script, body)


# --- 权限与隐私 ---
@router.post("/detect/overprivilege", summary="权限 vs 行为关联：过度申请/敏感数据外发")
def overprivilege(body: dict[str, Any] = Body(default={})):
    """body: {pkg?, manifest_text?, traffic?, logcat?, sources_dir?}"""
    return _call(m14.detect_overprivilege, body)


# --- MASVS 补齐静态检查 ---
@router.post("/detect/ui_privacy", summary="UI 隐私检查：FLAG_SECURE 缺失 / 剪贴板 / 键盘缓存 inputType")
def ui_privacy(body: dict[str, Any] = Body(default={})):
    """body: {sources_dir?|files?:[{path,content}]}"""
    return _call(m_checks.detect_ui_privacy, body)


@router.post("/detect/log_leaks", summary="敏感日志泄露：Log.v/d/i/w/e / System.out / logger 且邻近 password/token")
def log_leaks(body: dict[str, Any] = Body(default={})):
    """body: {sources_dir?|files?:[{path,content}]}"""
    return _call(m_checks.detect_log_leaks, body)


@router.post("/detect/code_injection", summary="代码注入/RCE：Runtime.exec / JS 动态执行 / Fragment 注入 / 隐式 Intent")
def code_injection(body: dict[str, Any] = Body(default={})):
    """body: {sources_dir?|files?:[{path,content}]}"""
    return _call(m_checks.detect_code_injection, body)


@router.post("/detect/network_security", summary="网络安全细节：getInsecure / HostnameVerifier 放行 / SSL 错误 proceed / ProviderInstaller")
def network_security(body: dict[str, Any] = Body(default={})):
    """body: {sources_dir?|files?:[{path,content}]}"""
    return _call(m_checks.detect_network_security, body)


# --- 反分析 ---
@router.post("/detect/anti_analysis", summary="反分析姿态检测：模拟器/root/反调试/反Frida/完整性/时序炸弹（静态机械命中，纯提示）")
def anti_analysis(body: dict[str, Any] = Body(default={})):
    """body: {sources_dir?|files?:[{path,content}]|manifest_text?}  六大类各聚合一条 finding，带 confidence/exploit_note"""
    return _call(m_anti.detect_anti_analysis, body)


@router.post("/detect/anti_analysis_device", summary="反分析设备侧只读交叉验证：TracerPid / maps frida 残留 / 端口 27042（纯采集，不注入不绕过）")
def anti_analysis_device(body: dict[str, Any] = Body(default={})):
    """body: {pkg: str, serial?: str}  进程未运行/字段不可读时如实标注（null + errors），不编造"""
    return _call(m_anti.collect_anti_signals, body)


# --- secrets / 模式 ---
@router.post("/detection/secrets", summary="硬编码敏感信息扫描（key/密钥/内网地址/私钥块）")
def detection_secrets(body: dict[str, Any] = Body(default={})):
    """body: {sources_dir}"""
    return _call(m_secrets.detect_hardcoded_secrets, body)


@router.post("/detection/patterns", summary="源码漏洞模式扫描（Intent重定向/可变PI/TrustManager/SQL拼接）")
def detection_patterns(body: dict[str, Any] = Body(default={})):
    """body: {sources_dir}"""
    return _call(m_patterns.scan_vuln_patterns, body)


# --- Provider 实测 ---
@router.post("/test/provider_query", summary="实测 Content Provider：content query 并解析行")
def provider_query(body: dict[str, Any] = Body(default={})):
    """body: {uri, projection?, where?, sort_order?}（where 值需自带 shell 引号）"""
    return _call(m_probe.provider_query, body)


@router.post("/test/provider_injection", summary="Provider 注入三步探测：基线/恒真假/报错/UNION 枚举")
def provider_injection(body: dict[str, Any] = Body(default={})):
    """body: {uri}"""
    return _call(m_probe.provider_injection_test, body)
