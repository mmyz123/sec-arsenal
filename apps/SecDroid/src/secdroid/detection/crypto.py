# -*- coding: utf-8 -*-
"""加密误用检测（智能层 · P1）

对外接口：
  detect_crypto_misuse(pkg=None, sources_dir=None)
        -> 静态扫描源码里的弱算法(DES/3DES/MD5)、ECB 模式、硬编码密钥、弱随机
           扫描 .java/.kt/.smali，命中记录 file:line 便于定位。
  frida_cipher_hook_script()
        -> 返回一段 Frida JS（hook javax.crypto.Cipher 记录算法/密钥），供 m5.frida_exec_script 下发

边界：只做静态标记 + 提供 hook 模板；运行 hook 需设备与 frida，不在本模块内执行。
"""

import os
import re

from secdroid.core.finding import make_finding
from secdroid.core.result import ok, wrap_call
from secdroid.core.scan_skips import ScanSkips

SRC_SUFFIXES = (".java", ".kt", ".smali")
WEAK_ALGO_RE = re.compile(r"(DES|DESede|3DES|Blowfish|RC4)\b", re.I)
HASH_WEAK_RE = re.compile(r"(MD5|SHA-?1)\b", re.I)
ECB_RE = re.compile(r"(AES|DES|DESede)\s*/\s*ECB", re.I)
HARDCODED_KEY_RE = re.compile(
    r"new\s+SecretKeySpec\s*\(\s*new\s+byte\[|SecretKeySpec\s*\(\s*byteArrayOf\s*\(")
WEAK_RANDOM_RE = re.compile(r"new\s+SecureRandom\s*\(\s*new\s+byte\[", re.I)


def _scan_sources_crypto(sources_dir):
    """返回 (hits, degraded)。不可读文件跳过并计入覆盖度告警。"""
    hits = {}
    degraded = []
    if not sources_dir or not os.path.isdir(sources_dir):
        return hits, degraded
    skips = ScanSkips(degraded, label="crypto_scan")
    for root, _d, files in os.walk(sources_dir):
        for fn in files:
            if not fn.lower().endswith(SRC_SUFFIXES):
                continue
            path = os.path.join(root, fn)
            try:
                with open(path, encoding="utf-8", errors="ignore") as fh:
                    for lineno, line in enumerate(fh, 1):
                        loc = f"{fn}:{lineno}"
                        if WEAK_ALGO_RE.search(line):
                            hits.setdefault("weak_algorithm", []).append(loc)
                        if HASH_WEAK_RE.search(line):
                            hits.setdefault("weak_hash", []).append(loc)
                        if ECB_RE.search(line):
                            hits.setdefault("ecb_mode", []).append(loc)
                        if HARDCODED_KEY_RE.search(line):
                            hits.setdefault("hardcoded_key", []).append(loc)
                        if WEAK_RANDOM_RE.search(line):
                            hits.setdefault("weak_random", []).append(loc)
            except OSError as e:
                skips.skip(path, e)
                continue
    skips.flush()
    return hits, degraded


def detect_crypto_misuse(pkg=None, sources_dir=None):
    return wrap_call(_detect_crypto_misuse, pkg, sources_dir)


def _detect_crypto_misuse(pkg=None, sources_dir=None):
    hits, degraded = _scan_sources_crypto(sources_dir)
    sev_map = {
        "weak_algorithm": "high",
        "weak_hash": "medium",
        "ecb_mode": "high",
        "hardcoded_key": "high",
        "weak_random": "medium",
    }
    # 统一 finding schema（T2）：命中类型 -> (CWE, MASVS 控制)
    meta_map = {
        "weak_algorithm": ("CWE-327", "MASVS-CRYPTO-1"),
        "weak_hash": ("CWE-328", "MASVS-CRYPTO-1"),
        "ecb_mode": ("CWE-327", "MASVS-CRYPTO-1"),
        "hardcoded_key": ("CWE-321", "MASVS-CRYPTO-2"),
        "weak_random": ("CWE-330", "MASVS-CRYPTO-1"),
    }
    findings = []
    for kind, locs in hits.items():
        cwe, control = meta_map.get(kind, ("CWE-327", "MASVS-CRYPTO-1"))
        findings.append(make_finding(
            check="crypto_misuse",
            severity=sev_map.get(kind, "medium"),
            cwe=cwe,
            masvs_control=control,
            evidence={"kind": kind, "count": len(locs), "locations": locs[:5]},
            suggest_fix="改用强算法(AES-GCM/RSA-OAEP)、随机密钥、SecureRandom 不指定种子、避免 ECB",
            component=pkg or "source",
            pkg=pkg or "",
        ))
    return ok({"findings": findings, "count": len(findings), "degraded": degraded})


def frida_cipher_hook_script():
    """返回 Frida JS 模板（不直接执行，交由上层通过 m5.frida_exec_script 下发）。"""
    script = """// SecDroid crypto hook 模板：记录 Cipher 算法/密钥与变换
Java.perform(function () {
  var Cipher = Java.use('javax.crypto.Cipher');
  Cipher.getInstance.overloads.forEach(function (ov) {
    ov.implementation = function () {
      var args = Array.prototype.slice.call(arguments);
      // getInstance 为 static，无 this；算法名就在 args 中
      console.log('[crypto] getInstance -> ' + args.join(' | '));
      return ov.apply(null, arguments);
    };
  });
  try {
    var SecretKeySpec = Java.use('javax.crypto.spec.SecretKeySpec');
    SecretKeySpec.$init.overloads.forEach(function (ov) {
      ov.implementation = function () {
        var key = arguments[0];
        if (key && key.length) console.log('[crypto] SecretKeySpec len=' + key.length);
        return ov.apply(null, arguments);
      };
    });
  } catch (e) { console.log('[crypto] SecretKeySpec hook skip: ' + e); }
});
"""
    return ok({"script": script, "note": "通过 m5.frida_exec_script(pkg, script, spawn=True) 下发"})


def frida_secrets_dump_script():
    """返回运行时敏感数据捕获的 Frida JS 模板（hook SharedPreferences/JSONObject/字符串构建），
    由上层通过 frida_exec_script 下发执行（依赖 frida 环境设备端 frida-server）。"""
    script = """// SecDroid 运行时敏感数据捕获模板（授权靶机使用）
Java.perform(function () {
    function log(tag, msg) { console.log('[secrets] ' + tag + ' :: ' + msg); }
    var SP = Java.use('android.app.SharedPreferencesImpl');
    SP.getString.overload('java.lang.String', 'java.lang.String').implementation = function (k, d) {
        var v = this.getString(k, d);
        log('SharedPreferences', k + '=' + v);
        return v;
    };
    var JO = Java.use('org.json.JSONObject');
    JO.getString.overload('java.lang.String').implementation = function (k) {
        var v = this.getString(k);
        log('JSONObject', k + '=' + v);
        return v;
    };
    var URI = Java.use('android.net.Uri');
    URI.getQueryParameter.implementation = function (k) {
        var v = this.getQueryParameter(k);
        log('Uri.query', k + '=' + v);
        return v;
    };
    log('status', 'hooks installed');
});"""
    return ok({"script": script,
               "usage": "frida_exec_script(pkg, js_script=..., spawn=True)；输出行以 [secrets] 前缀标记",
               "depends": "host frida 库 + 设备端 frida-server（未部署时执行会诚实失败）"})
