"""Domain facade: Android device collection (SecDroid).

All original APIs remain available via lazy re-export under secars.droid.*;
the original entry point is untouched. Module list generated from the API
baseline so nothing is lost.
"""
from __future__ import annotations

from secars._bridge import load as _load

_ORIGINAL = "secdroid"
_MODULES = (
    "cli.cleanup",
    "cli.main",
    "cli.serve",
    "collection.backup",
    "collection.filesystem",
    "collection.frida",
    "collection.logcat",
    "collection.logcat_buffer",
    "collection.provider_probe",
    "collection.repack",
    "collection.traffic",
    "collection.traffic_read",
    "collection.traffic_replay",
    "collection.traffic_state",
    "config.adb",
    "config.network",
    "config.paths",
    "config.targets",
    "config.tools",
    "core.adb",
    "core.emulator",
    "core.finding",
    "core.io",
    "core.logger",
    "core.result",
    "core.runner",
    "core.runtime",
    "core.scan_skips",
    "detection.anti_analysis",
    "detection.crypto",
    "detection.fingerprint_apk",
    "detection.fingerprint_compat",
    "detection.fingerprint_dex",
    "detection.fingerprint_frameworks",
    "detection.fingerprint_hardening",
    "detection.fingerprint_layers",
    "detection.fingerprint_sdk",
    "detection.manifest",
    "detection.masvs_checks",
    "detection.network",
    "detection.patterns",
    "detection.privacy",
    "detection.secrets",
    "detection.static",
    "detection.static_api",
    "detection.static_decompile",
    "detection.static_endpoints",
    "detection.static_kotlin",
    "detection.static_manifest",
    "detection.static_packer",
    "detection.static_strings",
    "detection.storage",
    "detection.webview",
    "device.intent",
    "device.lifecycle",
    "device.ui.assertion",
    "device.ui.flutter",
    "device.ui.gesture",
    "device.ui.input",
    "device.ui.nodes",
    "device.ui.screenshot",
    "device.ui.tree",
    "device.ui.util",
    "device.ui.waits",
    "intelligence.ai_triage",
    "intelligence.batch_triage",
    "intelligence.custom_rules",
    "intelligence.cve_match",
    "intelligence.explore",
    "intelligence.masvs_coverage",
    "intelligence.verify",
    "orchestration.batch",
    "orchestration.common",
    "orchestration.dynamic_audit",
    "orchestration.static_audit",
    "server.app",
    "server.deps",
    "server.jobs",
    "server.routers.audit",
    "server.routers.collection",
    "server.routers.detect",
    "server.routers.explore",
    "server.routers.frida",
    "server.routers.fs",
    "server.routers.intelligence",
    "server.routers.ipc",
    "server.routers.lifecycle",
    "server.routers.logcat",
    "server.routers.manifest",
    "server.routers.static",
    "server.routers.system",
    "server.routers.targets",
    "server.routers.traffic",
    "server.routers.ui",
    "server.routers.verify",
)
_SHORT = {m: m for m in _MODULES}
__all__ = sorted(_SHORT)


def __getattr__(name: str):
    if name in _SHORT:
        mod = _load("secdroid", _ORIGINAL + "." + _SHORT[name])
        globals()[name] = mod
        return mod
    # Fall back to importing a subpackage of the same name (e.g. cli, core).
    try:
        mod = _load("secdroid", _ORIGINAL + "." + name)
        globals()[name] = mod
        return mod
    except ImportError:
        raise AttributeError("secars.droid has no attribute %r" % name) from None
