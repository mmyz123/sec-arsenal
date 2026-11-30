#!/usr/bin/env python3
"""Shared PII redaction engine with bidirectional check. Extracted from VulnShot."""
import json
import os
import re
import sys

from secars.core.severity import compute_severity, make_summary, needs_attention
from secars.core.jsonio import safe_load_json
from secars.core.log import get_logger as _get_logger
from pathlib import Path as _Path
_CORE_DIR = _Path(__file__).resolve().parent
_ROOT = str(_CORE_DIR.parents[1])

_log = _get_logger(__name__)

_POLICY_CACHE = None


def _default_policy_candidates():
    """Locate redact_policy.json across source-tree and installed layouts.

    The engine was extracted from VulnShot into secars.core, so the policy file
    stayed with the app while the module moved. Try the app root first, then
    the repo root / src tree, then a packaged copy next to the core module.
    """
    repo = _CORE_DIR.parents[2] if len(_CORE_DIR.parents) > 2 else _CORE_DIR
    return [
        str(repo / "apps" / "VulnShot" / "redact_policy.json"),
        str(_CORE_DIR.parent.parent / "redact_policy.json"),
        str(repo / "redact_policy.json"),
        str(_CORE_DIR / "redact_policy.json"),
    ]


def load_policy(policy_path=None):
    """Load redaction policy. Defaults to redact_policy.json from known layouts.

    Explicit --policy path that does not exist is a hard error (exit 2);
    never silently returns an empty rule set (PII leak risk).
    """
    global _POLICY_CACHE
    if _POLICY_CACHE and not policy_path:
        return _POLICY_CACHE
    explicit = policy_path is not None
    if not policy_path:
        policy_path = next((p for p in _default_policy_candidates()
                            if os.path.isfile(p)), _default_policy_candidates()[0])
    if not os.path.isfile(policy_path):
        if explicit:
            _log.error(f"error: policy file not found: {policy_path}；"
                f"--policy 接受策略 JSON 文件路径，默认用脚本同目录 redact_policy.json")
        else:
            _log.error(f"error: policy file missing: {policy_path}；"
                f"请确认脚本同目录存在 redact_policy.json")
        sys.exit(2)
    _POLICY_CACHE = safe_load_json(policy_path)
    return _POLICY_CACHE


def _is_ipv4(value):
    return bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", value))


def _is_exception(matched, exceptions):
    """T6: 例外匹配 = 精确 或 邮箱域名(@e) 或 子域(.e)。

    "zhangsan@example.com" 命中 example.com 域级例外即放行；
    "admin@sub.test.com" 经 .test.com 子域例外放行；
    IPv4 类例外（如 127.0.0.1）保持精确匹配语义，不走后缀规则。
    """
    if matched in exceptions:
        return True
    if _is_ipv4(matched):
        return False
    return any(matched.endswith("@" + e) or matched.endswith("." + e) for e in exceptions)


def detect_pii(text, policy_path=None):
    """Detect PII matches in text. Returns list of {type, match, start, end, action, severity}."""
    policy = load_policy(policy_path)
    matches = []
    exceptions = set(policy.get("exceptions", []))
    for rule in policy.get("rules", []):
        pat = re.compile(rule["pattern"])
        for m in pat.finditer(text):
            matched = m.group()
            if _is_exception(matched, exceptions):
                continue
            matches.append({
                "type": rule["type"],
                "match": matched,
                "start": m.start(),
                "end": m.end(),
                "action": rule["action"],
                "severity": rule["severity"],
            })
    # T7: 重叠去重——同一 18 位串会同时命中 id_card 与 bank_card（等值区间），
    # 且其内嵌 11 位子串还可能撞 phone。凡被 id_card 区间完整包含的非 id_card
    # 命中（含相等）一并丢弃，保留更具体的 id_card；反之（id_card 被包）不影响。
    id_spans = [(m["start"], m["end"]) for m in matches if m["type"] == "id_card"]
    trimmed = []
    for m in matches:
        if (m["type"] != "id_card" and
                any(s <= m["start"] and e >= m["end"] for s, e in id_spans)):
            continue
        trimmed.append(m)
    return trimmed


def suggest_redactions(annotations, text_content, policy_path=None):
    """F3: Suggest redaction annotations based on policy + text content.

    Returns list of suggested redaction annotations.
    """
    matches = detect_pii(text_content, policy_path)
    suggestions = []
    for m in matches:
        ann = {
            "type": m["action"],
            "desc": f"PII:{m['type']}",
            "pii_type": m["type"],
            "pii_match": m["match"],
            "pii_action": m["action"],
        }
        suggestions.append(ann)
    return suggestions


def bidirectional_check(source_text, annotated_text, policy_path=None):
    """F4/B5: Bidirectional PII check.

    1. Forward: source PII that survived into annotated image text → must be redacted
    2. Backward: annotations that redacted non-PII → may be over-aggressive

    Returns {"ok": bool, "forward_issues": [...], "backward_issues": [...]}
    """
    source_matches = detect_pii(source_text, policy_path)
    annotated_matches = detect_pii(annotated_text, policy_path)

    # Forward: PII in source that also appears in annotated
    forward = []
    source_pii_set = {(m["type"], m["match"]) for m in source_matches}
    annotated_pii_set = {(m["type"], m["match"]) for m in annotated_matches}
    leaked = source_pii_set & annotated_pii_set
    for t, match in leaked:
        forward.append({"type": "pii_leaked", "pii_type": t, "match": match})

    # Backward: check if too much was redacted (annotated has PII types not in source)
    extra = annotated_pii_set - source_pii_set
    backward = []
    for t, match in extra:
        backward.append({"type": "false_positive_redaction", "pii_type": t, "match": match})

    return {
        "ok": len(forward) == 0,
        "forward_issues": forward,
        "backward_issues": backward,
        "source_pii_count": len(source_matches),
        "annotated_pii_count": len(annotated_matches),
    }


def assert_no_pii_leak(source_text, annotated_text, policy_path=None):
    """B5: Assert no PII leaked from source into annotated text (from redact_assert)."""
    source_pii = detect_pii(source_text, policy_path)
    annotated_pii = detect_pii(annotated_text, policy_path)

    leaked = []
    for sp in source_pii:
        for ap in annotated_pii:
            if sp["match"] == ap["match"]:
                leaked.append({"pii_type": sp["type"], "match": sp["match"]})

    return {
        "ok": len(leaked) == 0,
        "leaked_pii": leaked,
        "source_pii_count": len(source_pii),
        "annotated_pii_count": len(annotated_pii),
    }


def assert_no_over_redaction(source_text, redacted_regions, policy_path=None):
    """B5: Assert redacted regions only contain PII (no over-redaction)."""
    non_pii_redactions = []

    for region in redacted_regions:
        text = region.get("text", "")
        pii_matches = detect_pii(text, policy_path)
        if not pii_matches and text.strip():
            non_pii_redactions.append({"text": text[:50], "type": "possible_over_redaction"})

    return {
        "ok": len(non_pii_redactions) == 0,
        "over_redactions": non_pii_redactions,
    }


def derive_redacted_regions(source_text, annotated_text):
    """Derive redacted regions (source -> annotated word-level diff).

    Source tokens deleted/replaced in the annotated text are the regions that
    were redacted; assert_no_over_redaction then flags non-PII ones.
    """
    import difflib
    src_toks = source_text.split()
    ann_toks = annotated_text.split()
    sm = difflib.SequenceMatcher(None, src_toks, ann_toks, autojunk=False)
    regions = []
    for tag, i1, i2, _j1, _j2 in sm.get_opcodes():
        if tag in ("delete", "replace"):
            text = " ".join(src_toks[i1:i2])
            if text.strip():
                regions.append({"text": text, "kind": tag})
    return regions


def run_assert(source_text, annotated_text, policy_path=None):
    """B5 bidirectional assert: leak direction + over-redaction direction.

    Returns dict with ok / leaked_pii / source_pii_count /
    annotated_pii_count / over_redactions.
    """
    leak = assert_no_pii_leak(source_text, annotated_text, policy_path)
    over = assert_no_over_redaction(
        source_text, derive_redacted_regions(source_text, annotated_text), policy_path)
    ok = leak["ok"] and over["ok"]
    return {
        "ok": ok,
        "leaked_pii": leak["leaked_pii"],
        "source_pii_count": leak["source_pii_count"],
        "annotated_pii_count": leak["annotated_pii_count"],
        "over_redactions": over["over_redactions"],
    }


def _read_arg(value):
    """Return file contents when value is an existing path, else the literal text."""
    if os.path.isfile(value):
        with open(value, encoding="utf-8") as f:
            return f.read()
    return value


def main():
    import argparse
    parser = argparse.ArgumentParser(description="VulnShot PII Detection & Redaction")
    sub = parser.add_subparsers(dest="cmd")

    det = sub.add_parser("detect", help="Detect PII in text")
    det.add_argument("text", help="Text to scan")
    det.add_argument("--policy", help="Policy JSON path")

    chk = sub.add_parser("check", help="Bidirectional PII check")
    chk.add_argument("--source", required=True, help="Source text file")
    chk.add_argument("--annotated", required=True, help="Annotated text file")
    chk.add_argument("--policy", help="Policy JSON path")

    asrt = sub.add_parser("assert", help="Bidirectional redaction assert (B5): leak + over-redaction")
    asrt.add_argument("--source", required=True, help="Source text file or literal")
    asrt.add_argument("--annotated", required=True, help="Annotated text file or literal")
    asrt.add_argument("--policy", help="Policy JSON path")

    sub.add_parser("policy", help="Show current policy")

    args = parser.parse_args()
    if args.cmd == "detect":
        matches = detect_pii(args.text, args.policy)
        print(json.dumps(matches, ensure_ascii=False, indent=2))
    elif args.cmd == "check":
        src = _read_arg(args.source)
        ann = _read_arg(args.annotated)
        result = bidirectional_check(src, ann, args.policy)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    elif args.cmd == "assert":
        src = _read_arg(args.source)
        ann = _read_arg(args.annotated)
        result = run_assert(src, ann, args.policy)
        summary = make_summary(
            status="ok" if result["ok"] else "error",
            attention_required=needs_attention(result["ok"], result["leaked_pii"],
                                               result["over_redactions"]),
            severity=compute_severity(result["ok"], result["leaked_pii"],
                                      result["over_redactions"]),
            ok=result["ok"],
            leaked_pii=result["leaked_pii"],
            source_pii_count=result["source_pii_count"],
            annotated_pii_count=result["annotated_pii_count"],
            over_redactions=result["over_redactions"],
        )
        print(json.dumps(summary, ensure_ascii=False))
        if not result["ok"]:
            sys.exit(1)
    elif args.cmd == "policy":
        policy = load_policy(args.policy if hasattr(args, "policy") else None)
        print(json.dumps(policy, ensure_ascii=False, indent=2))
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
