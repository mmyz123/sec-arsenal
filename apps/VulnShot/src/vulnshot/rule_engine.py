#!/usr/bin/env python3
"""VulnShot Rule Engine (J4). Declarative annotation rules from YAML/JSON."""
if __package__ in (None, ""):  # direct run: make `import vulnshot` work
    import sys as _bs_sys
    from pathlib import Path as _bs_path

    _bs_sys.path.insert(0, str(_bs_path(__file__).resolve().parents[1]))
    from vulnshot._bootstrap import ensure_src_on_path

    ensure_src_on_path(__file__)

import json
import os
import re

from vulnshot.core.utils import safe_load_json
from vulnshot.infra.log import get_logger as _get_logger

_log = _get_logger(__name__)


_rules: list[dict[str, object]] = []


def load_rules(rules_path):
    """Load rules from JSON file."""
    global _rules
    if not rules_path or not os.path.isfile(rules_path):
        return []
    _rules = safe_load_json(rules_path)
    return _rules


def match_rules(text_lines, rules=None):
    """Match text lines against rules. Returns list of triggered rule annotations."""
    rules = rules or _rules
    triggered = []
    for rule in rules:
        pattern = rule.get("pattern")
        if not pattern:
            continue
        try:
            pat = re.compile(pattern)
        except re.error:
            _log.warning("规则正则无效，已跳过: rule_id=%s pattern=%r", rule.get("id"), pattern)
            continue
        for line_idx, line in enumerate(text_lines):
            if pat.search(line):
                ann = {
                    "type": rule.get("action", "rect"),
                    "desc": rule.get("name", rule.get("desc", "rule_match")),
                    "rule_id": rule.get("id"),
                    "matched_line": line_idx,
                    "matched_text": line[:100],
                }
                if rule.get("bbox_template"):
                    ann["bbox"] = rule["bbox_template"]
                triggered.append(ann)
                if rule.get("once", False):
                    break
    return triggered


def main():
    import argparse
    parser = argparse.ArgumentParser(description="VulnShot Rule Engine")
    parser.add_argument("--rules", required=True, help="Rules JSON file")
    parser.add_argument("--lines", nargs="+", help="Text lines to match against")
    args = parser.parse_args()

    load_rules(args.rules)
    text_lines = args.lines or []
    triggered = match_rules(text_lines)
    print(json.dumps(triggered, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
