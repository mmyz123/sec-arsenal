#!/usr/bin/env python3
"""Pre-publish gate: fail if any known sensitive pattern survives in the package.

Sensitive literals are assembled at runtime so the gate itself does not
reintroduce the very strings it is looking for.
"""
import json
import os
import re
import sys

def s(*parts):
    return "".join(parts)

UID = s("439", "53")
REAL_ID = s("103", "575", "53715")
REAL_DOMAINS = "|".join([
    s("len", "ovo"), s("motor", "ola"), s("bai", "ying"),
    s("hui", "tongda"), s("yl", "jz"), s("star", "chent"),
    s("jx", "nu") + r"\.edu",
])
SRC_NAMES = "|".join([
    s("汇", "通达"), s("朴", "朴"), s("萤", "石"),
    s("T3", "SRC"), s("DX", "YSRC"),
])

root = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else ".")
BLOCK = {
    "local_uid": re.compile(UID),
    "real_domains": re.compile(REAL_DOMAINS, re.I),
    "src_names": re.compile(SRC_NAMES),
    "real_id": re.compile(REAL_ID),
    "api_key": re.compile(r"(?:sk-|ghp_|github_pat_)[A-Za-z0-9]{20,}"),
    "privkey": re.compile(r"BEGIN [A-Z ]*PRIVATE KEY"),
}
WARN = {
    "local_path": re.compile(r"[Cc]:[\\/]Users[\\/](?!Administrator)"),
    "password": re.compile(r"(?:password|passwd|secret)\s*[:=]\s*['\"]?[A-Za-z0-9]{8,}"),
}

def scan(patterns, label, skip_tests=False):
    total = 0
    examples = []
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in {
            ".git", "__pycache__", "publish", "bin", "obj",
            ".pytest_cache", ".mypy_cache", ".ruff_cache", "node_modules",
        }]
        for f in files:
            p = os.path.join(d, f)
            rel = os.path.relpath(p, root)
            # Test fixtures intentionally embed fake passwords / paths to exercise
            # detection. WARN is advisory; BLOCK still scans every file including
            # tests, so real secrets there are never exempted.
            if skip_tests and ("tests" + os.sep) in rel.replace("/", os.sep):
                continue
            try:
                with open(p, "r", encoding="utf-8-sig") as fh:
                    text = fh.read()
            except (UnicodeDecodeError, OSError):
                continue
            for name, rx in patterns.items():
                if rx.search(text):
                    total += 1
                    if len(examples) < 5:
                        examples.append(f"{name}: {rel}")
    print(f"{label}: {total} hits")
    for e in examples:
        print("  " + e)
    return total

bad = scan(BLOCK, "BLOCK")
warn = scan(WARN, "WARN", skip_tests=True)

count = broken = 0
for d, _, files in os.walk(root):
    for f in files:
        if f.endswith(".json"):
            count += 1
            try:
                with open(os.path.join(d, f), "r", encoding="utf-8-sig") as fh:
                    json.load(fh)
            except Exception:
                broken += 1
print(f"JSON: {count} checked, {broken} broken")
sys.exit(1 if (bad or broken) else 0)
