#!/usr/bin/env python3
"""Build and verify the machine-readable skill registry.

SKILLS.md is the human-facing source of truth. This script parses its tables
into registry.json so installers and agents can consume the same catalogue
without scraping prose. It also checks catalogue/disk parity.

Usage:
    python tools/build_registry.py            # regenerate registry.json
    python tools/build_registry.py --check    # verify only, no writes
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "SKILLS.md"
REGISTRY = ROOT / "registry.json"

HEADING = re.compile(r"^##\s+(\d+)\.\s+(.+?)\s*$")
APP_HEADING = re.compile(r"^##\s+(.+应用.+?)\s*$")
CELL = re.compile(r"^`([^`]+)`\s*$")

# Semantic ids for the current groups; unknown groups fall back to group-<n>.
GROUP_SLUGS = {
    "编排与执行底座": "orchestration",
    "资产勘探与指纹": "recon",
    "Web / API 漏洞 playbook": "web-api",
    "安卓与非 Web 专项": "mobile-nonweb",
    "AI、供应链与新兴目标": "ai-supply-chain",
    "报告、命令与维护": "reporting",
}


def _clean(cell: str) -> str:
    return cell.strip()


def parse_catalog(text: str) -> dict:
    groups: list[dict] = []
    skills: dict[str, dict] = {}
    apps: dict[str, dict] = {}
    current: dict | None = None
    in_table = False

    for raw in text.splitlines():
        line = raw.strip()
        heading = HEADING.match(line)
        if heading:
            number, title = heading.group(1), heading.group(2)
            if "应用" in title:
                current = {"id": "apps", "title": title, "apps": []}
            else:
                slug = GROUP_SLUGS.get(title, "group-" + number)
                current = {"id": slug, "title": title, "skills": []}
            groups.append(current)
            in_table = False
            continue

        app_heading = APP_HEADING.match(line)
        if app_heading:
            current = {"id": "apps", "title": app_heading.group(1), "apps": []}
            groups.append(current)
            in_table = False
            continue

        if line.startswith("## "):
            current = None
            in_table = False
            continue

        if not line.startswith("|") or current is None:
            in_table = False
            continue

        cells = [_clean(c) for c in line.strip("|").split("|")]
        if len(cells) < 2:
            continue
        name_cell = CELL.match(cells[0])
        if not name_cell:
            # Table header / separator rows have no backticked identifier.
            continue
        if set(cells[0]) <= {"-", ":"}:
            continue
        name = name_cell.group(1)
        description = cells[1]
        in_table = True

        if current["id"] == "apps":
            app = name.split("/")[-1]
            apps[app] = {"path": name, "purpose": description}
            current["apps"].append(app)
        else:
            skills[name] = {
                "path": f"skills/{name}/SKILL.md",
                "when": description,
                "group": current["id"],
            }
            current["skills"].append(name)

    if not groups or not skills:
        raise SystemExit("ERROR: no groups or skills parsed from " + str(CATALOG))
    if not in_table and not apps:
        # Not fatal: the last group may end at EOF after a table row.
        pass
    return {
        "schema": 1,
        "groups": groups,
        "skills": dict(sorted(skills.items())),
        "apps": dict(sorted(apps.items())),
    }


def disk_skills() -> set[str]:
    return {
        p.parent.name
        for p in (ROOT / "skills").glob("*/SKILL.md")
        if p.is_file()
    }


def verify(expected: dict) -> list[str]:
    problems: list[str] = []
    if not REGISTRY.is_file():
        return [f"registry.json missing; run: python tools/build_registry.py"]

    try:
        actual = json.loads(REGISTRY.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"registry.json unreadable: {exc}"]

    if actual != expected:
        a_skill = set(actual.get("skills", {}))
        e_skill = set(expected["skills"])
        for name in sorted(e_skill - a_skill):
            problems.append(f"registry missing skill: {name}")
        for name in sorted(a_skill - e_skill):
            problems.append(f"registry has extra skill: {name}")
        for name in sorted(e_skill & a_skill):
            if actual["skills"][name] != expected["skills"][name]:
                problems.append(f"registry metadata drift: {name}")
        if actual.get("groups") != expected["groups"]:
            problems.append("registry group order/content drift")
        if actual.get("apps") != expected["apps"]:
            problems.append("registry apps drift")

    on_disk = disk_skills()
    for name in sorted(on_disk - set(expected["skills"])):
        problems.append(f"skill on disk but not in SKILLS.md: {name}")
    for name in sorted(set(expected["skills"]) - on_disk):
        problems.append(f"skill in SKILLS.md but missing SKILL.md: {name}")
    return problems


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="verify only, do not write")
    args = ap.parse_args()

    expected = parse_catalog(CATALOG.read_text(encoding="utf-8"))
    problems = verify(expected)

    if args.check:
        if problems:
            print("registry check FAILED:")
            for p in problems[:40]:
                print("  - " + p)
            if len(problems) > 40:
                print(f"  ... and {len(problems) - 40} more")
            sys.exit(1)
        print(f"registry OK: {len(expected['skills'])} skills / "
              f"{len(expected['groups'])} groups / {len(expected['apps'])} apps")
        return

    # newline="\n" keeps the generated file byte-identical across platforms;
    # Path.write_text would emit CRLF on Windows and drift from installer copies.
    with REGISTRY.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(expected, ensure_ascii=False, indent=2) + "\n")
    print(f"wrote {REGISTRY.relative_to(ROOT)}: "
          f"{len(expected['skills'])} skills / "
          f"{len(expected['groups'])} groups / {len(expected['apps'])} apps")


if __name__ == "__main__":
    main()
