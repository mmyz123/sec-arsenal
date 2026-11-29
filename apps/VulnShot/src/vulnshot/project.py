#!/usr/bin/env python3
"""project.py - VulnShot 工程工具统一入口（init / validate / lint / stamp / deps）。

合并自 dir_spec.py（J2 目录规范）与 eng_tools.py（C2-C4 工程工具）。

用法:
  python project.py init    <project_dir>
  python project.py validate <project_dir>
  python project.py lint    <project_dir>
  python project.py stamp   <project_dir> [--version V]
  python project.py deps    <project_dir>

全部输出 make_summary 单行 JSON（ensure_ascii=False）；
validate / lint / deps 在 ok=false 时退出码 1。
"""
if __package__ in (None, ""):  # direct run: make `import vulnshot` work
    import sys as _bs_sys
    from pathlib import Path as _bs_path

    _bs_sys.path.insert(0, str(_bs_path(__file__).resolve().parents[1]))
    from vulnshot._bootstrap import ensure_src_on_path

    ensure_src_on_path(__file__)

import argparse
import json
import os
import sys

from vulnshot.infra.log import get_logger as _get_logger

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from vulnshot.core.utils import (
    dump_json,
    make_summary,
)

_log = _get_logger(__name__)

# ---- dir_spec (J2) ----

REQUIRED_DIRS = [
    "images",          # Source screenshots
    "annotations",     # Annotation JSON files
    "output",          # Rendered evidence images
    "probe",           # Probe cache/results
    "reports",         # Generated reports
    "temp",            # Temporary files
]

OPTIONAL_DIRS = [
    "templates",       # Annotation templates
    "commands",        # Commands.json files
    "policies",        # Redaction policies
    ".vspj",           # Project file data
]


def init_project(project_dir):
    """J2: Initialize standard directory layout."""
    created = []
    for d in REQUIRED_DIRS + OPTIONAL_DIRS:
        path = os.path.join(project_dir, d)
        if not os.path.isdir(path):
            os.makedirs(path, exist_ok=True)
            created.append(d)
    # Create .vulnshot.json project marker
    marker = os.path.join(project_dir, ".vulnshot.json")
    if not os.path.isfile(marker):
        dump_json(marker, {"schema": "1.0", "created_dirs": created})
    return {"created": created, "project_dir": project_dir}


def validate_project(project_dir):
    """J2: Validate project directory layout."""
    issues = []
    warnings = []
    for d in REQUIRED_DIRS:
        path = os.path.join(project_dir, d)
        if not os.path.isdir(path):
            issues.append(f"missing required dir: {d}")
    for d in OPTIONAL_DIRS:
        path = os.path.join(project_dir, d)
        if not os.path.isdir(path):
            warnings.append(f"missing optional dir: {d}")
    marker = os.path.join(project_dir, ".vulnshot.json")
    if not os.path.isfile(marker):
        warnings.append("missing .vulnshot.json marker")
    return {"ok": len(issues) == 0, "issues": issues, "warnings": warnings}


# ---- eng_tools (C2-C4) ----

def lint_project(project_dir):
    """C2: Run basic lint checks on Python files."""
    issues = []
    py_files = []
    for root, _dirs, files in os.walk(project_dir):
        if ".venv" in root or "__pycache__" in root or ".probe_cache" in root:
            continue
        for f in files:
            if f.endswith(".py"):
                py_files.append(os.path.join(root, f))

    for path in py_files:
        with open(path, encoding="utf-8") as fh:
            content = fh.read()
            lines = content.split("\n")

        for i, line in enumerate(lines, 1):
            # Check for common issues
            if len(line) > 120:
                issues.append({"file": path, "line": i, "type": "long_line", "length": len(line)})
            if "\t" in line and " " in line[:len(line) - len(line.lstrip())]:
                issues.append({"file": path, "line": i, "type": "mixed_indent"})
            if line.rstrip().endswith(" "):
                issues.append({"file": path, "line": i, "type": "trailing_space"})
            # Check for TODO/FIXME
            if "TODO" in line or "FIXME" in line:
                issues.append({"file": path, "line": i, "type": "todo", "text": line.strip()[:80]})

    return {"ok": len(issues) == 0, "issues": issues, "files_scanned": len(py_files)}


def _docstring_insert_pos(lines):
    """Find line index after module docstring end (0 if none/unterminated)."""
    for i, line in enumerate(lines):
        if line.strip().startswith('"""') or line.strip().startswith("'''"):
            quote = line.strip()[:3]
            for j in range(i + 1, len(lines)):
                if quote in lines[j]:
                    return j + 1
            break
    return 0


def version_stamp(project_dir, version=None):
    """C3: Stamp version into all Python files."""
    import glob
    if not version:
        from datetime import datetime
        version = datetime.now().strftime("%Y%m%d")

    stamped = []
    for py in glob.glob(os.path.join(project_dir, "**", "*.py"), recursive=True):
        if ".venv" in py or "__pycache__" in py:
            continue
        try:
            with open(py, encoding="utf-8") as f:
                content = f.read()
            if "__version__" not in content:
                # Add version after first docstring or at top
                lines = content.split("\n")
                insert_pos = _docstring_insert_pos(lines)
                lines.insert(insert_pos, f'\n__version__ = "{version}"')
                with open(py, "w", encoding="utf-8") as f:
                    f.write("\n".join(lines))
                stamped.append(py)
        except Exception as _e:
            _log.warning('版本戳写入失败' + ": %r", _e)
    return {"stamped": len(stamped), "version": version}


# check_dependencies: stdlib top-level modules excluded from requirements matching
_STD_LIB_SKIP = frozenset(("os", "sys", "json", "re", "hashlib", "time",
                           "datetime", "math", "glob", "subprocess", "io",
                           "copy", "atexit", "random", "argparse"))


def _imported_module(line):
    """Extract registrable top-level module from a source line; None otherwise."""
    line = line.strip()
    if not line.startswith("import ") and not line.startswith("from "):
        return None
    parts = line.split()
    if len(parts) < 2:
        return None
    mod = parts[1].split(".")[0]
    if mod in _STD_LIB_SKIP:
        return None
    return mod


def _collect_project_imports(project_dir):
    """Collect registrable top-level imports from project .py files."""
    imports = set()
    for root, _dirs, files in os.walk(project_dir):
        if ".venv" in root or "__pycache__" in root:
            continue
        for fn in files:
            if not fn.endswith(".py"):
                continue
            try:
                with open(os.path.join(root, fn), encoding="utf-8") as fh:
                    for line in fh:
                        mod = _imported_module(line)
                        if mod:
                            imports.add(mod)
            except Exception as _e:
                _log.info('import 扫描失败' + ": %r", _e)
    return imports


def check_dependencies(project_dir):
    """C4: Check for missing/inconsistent dependencies."""
    issues = []
    req_path = os.path.join(project_dir, "requirements.txt")
    if os.path.isfile(req_path):
        with open(req_path, encoding="utf-8") as f:
            required = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        # Check if imports in .py files match requirements
        imports = _collect_project_imports(project_dir)
        for imp in sorted(imports):
            found = False
            for req in required:
                if imp.lower() in req.lower():
                    found = True
                    break
            if not found:
                issues.append({"import": imp, "type": "missing_from_requirements"})
    else:
        issues.append({"type": "no_requirements_txt"})

    return {"ok": len(issues) == 0, "issues": issues}


# ---- subcommand CLI ----

def _emit(result, exit_on_fail=False):
    ok = bool(result.get("ok", True))
    extra = {k: v for k, v in result.items()
             if k not in ("ok", "status", "attention_required", "severity")}
    summary = make_summary(
        status="ok" if ok else "error",
        attention_required=not ok,
        severity="info" if ok else "block",
        ok=ok,
        **extra,
    )
    print(json.dumps(summary, ensure_ascii=False))
    return 1 if (exit_on_fail and not ok) else 0


def _cli_init(argv):
    parser = argparse.ArgumentParser(prog="project.py init", description="VulnShot Directory Spec init")
    parser.add_argument("project_dir", help="Project directory")
    args = parser.parse_args(argv)
    result = init_project(args.project_dir)
    print(json.dumps(make_summary(status="ok", output=args.project_dir, ok=True,
                                  created=result["created"], project_dir=result["project_dir"]),
                     ensure_ascii=False))
    return 0


def _cli_validate(argv):
    parser = argparse.ArgumentParser(prog="project.py validate", description="VulnShot Directory Spec validate")
    parser.add_argument("project_dir", help="Project directory")
    args = parser.parse_args(argv)
    return _emit(validate_project(args.project_dir), exit_on_fail=True)


def _cli_lint(argv):
    parser = argparse.ArgumentParser(prog="project.py lint", description="VulnShot lint")
    parser.add_argument("project_dir", help="Project directory")
    args = parser.parse_args(argv)
    return _emit(lint_project(args.project_dir), exit_on_fail=True)


def _cli_stamp(argv):
    parser = argparse.ArgumentParser(prog="project.py stamp", description="VulnShot version stamp")
    parser.add_argument("project_dir", help="Project directory")
    parser.add_argument("--version", default=None, help="Version string (default: today YYYYMMDD)")
    args = parser.parse_args(argv)
    result = version_stamp(args.project_dir, args.version)
    summary = make_summary(status="ok", output=args.project_dir, ok=True,
                           stamped=result["stamped"], version=result["version"])
    print(json.dumps(summary, ensure_ascii=False))
    return 0


def _cli_deps(argv):
    parser = argparse.ArgumentParser(prog="project.py deps", description="VulnShot dependency check")
    parser.add_argument("project_dir", help="Project directory")
    args = parser.parse_args(argv)
    return _emit(check_dependencies(args.project_dir), exit_on_fail=True)


_USAGE = """\
usage: project.py <init|validate|lint|stamp|deps> ...

  project.py init     <project_dir>
  project.py validate <project_dir>
  project.py lint     <project_dir>
  project.py stamp    <project_dir> [--version V]
  project.py deps     <project_dir>"""


def cli(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("-h", "--help"):
        print(_USAGE)
        return 0
    if not argv:
        print(_USAGE, file=sys.stderr)
        return 2
    sub, rest = argv[0], argv[1:]
    try:
        if sub == "init":
            return _cli_init(rest)
        if sub == "validate":
            return _cli_validate(rest)
        if sub == "lint":
            return _cli_lint(rest)
        if sub == "stamp":
            return _cli_stamp(rest)
        if sub == "deps":
            return _cli_deps(rest)
    except SystemExit as e:
        code = e.code
        if code in (None, 0):
            return 0
        return code if isinstance(code, int) else 2
    print(_USAGE, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(cli())
