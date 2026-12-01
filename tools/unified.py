#!/usr/bin/env python3
"""Unified layout manager for SecArsenal.

One authoritative root (~/sec-arsenal) holds every asset. Agent directories
hold links to that root instead of duplicate copies. A single `secars` CLI
exposes status / check / list / start / update / uninstall.
"""
import argparse
import json
import os
import shutil
import stat
import subprocess
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from adapt import LAYOUTS, EXPERT, adapt_expert, entry_content, read_text, write_text, VERSION  # noqa: E402

ROOT_NAME = "sec-arsenal"
ASSET_DIRS = ("skills", "experts", "apps", "tools", "src")


def default_root():
    return Path.home() / ROOT_NAME


def agent_home(agent, home=None):
    return Path(home).resolve() if home else Path.home()


def log(msg):
    print("[secars] " + msg)


def ok(msg):
    print("[secars] OK  " + msg)


def warn(msg):
    print("[secars] WARN " + msg, file=sys.stderr)


def fail(msg):
    print("[secars] FAIL " + msg, file=sys.stderr)
    sys.exit(1)


def is_link(p):
    if p.is_symlink():
        return True
    if os.name == "nt" and p.exists():
        try:
            return bool(os.lstat(p).st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)
        except (OSError, AttributeError):
            return False
    return False


def make_link(target, link):
    """Link link -> target. Returns 'link' or 'copy' (fallback)."""
    link.parent.mkdir(parents=True, exist_ok=True)
    try:
        if link.exists() or is_link(link):
            remove_link(link)
        if os.name == "nt":
            r = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)],
                               capture_output=True, text=True, errors="replace")
            if r.returncode != 0:
                raise RuntimeError(r.stderr.strip() or "mklink failed")
        else:
            os.symlink(str(target), str(link), target_is_directory=True)
        return "link"
    except Exception as e:
        warn("link failed for %s (%s); falling back to copy" % (link.name, e))
        if link.exists():
            shutil.rmtree(link)
        shutil.copytree(target, link)
        return "copy"


def remove_link(link):
    """Remove a junction/symlink without ever touching its target."""
    if not (link.exists() or is_link(link)):
        return
    if os.name == "nt":
        if is_link(link):
            os.rmdir(str(link))
            return
        if link.is_dir():
            shutil.rmtree(link)
        else:
            link.unlink()
    else:
        if link.is_symlink():
            link.unlink()
        elif link.is_dir():
            shutil.rmtree(link)
        else:
            link.unlink()


def copy_assets(pkg, root):
    root.mkdir(parents=True, exist_ok=True)
    for name in ASSET_DIRS:
        src = Path(pkg) / name
        dst = root / name
        if not src.exists():
            if name in ("skills", "experts"):
                fail("package missing %s/" % name)
            continue
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(src, dst)
    for doc in ("README.md", "SKILLS.md", "LICENSE", "registry.json",
                "AGENTS.md", "CLAUDE.md", "GEMINI.md",
                "CONTRIBUTING.md", "SECURITY.md", "CODE_OF_CONDUCT.md", "CHANGELOG.md"):
        src = Path(pkg) / doc
        if src.is_file():
            shutil.copy2(src, root / doc)
    docs_dir = root / "docs"
    docs_dir.mkdir(exist_ok=True)
    for doc in ("README.md", "ARCHITECTURE.md", "AUDIT.md", "MANIFEST.md",
                "THIRD_PARTY_NOTICES.md"):
        src = Path(pkg) / "docs" / doc
        if src.is_file():
            shutil.copy2(src, docs_dir / doc)
    ok("assets in " + str(root))


def write_cli(root):
    bindir = root / "bin"
    bindir.mkdir(exist_ok=True)
    py = sys.executable
    cli = root / "tools" / "unified.py"
    (bindir / "secars.cmd").write_text(
        '@echo off\r\n"%s" "%s" %%*\r\n' % (py, cli), encoding="utf-8")
    (bindir / "secars.ps1").write_text(
        '& "%s" "%s" @args\r\n' % (py, cli), encoding="utf-8")
    sh = bindir / "secars"
    sh.write_text('#!/bin/sh\nexec "%s" "%s" "$@"\n' % (py, cli), encoding="utf-8")
    try:
        sh.chmod(0o755)
    except OSError:
        pass
    # secars-tool: unified Python toolchain CLI (recon/shot/droid/browser).
    # Kept separate from `secars` (layout manager) to avoid name collision.
    pkg_cli = root / "src" / "secars" / "__main__.py"
    if pkg_cli.is_file():
        src_root = root / "src"
        (bindir / "secars-tool.cmd").write_text(
            '@echo off\r\nset "PYTHONPATH=%s;%%PYTHONPATH%%"\r\n"%s" -m secars %%*\r\n'
            % (src_root, py), encoding="utf-8")
        (bindir / "secars-tool.ps1").write_text(
            '$env:PYTHONPATH = "%s" + [IO.Path]::PathSeparator + $env:PYTHONPATH\r\n'
            '& "%s" -m secars @args\r\n' % (src_root, py), encoding="utf-8")
        sh2 = bindir / "secars-tool"
        sh2.write_text(
            '#!/bin/sh\nPYTHONPATH="%s${PYTHONPATH:+:$PYTHONPATH}" export PYTHONPATH\n'
            'exec "%s" -m secars "$@"\n' % (src_root, py), encoding="utf-8")
        try:
            sh2.chmod(0o755)
        except OSError:
            pass
    ok("CLI wrappers in " + str(bindir))


def write_config(root, agent, home, created):
    cfg = {
        "version": VERSION,
        "installedAt": datetime.now().isoformat(timespec="seconds"),
        "root": str(root),
        "agent": agent,
        "home": str(home),
        "externalTools": {},
        "createdPaths": created,
    }
    write_text(root / "config.json", json.dumps(cfg, ensure_ascii=False, indent=2))
    write_text(root / "install.json", json.dumps(cfg, ensure_ascii=False, indent=2))


def link_assets(root, agent, home):
    layout = LAYOUTS[agent]
    skills_dst = home / layout["skills"]
    skills_dst.mkdir(parents=True, exist_ok=True)
    links = []
    linked, copied = 0, 0
    for d in sorted((root / "skills").iterdir()):
        if not d.is_dir():
            continue
        target = skills_dst / d.name
        kind = make_link(d, target)
        links.append({"path": str(target), "kind": kind})
        linked += kind == "link"
        copied += kind == "copy"
    # SKILLS.md lives at the package root (the installers copy it from there).
    # Fall back to skills/ for older packages that shipped it inside the tree.
    catalog = root / "SKILLS.md"
    if not catalog.is_file():
        catalog = root / "skills" / "SKILLS.md"
    if catalog.is_file():
        shutil.copy2(catalog, skills_dst / "SKILLS.md")
        links.append({"path": str(skills_dst / "SKILLS.md"), "kind": "copy"})
    registry = root / "registry.json"
    if registry.is_file():
        shutil.copy2(registry, skills_dst / "registry.json")
        links.append({"path": str(skills_dst / "registry.json"), "kind": "copy"})

    src_md = root / "experts" / EXPERT / "agents" / (EXPERT + ".md")
    adapted = adapt_expert(src_md, agent, str(home))
    if agent == "workbuddy":
        expert_dst = home / layout["expert_dir"]
        if expert_dst.exists():
            shutil.rmtree(expert_dst)
        shutil.copytree(root / "experts" / EXPERT, expert_dst)
        links.append({"path": str(expert_dst), "kind": "copy"})
        ok("expert package at " + str(expert_dst))
    else:
        expert_file = home / layout["expert_file"]
        expert_file.parent.mkdir(parents=True, exist_ok=True)
        write_text(expert_file, adapted)
        links.append({"path": str(expert_file), "kind": "copy"})
        ok("expert adapted -> " + str(expert_file))

    if layout["entry"]:
        entry = home / layout["entry"]
        entry.parent.mkdir(parents=True, exist_ok=True)
        write_text(entry, entry_content(agent, layout["skills"], str(home)))
        links.append({"path": str(entry), "kind": "copy"})
    ok("skill links: %d linked, %d copied" % (linked, copied))
    return links


def cmd_install(args):
    pkg = Path(args.pkg).resolve() if args.pkg else default_root()
    if not (pkg / "skills").is_dir():
        fail("--pkg must point to a package with skills/ (or omit when already installed)")
    root = Path(args.root).resolve() if args.root else default_root()
    agent = args.agent
    if agent == "auto":
        h = agent_home(agent, args.home)
        agent = next((a for a, l in LAYOUTS.items()
                      if (h / l["skills"].replace("/", os.sep)).is_dir()), None)
        if not agent:
            fail("no agent detected; pass --agent")
    home = agent_home(agent, args.home)
    copy_assets(pkg, root)
    links = link_assets(root, agent, home)
    write_cli(root)
    write_config(root, agent, home, [x["path"] for x in links])
    ok("unified install complete: root=%s agent=%s" % (root, agent))
    log('try: secars status   |   secars check   |   secars list')


def load_cfg(root):
    p = Path(root) / "config.json"
    if not p.is_file():
        fail("not installed at %s (no config.json)" % root)
    return json.loads(read_text(p))


def cmd_status(args):
    root = Path(args.root).resolve() if args.root else default_root()
    cfg = load_cfg(root)
    print("root    : " + str(root))
    print("version : " + str(cfg.get("version")))
    print("agent   : " + str(cfg.get("agent")) + "  home=" + str(cfg.get("home")))
    for name in ASSET_DIRS:
        p = root / name
        n = len(list(p.iterdir())) if p.is_dir() else 0
        print("  %-9s %s (%d entries)" % (name, "OK" if p.is_dir() else "MISSING", n))
    print("cli     : " + str(root / "bin" / ("secars.cmd" if os.name == "nt" else "secars")))
    broken = []
    for path in cfg.get("createdPaths", []):
        p = Path(path)
        if not (p.exists() or is_link(p)):
            broken.append(path)
    print("links   : %d tracked, %d broken" % (len(cfg.get("createdPaths", [])), len(broken)))
    for b in broken[:5]:
        print("    broken: " + b)


def cmd_check(args):
    root = Path(args.root).resolve() if args.root else default_root()
    doctor = root / "tools" / "doctor.py"
    if not doctor.is_file():
        fail("doctor.py missing under " + str(root))
    sys.exit(subprocess.run([sys.executable, str(doctor), "--workbuddy-dir",
                             str(root.parent / ".workbuddy")]).returncode)


def cmd_list(args):
    root = Path(args.root).resolve() if args.root else default_root()
    if getattr(args, "json", False):
        registry_path = root / "registry.json"
        if not registry_path.is_file():
            fail("registry.json missing under " + str(root))
        data = json.loads(registry_path.read_text(encoding="utf-8"))
        if args.query:
            q = args.query.lower()
            matched = {
                k: v for k, v in data.get("skills", {}).items()
                if q in k.lower() or q in v.get("when", "").lower()
            }
            data["skills"] = matched
            data["groups"] = [
                {**g, "skills": [s for s in g.get("skills", []) if s in matched]}
                for g in data.get("groups", [])
            ]
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return
    catalog = root / "SKILLS.md"
    if not catalog.is_file():
        fail("SKILLS.md missing under " + str(root))
    text = read_text(catalog)
    if args.query:
        q = args.query.lower()
        lines = [l for l in text.splitlines() if q in l.lower()]
        print("\n".join(lines[:40]) if lines else "no match")
    else:
        print(text)


APP_START = {
    "secdroid": ("apps/SecDroid/start_server.py", []),
    "reconbot": ("apps/reconbot", ["-h"]),
}


def cmd_start(args):
    root = Path(args.root).resolve() if args.root else default_root()
    app = args.app.lower()
    if app not in APP_START:
        fail("no start recipe for '%s'; available: %s" % (app, ", ".join(APP_START)))
    rel, extra = APP_START[app]
    target = root / rel
    if not target.exists():
        fail("not found: " + str(target))
    cmd = ([sys.executable, str(target)] if target.is_file()
           else [sys.executable, "-m", "reconbot"])
    log("starting %s: %s" % (app, " ".join(cmd + extra)))
    sys.exit(subprocess.run(cmd + extra, cwd=str(root)).returncode)


def cmd_uninstall(args):
    root = Path(args.root).resolve() if args.root else default_root()
    cfg = load_cfg(root)
    for path in reversed(cfg.get("createdPaths", [])):
        remove_link(Path(path))
    ok("removed agent-side links")
    log("unregistered expert entries if the installer created them")
    if args.purge:
        shutil.rmtree(root)
        ok("purged " + str(root))
    else:
        log("kept " + str(root) + "; use --purge to delete the unified root")


def main():
    ap = argparse.ArgumentParser(description="Unified layout manager for SecArsenal")
    ap.add_argument("--root", help="unified root (default ~/sec-arsenal)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("install")
    p.add_argument("--pkg", help="source package root")
    p.add_argument("--agent", default="auto", choices=sorted(LAYOUTS) + ["auto"])
    p.add_argument("--home", help="agent home (default ~)")
    p.set_defaults(func=cmd_install)
    sub.add_parser("status").set_defaults(func=cmd_status)
    sub.add_parser("check").set_defaults(func=cmd_check)
    pl = sub.add_parser("list")
    pl.add_argument("query", nargs="?")
    pl.add_argument("--json", action="store_true", help="output machine-readable registry")
    pl.set_defaults(func=cmd_list)
    ps = sub.add_parser("start")
    ps.add_argument("app")
    ps.set_defaults(func=cmd_start)
    pu = sub.add_parser("uninstall")
    pu.add_argument("--purge", action="store_true")
    pu.set_defaults(func=cmd_uninstall)
    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
