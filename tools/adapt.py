#!/usr/bin/env python3
"""Cross-agent installer core for SecArsenal.

Installs the portable SKILL.md assets and adapts the vuln-hunter expert to the
conventions of the target agent. WorkBuddy keeps its native layout; every other
agent gets skills in its own directory plus an entry file that explains routing.
"""
import argparse
import json
import os
import shutil
import sys
from datetime import datetime

VERSION = "1.5.0"
EXPERT = "vuln-hunter"

# rel paths are resolved against --home
LAYOUTS = {
    "workbuddy": {
        "label": "WorkBuddy",
        "skills": ".workbuddy/skills",
        "expert_dir": ".workbuddy/plugins/marketplaces/my-experts/plugins/" + EXPERT,
        "expert_file": None,
        "entry": None,
    },
    "claude": {
        "label": "Claude Code",
        "skills": ".claude/skills",
        "expert_dir": None,
        "expert_file": ".claude/agents/" + EXPERT + ".md",
        "entry": ".claude/CLAUDE.md",
    },
    "codex": {
        "label": "OpenAI Codex CLI",
        "skills": ".codex/skills",
        "expert_dir": None,
        "expert_file": ".codex/skills/" + EXPERT + "/SKILL.md",
        "entry": ".codex/AGENTS.md",
    },
    "gemini": {
        "label": "Gemini CLI",
        "skills": ".gemini/skills",
        "expert_dir": None,
        "expert_file": ".gemini/skills/" + EXPERT + "/SKILL.md",
        "entry": ".gemini/GEMINI.md",
    },
    "cursor": {
        "label": "Cursor",
        "skills": ".cursor/skills",
        "expert_dir": None,
        "expert_file": ".cursor/skills/" + EXPERT + "/SKILL.md",
        "entry": ".cursor/rules/sec-arsenal.mdc",
    },
    "copilot": {
        "label": "GitHub Copilot",
        "skills": ".copilot/skills",
        "expert_dir": None,
        "expert_file": ".copilot/skills/" + EXPERT + "/SKILL.md",
        "entry": ".copilot/copilot-instructions.md",
    },
    "opencode": {
        "label": "OpenCode",
        "skills": ".config/opencode/skills",
        "expert_dir": None,
        "expert_file": ".config/opencode/skills/" + EXPERT + "/SKILL.md",
        "entry": ".config/opencode/AGENTS.md",
    },
    "agents": {
        "label": "Agent Skills open standard (~/.agents)",
        "skills": ".agents/skills",
        "expert_dir": None,
        "expert_file": ".agents/skills/" + EXPERT + "/SKILL.md",
        "entry": ".agents/AGENTS.md",
    },
}

TEXT_EXTS = (".md", ".json", ".py", ".sh", ".ps1", ".txt", ".toml", ".yaml", ".yml")


def log(msg):
    print("[SecArsenal] " + msg)


def ok(msg):
    print("[SecArsenal] OK  " + msg)


def warn(msg):
    print("[SecArsenal] WARN " + msg, file=sys.stderr)


def fail(msg):
    print("[SecArsenal] FAIL " + msg, file=sys.stderr)
    sys.exit(1)


def read_text(path):
    with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
        return f.read()


def write_text(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def replace_placeholders(root, home):
    """Turn <USERPROFILE> back into the local home, without touching binaries."""
    n = 0
    for dp, _, fs in os.walk(root):
        for name in fs:
            if not name.lower().endswith(TEXT_EXTS):
                continue
            p = os.path.join(dp, name)
            try:
                t = read_text(p)
                if "<USERPROFILE>" not in t:
                    continue
                write_text(p, t.replace("<USERPROFILE>", home))
                n += 1
            except OSError:
                pass
    return n


def copy_tree(src, dst, record, home=None):
    """Copy a directory, optionally rewriting placeholders in text files."""
    if os.path.isdir(dst):
        shutil.rmtree(dst)
    os.makedirs(dst, exist_ok=True)
    shutil.copytree(src, dst, dirs_exist_ok=True)
    if home:
        replace_placeholders(dst, home)
    record.append(dst)


def split_frontmatter(text):
    if not text.startswith("---"):
        return None, text
    parts = text.split("---", 2)
    if len(parts) < 3:
        return None, text
    return parts[1].strip("\n"), parts[2]


def adapt_expert(src_md, agent, home):
    """Adapt the WorkBuddy expert file to the target agent's native format."""
    front, body = split_frontmatter(read_text(src_md))
    desc = ""
    if front:
        for line in front.splitlines():
            if line.strip().startswith("description:"):
                desc = line.split(":", 1)[1].strip().strip('"').strip("'")
                break
    if not desc:
        desc = "Authorized vulnerability hunting workflow: hypothesis-driven, ledger-anchored, machine-gated."

    note = (
        "\n> **SecArsenal cross-agent note**\n"
        "> - Skills are installed under the agent's skill directory. `sec-workflow` is the single router: "
        "read it first, then load the playbook it points to.\n"
        "> - `Skill(name)` calls in this file mean: load the matching SKILL.md from that directory. "
        "Use your agent's native skill-loading mechanism.\n"
        "> - Visualization: if `widget_guidelines` / `show_widget` are unavailable, render the same "
        "dashboards as Markdown (progress list, action table, coverage matrix) instead of skipping them. "
        "Keep the read-only, redaction and gate rules unchanged.\n"
    )

    if agent == "claude":
        # Claude Code subagents accept name/description; keep it short and native.
        fm = "name: " + EXPERT + '\ndescription: "' + desc.replace('"', "'") + '"\n'
        # Replace the WorkBuddy-only skills frontmatter key with nothing.
        return "---\n" + fm + "---\n" + note + body

    # Other agents: the expert is a skill (SKILL.md) discovered by description.
    fm = "name: " + EXPERT + '\ndescription: "' + desc.replace('"', "'") + '"\n'
    return "---\n" + fm + "---\n" + note + body


def entry_content(agent, skill_dir, home):
    targets = ", ".join(LAYOUTS[a]["label"] for a in sorted(LAYOUTS) if a != "workbuddy")
    if agent == "claude":
        head = "# CLAUDE.md - SecArsenal\n"
    elif agent == "codex":
        head = "# AGENTS.md - SecArsenal\n"
    elif agent == "gemini":
        head = "# GEMINI.md - SecArsenal\n"
    elif agent == "cursor":
        head = "---\ndescription: SecArsenal security workflow routing\nalwaysApply: true\n---\n\n"
    else:
        head = "# SecArsenal agent instructions\n"
    return head + (
        "\nSecArsenal installs a portable Agent Skills library for **authorized** security testing only.\n\n"
        "## How to use\n"
        "1. Read `sec-workflow` first - it is the single router and defines phases, gates and red lines.\n"
        "2. Follow its route table to load the matching playbook skill; do not improvise a methodology.\n"
        "3. Write hypotheses before touching tools (feature matching + business semantics).\n"
        "4. Record progress in the ledger files; claim done only after the verify gates pass.\n"
        "5. Redact PII and authorization-scope details in all dashboards.\n\n"
        "## Layout\n"
        "- Skills: `" + skill_dir + "`\n"
        "- Router: `sec-workflow/SKILL.md`\n"
        "- Expert: `" + EXPERT + "` (subagent on Claude Code, skill elsewhere)\n"
        "- Apps source (if installed): under the SecArsenal apps directory\n\n"
        "## Portability\n"
        "The same SKILL.md assets work across: " + targets + ".\n"
    )


def do_install(args):
    layout = LAYOUTS[args.agent]
    home = os.path.abspath(args.home)
    created = []

    skills_src = os.path.join(args.pkg, "skills")
    expert_src = os.path.join(args.pkg, "experts", EXPERT)
    if not os.path.isdir(skills_src) or not os.path.isdir(expert_src):
        fail("package must contain skills/ and experts/" + EXPERT + "/")

    skills_dst = os.path.join(home, layout["skills"])
    os.makedirs(skills_dst, exist_ok=True)
    pre = set(os.listdir(skills_dst))
    if args.components in ("core", "all", "skills"):
        for name in os.listdir(skills_src):
            s = os.path.join(skills_src, name)
            if not os.path.isdir(s):
                continue
            d = os.path.join(skills_dst, name)
            copy_tree(s, d, [], home=home)
            if name not in pre:
                created.append(d)
        catalog_src = os.path.join(args.pkg, "SKILLS.md")
        if os.path.isfile(catalog_src):
            catalog_dst = os.path.join(skills_dst, "SKILLS.md")
            write_text(catalog_dst, read_text(catalog_src))
            created.append(catalog_dst)
            ok("feature catalog: " + catalog_dst)
        registry_src = os.path.join(args.pkg, "registry.json")
        if os.path.isfile(registry_src):
            registry_dst = os.path.join(skills_dst, "registry.json")
            write_text(registry_dst, read_text(registry_src))
            created.append(registry_dst)
            ok("machine-readable catalog: " + registry_dst)
        ok("skills installed to " + skills_dst)

    if args.components in ("core", "all", "expert"):
        src_md = os.path.join(expert_src, "agents", EXPERT + ".md")
        if not os.path.isfile(src_md):
            fail("expert agent file missing: " + src_md)
        adapted = adapt_expert(src_md, args.agent, home)
        if args.agent == "workbuddy":
            target = os.path.join(home, layout["expert_dir"])
            copy_tree(expert_src, target, created)
            if not args.no_register:
                register_workbuddy(home, target, args.pkg)
        else:
            target = os.path.join(home, layout["expert_file"])
            write_text(target, adapted)
            created.append(target)
            ok("expert adapted for " + layout["label"] + " -> " + target)

    if layout["entry"]:
        entry = os.path.join(home, layout["entry"])
        if os.path.exists(entry) and not args.force:
            warn("entry file exists, left unchanged: " + entry)
        else:
            write_text(entry, entry_content(args.agent, layout["skills"], home))
            created.append(entry)
            ok("entry file: " + entry)

    if args.components in ("all", "apps") and os.path.isdir(os.path.join(args.pkg, "apps")):
        apps_dst = os.path.join(home, "apps", "sec-arsenal")
        os.makedirs(apps_dst, exist_ok=True)
        for name in os.listdir(os.path.join(args.pkg, "apps")):
            s = os.path.join(args.pkg, "apps", name)
            if os.path.isdir(s):
                copy_tree(s, os.path.join(apps_dst, name), created)

    manifest = {
        "version": VERSION,
        "installedAt": datetime.now().isoformat(timespec="seconds"),
        "agent": args.agent,
        "source": args.source,
        "home": home,
        "components": args.components,
        "createdPaths": created,
    }
    mp = os.path.join(home, "sec-arsenal-install.json")
    write_text(mp, json.dumps(manifest, ensure_ascii=False, indent=2))
    ok("installed for " + layout["label"] + "; manifest " + mp)
    log("start a new agent session to pick up the skills")
    log('try: "I have written authorization for example.com, run sec-workflow and show each step"')


def register_workbuddy(home, expert_dir, pkg):
    mf = os.path.join(home, ".workbuddy", "plugins", "marketplaces", "my-experts", ".codebuddy-plugin", "marketplace.json")
    try:
        data = json.load(open(mf, encoding="utf-8"))
    except Exception:
        data = {"name": "my-experts", "description": "my-experts marketplace (SecArsenal)", "plugins": []}
    plugins = [p for p in data.get("plugins", []) if p.get("name") != EXPERT]
    pj = os.path.join(expert_dir, ".codebuddy-plugin", "plugin.json")
    desc = "SecArsenal vulnerability hunter"
    try:
        d = json.load(open(pj, encoding="utf-8"))
        desc = d.get("description") or desc
    except Exception:
        pass
    plugins.append({"name": EXPERT, "source": "./plugins/" + EXPERT,
                    "description": desc, "version": VERSION})
    data["plugins"] = plugins
    write_text(mf, json.dumps(data, ensure_ascii=False, indent=2))
    ok("WorkBuddy expert registered")


def do_check(args):
    home = os.path.abspath(args.home)
    mp = os.path.join(home, "sec-arsenal-install.json")
    if not os.path.isfile(mp):
        warn("no manifest; not installed")
        return
    m = json.load(open(mp, encoding="utf-8"))
    ok("version %s, agent %s, installed %s" % (m.get("version"), m.get("agent"), m.get("installedAt")))
    layout = LAYOUTS.get(m.get("agent"), {})
    sk = os.path.join(home, layout.get("skills", ""))
    if os.path.isdir(sk):
        n = len([d for d in os.listdir(sk) if os.path.isdir(os.path.join(sk, d))])
        ok("skills: %d directories in %s" % (n, sk))
    else:
        warn("skills directory missing: " + sk)
    if layout.get("expert_file"):
        ok("expert: " + os.path.join(home, layout["expert_file"])) if os.path.isfile(os.path.join(home, layout["expert_file"])) else warn("expert missing")
    if layout.get("expert_dir"):
        p = os.path.join(home, layout["expert_dir"], ".codebuddy-plugin", "plugin.json")
        ok("expert files: " + os.path.join(home, layout["expert_dir"])) if os.path.isfile(p) else warn("expert files missing")
    for cmd in ("python3", "git"):
        import shutil as sh
        ok("tool present: " + cmd) if sh.which(cmd) else warn("tool missing: " + cmd)


def do_uninstall(args):
    home = os.path.abspath(args.home)
    mp = os.path.join(home, "sec-arsenal-install.json")
    if not os.path.isfile(mp):
        fail("no manifest; nothing to remove")
    m = json.load(open(mp, encoding="utf-8"))
    root = os.path.realpath(home)
    removed = 0
    for p in m.get("createdPaths", []):
        full = os.path.realpath(p)
        if not full.startswith(root):
            warn("refusing to remove outside home: " + full)
            continue
        if os.path.isdir(full):
            shutil.rmtree(full, ignore_errors=True)
            removed += 1
        elif os.path.isfile(full):
            os.remove(full)
            removed += 1
    if m.get("agent") == "workbuddy":
        mf = os.path.join(home, ".workbuddy", "plugins", "marketplaces", "my-experts", ".codebuddy-plugin", "marketplace.json")
        if os.path.isfile(mf):
            try:
                d = json.load(open(mf, encoding="utf-8"))
                d["plugins"] = [p for p in d.get("plugins", []) if p.get("name") != EXPERT]
                write_text(mf, json.dumps(d, ensure_ascii=False, indent=2))
            except Exception as e:
                warn("could not update marketplace: " + str(e))
    os.remove(mp)
    ok("uninstalled %d paths" % removed)


def main():
    ap = argparse.ArgumentParser(description="Install SecArsenal skills and expert into any supported agent.")
    ap.add_argument("--pkg", help="package root (contains skills/ and experts/)")
    ap.add_argument("--agent", default="auto", choices=sorted(list(LAYOUTS) + ["auto"]),
                    help="target agent; auto detects installed agents")
    ap.add_argument("--home", default=os.path.expanduser("~"), help="home directory (default: $HOME)")
    ap.add_argument("--components", default="core", choices=["core", "all", "skills", "expert", "apps"])
    ap.add_argument("--source", default="local")
    ap.add_argument("--force", action="store_true", help="overwrite existing entry files")
    ap.add_argument("--no-register", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--uninstall", action="store_true")
    args = ap.parse_args()

    if args.check:
        do_check(args)
        return
    if args.uninstall:
        do_uninstall(args)
        return

    if args.agent == "auto":
        # Opencode lives at .config/opencode, so compare the full parent path,
        # not just the first segment. Order: most common first.
        found = [a for a in ("claude", "codex", "gemini", "cursor", "copilot", "opencode")
                 if os.path.isdir(os.path.join(os.path.abspath(args.home),
                                               *LAYOUTS[a]["skills"].split("/")[:-1]))]
        if not found:
            fail("no supported agent directory detected; pass --agent explicitly")
        args.agent = found[0]
        log("auto-detected agent: " + LAYOUTS[args.agent]["label"])

    if not args.pkg or not os.path.isdir(args.pkg):
        fail("--pkg must point to the package root")
    do_install(args)


if __name__ == "__main__":
    main()
