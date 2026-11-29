#!/usr/bin/env bash
# SecArsenal installer for macOS / Linux.
#   ./install.sh                          # WorkBuddy, auto-detect local package
#   ./install.sh --agent claude           # install into ~/.claude
#   ./install.sh --agent codex            # install into ~/.codex
#   ./install.sh --agent auto             # detect installed agents
#   ./install.sh --repo owner/repo        # download from GitHub
#   ./install.sh --zip ./pkg.zip          # install from a local zip
#   ./install.sh --check | --uninstall
#   curl -fsSL https://raw.githubusercontent.com/mmyz123/sec-arsenal/main/install.sh | bash -s -- --agent claude
set -euo pipefail

WB="${WORKBUDDY_DIR:-$HOME/.workbuddy}"
AGENT_HOME="${SECARSENAL_HOME:-$HOME}"
AGENT="workbuddy"
EXPERT="vuln-hunter"
SOURCE="auto"
REPO="${SECARSENAL_REPO:-}"
ZIP=""
COMPONENTS="core"
CHECK=0
UNINSTALL=0
DEPS=0
FORCE=0
NOREG=0
LAYOUT="unified"
UNIFIED_ROOT="${SECARSENAL_ROOT:-$HOME/sec-arsenal}"

log()  { printf '[SecArsenal] %s\n' "$1"; }
ok()   { printf '[SecArsenal] OK  %s\n' "$1"; }
warn() { printf '[SecArsenal] WARN %s\n' "$1" >&2; }
fail() { printf '[SecArsenal] FAIL %s\n' "$1" >&2; exit 1; }

while [ "$#" -gt 0 ]; do
  case "$1" in
    --source)  SOURCE="$2"; shift 2 ;;
    --repo)    REPO="$2"; shift 2 ;;
    --zip)     ZIP="$2"; shift 2 ;;
    --components) COMPONENTS="$2"; shift 2 ;;
    --agent)   AGENT="$2"; shift 2 ;;
    --home)    AGENT_HOME="$2"; shift 2 ;;
    --workbuddy-dir) WB="$2"; shift 2 ;;
    --deps)    DEPS=1; shift ;;
    --layout)  LAYOUT="$2"; shift 2 ;;
    --root)    UNIFIED_ROOT="$2"; shift 2 ;;
    --force)   FORCE=1; shift ;;
    --no-register) NOREG=1; shift ;;
    --check)   CHECK=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
    *) fail "unknown option: $1" ;;
  esac
done

MANIFEST="$WB/sec-arsenal-install.json"
SKILLS_DST="$WB/skills"
EXPERT_DST="$WB/plugins/marketplaces/my-experts/plugins/$EXPERT"
MARKET="$WB/plugins/marketplaces/my-experts/.codebuddy-plugin/marketplace.json"

has_pkg() { [ -d "$1/skills" ] && [ -d "$1/experts" ]; }

register_expert() {
  if ! command -v python3 >/dev/null 2>&1; then
    warn "python3 not found; expert files installed but NOT registered"
    return
  fi
  python3 - "$MARKET" "$EXPERT" <<'PY'
import json, os, sys
path, name = sys.argv[1], sys.argv[2]
os.makedirs(os.path.dirname(path), exist_ok=True)
try:
    data = json.load(open(path, encoding="utf-8"))
except Exception:
    data = {"name": "my-experts", "description": "my-experts marketplace (SecArsenal)", "plugins": []}
plugins = [p for p in data.get("plugins", []) if p.get("name") != name]
plugins.append({"name": name, "source": "./plugins/" + name,
                "description": "SecArsenal vulnerability hunter", "version": "1.4.0"})
data["plugins"] = plugins
with open(path, "w", encoding="utf-8") as f:
    json.dump(data, f, ensure_ascii=False, indent=2)
print("[SecArsenal] OK  expert registered in marketplace")
PY
}

unregister_expert() {
  [ -f "$MARKET" ] || return 0
  python3 - "$MARKET" "$EXPERT" <<'PY'
import json, sys
path, name = sys.argv[1], sys.argv[2]
try:
    data = json.load(open(path, encoding="utf-8"))
    data["plugins"] = [p for p in data.get("plugins", []) if p.get("name") != name]
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    print("[SecArsenal] expert unregistered")
except Exception as e:
    print("[SecArsenal] WARN could not update marketplace: %s" % e)
PY
}

rewrite_placeholders() {
  log "rewriting local path placeholders"
  find "$1" "$2" -type f \( -name '*.md' -o -name '*.json' -o -name '*.py' -o -name '*.sh' -o -name '*.txt' -o -name '*.toml' \) -print0 2>/dev/null |
    while IFS= read -r -d '' f; do
      if grep -q '<USERPROFILE>' "$f" 2>/dev/null; then
        tmp="${f}.secarsenal.tmp"
        sed "s|<USERPROFILE>|$HOME|g" "$f" > "$tmp" && mv "$tmp" "$f"
      fi
    done
}

# ---------- cross-agent path ----------
cross_agent() {
  if ! command -v python3 >/dev/null 2>&1; then
    fail "python3 is required for cross-agent install"
  fi
  SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
  ADAPTER=""

  set -- --agent "$AGENT" --home "$AGENT_HOME" --source CrossAgent
  [ "$NOREG" -eq 1 ] && set -- "$@" --no-register
  [ "$FORCE" -eq 1 ] && set -- "$@" --force
  if [ "$COMPONENTS" = "all" ] || [ "$COMPONENTS" = "apps" ]; then
    set -- "$@" --components "$COMPONENTS"
  fi

  # For status/uninstall there is no package to unpack: fetch the adapter via
  # api.github.com (raw.githubusercontent.com is often blocked).
  get_adapter_remote() {
    [ -n "$REPO" ] || fail "need --repo to download the adapter when piped from URL"
    ADAPTER="$(mktemp).py"
    if command -v base64 >/dev/null 2>&1 && [ -n "${SECARSENAL_TOKEN:-}" ]; then
      curl -fsSL -H "Authorization: Bearer $SECARSENAL_TOKEN" \
        "https://api.github.com/repos/$REPO/contents/tools/adapt.py" |
        python3 -c "import json,sys,base64; sys.stdout.write(base64.b64decode(json.load(sys.stdin)['content']).decode())" > "$ADAPTER" 2>/dev/null && return
    fi
    curl -fsSL "https://raw.githubusercontent.com/$REPO/main/tools/adapt.py" -o "$ADAPTER" || fail "could not download adapter"
  }

  if [ "$CHECK" -eq 1 ]; then
    [ -n "$ADAPTER" ] || { [ -f "$SCRIPT_DIR/tools/adapt.py" ] && ADAPTER="$SCRIPT_DIR/tools/adapt.py" || get_adapter_remote; }
    python3 "$ADAPTER" --check "$@"
    exit 0
  fi
  if [ "$UNINSTALL" -eq 1 ]; then
    [ -n "$ADAPTER" ] || { [ -f "$SCRIPT_DIR/tools/adapt.py" ] && ADAPTER="$SCRIPT_DIR/tools/adapt.py" || get_adapter_remote; }
    python3 "$ADAPTER" --uninstall "$@"
    exit 0
  fi

  # resolve package the same way the WorkBuddy path does
  TMP="$(mktemp -d)"
  if [ "$SOURCE" = "auto" ]; then
    if has_pkg "$SCRIPT_DIR"; then SOURCE=local
    elif [ -n "$ZIP" ]; then SOURCE=zip
    else SOURCE=github; fi
  fi
  case "$SOURCE" in
    local)
      has_pkg "$SCRIPT_DIR" || fail "no skills/ and experts/ next to $0"
      PKG="$SCRIPT_DIR"
      ;;
    zip)
      [ -n "$ZIP" ] && [ -f "$ZIP" ] || fail "specify an existing --zip"
      unzip -q "$ZIP" -d "$TMP/pkg"
      PKG="$(find "$TMP/pkg" -mindepth 1 -maxdepth 2 -type d -name skills -exec dirname {} \; | head -1)"
      [ -n "$PKG" ] && has_pkg "$PKG" || fail "zip has no skills/ and experts/ at root"
      ;;
    github)
      [ -n "$REPO" ] || fail "GitHub install needs --repo owner/repo"
      URL="https://github.com/$REPO/archive/refs/heads/main.zip"
      curl -fsSL "$URL" -o "$TMP/src.zip" || fail "download failed"
      unzip -q "$TMP/src.zip" -d "$TMP/pkg"
      PKG="$(find "$TMP/pkg" -mindepth 1 -maxdepth 2 -type d -name skills -exec dirname {} \; | head -1)"
      [ -n "$PKG" ] && has_pkg "$PKG" || fail "archive has no skills/ and experts/ at root"
      ;;
  esac
  # The release package ships tools/adapt.py, so no separate download needed.
  if [ -f "$PKG/tools/adapt.py" ]; then
    ADAPTER="$PKG/tools/adapt.py"
  elif [ -f "$SCRIPT_DIR/tools/adapt.py" ]; then
    ADAPTER="$SCRIPT_DIR/tools/adapt.py"
  else
    fail "package has no tools/adapt.py"
  fi
  python3 "$ADAPTER" --pkg "$PKG" "$@"
  rm -rf "$TMP"
  exit 0
}

if [ "$AGENT" != "workbuddy" ]; then
  trap 'rm -rf "${TMP:-}"' EXIT
  cross_agent
fi

if [ "$CHECK" -eq 1 ]; then
  log "installation status"
  [ -f "$MANIFEST" ] && log "manifest: $(cat "$MANIFEST")" || warn "no install manifest"
  [ -d "$SKILLS_DST" ] && ok "skills: $(find "$SKILLS_DST" -mindepth 1 -maxdepth 1 -type d | wc -l | tr -d ' ') directories" || warn "no skills installed"
  [ -f "$EXPERT_DST/.codebuddy-plugin/plugin.json" ] && ok "expert files present" || warn "expert files missing"
  grep -q '"name"[[:space:]]*:[[:space:]]*'"\"$EXPERT\"" "$MARKET" 2>/dev/null && ok "expert registered" || warn "expert not registered"
  for t in python3 git adb frida nuclei sqlmap; do
    command -v "$t" >/dev/null 2>&1 && ok "tool present: $t" || warn "tool missing: $t"
  done
  exit 0
fi

if [ "$UNINSTALL" -eq 1 ]; then
  [ -f "$MANIFEST" ] || fail "no install manifest; nothing to remove"
  if [ -f "$MANIFEST" ] && command -v python3 >/dev/null 2>&1; then
    python3 - "$MANIFEST" "$WB" <<'PY'
import json, os, shutil, sys
m, wb = sys.argv[1], sys.argv[2]
data = json.load(open(m, encoding="utf-8"))
for p in data.get("createdPaths", []):
    full = os.path.realpath(p)
    if full.startswith(os.path.realpath(wb)) and os.path.exists(full):
        shutil.rmtree(full, ignore_errors=True)
        print("[SecArsenal] removed %s" % full)
PY
  fi
  rm -rf "$EXPERT_DST"
  unregister_expert
  rm -f "$MANIFEST"
  ok "uninstalled. Restart WorkBuddy."
  exit 0
fi

TMP=""
cleanup() { [ -n "$TMP" ] && rm -rf "$TMP"; }
trap cleanup EXIT

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ "$SOURCE" = "auto" ]; then
  if has_pkg "$SCRIPT_DIR"; then SOURCE=local
  elif [ -n "$ZIP" ]; then SOURCE=zip
  else SOURCE=github; fi
fi

case "$SOURCE" in
  local)
    has_pkg "$SCRIPT_DIR" || fail "no skills/ and experts/ next to $0"
    PKG="$SCRIPT_DIR"
    log "source: local folder $PKG"
    ;;
  zip)
    [ -n "$ZIP" ] && [ -f "$ZIP" ] || fail "specify an existing --zip"
    TMP="$(mktemp -d)"; mkdir -p "$TMP/pkg"
    unzip -q "$ZIP" -d "$TMP/pkg"
    PKG="$(find "$TMP/pkg" -mindepth 1 -maxdepth 2 -type d -name skills -exec dirname {} \; | head -1)"
    [ -n "$PKG" ] && has_pkg "$PKG" || fail "zip has no skills/ and experts/ at root"
    log "source: zip"
    ;;
  github)
    [ -n "$REPO" ] || fail "GitHub install needs --repo owner/repo (or SECARSENAL_REPO)"
    TMP="$(mktemp -d)"
    URL="https://github.com/$REPO/archive/refs/heads/main.zip"
    log "downloading $URL"
    curl -fsSL "$URL" -o "$TMP/src.zip" || fail "download failed"
    unzip -q "$TMP/src.zip" -d "$TMP/pkg"
    PKG="$(find "$TMP/pkg" -mindepth 1 -maxdepth 2 -type d -name skills -exec dirname {} \; | head -1)"
    [ -n "$PKG" ] && has_pkg "$PKG" || fail "archive has no skills/ and experts/ at root"
    log "source: github"
    ;;
  *) fail "unknown source: $SOURCE" ;;
esac

if [ "$LAYOUT" = "unified" ]; then
  PY="$(command -v python3 || command -v python)"
  [ -n "$PY" ] || fail "Python 3 is required for the unified layout"
  UA="$PKG/tools/unified.py"
  [ -f "$UA" ] || UA="$SCRIPT_DIR/tools/unified.py"
  [ -f "$UA" ] || fail "unified.py not found in package or checkout"
  "$PY" "$UA" --root "$UNIFIED_ROOT" install --pkg "$PKG" --agent "$AGENT" --home "$AGENT_HOME"
  ok "unified root: $UNIFIED_ROOT"
  log "CLI: $UNIFIED_ROOT/bin/secars  (add to PATH)"
  log "next: secars status | secars check | secars list"
  exit 0
fi

mkdir -p "$WB"
case "$COMPONENTS" in
  core|all|skills)
    mkdir -p "$SKILLS_DST"
    cp -R "$PKG/skills/." "$SKILLS_DST/"
    if [ -f "$PKG/SKILLS.md" ]; then
      cp "$PKG/SKILLS.md" "$SKILLS_DST/SKILLS.md"
      ok "feature catalog: $SKILLS_DST/SKILLS.md"
    fi
    ok "skills installed to $SKILLS_DST"
    ;;
esac
case "$COMPONENTS" in
  core|all|expert)
    mkdir -p "$(dirname "$EXPERT_DST")"
    rm -rf "$EXPERT_DST"
    cp -R "$PKG/experts/$EXPERT" "$EXPERT_DST"
    ok "expert installed to $EXPERT_DST"
    register_expert
    ;;
esac

rewrite_placeholders "$SKILLS_DST" "$EXPERT_DST"

case "$COMPONENTS" in
  all|apps)
    APPS_DST="$WB/apps/sec-arsenal"
    mkdir -p "$APPS_DST"
    for d in "$PKG/apps"/*; do
      [ -d "$d" ] || continue
      cp -R "$d" "$APPS_DST/"
    done
    ok "apps installed to $APPS_DST"
    if [ "$DEPS" -eq 1 ] && command -v python3 >/dev/null 2>&1; then
      for d in "$APPS_DST"/*; do
        [ -f "$d/requirements.txt" ] || continue
        log "venv for $(basename "$d")"
        python3 -m venv "$d/.venv" && "$d/.venv/bin/pip" install -q -r "$d/requirements.txt" || warn "pip failed for $(basename "$d")"
      done
    fi
    ;;
esac

python3 - "$MANIFEST" "$WB" "$SOURCE" "$COMPONENTS" "$PKG" <<'PY' 2>/dev/null || true
import json, os, sys
m, wb, src, comp, pkg = sys.argv[1:]
paths = []
if comp in ("core", "all", "skills"):
    catalog = os.path.join(wb, "skills", "SKILLS.md")
    if os.path.isfile(catalog):
        paths.append(catalog)
if comp in ("all", "apps"):
    base = os.path.join(wb, "apps", "sec-arsenal")
    paths.extend([os.path.join(base, x) for x in os.listdir(base)] if os.path.isdir(base) else [])
json.dump({"version": "1.4.0", "workBuddyDir": wb, "source": src,
           "components": comp, "createdPaths": paths}, open(m, "w", encoding="utf-8"), indent=2)
PY

ok "install complete. Restart WorkBuddy and select the '$EXPERT' expert."
if [ -f "$SKILLS_DST/SKILLS.md" ]; then log "what can it do: $SKILLS_DST/SKILLS.md"; fi
log 'try: "I have written authorization for example.com, run sec-workflow and show each step"'
log "status check: ./install.sh --check"
