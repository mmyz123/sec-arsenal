#!/usr/bin/env python3
"""Local APK exported-component enumerator (no cloud API, no aapt).
Parses the binary AndroidManifest.xml via pyaxmlparser -> lxml tree and emits
every component with its exported flag + protection permission.
Usage: parse_exported.py <apk> [out.json]
"""
import sys, json
import pyaxmlparser
from lxml import etree

NS = "{http://schemas.android.com/apk/res/android}"
TAGS = {"activity": "activity", "service": "service",
        "receiver": "receiver", "provider": "provider"}

def get_attr(el, name):
    return el.get(NS + name)

def comp_exported(el):
    """Return (exported_bool_or_None, has_intent_filter)."""
    exp = get_attr(el, "exported")
    has_if = el.find("intent-filter") is not None
    if exp is not None:
        return (exp.lower() == "true", has_if)
    # implicit default: pre-API31 true if has intent-filter; API31+ false
    return (True if has_if else False, has_if)

def main():
    apk_path = sys.argv[1]
    out = sys.argv[2] if len(sys.argv) > 2 else None
    apk = pyaxmlparser.APK(apk_path)
    root = apk.get_android_manifest_xml()
    app = root.find("application")
    comps = []
    if app is not None:
        for tag in TAGS:
            for el in app.findall(tag):
                name = get_attr(el, "name")
                if not name:
                    continue
                exported, has_if = comp_exported(el)
                perm = get_attr(el, "permission")
                comps.append({
                    "type": tag,
                    "name": name,
                    "exported": exported,
                    "has_intent_filter": has_if,
                    "permission": perm,
                })
    def is_exported(c):
        return c["exported"] is True
    def is_unprotected(c):
        return c["exported"] is True and not c["permission"]
    unp = [c for c in comps if is_unprotected(c)]
    exp = [c for c in comps if is_exported(c)]
    print(f"pkg={apk.package}  total={len(comps)}  exported={len(exp)}  unprotected={len(unp)}")
    print("=== UNPROTECTED EXPORTED (exported=true, no permission) ===")
    for c in unp:
        print(f"  [{c['type']}] {c['name']}")
    if out:
        with open(out, "w", encoding="utf-8") as f:
            json.dump({"package": apk.package, "total": len(comps),
                       "exported": len(exp), "unprotected": len(unp),
                       "components": comps, "unprotected_list": unp},
                      f, ensure_ascii=False, indent=2)
        print(f"wrote {out}")

if __name__ == "__main__":
    main()
