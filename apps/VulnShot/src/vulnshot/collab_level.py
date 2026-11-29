#!/usr/bin/env python3
"""VulnShot Collaboration Levels (I4). Defines permission/visibility levels for shared projects."""
import json

LEVELS = {
    "viewer": {
        "description": "Read-only access to evidence and reports",
        "can_view": True,
        "can_edit": False,
        "can_export": False,
        "can_delete": False,
        "can_approve": False,
    },
    "annotator": {
        "description": "Can add/edit annotations but not modify source",
        "can_view": True,
        "can_edit": True,
        "can_export": False,
        "can_delete": False,
        "can_approve": False,
    },
    "reviewer": {
        "description": "Can review, approve, and export",
        "can_view": True,
        "can_edit": True,
        "can_export": True,
        "can_delete": False,
        "can_approve": True,
    },
    "admin": {
        "description": "Full access",
        "can_view": True,
        "can_edit": True,
        "can_export": True,
        "can_delete": True,
        "can_approve": True,
    },
}


def check_permission(level, action):
    """Check if a collaboration level allows the given action."""
    lvl = LEVELS.get(level)
    if not lvl:
        return False
    key = f"can_{action}"
    return lvl.get(key, False)


def main():
    import argparse
    parser = argparse.ArgumentParser(description="VulnShot Collaboration Levels")
    parser.add_argument("--list", action="store_true", help="List levels")
    parser.add_argument("--check", nargs=2, metavar=("LEVEL", "ACTION"), help="Check permission")
    args = parser.parse_args()

    if args.list:
        for name, info in LEVELS.items():
            print(f"{name}: {info['description']}")
            perms = [k for k, v in info.items() if k.startswith("can_") and v]
            print(f"  Permissions: {', '.join(perms)}")
    elif args.check:
        level, action = args.check
        allowed = check_permission(level, action)
        print(json.dumps({"level": level, "action": action, "allowed": allowed}))
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
