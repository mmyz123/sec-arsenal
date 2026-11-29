#!/usr/bin/env python3
"""VulnShot Step Binding (G2). Associates each image with a step/command from commands.json."""
if __package__ in (None, ""):  # direct run: make `import vulnshot` work
    import sys as _bs_sys
    from pathlib import Path as _bs_path

    _bs_sys.path.insert(0, str(_bs_path(__file__).resolve().parents[1]))
    from vulnshot._bootstrap import ensure_src_on_path

    ensure_src_on_path(__file__)

import json
import os

from vulnshot.core.utils import dump_json, safe_load_json
from vulnshot.infra.log import get_logger as _get_logger

_log = _get_logger(__name__)


def load_commands(commands_path):
    """Load commands.json. Returns dict or empty dict."""
    if not commands_path or not os.path.isfile(commands_path):
        return {}
    return safe_load_json(commands_path)


def bind_step(image_path, commands_path, command_id=None, step_num=None):
    """G2: Bind an image to a step/command.

    Returns binding dict with command_id, command_text, step_num.
    """
    cmds = load_commands(commands_path)
    if not cmds:
        return {"ok": False, "error": "no commands.json"}

    binding = {"image": os.path.basename(image_path)}

    if command_id and command_id in cmds:
        entry = cmds[command_id]
        if isinstance(entry, str):
            binding["command_id"] = command_id
            binding["command_text"] = entry
        elif isinstance(entry, dict):
            binding["command_id"] = command_id
            binding["command_text"] = entry.get("cmd", entry.get("command", ""))
            binding["step_num"] = entry.get("step", step_num)
    elif step_num is not None:
        # Find by step number
        for cid, entry in cmds.items():
            s = entry.get("step") if isinstance(entry, dict) else None
            if s == step_num:
                binding["command_id"] = cid
                binding["command_text"] = entry.get("cmd", "") if isinstance(entry, dict) else entry
                binding["step_num"] = step_num
                break

    return {"ok": "command_id" in binding, **binding}


def stamp_binding(image_path, binding):
    """Write binding stamp as .binding.json sidecar."""
    sidecar = image_path + ".binding.json"
    try:
        dump_json(sidecar, binding)
    except Exception as _e:
        _log.warning('binding sidecar 写入失败' + ": %r", _e)
    return sidecar


def main():
    import argparse
    parser = argparse.ArgumentParser(description="VulnShot Step Binding")
    parser.add_argument("image", help="Image path")
    parser.add_argument("--commands-json", help="Commands JSON path")
    parser.add_argument("--command-id", help="Command ID")
    parser.add_argument("--step", type=int, help="Step number")
    parser.add_argument("--stamp", action="store_true", help="Write .binding.json sidecar")
    args = parser.parse_args()

    result = bind_step(args.image, args.commands_json, args.command_id, args.step)
    if args.stamp and result.get("ok"):
        stamp_binding(args.image, result)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
