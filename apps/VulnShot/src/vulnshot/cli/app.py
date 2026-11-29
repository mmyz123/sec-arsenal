r"""Single CLI entry (plan §2.1): `vulnshot <script> [args...]`.

Routes to `vulnshot.<script>` via runpy with __main__ semantics, so
`vulnshot doctor` == legacy `<root>\doctor.py` == `python -m vulnshot doctor`,
minus the interpreter spawn that `subprocess.run` forwarding used to cost.

`python -m vulnshot` and `python vulnshot.py` both end up here (via
src/vulnshot/_entry.py, which is now a thin wrapper around this module).
"""
from __future__ import annotations

import importlib.util
import json
import pkgutil
import runpy
import sys
from typing import TextIO

# Not dispatchable as subcommands: the package itself, its sub-packages, and this
# entry module (dispatching to them would either fail or recurse forever).
_RESERVED = {"vulnshot", "cli", "core", "infra", "models", "data", "app"}


def available_commands() -> list[str]:
    """Every dispatchable script module directly under the vulnshot package."""
    import vulnshot

    return sorted(
        m.name
        for m in pkgutil.iter_modules(vulnshot.__path__)
        if not m.name.startswith("_") and m.name not in _RESERVED
    )


def _print_commands(stream: TextIO) -> None:
    cmds = available_commands()
    print("usage: vulnshot <script> [args...]", file=stream)
    print(f"available scripts ({len(cmds)}):", file=stream)
    line = "  "
    for c in cmds:
        if len(line) + len(c) + 1 > 76:
            print(line, file=stream)
            line = "  "
        line += c + " "
    if line.strip():
        print(line, file=stream)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv if argv is None else argv

    if len(args) < 2:
        _print_commands(sys.stderr)
        return 2

    if args[1] in ("-h", "--help", "help"):
        _print_commands(sys.stdout)
        return 0

    if args[1] == "--commands":
        for c in available_commands():
            print(c)
        return 0

    name = args[1]
    if not name.isidentifier() or name.startswith("_") or name in _RESERVED:
        print(f"vulnshot: unknown command: {name}", file=sys.stderr)
        print("vulnshot: run `vulnshot --commands` to list scripts", file=sys.stderr)
        return 2
    try:
        spec = importlib.util.find_spec("vulnshot." + name)
    except (ImportError, ValueError):
        spec = None
    if spec is None:
        print(f"vulnshot: unknown command: {name}", file=sys.stderr)
        print("vulnshot: run `vulnshot --commands` to list scripts", file=sys.stderr)
        return 2

    sys.argv = [name] + list(args[2:])
    try:
        runpy.run_module("vulnshot." + name, run_name="__main__", alter_sys=True)
    except SystemExit:
        # Preserve the script's own exit code / message.
        raise
    except FileNotFoundError as exc:
        print(f"vulnshot {name}: {exc}", file=sys.stderr)
        return 2
    except json.JSONDecodeError as exc:
        print(f"vulnshot {name}: invalid JSON: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
