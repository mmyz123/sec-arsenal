"""Unified secars CLI.

Routes to each domain's original entry point, so behavior is identical to
calling reconbot / vulnshot / secdroid / SecBrowser directly. No logic is
reimplemented here — this is dispatch only.
"""
from __future__ import annotations

import argparse
import importlib
import json
import os
import subprocess
import sys

from secars import __version__
from secars._bridge import _LAYOUTS, _ensure_path


def _run_module(domain: str, module: str, argv: list[str]) -> int:
    """Run a domain module's main() in-process with the given argv."""
    _ensure_path(domain)
    old = sys.argv[:]
    sys.argv = [module] + argv
    try:
        mod = importlib.import_module(module)
        main = getattr(mod, "main", None)
        if main is None:
            print(f"{module} has no main()", file=sys.stderr)
            return 2
        result = main()
        return int(result) if isinstance(result, int) else 0
    except SystemExit as e:
        return int(e.code or 0)
    finally:
        sys.argv = old


def cmd_recon(argv: list[str]) -> int:
    return _run_module("reconbot", "reconbot.cli", argv)


def cmd_shot(argv: list[str]) -> int:
    """VulnShot uses runpy dispatch; delegate to its __main__."""
    _ensure_path("vulnshot")
    base = _LAYOUTS["vulnshot"][0]
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(
        [str(base), env.get("PYTHONPATH", "")] if env.get("PYTHONPATH") else [str(base)]
    )
    return subprocess.call([sys.executable, "-m", "vulnshot"] + argv, env=env)


def cmd_droid(argv: list[str]) -> int:
    return _run_module("secdroid", "secdroid.cli.main", argv)


def cmd_browser(argv: list[str]) -> int:
    """Browser domain is a bridge; a few safe status/eval calls are exposed."""
    from secars.bridge.browser import BrowserRPC
    p = argparse.ArgumentParser(prog="secars browser")
    p.add_argument("action", choices=("status", "eval", "call"))
    p.add_argument("arg", nargs="?", default="")
    p.add_argument("--params", default="{}", help="JSON params for 'call'")
    ns = p.parse_args(argv)
    rpc = BrowserRPC()
    if ns.action == "status":
        out = rpc.status()
    elif ns.action == "eval":
        out = rpc.eval_js(ns.arg)
    else:
        out = rpc.call(ns.arg, json.loads(ns.params))
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if "error" not in out else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="secars",
        description="Unified security research toolchain (recon / shot / droid / browser)",
    )
    p.add_argument("--version", action="version", version=f"secars {__version__}")
    sub = p.add_subparsers(dest="domain", required=True)
    sub.add_parser("recon", help="asset reconnaissance (reconbot)").add_argument("args", nargs=argparse.REMAINDER)
    sub.add_parser("shot", help="evidence screenshot & annotation (VulnShot)").add_argument("args", nargs=argparse.REMAINDER)
    sub.add_parser("droid", help="Android device collection (SecDroid)").add_argument("args", nargs=argparse.REMAINDER)
    sub.add_parser("browser", help="SecBrowser JSON-RPC bridge").add_argument("args", nargs=argparse.REMAINDER)
    return p


def main(argv: list[str] | None = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    ns = build_parser().parse_args(argv)
    rest = ns.args or []
    return {
        "recon": cmd_recon,
        "shot": cmd_shot,
        "droid": cmd_droid,
        "browser": cmd_browser,
    }[ns.domain](rest)


if __name__ == "__main__":
    sys.exit(main())
