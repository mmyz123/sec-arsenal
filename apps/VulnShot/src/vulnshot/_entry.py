"""VulnShot unified entry point (thin).

Usage:
  vulnshot <script> [args...]        # any of the 38 modules under src/vulnshot/
  vulnshot doctor                    # environment health check
  vulnshot probe <image> [options]   # coordinate detection
  vulnshot annotate <img> [options]  # render annotations
  vulnshot verify <img> <ann_json>   # verify annotation compliance
  vulnshot pipeline --img <img> --annotations <json>  # full pipeline
  vulnshot --commands                # list every available script

Why this file is now a thin wrapper:
    `python -m vulnshot` and `python vulnshot.py` BOTH end up executing this module
    as __main__ (the root `vulnshot.py` shim runpy-forwards here). It used to carry
    its own dispatcher with a hardcoded 8-script table and `subprocess.run` forwarding
    — so (a) the other 30 commands were unreachable via the documented entry points,
    and (b) every invocation paid one extra interpreter spawn (~0.5 s measured).
    Dispatching now lives solely in vulnshot.cli.app (in-process, no subprocess).
"""

if __package__ in (None, ""):  # direct run: make `import vulnshot` work
    import sys as _bs_sys
    from pathlib import Path as _bs_path

    _bs_sys.path.insert(0, str(_bs_path(__file__).resolve().parents[1]))
    from vulnshot._bootstrap import ensure_src_on_path

    ensure_src_on_path(__file__)


def main(argv: list[str] | None = None) -> int:
    """Forward to the single CLI dispatcher (vulnshot.cli.app)."""
    from vulnshot.cli.app import main as _cli_main
    return _cli_main(argv)


if __name__ == "__main__":
    raise SystemExit(main())

