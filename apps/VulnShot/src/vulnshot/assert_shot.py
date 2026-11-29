if __package__ in (None, ""):  # direct run: make `import vulnshot` work
    import sys as _bs_sys
    from pathlib import Path as _bs_path

    _bs_sys.path.insert(0, str(_bs_path(__file__).resolve().parents[1]))
    from vulnshot._bootstrap import ensure_src_on_path

    ensure_src_on_path(__file__)

# DEPRECATED: 逻辑已迁入 gate.py，此文件仅做兼容转发
# python assert_shot.py <png> <regex> [--probe <probe.py>]  ->  gate.py shot ...
import sys

from vulnshot.gate import shot_cli

if __name__ == "__main__":
    sys.exit(shot_cli(sys.argv[1:]))
