#!/usr/bin/env python3
"""VulnShot Multi-Frame Capture (D3). Captures N frames with configurable interval."""
if __package__ in (None, ""):  # direct run: make `import vulnshot` work
    import sys as _bs_sys
    from pathlib import Path as _bs_path

    _bs_sys.path.insert(0, str(_bs_path(__file__).resolve().parents[1]))
    from vulnshot._bootstrap import ensure_src_on_path

    ensure_src_on_path(__file__)

import json
import os
import time

from vulnshot.infra.log import get_logger as _get_logger

_log = _get_logger(__name__)


def capture_frames(backend, title, out_dir, frames=3, interval=2, select="best"):
    """Capture multiple frames and optionally select the best one.

    Args:
        backend: CaptureBackend instance
        title: window title
        out_dir: output directory
        frames: number of frames
        interval: seconds between frames
        select: "best" (most text), "all" (keep all), "first" (first frame)

    Returns:
        {"ok": bool, "frames": [...], "selected": str or None}
    """
    os.makedirs(out_dir, exist_ok=True)
    frame_paths = []

    for i in range(frames):
        ts = int(time.time())
        path = os.path.join(out_dir, f"frame_{i:03d}_{ts}.png")
        result = backend.capture_window(title, path, wait=interval)
        if result.get("ok") and os.path.isfile(path):
            frame_paths.append(path)
        else:
            _log.warning(f"[WARN] frame {i} failed: {result.get('error', 'unknown')}")

    selected = None
    if select == "best" and frame_paths:
        # Select frame with most detectable text regions (simple heuristic: file size proxy)
        selected = max(frame_paths, key=os.path.getsize)
    elif select == "first" and frame_paths:
        selected = frame_paths[0]
    elif select == "all":
        selected = frame_paths  # return all

    return {
        "ok": len(frame_paths) > 0,
        "frame_count": len(frame_paths),
        "frames": frame_paths,
        "selected": selected,
    }


def main():
    import argparse
    parser = argparse.ArgumentParser(description="VulnShot Multi-Frame Capture")
    parser.add_argument("--backend", default="auto")
    parser.add_argument("--title", required=True)
    parser.add_argument("--out", default="multiframe_out")
    parser.add_argument("--frames", type=int, default=3)
    parser.add_argument("--interval", type=int, default=2)
    parser.add_argument("--select", default="best", choices=["best", "all", "first"])
    args = parser.parse_args()

    from vulnshot.capture_backend import get_backend
    backend = get_backend(args.backend)
    result = capture_frames(backend, args.title, args.out, args.frames, args.interval, args.select)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
