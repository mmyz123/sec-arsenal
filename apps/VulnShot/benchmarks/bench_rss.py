# Peak RSS (self + descendant steps) of one full pipeline run. Run: py -3 benchmarks\bench_rss.py
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import psutil

ROOT = Path(__file__).resolve().parents[1]
HERE = Path(__file__).resolve().parent


def main():
    fx = HERE / "fixture.png"
    with tempfile.TemporaryDirectory(dir=HERE) as td:
        cmd = [
            sys.executable, str(ROOT / "pipeline.py"), "--img", str(fx),
            "--annotations", "[]", "--output-dir", td, "--gate", "none",
            "--out", str(Path(td) / "res.json"),
        ]
        t0 = time.perf_counter()
        p = subprocess.Popen(cmd)
        peak = 0
        while p.poll() is None:
            try:
                root = psutil.Process(p.pid)
                stack = [root]
                while stack:
                    q = stack.pop()
                    try:
                        stack.extend(q.children())
                        m = q.memory_info()
                        v = getattr(m, "peak_wset", m.rss) or 0
                        if v > peak:
                            peak = v
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass
            except psutil.NoSuchProcess:
                pass
            time.sleep(0.05)
        el = (time.perf_counter() - t0) * 1000.0
    out = {"peak_rss_mb": round(peak / 1048576.0, 1), "chain_ms": round(el, 1), "rc": p.returncode}
    print(json.dumps(out))


if __name__ == "__main__":
    main()
