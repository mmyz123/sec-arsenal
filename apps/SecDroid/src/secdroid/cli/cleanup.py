# -*- coding: utf-8 -*-
"""清理运行产物（logs/screenshots/traffic/binary_files/static）。

用法：
    secdroid cleanup [--keep-days N] [--dry-run] [--list-limit N]
默认保留 7 天；--dry-run 只统计不删除。
"""
import argparse
import sys

from secdroid.config import DATA_DIR, cleanup_data

_UNIT_STEP = 1024
_UNITS = ("B", "KB", "MB", "GB")


def _human(nbytes: int) -> str:
    n = float(nbytes)
    for unit in _UNITS:
        if n < _UNIT_STEP or unit == "GB":
            return f"{n:.1f}{unit}"
        n /= _UNIT_STEP
    return f"{n:.1f}GB"


def main(argv=None):
    parser = argparse.ArgumentParser(prog="secdroid cleanup", add_help=True)
    parser.add_argument("--keep-days", type=int, default=7,
                        help="保留天数（默认 7；<=0 表示清理全部）")
    parser.add_argument("--dry-run", action="store_true",
                        help="只统计并列出待删文件，不实际删除")
    parser.add_argument("--list-limit", type=int, default=200,
                        help="dry-run 清单条数上限（默认 200）")
    args = parser.parse_args(argv)

    result = cleanup_data(keep_days=args.keep_days, dry_run=args.dry_run,
                          list_limit=max(1, args.list_limit))
    keep_days = max(0, args.keep_days)
    if not result.get("removed"):
        print(f"无需清理：{DATA_DIR} 下没有 {keep_days} 天前的产物。")
        return 0

    verb = "将清理" if args.dry_run else "已清理"
    print(f"{verb} {result['removed']} 个文件，释放 {_human(result['freed_bytes'])}"
          f"（保留 {keep_days} 天，目录 {DATA_DIR}）")
    if args.dry_run:
        for p in result.get("files", []):
            print("  " + p)
        if result.get("files_truncated"):
            shown = len(result.get("files", []))
            print(f"  ...（清单已截断，未显示的还有 {result['removed'] - shown} 个）")
        print("（--dry-run 未做任何删除；去掉该参数即执行清理）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
