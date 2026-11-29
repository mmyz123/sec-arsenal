# -*- coding: utf-8 -*-
"""argparse 总入口（M5-S9）：console script `secdroid` / python -m secdroid。

向后兼容：无参数或首参为选项（如 `--port 9000`）时默认走 serve，
使 `SecDroid.exe` / `SecDroid.exe --port X` 与迁移前行为一致。
"""
import sys

# 绝对导入而非相对导入：本文件被 PyInstaller 直接作为入口脚本执行时，
# 相对导入会抛 "attempted relative import with no known parent package"。
from secdroid.cli.cleanup import main as cleanup_main
from secdroid.cli.serve import main as serve_main

_USAGE = """用法: secdroid <command> [options]

命令:
  serve [--host H] [--port P]            启动 FastAPI 服务
  cleanup [--keep-days N] [--dry-run]    清理运行产物（默认保留 7 天）

缺省（不给子命令或首参为 --port 等选项）按 serve 处理。"""

_COMMANDS = {"serve", "cleanup"}


def _dispatch(cmd, args):
    old = sys.argv
    try:
        sys.argv = [f"secdroid-{cmd}", *args]
        if cmd == "serve":
            serve_main()
        else:
            cleanup_main(args)
    finally:
        sys.argv = old
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        return _dispatch("serve", [])
    if argv[0] in ("-h", "--help"):
        print(_USAGE)
        return 0
    if argv[0].startswith("-"):
        # 兼容旧调用：secdroid --port 9000 / SecDroid.exe --port 9000
        return _dispatch("serve", argv)
    cmd, rest = argv[0], argv[1:]
    if cmd not in _COMMANDS:
        print(f"未知子命令: {cmd}")
        print(_USAGE)
        return 2
    return _dispatch(cmd, rest)


if __name__ == "__main__":
    sys.exit(main())
