# -*- coding: utf-8 -*-
"""
SecDroid —— FastAPI 服务启动入口
================================

用法：
    secdroid serve                    # 默认 127.0.0.1:8765
    secdroid serve --port 9000        # 覆盖端口
    A2_SERVER_PORT=9000 secdroid serve
    python start_server.py            # 兼容入口（等价于上面）

启动后：
  - Swagger 在线调试页:  http://127.0.0.1:8765/docs
  - 上层 Agent 通过 POST JSON 与底座交互（body 字段 = 函数参数名）。
"""

import sys

import uvicorn

from secdroid import config


def main():
    # GBK/重定向控制台下 print ⚠ 等非 GBK 字符会 UnicodeEncodeError（P3#10）
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(errors="replace")
    import argparse
    parser = argparse.ArgumentParser(description="SecDroid FastAPI 服务启动入口")
    parser.add_argument("--port", type=int, default=None, help="覆盖 A2_SERVER_PORT")
    parser.add_argument("--host", type=str, default=None, help="覆盖 A2_SERVER_HOST")
    args = parser.parse_args()
    config.ensure_dirs()
    host = args.host or config.SERVER_HOST
    port = args.port or config.SERVER_PORT
    # 回写 config：health 等端点读 config.SERVER_HOST/PORT 对外报告实际监听地址，
    # 否则 --port 覆盖后 health 仍报默认 8765，误导上层 Agent。
    config.SERVER_HOST = host
    config.SERVER_PORT = port
    print("=" * 64)
    print(" SecDroid FastAPI 服务（执行 + 采集层）")
    print(f"   地址:        http://{host}:{port}")
    print(f"   在线调试页:  http://{host}:{port}/docs")
    print("   设备serial:  {}".format(config.ADB_SERIAL or "(自动: 唯一在线设备)"))
    print(f"   root模式:    {config.ROOT_MODE}")
    if not config.API_TOKEN:
        print("   ⚠️  未设置 A2_API_TOKEN：服务在【无鉴权】模式下运行，仅限本机使用，切勿端口外泄！")
    else:
        print("   鉴权:        Bearer (A2_API_TOKEN 已启用)")
    print("=" * 64)
    # 直接传 app 对象（而非字符串）：静态 import 可见，PyInstaller 冻结态可收集（P1-7）
    from secdroid.server.app import app
    uvicorn.run(app, host=host, port=port, reload=False,
                limit_concurrency=config.SERVER_CONCURRENCY_LIMIT)


if __name__ == "__main__":
    main()
