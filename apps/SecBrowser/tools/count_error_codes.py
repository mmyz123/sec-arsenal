"""T4 census for docs/architecture.md.

Counts the four RPC error codes by *how* they are produced:
  NOT_FOUND   = ArgumentException-classified + explicit RpcException.NotFound
  UNSUPPORTED = ArgumentException-classified + explicit RpcException.Unsupported
  INVALID_ARGS / PARAM_MISSING = RpcArgs helpers + factories + classified
"""

import io
import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
SRC = os.path.join(ROOT, "SecBrowser")


def walk():
    for dp, _, fs in os.walk(SRC):
        for f in sorted(fs):
            if f.endswith(".cs"):
                yield os.path.join(dp, f)


def read(p):
    return io.open(p, encoding="utf-8", errors="replace").read()


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else None
    files = list(walk())

    arg_total = arg_sem = 0
    rpc_notfound = rpc_unsupported = rpc_invalid = rpc_missing = 0
    rpc_other = 0
    rpc_all = 0
    rpcargs_missing = rpcargs_invalid = 0

    for p in files:
        text = read(p)
        for line in text.splitlines():
            if "throw new ArgumentException" in line or "throw new ArgumentNullException" in line:
                arg_total += 1
                if re.search("未找到|不存在|不支持|不允许|非法状态|失败", line):
                    arg_sem += 1
            if re.search(r"throw RpcException\.|throw new RpcException", line):
                rpc_all += 1
                if "RpcException.NotFound" in line:
                    rpc_notfound += 1
                elif "RpcException.Unsupported" in line:
                    rpc_unsupported += 1
                elif "RpcException.Invalid" in line:
                    rpc_invalid += 1
                elif "RpcException.Missing" in line:
                    rpc_missing += 1
                elif "RpcException.Conflict" in line:
                    rpc_other += 1
                else:
                    rpc_other += 1
            if "RequireString(" in line or "RequireLong(" in line or "RequireInt(" in line:
                rpcargs_missing += line.count("Require")
            if ".GetValue<" in line:
                rpcargs_invalid += 0  # deprecated path; kept for completeness

    lines = []
    lines.append("ArgumentException throws        : %d" % arg_total)
    lines.append("  of which semantically misused : %d  (must be 0)" % arg_sem)
    lines.append("RpcException throws total      : %d" % rpc_all)
    lines.append("  NotFound                     : %d" % rpc_notfound)
    lines.append("  Unsupported                  : %d" % rpc_unsupported)
    lines.append("  Invalid                      : %d" % rpc_invalid)
    lines.append("  Missing                      : %d" % rpc_missing)
    lines.append("  Conflict/other               : %d" % rpc_other)
    lines.append("RequireX helper call sites     : %d  (-> PARAM_MISSING)" % rpcargs_missing)
    text = "\n".join(lines) + "\n"
    if out:
        io.open(out, "w", encoding="utf-8").write(text)
        print(text)
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
