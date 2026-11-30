"""Triage every `throw new InvalidOperationException` in src into three buckets.

Round-5 U2. Buckets:

  A = RPC-reachable state error (thrown under Services/** or Agent/**, message
      means "state/precondition not satisfied"). Must be migrated to
      RpcException.State(...). Target: 0 remaining.
  B = RPC-reachable true internal error (programming error / broken invariant).
      Keep InvalidOperationException (-32603 is the right home) but register.
  C = non-RPC path (MainWindow / CefHost / CefHostForm / WsProxy / MiniWsServer / UI).
      Keep. Register with reason.

Statement-level: the throw may span lines, and the message literal may contain
unbalanced parens, so paren balancing is string-literal-aware.

Usage: python tools/triage_state_errors.py
"""

import io
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")

THROW = re.compile(r"throw\s+new\s+InvalidOperationException\(")

# 桶 C：非 RPC 路径（异常不达 JSON-RPC 边界）
# CefHost 是宿主进程的 CEF 生命周期管理，由 MainWindow 调用，不经 RpcRegistry。
NON_RPC_FILES = ("CefHost.cs", "CefHostForm.cs", "MainWindow", "WsProxy", "MiniWsServer", "WsMitmProxy")


def is_non_rpc(rel):
    """非 RPC 路径：路径含这些标记即命中（MainWindow.xaml.cs 也含 MainWindow）。"""
    return any(marker in rel for marker in NON_RPC_FILES)

# 桶 B：真内部错误的消息特征（编程错误 / 不变量破坏 / 协议层异常）。
# 判据：消息描述的是"代码或协议坏了"，不是"调用方当前状态不满足"。
INTERNAL_PAT = re.compile(
    r"重复注册|注册表与|缺少嵌入|脚本资源|未实现|NotImplemented|应该已|不可能|"
    r"断言|Assert|配置错误|不变量|invariant|嵌套过深|"
    r"BrowserCore 为空|SendDevToolsMessage 返回 false|message pump|"
    r"Initialize\(\) must be called|Cef\.Initialize failed|未返回 sessionId|"
    r"CDP .*error|Runtime\.evaluate error|页面参数提取失败|无法提取页面字段|"
    r"索引失败|domSearch|selector|窗口句柄|GetWindowRect|窗口尺寸|整窗截屏|"
    r"复制标签|无法启动工具|仅支持 mode|"
    r"宏规格校验失|"
    r"缺少占位符值|缺少块标记|addScriptToEvaluateOnNewDocument 失败"
)

# 桶 A：状态/前置类消息特征（RPC 可达，应迁移为 RpcException.State）。
# 判据：消息描述的是"调用方/环境当前状态不满足前置"，调用方改变状态即可重试。
STATE_PAT = re.compile(
    r"没有活动|已被终止|暂停状态|标签管理不可|未激活|尚未|未打开|"
    r"队列不可用|无法获取 DOM|无法创建|无可重开|"
    r"无返回数据|eval 出错|结果解析失败|"
    r"需要先|请先"
)

# 桶 A 补充：spec 规格校验（调用方输入可纠正）。
# 抛点分布三处：sequence 步规格（AgentServer.Sequence.cs）、macro 的
# spec 结构/断言（MacroEngine.cs）。它们不是"运行时状态"，而是"调用方给的
# spec 不满足结构前置"——调用方改 spec 即可重试，与改状态同类。
# 逐点白名单而非模式匹配：同文件其余 InvalidOperationException 仍是真内部错误。
SPEC_SITES = {
    ("SecBrowser/Core/Agent/AgentServer.Sequence.cs", 33),
    ("SecBrowser/Core/Agent/AgentServer.Sequence.cs", 38),
    ("SecBrowser/Core/Agent/AgentServer.Sequence.cs", 43),
    ("SecBrowser/Core/Agent/MacroEngine.cs", 277),
    ("SecBrowser/Core/Agent/MacroEngine.cs", 381),
}


def extract_stmt(text, open_idx):
    """From the '(' after `new InvalidOperationException` to its match."""
    depth = 1
    in_str = False
    esc = False
    i = open_idx + 1
    while i < len(text) and depth:
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
        i += 1
    return text[open_idx:i]


def main():
    buckets = {"A": [], "B": [], "C": [], "?": []}
    for dirpath, _, files in os.walk(SRC):
        for f in files:
            if not f.endswith(".cs"):
                continue
            p = os.path.join(dirpath, f)
            rel = os.path.relpath(p, SRC).replace("\\", "/")
            text = io.open(p, encoding="utf-8-sig").read()
            for m in THROW.finditer(text):
                open_idx = text.index("(", m.end() - 1)
                stmt = extract_stmt(text, open_idx)
                line = text[:m.start()].count("\n") + 1
                # 消息取第一个字符串字面量（可能是 $"" 插值，取字面量部分即可判语义）
                lit = re.search(r'"((?:[^"\\]|\\.)*)"', stmt)
                msg = lit.group(1) if lit else ""
                if is_non_rpc(rel):
                    bucket = "C"
                elif (rel.replace("\\", "/"), line) in SPEC_SITES:
                    bucket = "A"
                elif INTERNAL_PAT.search(msg):
                    bucket = "B"
                elif STATE_PAT.search(msg):
                    bucket = "A"
                else:
                    bucket = "?"
                buckets[bucket].append((rel, line, msg))

    total = sum(len(v) for v in buckets.values())
    print("total InvalidOperationException throws:", total)
    for k in ("A", "B", "C", "?"):
        print("bucket %s: %d" % (k, len(buckets[k])))
    print()
    for k in ("A", "?", "B", "C"):
        print("=" * 70)
        print("bucket %s" % k)
        for rel, line, msg in sorted(buckets[k]):
            print("  %s:%d  %s" % (rel, line, msg[:90]))
    # 退出码：A 桶非 0 即未达标
    raise SystemExit(1 if buckets["A"] else 0)


if __name__ == "__main__":
    main()
