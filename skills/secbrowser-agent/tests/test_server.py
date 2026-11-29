#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tests/test_server.py — secbrowser 本地验收服务器（127.0.0.1:8777）。

known-issues #14 记载的计数器端点语义（t8d T8D-05/06 踩坑来源）：
  /api/limit3    第 1/2 次 429，第 3 次起 200（计数器驱动）
  /api/navlimit  同 limit3 语义（导航限流断言用）
  /__reset       POST 清零全部计数器——复跑全套前必须先Reset（#14）
其余端点供 known-issues 表格的验收条目使用：
  /              首页（导航成功）   /login  登录页
  /api/slow      2s 慢 body（假 complete 回归）
  /api/cross     302 → http://127.0.0.1:8777/login（redirectedCrossHost 断言）

用法：python test_server.py [port]   （默认 8777；仅监听 127.0.0.1，不对外）
"""
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

LOCK = threading.Lock()
COUNTERS = {"limit3": 0, "navlimit": 0}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):  # 静音
        pass

    def _send(self, code, body=b"ok", ctype="text/plain", headers=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_POST(self):
        if self.path == "/__reset":
            with LOCK:
                COUNTERS.update({"limit3": 0, "navlimit": 0})
            self._send(200, b'{"ok":true,"reset":true}')
            return
        self.do_GET()

    def do_GET(self):
        p = self.path.split("?", 1)[0]
        if p == "/":
            self._send(200, b"<html><body>secbrowser test server home</body></html>",
                       "text/html; charset=utf-8")
        elif p == "/login":
            self._send(200, b"<html><body><form action=/login method=post>"
                            b"<input name=user><input name=pw type=password>"
                            b"</form></body></html>", "text/html; charset=utf-8")
        elif p in ("/api/limit3", "/api/navlimit"):
            key = "limit3" if p.endswith("limit3") else "navlimit"
            with LOCK:
                COUNTERS[key] += 1
                n = COUNTERS[key]
            if n <= 2:
                self._send(429, b"rate limited",
                           headers={"Retry-After": "1"})
            else:
                self._send(200, b"limit3 pass #%d" % n)
        elif p == "/api/slow":
            import time
            time.sleep(2)
            self._send(200, b"slow body arrived")
        elif p == "/api/cross":
            self._send(302, b"", headers={"Location": "http://127.0.0.1:8777/login"})
        else:
            self._send(404, b"not found")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8777
    srv = HTTPServer(("127.0.0.1", port), H)
    print("test_server listening on http://127.0.0.1:%d (endpoints: / /login /api/limit3 "
          "/api/navlimit /api/slow /api/cross /__reset[POST])" % port, flush=True)
    srv.serve_forever()
