# utls_upstream.py — mitmproxy addon: upstream leg re-sends via curl_cffi Chrome impersonation
# Usage: mitmdump -s utls_upstream.py -p 8080 --set check_updates=false
# See references/fingerprint_bypass_playbook.md for the end-to-end chain and judging method.
#
# --- Upstream proxy semantics (N1) -------------------------------------------
# curl_cffi inherits shell env proxies (HTTP_PROXY/HTTPS_PROXY) by default.
#   UTLS_UPSTREAM=env     (default) — inherit env proxies; the env proxy adds a
#                      transparent relay hop. Fine when that relay does NOT
#                      terminate TLS (ja4 stays chrome150). If your environment
#                      proxy is TERMINATING-type, the WAF sees the proxy's
#                      fingerprint and this addon's claim silently fails.
#   UTLS_UPSTREAM=direct  — force a DIRECT upstream leg (curl CURLOPT_PROXY=""),
#                      ignoring env proxies. Use this when in doubt.
# Acceptance gate in both modes: ja4 three-way match (playbook step 3).
# ---------------------------------------------------------------------------
import os

from curl_cffi import requests as creq
from curl_cffi.const import CurlOpt
from mitmproxy import http

IMPERSONATE = "chrome150"   # adjust to versions supported by your curl_cffi (chrome110/120/124/131/142/150...)
MODE = os.environ.get("UTLS_UPSTREAM", "env").strip().lower()   # env | direct


def request(flow: http.HTTPFlow):
    # localhost is excepted by CEF's proxy handling anyway; don't fight it
    if flow.request.host in ("127.0.0.1", "localhost", "::1"):
        return
    kw = {}
    if MODE == "direct":
        kw["curl_options"] = {CurlOpt.PROXY: ""}
    try:
        r = creq.request(
            flow.request.method,
            flow.request.pretty_url,
            headers=[(k, v) for k, v in flow.request.headers.items()
                     if k.lower() not in ("accept-encoding", "proxy-connection", "host")],
            data=flow.request.get_content(),
            impersonate=IMPERSONATE,
            timeout=60,
            **kw,
        )
        flow.response = http.Response.make(r.status_code, r.content, dict(r.headers))
    except Exception as e:
        # Local-side failure only (e.g. ImpersonateError). Connection-class failures
        # under an env exit proxy are returned BY the proxy as a normal 502 response
        # (body "upstream connect failed: ... (os error N)") and pass through here —
        # see playbook troubleshooting for the two 502 signatures.
        flow.response = http.Response.make(
            502, ("utls upstream failed: %s" % e).encode(), {"Content-Type": "text/plain"})
