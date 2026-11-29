"""subdomain 模块单测: 解析规则 / 源构建 / 各源解析 / 合并去重（run_cmd 全部 mock）"""
from __future__ import annotations

import json

import reconbot.modules.subdomain as sub_mod
from reconbot.modules.subdomain import SubdomainEnumerator


class _CP:
    def __init__(self, returncode: int = 0, stdout: str = "", stderr: str = ""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def _enum(tools=None, quick=False):
    return SubdomainEnumerator("example.com", tools_info=tools or {}, logger=None, quick=quick)


# ---------- _parse_lines ----------

def test_parse_lines_basic():
    text = "a.example.com\nb.example.com\n# comment\n[skip]\n"
    out = _enum()._parse_lines(text)
    assert "a.example.com" in out
    assert "b.example.com" in out
    assert len(out) == 2


def test_parse_lines_filters_junk():
    text = "not a domain\n*.example.com\nhttp://x.com\n*.x.com\n"
    out = _enum()._parse_lines(text)
    assert "http://x.com" not in out
    assert "*.example.com" not in out


def test_parse_lines_strips_port_and_uppercases():
    out = _enum()._parse_lines("A.Example.com:443\n  b.example.com  \n")
    assert "a.example.com" in out
    assert "b.example.com" in out


# ---------- _build_source_list ----------

def test_build_source_list_empty():
    assert _enum()._build_source_list() == []


def test_build_source_list_available_only():
    e = _enum({"subfinder": {"available": True, "cmd": "subfinder"},
               "crtsh": {"available": True, "cmd": "curl"},
               "amass": {"available": False, "cmd": ""}})
    names = [n for n, _, _ in e._build_source_list()]
    assert names == ["subfinder", "crt.sh"]


def test_build_source_list_skips_script_level_external_tools():
    """level=script（cmd 为空）没有 Python 兜底，不能假装源可用"""
    e = _enum({"subfinder": {"available": True, "cmd": ""},
               "amass": {"available": True, "cmd": ""}})
    assert e._build_source_list() == []


def test_build_source_list_quick_excludes_slow_sources():
    tools = {k: {"available": True, "cmd": k}
             for k in ("subfinder", "katana", "theHarvester", "amass")}
    e = _enum(tools, quick=True)
    names = [n for n, _, _ in e._build_source_list()]
    assert names == ["subfinder"]


# ---------- enumerate ----------

def test_enumerate_merges_sources(monkeypatch):
    e = _enum({"subfinder": {"available": True, "cmd": "subfinder"},
               "crtsh": {"available": True, "cmd": "curl"}})
    monkeypatch.setattr(e, "_run_subfinder", lambda d: {"a.example.com"})
    monkeypatch.setattr(e, "_query_crtsh", lambda d: {"b.example.com"})
    out = e.enumerate()
    assert out == ["a.example.com", "b.example.com"]
    assert e.get_source_results() == {"subfinder": ["a.example.com"], "crt.sh": ["b.example.com"]}


def test_enumerate_one_source_fails(monkeypatch):
    e = _enum({"subfinder": {"available": True, "cmd": "subfinder"},
               "crtsh": {"available": True, "cmd": "curl"}})
    monkeypatch.setattr(e, "_run_subfinder", lambda d: (_ for _ in ()).throw(RuntimeError("x")))
    monkeypatch.setattr(e, "_query_crtsh", lambda d: {"b.example.com"})
    out = e.enumerate()
    assert out == ["b.example.com"]
    assert "subfinder" not in e.get_source_results()


def test_enumerate_no_sources_returns_empty():
    """无可用源时必须返回 []，不能因 max_workers=0 抛错"""
    assert _enum().enumerate() == []


# ---------- 各源解析 ----------

def test_crtsh_parses_and_filters(monkeypatch):
    payload = json.dumps([
        {"name_value": "a.example.com\n*.wild.example.com"},
        {"name_value": "example.com"},
        {"name_value": "other.com"},
    ])
    monkeypatch.setattr(sub_mod, "run_cmd", lambda *a, **k: _CP(0, payload))
    got = _enum()._query_crtsh("example.com")
    assert got == {"a.example.com", "example.com"}


def test_crtsh_invalid_json(monkeypatch):
    monkeypatch.setattr(sub_mod, "run_cmd", lambda *a, **k: _CP(0, "not json"))
    assert _enum()._query_crtsh("example.com") == set()


def test_openssl_san_parses(monkeypatch):
    out = "X509v3 Subject Alternative Name: DNS:a.example.com, DNS:*.wild.example.com, DNS:example.com\n"
    monkeypatch.setattr(sub_mod, "run_cmd", lambda *a, **k: _CP(0, out))
    got = _enum()._query_openssl_san("example.com")
    assert got == {"a.example.com", "example.com"}


def test_katana_extracts_hosts_from_urls(monkeypatch):
    urls = "\n".join([
        "https://a.example.com/x",
        "https://example.com/y",
        "https://other.com/z",
        "https://www.example.com/w",
    ])
    monkeypatch.setattr(sub_mod, "run_cmd", lambda *a, **k: _CP(0, urls))
    got = _enum()._run_katana("example.com")
    # www. 前缀被排除，域外主机不纳入
    assert got == {"a.example.com", "example.com"}


def test_harvester_filters_in_scope(monkeypatch):
    text = "a.example.com: 1.2.3.4\nother.com\nb.example.com\n"
    monkeypatch.setattr(sub_mod, "run_cmd", lambda *a, **k: _CP(0, text))
    got = _enum()._run_harvester("example.com")
    assert got == {"a.example.com", "b.example.com"}


# ---------- 各源实现（run_cmd mock） ----------

def test_run_subfinder_parses(monkeypatch):
    monkeypatch.setattr(sub_mod, "run_cmd", lambda *a, **k: _CP(0, "a.example.com\nb.example.com\n"))
    assert _enum()._run_subfinder("example.com") == {"a.example.com", "b.example.com"}


def test_run_assetfinder_parses(monkeypatch):
    monkeypatch.setattr(sub_mod, "run_cmd", lambda *a, **k: _CP(0, "c.example.com\n"))
    assert _enum()._run_assetfinder("example.com") == {"c.example.com"}


def test_external_sources_drop_out_of_scope_names(monkeypatch):
    """subfinder/assetfinder/amass 都可能吐域外结果，必须过滤，否则会越权扫描"""
    monkeypatch.setattr(
        sub_mod, "run_cmd",
        lambda *a, **k: _CP(0, "a.example.com\nevil.test\nnotexample.com\nb.example.com\n"),
    )
    e = _enum()
    assert e._run_subfinder("example.com") == {"a.example.com", "b.example.com"}
    assert e._run_assetfinder("example.com") == {"a.example.com", "b.example.com"}
    assert e._run_amass("example.com") == {"a.example.com", "b.example.com"}


def test_filter_scope_keeps_apex_and_subdomains():
    e = _enum()
    names = {"example.com", "a.example.com", "xexample.com", "example.com.evil.test"}
    assert e._filter_scope(names, "example.com") == {"example.com", "a.example.com"}


def test_build_source_list_all_tools():
    tools = {k: {"available": True, "cmd": k} for k in (
        "subfinder", "assetfinder", "crtsh", "openssl", "katana", "theHarvester", "amass",
    )}
    names = [n for n, _, _ in _enum(tools)._build_source_list()]
    assert names == [
        "subfinder", "assetfinder", "crt.sh", "openssl SAN", "katana", "theHarvester", "amass",
    ]


def test_openssl_san_socket_fallback(monkeypatch):
    """openssl 命令无 SAN 时走 socket 取证书 + subprocess 解析"""
    monkeypatch.setattr(sub_mod, "run_cmd", lambda *a, **k: _CP(0, "no san here"))

    class _Sock:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class _SSock(_Sock):
        def getpeercert(self, binary_form=False):
            return b"DER"

    class _Ctx:
        def wrap_socket(self, sock, server_hostname=None):
            return _SSock()

    monkeypatch.setattr(sub_mod.ssl, "create_default_context", lambda: _Ctx())
    monkeypatch.setattr(sub_mod.socket, "create_connection", lambda *a, **k: _Sock())
    monkeypatch.setattr(
        sub_mod.subprocess, "run",
        lambda *a, **k: _CP(0, stdout=b"X509v3 Subject Alternative Name: DNS:c.example.com\n"),
    )
    assert _enum()._query_openssl_san("example.com") == {"c.example.com"}


def test_openssl_san_fallback_failure_returns_empty(monkeypatch):
    monkeypatch.setattr(sub_mod, "run_cmd", lambda *a, **k: _CP(0, ""))
    monkeypatch.setattr(
        sub_mod.socket, "create_connection",
        lambda *a, **k: (_ for _ in ()).throw(OSError("no route")),
    )
    assert _enum()._query_openssl_san("example.com") == set()


def test_parse_lines_edge_cases():
    text = "  A.Example.COM:8443  \n.leadingdot.com\n#c\n[log] x\n\n"
    out = _enum()._parse_lines(text)
    assert out == {"a.example.com"}


# ---------- _filter_scope: 范围过滤（合规红线）与空输入守卫 ----------

def test_filter_scope_empty_domain_returns_empty():
    """domain 为空/纯空白时不得放行任何结果（否则会越权扫描）"""
    e = _enum()
    assert e._filter_scope({"a.example.com", "b.example.com"}, "") == set()
    assert e._filter_scope({"a.example.com"}, "   ") == set()


def test_filter_scope_logs_dropped_when_logger_present(caplog):
    import logging
    e = SubdomainEnumerator(
        "example.com", tools_info={}, logger=logging.getLogger("test_sd")
    )
    with caplog.at_level("DEBUG", logger="test_sd"):
        kept = e._filter_scope({"a.example.com", "evil.com", "other.net"}, "example.com")
    assert kept == {"a.example.com"}
    assert any("丢弃域外结果 2 条" in r.message for r in caplog.records)


# ---------- _parse_lines / _run_katana 的空输入与坏行 ----------

def test_parse_lines_empty_input_returns_empty():
    e = _enum()
    assert e._parse_lines("") == set()
    assert e._parse_lines(None) == set()


def test_run_katana_skips_blank_and_comment_and_out_of_scope(monkeypatch):
    """空行/注释行/带 www 前缀/域外 URL 全部过滤"""
    monkeypatch.setattr(
        sub_mod, "run_cmd",
        lambda *a, **k: _CP(0, "https://a.example.com/\n\n# note\n"
                              "https://www.example.com/\nhttps://evil.net/\n"),
    )
    assert _enum()._run_katana("example.com") == {"a.example.com"}


def test_run_katana_survives_malformed_url(monkeypatch, caplog):
    """非法 URL 令 urlparse 抛 ValueError → debug 记录并继续处理后续行"""
    import logging
    e = SubdomainEnumerator(
        "example.com", tools_info={}, logger=logging.getLogger("test_sd")
    )
    monkeypatch.setattr(
        sub_mod, "run_cmd",
        lambda *a, **k: _CP(0, "http://[bad/\nhttps://b.example.com/\n"),
    )
    with caplog.at_level("DEBUG", logger="test_sd"):
        got = e._run_katana("example.com")
    assert got == {"b.example.com"}
    assert any("URL 解析失败" in r.message for r in caplog.records)


# ---------- openssl SAN: 双路径异常 / 多 SAN 前缀剥离 / 空证书 ----------

def _san_mocks(monkeypatch, cert_der, san_stdout):
    """搭好 socket 取证书 + subprocess 解析的回退链路"""

    class _Sock:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class _SSock(_Sock):
        def getpeercert(self, binary_form=False):
            return cert_der

    class _Ctx:
        def wrap_socket(self, sock, server_hostname=None):
            return _SSock()

    monkeypatch.setattr(sub_mod.ssl, "create_default_context", lambda: _Ctx())
    monkeypatch.setattr(sub_mod.socket, "create_connection", lambda *a, **k: _Sock())
    monkeypatch.setattr(
        sub_mod.subprocess, "run",
        lambda *a, **k: _CP(0, stdout=san_stdout),
    )


def test_openssl_san_both_paths_fail_logs_both_warnings(monkeypatch, caplog):
    """主路径（openssl s_client）与 socket 回退都失败 → 两条 warning，返回空集"""
    import logging
    e = SubdomainEnumerator(
        "example.com", tools_info={}, logger=logging.getLogger("test_sd")
    )
    monkeypatch.setattr(
        sub_mod, "run_cmd",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("openssl missing")),
    )
    monkeypatch.setattr(
        sub_mod.socket, "create_connection",
        lambda *a, **k: (_ for _ in ()).throw(OSError("no route")),
    )
    with caplog.at_level("WARNING", logger="test_sd"):
        assert e._query_openssl_san("example.com") == set()
    msgs = [r.message for r in caplog.records]
    assert any("查询失败" in m for m in msgs)
    assert any("备用查询失败" in m for m in msgs)


def test_openssl_san_fallback_multi_san_strips_dns_prefix(monkeypatch):
    """多 SAN（逗号分隔）时 group(1) 仍带 'DNS:' 前缀 → 回退路径必须二次剥离"""
    monkeypatch.setattr(sub_mod, "run_cmd", lambda *a, **k: _CP(0, "no san here"))
    _san_mocks(
        monkeypatch,
        b"DER",
        b"X509v3 Subject Alternative Name: "
        b"DNS:c.example.com, DNS:d.example.com, DNS:*.example.com\n",
    )
    # 通配符 SAN 被排除，两个具体子域保留
    assert _enum()._query_openssl_san("example.com") == {
        "c.example.com", "d.example.com"
    }


def test_openssl_san_fallback_empty_cert_skips_subprocess(monkeypatch):
    """证书为空 → 不调用 subprocess 解析"""
    monkeypatch.setattr(sub_mod, "run_cmd", lambda *a, **k: _CP(0, ""))
    _san_mocks(monkeypatch, None, b"")
    called: list = []
    monkeypatch.setattr(sub_mod.subprocess, "run", lambda *a, **k: called.append(1))
    assert _enum()._query_openssl_san("example.com") == set()
    assert called == []


def test_openssl_san_fallback_no_san_in_cert_returns_empty(monkeypatch):
    """证书里没有 SAN 行 → 解析不到，返回空集"""
    monkeypatch.setattr(sub_mod, "run_cmd", lambda *a, **k: _CP(0, ""))
    _san_mocks(monkeypatch, b"DER", b"Subject: CN=example.com\n")
    assert _enum()._query_openssl_san("example.com") == set()


# ---------- enumerate: 每源产出与失败原因入日志 ----------

def test_enumerate_logs_per_source_count_and_failure(monkeypatch, caplog):
    """成功的源打印条数，失败的源打印原因（无 logger 时这两条守卫恒为 False）"""
    import logging
    e = SubdomainEnumerator(
        "example.com",
        tools_info={"crtsh": {"cmd": "crtsh"}, "subfinder": {"cmd": "subfinder"}},
        logger=logging.getLogger("test_sd"),
    )
    monkeypatch.setattr(e, "_query_crtsh", lambda d: {"a.example.com"})
    monkeypatch.setattr(
        e, "_run_subfinder",
        lambda d: (_ for _ in ()).throw(RuntimeError("boom")),
    )
    with caplog.at_level("INFO", logger="test_sd"):
        out = e.enumerate()
    assert out == ["a.example.com"]
    msgs = [r.message for r in caplog.records]
    assert any("[crt.sh] -> 1 条" in m for m in msgs)
    assert any("[subfinder] 失败: boom" in m for m in msgs)
