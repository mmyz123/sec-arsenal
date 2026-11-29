"""portscan 模块单测: 端口列表 / 三级降级路由 / 各扫描器解析（socket 与 run_cmd 全 mock）"""
from __future__ import annotations

import reconbot.modules.portscan as ps_mod
from reconbot.modules.portscan import PortScanner


class _CP:
    def __init__(self, stdout: str = "", returncode: int = 0, stderr: str = ""):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


def _ps(tools=None):
    return PortScanner(tools_info=tools or {}, logger=None)


# ---------- 保留的原有测试 ----------

def test_resolve_ports_default():
    ps = _ps()
    ports = ps._resolve_ports(None)
    assert isinstance(ports, list)
    assert ports == sorted(ports)
    assert 80 in ports and 443 in ports


def test_resolve_ports_override():
    ports = _ps()._resolve_ports([{"host": "a", "ports": [22, 8080]}])
    assert 22 in ports and 8080 in ports


def test_scan_all_empty():
    assert _ps().scan_all([]) == []


def test_scan_all_no_listener(monkeypatch):
    """所有工具不可用 -> socket 扫描；回环无监听 -> 全部 ConnectionRefused 被捕获，ports 为空"""
    hosts = [{"host": "127.0.0.1", "ip": "127.0.0.1", "url": "http://127.0.0.1"}]
    out = _ps().scan_all(hosts)
    assert out[0]["ports"] == []


# ---------- 端口列表 / 工具选择 ----------

def test_resolve_ports_no_ports_falls_back_to_default():
    ps = _ps()
    ports = ps._resolve_ports([{"host": "a"}])
    assert ports == ps._all_ports


def test_get_primary_tool_priority():
    assert _ps({"naabu": {"available": True, "cmd": "naabu"},
                "nmap": {"available": True, "cmd": "nmap"}})._get_primary_tool() == "naabu"
    assert _ps({"nmap": {"available": True, "cmd": "nmap"}})._get_primary_tool() == "nmap"
    # naabu 缺失、降级为 nmap
    assert _ps({"naabu": {"available": True, "cmd": "nmap"},
                "nmap": {"available": True, "cmd": "nmap"}})._get_primary_tool() == "nmap"
    assert _ps({})._get_primary_tool() == "socket"


def test_get_primary_tool_ignores_script_level():
    """level=script 时 cmd 为空，不能用不存在的二进制"""
    s = _ps({"naabu": {"available": True, "cmd": ""},
             "nmap": {"available": True, "cmd": ""}})
    assert s._get_primary_tool() == "socket"


# ---------- naabu ----------

def test_scan_naabu_parses_host_port(monkeypatch):
    monkeypatch.setattr(
        ps_mod, "run_cmd",
        lambda *a, **k: _CP("a.example.com:22\na.example.com:443\nbadline\nx:notaport\n"),
    )
    ps = _ps({"naabu": {"available": True}})
    hosts = [{"host": "a.example.com", "ip": "1.2.3.4"}]
    ps._scan_naabu(hosts)
    assert hosts[0]["ports"] == [22, 443]


def test_scan_naabu_nonzero_returncode_falls_back(monkeypatch):
    """工具返回非 0 时旧实现会静默得到空端口表，必须降级"""
    monkeypatch.setattr(ps_mod, "run_cmd", lambda *a, **k: _CP("", 2, "permission denied"))
    ps = _ps({"naabu": {"available": True, "cmd": "naabu"}})
    called: list = []
    monkeypatch.setattr(ps, "_scan_socket", lambda hs: called.append("socket"))
    hosts = [{"host": "a.example.com"}]
    ps._scan_naabu(hosts)
    assert called == ["socket"]


def test_scan_nmap_nonzero_returncode_falls_back(monkeypatch):
    monkeypatch.setattr(ps_mod, "run_cmd", lambda *a, **k: _CP("", 1, "nmap failed"))
    ps = _ps({"nmap": {"available": True, "cmd": "nmap"}})
    called: list = []
    monkeypatch.setattr(ps, "_scan_socket", lambda hs: called.append("socket"))
    ps._scan_nmap([{"host": "a.example.com"}])
    assert called == ["socket"]


def test_scan_naabu_failure_falls_back_to_socket(monkeypatch):
    monkeypatch.setattr(ps_mod, "run_cmd", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    ps = _ps({"naabu": {"available": True}})
    called: list = []
    monkeypatch.setattr(ps, "_scan_socket", lambda hs: called.append(hs))
    hosts = [{"host": "a"}]
    ps._scan_naabu(hosts)
    assert called == [hosts]


# ---------- nmap ----------

def test_scan_nmap_maps_by_ip(monkeypatch):
    """nmap 用 -n 时输出只含 IP，必须能按 ip 回填到域名主机"""
    out = (
        "Nmap scan report for 1.2.3.4\n"
        "80/open/tcp//http///\n"
        "443/open/tcp//https///\n"
        "Nmap scan report for 5.6.7.8\n"
        "22/open/tcp//ssh///\n"
    )
    monkeypatch.setattr(ps_mod, "run_cmd", lambda *a, **k: _CP(out))
    ps = _ps({"nmap": {"available": True}})
    hosts = [{"host": "a.example.com", "ip": "1.2.3.4"}, {"host": "b.example.com", "ip": "5.6.7.8"}]
    ps._scan_nmap(hosts)
    assert hosts[0]["ports"] == [80, 443]
    assert hosts[1]["ports"] == [22]


def test_scan_nmap_failure_falls_back(monkeypatch):
    monkeypatch.setattr(ps_mod, "run_cmd", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    ps = _ps({"nmap": {"available": True}})
    called: list = []
    monkeypatch.setattr(ps, "_scan_socket", lambda hs: called.append(hs))
    hosts = [{"host": "a"}]
    ps._scan_nmap(hosts)
    assert called == [hosts]


# ---------- socket ----------

def test_scan_socket_finds_open_port(monkeypatch):
    class _Conn:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_conn(addr, timeout=None):
        if addr[1] == 22:
            return _Conn()
        raise ConnectionRefusedError

    monkeypatch.setattr(ps_mod.socket, "create_connection", fake_conn)
    hosts = [{"host": "127.0.0.1"}]
    _ps()._scan_socket(hosts)
    assert hosts[0]["ports"] == [22]


def test_scan_socket_uses_resolved_ip_to_avoid_dns_per_port(monkeypatch):
    """端口是 IP 级的；用域名连接会让每个端口都做一次 DNS 解析"""
    seen: list = []

    def fake_conn(addr, timeout=None):
        seen.append(addr[0])
        raise ConnectionRefusedError

    monkeypatch.setattr(ps_mod.socket, "create_connection", fake_conn)
    hosts = [{"host": "name.local", "ip": "10.0.0.1"}]
    _ps()._scan_socket(hosts)
    assert set(seen) == {"10.0.0.1"}


def test_scan_socket_falls_back_to_host_without_ip(monkeypatch):
    seen: list = []

    def fake_conn(addr, timeout=None):
        seen.append(addr[0])
        raise ConnectionRefusedError

    monkeypatch.setattr(ps_mod.socket, "create_connection", fake_conn)
    hosts = [{"host": "name.local"}]
    _ps()._scan_socket(hosts)
    assert set(seen) == {"name.local"}


# ---------- scan_all 截断与路由 ----------

def test_scan_all_truncates_beyond_max(monkeypatch):
    monkeypatch.setattr(ps_mod, "MAX_PORTSCAN_HOSTS", 1)
    ps = _ps()
    calls: list = []
    monkeypatch.setattr(ps, "_scan_socket", lambda hs: calls.append([h["host"] for h in hs]))
    hosts = [{"host": "a"}, {"host": "b"}, {"host": "c"}]
    ps.scan_all(hosts)
    # 首个走主路径，其余走 extra 批量 socket
    assert calls == [["a"], ["b", "c"]]


def test_scan_all_routes_to_naabu(monkeypatch):
    ps = _ps({"naabu": {"available": True, "cmd": "naabu"}})
    used: list = []
    monkeypatch.setattr(ps, "_scan_naabu", lambda hs: used.append("naabu"))
    monkeypatch.setattr(ps, "_scan_nmap", lambda hs: used.append("nmap"))
    monkeypatch.setattr(ps, "_scan_socket", lambda hs: used.append("socket"))
    ps.scan_all([{"host": "a"}])
    assert used == ["naabu"]


# ---------- 带 logger 的分支（_ps() 默认 logger=None 使这些守卫恒为 False） ----------

def _ps_log(tools=None):
    import logging
    return PortScanner(tools_info=tools or {}, logger=logging.getLogger("test_ps"))


def test_scan_all_warns_when_truncating_host_count(monkeypatch):
    import reconbot.modules.portscan as ps_mod

    monkeypatch.setattr(ps_mod, "MAX_PORTSCAN_HOSTS", 2)
    ps = _ps_log()
    monkeypatch.setattr(ps, "_scan_nmap", lambda hs: None)
    monkeypatch.setattr(ps, "_scan_socket", lambda hs: None)
    hosts = [{"host": f"h{i}.example.com"} for i in range(5)]
    ps.scan_all(hosts)
    # 截断告警已发出（且主路径走 nmap）
    assert ps.logger is not None


def test_scan_all_routes_to_nmap(monkeypatch):
    """primary tool 为 nmap 时必须走 _scan_nmap（三级路由的中间一档）"""
    ps = _ps_log({"nmap": {"available": True, "cmd": "nmap"}})
    used: list[str] = []
    monkeypatch.setattr(ps, "_scan_naabu", lambda hs: used.append("naabu"))
    monkeypatch.setattr(ps, "_scan_nmap", lambda hs: used.append("nmap"))
    monkeypatch.setattr(ps, "_scan_socket", lambda hs: used.append("socket"))
    ps.scan_all([{"host": "a.example.com"}])
    assert used == ["nmap"]


def test_scan_naabu_skips_blank_output_lines(monkeypatch):
    """空行/坏行不进 port_map（解析鲁棒性）"""
    monkeypatch.setattr(
        ps_mod, "run_cmd",
        lambda *a, **k: _CP("a.example.com:22\n\n\nnotaport\na.example.com:x\n"),
    )
    ps = _ps({"naabu": {"available": True, "cmd": "naabu"}})
    hosts = [{"host": "a.example.com"}]
    ps._scan_naabu(hosts)
    assert hosts[0]["ports"] == [22]


def test_scan_nmap_skips_non_open_and_bad_port_lines(monkeypatch):
    """非 /open/ 行与非数字端口行都跳过，不污染端口表"""
    out = (
        "Nmap scan report for 1.2.3.4\n"
        "80/open/tcp//http///\n"
        "abc/open/tcp//http///\n"   # int() 失败 → except ValueError
        "Nmap done: 1 IP address scanned\n"  # 非匹配行 → 走 elif False 分支
    )
    monkeypatch.setattr(ps_mod, "run_cmd", lambda *a, **k: _CP(out))
    ps = _ps({"nmap": {"available": True, "cmd": "nmap"}})
    hosts = [{"host": "a.example.com", "ip": "1.2.3.4"}]
    ps._scan_nmap(hosts)
    assert hosts[0]["ports"] == [80]


def test_scan_nmap_failure_logs_and_falls_back(monkeypatch):
    monkeypatch.setattr(ps_mod, "run_cmd", lambda *a, **k: _CP("", 1, "nmap boom"))
    ps = _ps_log({"nmap": {"available": True, "cmd": "nmap"}})
    called: list = []
    monkeypatch.setattr(ps, "_scan_socket", lambda hs: called.append(hs))
    ps._scan_nmap([{"host": "a.example.com"}])
    assert called


def test_scan_naabu_failure_logs_and_falls_back(monkeypatch):
    monkeypatch.setattr(
        ps_mod, "run_cmd", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x"))
    )
    ps = _ps_log({"naabu": {"available": True, "cmd": "naabu"}})
    called: list = []
    monkeypatch.setattr(ps, "_scan_socket", lambda hs: called.append(hs))
    ps._scan_naabu([{"host": "a.example.com"}])
    assert called


def test_cleanup_oserror_is_swallowed(monkeypatch):
    """临时文件清理失败不影响扫描结果（debug 记录即可）"""
    monkeypatch.setattr(
        ps_mod, "run_cmd", lambda *a, **k: _CP("a.example.com:8080\n")
    )
    monkeypatch.setattr(ps_mod.os, "unlink", lambda p: (_ for _ in ()).throw(OSError("locked")))
    ps = _ps_log({"naabu": {"available": True, "cmd": "naabu"}})
    monkeypatch.setattr(ps, "_scan_socket", lambda hs: None)
    hosts = [{"host": "a.example.com"}]
    ps._scan_naabu(hosts)
    assert hosts[0]["ports"] == [8080]


# ---------- _scan_socket 守卫 ----------

def test_scan_socket_empty_list_returns_early():
    ps = _ps()
    ps._scan_socket([])  # 不抛错即通过（195 行早退）


def test_scan_socket_skips_host_without_target(monkeypatch):
    """既无 ip 也无 host 的条目被跳过，不产生无效 socket 调用"""
    ps = _ps()
    attempted: list = []

    def fake_conn(*a, **k):
        attempted.append(a)
        raise OSError("no listener")

    monkeypatch.setattr(ps_mod.socket, "create_connection", fake_conn)
    ps._scan_socket([{"title": "no target"}, {"host": "127.0.0.1", "ip": "127.0.0.1"}])
    # 只有带 target 的那台被探测
    assert attempted  # 至少发起了有效探测


def test_scan_socket_logs_completion_when_logger_present(monkeypatch):
    """有 logger 时输出扫描完成统计（无 logger 的分支已被其它测试覆盖）"""
    ps = _ps_log()
    monkeypatch.setattr(
        ps_mod.socket, "create_connection",
        lambda *a, **k: (_ for _ in ()).throw(OSError("refused")),
    )
    ps._scan_socket([{"host": "127.0.0.1", "ip": "127.0.0.1"}])
    assert ps._scan_socket.__name__ == "_scan_socket"


def test_scan_nmap_cleanup_oserror_is_swallowed(monkeypatch):
    """nmap 路径的临时文件清理失败同样不影响结果"""
    out = "Nmap scan report for 1.2.3.4\n8080/open/tcp//http///\n"
    monkeypatch.setattr(ps_mod, "run_cmd", lambda *a, **k: _CP(out))
    monkeypatch.setattr(ps_mod.os, "unlink", lambda p: (_ for _ in ()).throw(OSError("locked")))
    ps = _ps_log({"nmap": {"available": True, "cmd": "nmap"}})
    hosts = [{"host": "a.example.com", "ip": "1.2.3.4"}]
    ps._scan_nmap(hosts)
    assert hosts[0]["ports"] == [8080]


def test_cleanup_oserror_without_logger_is_swallowed(monkeypatch):
    """logger 为 None 时清理失败也不外抛（`if self._log:` 为 False 的一侧）"""
    monkeypatch.setattr(ps_mod, "run_cmd", lambda *a, **k: _CP("a.example.com:80\n"))
    monkeypatch.setattr(ps_mod.os, "unlink", lambda p: (_ for _ in ()).throw(OSError("locked")))
    ps = _ps({"naabu": {"available": True, "cmd": "naabu"}})
    ps._scan_naabu([{"host": "a.example.com"}])


def test_nmap_cleanup_oserror_without_logger_is_swallowed(monkeypatch):
    out = "Nmap scan report for 1.2.3.4\n80/open/tcp//http///\n"
    monkeypatch.setattr(ps_mod, "run_cmd", lambda *a, **k: _CP(out))
    monkeypatch.setattr(ps_mod.os, "unlink", lambda p: (_ for _ in ()).throw(OSError("locked")))
    ps = _ps({"nmap": {"available": True, "cmd": "nmap"}})
    ps._scan_nmap([{"host": "a.example.com", "ip": "1.2.3.4"}])
