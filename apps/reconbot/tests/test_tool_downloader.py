"""外部工具下载模块纯逻辑单元测试（此前 0% 覆盖）

只测不发网的纯函数与本地文件操作:
- _find_asset 的 fnmatch 匹配语义
- _extract_zip / _extract_tar_gz 的 basename 匹配、.exe 兜底、未命中返回 None
- _get_github_context 的 SSL 属性
"""
from __future__ import annotations

import hashlib
import io
import os
import ssl
import tarfile
import zipfile

import reconbot.core.tool_downloader as td
from reconbot.core.tool_downloader import (
    _extract_tar_gz,
    _extract_zip,
    _find_asset,
    _get_github_context,
    _verify_sha256,
)


class _CP:
    def __init__(self, returncode: int = 0, stdout: str = "", stderr: str = ""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def _read(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


# ---------- _find_asset ----------

def test_find_asset_matches_pattern():
    assets = [{"name": "tool-linux-amd64"}, {"name": "tool-windows-amd64.exe"}]
    got = _find_asset(assets, "tool-windows-*.exe")
    assert got is not None
    assert got["name"] == "tool-windows-amd64.exe"


def test_find_asset_no_match_returns_none():
    assets = [{"name": "tool-linux-amd64"}]
    assert _find_asset(assets, "tool-windows-*.exe") is None


def test_find_asset_empty_list():
    assert _find_asset([], "*") is None


def test_find_asset_first_match_wins():
    assets = [{"name": "a.exe"}, {"name": "b.exe"}]
    assert _find_asset(assets, "*.exe")["name"] == "a.exe"


# ---------- _get_github_context ----------

def test_github_context_verifies_tls():
    """下载即将执行的二进制，必须保留证书与主机名校验"""
    ctx = _get_github_context()
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.check_hostname is True
    assert ctx.verify_mode == ssl.CERT_REQUIRED


# ---------- _extract_zip ----------

def _make_zip(path: str, entries: dict[str, bytes]):
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)


def test_extract_zip_basename_match(tmp_path):
    zp = tmp_path / "pkg.zip"
    _make_zip(str(zp), {"subdir/nmap.exe": b"EXE-DATA", "readme.txt": b"hi"})
    out = tmp_path / "out"
    out.mkdir()
    got = _extract_zip(str(zp), str(out), "nmap.exe")
    assert got is not None
    assert _read(got) == b"EXE-DATA"
    assert os.path.basename(got) == "nmap.exe"


def test_extract_zip_exe_fallback(tmp_path):
    """目标名带 .exe 但 zip 内 exe 名不同: 走 .exe 兜底分支"""
    zp = tmp_path / "pkg.zip"
    _make_zip(str(zp), {"tool-v1.2.exe": b"FALLBACK"})
    out = tmp_path / "out"
    out.mkdir()
    got = _extract_zip(str(zp), str(out), "tool.exe")
    assert got is not None
    assert _read(got) == b"FALLBACK"


def test_extract_zip_not_found(tmp_path):
    zp = tmp_path / "pkg.zip"
    _make_zip(str(zp), {"readme.txt": b"hi"})
    out = tmp_path / "out"
    out.mkdir()
    assert _extract_zip(str(zp), str(out), "nmap.exe") is None


# ---------- _extract_tar_gz ----------

def _make_tar_gz(path: str, entries: dict[str, bytes]):
    with tarfile.open(path, "w:gz") as tf:
        for name, data in entries.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))


def test_extract_tar_gz_basename_match(tmp_path):
    tp = tmp_path / "pkg.tar.gz"
    _make_tar_gz(str(tp), {"sub/nmap": b"BIN-DATA", "readme.txt": b"hi"})
    out = tmp_path / "out"
    out.mkdir()
    got = _extract_tar_gz(str(tp), str(out), "nmap")
    assert got is not None
    assert _read(got) == b"BIN-DATA"
    # 提取后 member.name 被拍平成 basename，不应带子目录
    assert os.path.basename(got) == "nmap"
    assert not os.path.exists(os.path.join(str(out), "sub"))


def test_extract_tar_gz_not_found(tmp_path):
    tp = tmp_path / "pkg.tar.gz"
    _make_tar_gz(str(tp), {"readme.txt": b"hi"})
    out = tmp_path / "out"
    out.mkdir()
    assert _extract_tar_gz(str(tp), str(out), "nmap") is None


# ---------- _find_local_tool ----------

def test_find_local_tool_on_path(monkeypatch):
    monkeypatch.setattr(td.shutil, "which", lambda n: f"/x/{n}")
    assert td._find_local_tool("nmap") == "/x/nmap"


def test_find_local_tool_in_tool_dir(monkeypatch, tmp_path):
    monkeypatch.setattr(td.shutil, "which", lambda n: None)
    monkeypatch.setattr(td, "TOOL_DIR", tmp_path)
    (tmp_path / "subfinder.exe").write_text("x", encoding="utf-8")
    assert td._find_local_tool("subfinder") == str(tmp_path / "subfinder.exe")


def test_find_local_tool_missing(monkeypatch, tmp_path):
    monkeypatch.setattr(td.shutil, "which", lambda n: None)
    monkeypatch.setattr(td, "TOOL_DIR", tmp_path)
    assert td._find_local_tool("ghost") is None


# ---------- _verify_sha256 ----------

def test_verify_sha256_matches(tmp_path):
    p = tmp_path / "bin"
    p.write_bytes(b"HELLO")
    want = hashlib.sha256(b"HELLO").hexdigest()
    assert _verify_sha256(str(p), want) is True


def test_verify_sha256_mismatch(tmp_path):
    p = tmp_path / "bin"
    p.write_bytes(b"HELLO")
    assert _verify_sha256(str(p), "deadbeef" * 8) is False


def test_verify_sha256_no_expected_passes(tmp_path):
    p = tmp_path / "bin"
    p.write_bytes(b"HELLO")
    assert _verify_sha256(str(p), None) is True


# ---------- _install_pip ----------

def test_install_pip_success(monkeypatch):
    captured: dict = {}

    def fake_run(cmd, **kw):
        captured["cmd"] = cmd
        return _CP(0)

    monkeypatch.setattr(td, "run_cmd", fake_run)
    r = td._install_pip("theHarvester", "theHarvester")
    assert r["success"] is True
    assert r["path"] == "theHarvester"
    # 必须调用当前解释器，而非裸 "python"（Windows 商店存根会失败）
    import sys
    assert captured["cmd"][0] == sys.executable


def test_install_pip_failure(monkeypatch):
    monkeypatch.setattr(td, "run_cmd", lambda *a, **k: _CP(1, stderr="no network"))
    r = td._install_pip("pkg", "tool")
    assert r["success"] is False
    assert "no network" in r["message"]


# ---------- download_tool ----------

def test_download_tool_already_exists(monkeypatch):
    monkeypatch.setattr(td, "_find_local_tool", lambda n: "/x/nmap")
    r = td.download_tool("subfinder")
    assert r["success"] is True
    assert r["message"] == "已存在"


def test_download_tool_unknown(monkeypatch):
    monkeypatch.setattr(td, "_find_local_tool", lambda n: None)
    r = td.download_tool("no-such-tool")
    assert r["success"] is False
    assert "未知工具" in r["message"]


def test_download_tool_pip_config(monkeypatch):
    monkeypatch.setattr(td, "_find_local_tool", lambda n: None)
    monkeypatch.setattr(td, "_install_pip", lambda p, t, lg=None: {
        "success": True, "path": p, "message": "pip ok",
    })
    r = td.download_tool("theHarvester")
    assert r["success"] is True


def test_download_tool_release_failure(monkeypatch):
    monkeypatch.setattr(td, "_find_local_tool", lambda n: None)
    monkeypatch.setattr(td, "_get_latest_release", lambda repo, ctx: (_ for _ in ()).throw(RuntimeError("net")))
    r = td.download_tool("subfinder")
    assert r["success"] is False
    assert "获取 release 信息失败" in r["message"]


def test_download_tool_asset_not_found(monkeypatch):
    monkeypatch.setattr(td, "_find_local_tool", lambda n: None)
    monkeypatch.setattr(td, "_get_latest_release", lambda repo, ctx: {"assets": [{"name": "other.zip"}]})
    r = td.download_tool("subfinder")
    assert r["success"] is False
    assert "未找到匹配资源" in r["message"]


def test_download_tool_success_zip(monkeypatch, tmp_path):
    monkeypatch.setattr(td, "_find_local_tool", lambda n: None)
    monkeypatch.setattr(td, "TOOL_DIR", tmp_path)
    monkeypatch.setattr(td, "_get_latest_release", lambda repo, ctx: {"assets": [{
        "name": "subfinder_1_windows_amd64.zip", "browser_download_url": "https://x/y.zip",
    }]})
    monkeypatch.setattr(td, "_download_file", lambda url, dest, ctx: 2048)

    def fake_extract(zip_path, extract_dir, target_name):
        p = os.path.join(extract_dir, target_name)
        with open(p, "wb") as f:
            f.write(b"exe")
        return p

    monkeypatch.setattr(td, "_extract_zip", fake_extract)
    r = td.download_tool("subfinder")
    assert r["success"] is True
    assert r["path"].endswith("subfinder.exe")


def test_download_tool_success_targz(monkeypatch, tmp_path):
    monkeypatch.setattr(td, "_find_local_tool", lambda n: None)
    monkeypatch.setattr(td, "TOOL_DIR", tmp_path)
    monkeypatch.setattr(td, "_get_latest_release", lambda repo, ctx: {"assets": [{
        "name": "amass_windows_amd64.tar.gz", "browser_download_url": "https://x/y.tar.gz",
    }]})
    monkeypatch.setattr(td, "_download_file", lambda url, dest, ctx: 2048)

    def fake_extract(tar_path, extract_dir, target_name):
        p = os.path.join(extract_dir, target_name)
        with open(p, "wb") as f:
            f.write(b"exe")
        return p

    monkeypatch.setattr(td, "_extract_tar_gz", fake_extract)
    r = td.download_tool("amass")
    assert r["success"] is True
    assert r["path"].endswith("amass.exe")


def test_download_tool_download_failure(monkeypatch):
    monkeypatch.setattr(td, "_find_local_tool", lambda n: None)
    monkeypatch.setattr(td, "_get_latest_release", lambda repo, ctx: {"assets": [{
        "name": "subfinder_1_windows_amd64.zip", "browser_download_url": "https://x/y.zip",
    }]})
    monkeypatch.setattr(td, "_download_file", lambda url, dest, ctx: (_ for _ in ()).throw(OSError("disk")))
    r = td.download_tool("subfinder")
    assert r["success"] is False
    assert "下载失败" in r["message"]


def test_download_tool_extract_failure(monkeypatch, tmp_path):
    monkeypatch.setattr(td, "_find_local_tool", lambda n: None)
    monkeypatch.setattr(td, "TOOL_DIR", tmp_path)
    monkeypatch.setattr(td, "_get_latest_release", lambda repo, ctx: {"assets": [{
        "name": "subfinder_1_windows_amd64.zip", "browser_download_url": "https://x/y.zip",
    }]})
    monkeypatch.setattr(td, "_download_file", lambda url, dest, ctx: 10)
    monkeypatch.setattr(td, "_extract_zip", lambda *a: None)
    r = td.download_tool("subfinder")
    assert r["success"] is False
    assert "解压失败" in r["message"]


# ---------- install_missing_tools ----------

def test_install_missing_tools_groups_results(monkeypatch):
    seq = {
        "a": {"success": True, "path": "/x/a", "message": "安装成功"},
        "b": {"success": True, "path": "/x/b", "message": "已存在"},
        "c": {"success": False, "path": "", "message": "下载失败"},
    }
    monkeypatch.setattr(td, "download_tool", lambda n, lg=None: seq[n])
    out = td.install_missing_tools(["a", "b", "c"])
    assert out["installed"] == ["a"]
    assert out["skipped"] == ["b"]
    assert out["failed"] == [{"name": "c", "reason": "下载失败"}]


# ---------- 网络函数（urlopen mock，不真实联网） ----------

class _FakeHTTP:
    """按块返回字节的假 HTTP 响应"""

    def __init__(self, data: bytes):
        self._data = data
        self._pos = 0
        self.headers = {"Content-Length": str(len(data))}

    def read(self, n: int = -1):
        if n < 0:
            chunk = self._data[self._pos:]
        else:
            chunk = self._data[self._pos:self._pos + n]
        self._pos += len(chunk)
        return chunk


def test_download_file_streams_all_chunks(monkeypatch, tmp_path):
    payload = b"x" * 20000   # 超过 8192 块大小，验证循环
    monkeypatch.setattr(
        td.urllib.request, "urlopen",
        lambda req, context=None, timeout=None: _FakeHTTP(payload),
    )
    dest = tmp_path / "blob.bin"
    written = td._download_file("https://example.invalid/x.zip", str(dest), None)
    assert written == len(payload)
    assert dest.read_bytes() == payload


def test_get_latest_release_parses_json(monkeypatch):
    body = b'{"assets": [{"name": "subfinder_1_windows_amd64.zip"}]}'
    monkeypatch.setattr(
        td.urllib.request, "urlopen",
        lambda req, context=None, timeout=None: _FakeHTTP(body),
    )
    assert td._get_latest_release("projectdiscovery/subfinder", None) == {
        "assets": [{"name": "subfinder_1_windows_amd64.zip"}],
    }


# ---------- download_tool 返回契约与校验分支 ----------

def test_download_tool_no_asset_pattern_config(monkeypatch, tmp_path):
    """配置既无 pip 也无 asset_pattern → 明确的失败契约，而非 KeyError"""
    monkeypatch.setattr(td, "_find_local_tool", lambda n: None)
    monkeypatch.setattr(td, "TOOL_DIR", tmp_path)
    monkeypatch.setattr(td, "TOOL_DOWNLOAD_CONFIGS", {"ghost": {"github": "x/y"}})
    r = td.download_tool("ghost")
    assert r == {"success": False, "path": "", "message": "无可下载的二进制文件"}


def test_download_tool_sha256_mismatch_rejects(monkeypatch, tmp_path):
    """发布记录 digest 与实际内容不符 → 拒绝安装（供应链防护）"""
    monkeypatch.setattr(td, "_find_local_tool", lambda n: None)
    monkeypatch.setattr(td, "TOOL_DIR", tmp_path)
    monkeypatch.setattr(td, "_get_latest_release", lambda repo, ctx: {"assets": [{
        "name": "subfinder_1_windows_amd64.zip",
        "browser_download_url": "https://x/y.zip",
        "digest": "0" * 64,
    }]})
    monkeypatch.setattr(td, "_download_file", lambda url, dest, ctx: 2048)

    def fake_extract(zip_path, extract_dir, target_name):
        p = os.path.join(extract_dir, target_name)
        with open(p, "wb") as f:
            f.write(b"exe")
        return p

    monkeypatch.setattr(td, "_extract_zip", fake_extract)
    r = td.download_tool("subfinder")
    assert r["success"] is False
    assert "校验失败" in r["message"]


def test_download_tool_sha256_match_accepts(monkeypatch, tmp_path):
    """digest 与内容一致 → 校验通过，正常安装"""
    import hashlib
    monkeypatch.setattr(td, "_find_local_tool", lambda n: None)
    monkeypatch.setattr(td, "TOOL_DIR", tmp_path)
    monkeypatch.setattr(td, "_get_latest_release", lambda repo, ctx: {"assets": [{
        "name": "subfinder_1_windows_amd64.zip",
        "browser_download_url": "https://x/y.zip",
        "digest": hashlib.sha256(b"exe").hexdigest(),
    }]})
    monkeypatch.setattr(td, "_download_file", lambda url, dest, ctx: 2048)

    def fake_extract(zip_path, extract_dir, target_name):
        p = os.path.join(extract_dir, target_name)
        with open(p, "wb") as f:
            f.write(b"exe")
        return p

    monkeypatch.setattr(td, "_extract_zip", fake_extract)
    r = td.download_tool("subfinder")
    assert r["success"] is True


def test_download_tool_final_path_missing_after_extract(monkeypatch, tmp_path):
    """解压声称成功但产物未落地 → 安装失败契约"""
    monkeypatch.setattr(td, "_find_local_tool", lambda n: None)
    monkeypatch.setattr(td, "TOOL_DIR", tmp_path)
    monkeypatch.setattr(td, "_get_latest_release", lambda repo, ctx: {"assets": [{
        "name": "subfinder_1_windows_amd64.zip",
        "browser_download_url": "https://x/y.zip",
    }]})
    monkeypatch.setattr(td, "_download_file", lambda url, dest, ctx: 10)
    # 返回非空路径但不真正写出文件
    monkeypatch.setattr(
        td, "_extract_zip",
        lambda *a: os.path.join(str(tmp_path), "never-created.exe"),
    )
    r = td.download_tool("subfinder")
    assert r["success"] is False
    assert r["message"] == "安装失败"


def test_download_tool_logs_progress_when_logger_present(monkeypatch, tmp_path, caplog):
    """有 logger 时输出 release/下载进度（无 logger 分支已被既有测试覆盖）"""
    import logging
    monkeypatch.setattr(td, "_find_local_tool", lambda n: None)
    monkeypatch.setattr(td, "TOOL_DIR", tmp_path)
    monkeypatch.setattr(td, "_get_latest_release", lambda repo, ctx: {"assets": [{
        "name": "subfinder_1_windows_amd64.zip",
        "browser_download_url": "https://x/y.zip",
    }]})
    monkeypatch.setattr(td, "_download_file", lambda url, dest, ctx: 2048)

    def fake_extract(zip_path, extract_dir, target_name):
        p = os.path.join(extract_dir, target_name)
        with open(p, "wb") as f:
            f.write(b"exe")
        return p

    monkeypatch.setattr(td, "_extract_zip", fake_extract)
    lg = logging.getLogger("test_dl")
    with caplog.at_level("INFO", logger="test_dl"):
        r = td.download_tool("subfinder", logger=lg)
    assert r["success"] is True
    msgs = [rec.message for rec in caplog.records]
    assert any("获取最新 release 信息" in m for m in msgs)
    assert any("下载 subfinder" in m for m in msgs)
    assert any("下载完成" in m for m in msgs)


def test_install_pip_logs_when_logger_present(monkeypatch, caplog):
    import logging
    monkeypatch.setattr(td, "run_cmd", lambda *a, **k: _CP(0))
    with caplog.at_level("INFO", logger="test_dl"):
        r = td._install_pip("httpx", "httpx", logging.getLogger("test_dl"))
    assert r["success"] is True
    assert any("通过 pip 安装 httpx" in rec.message for rec in caplog.records)


def test_install_missing_tools_logs_summary(monkeypatch, caplog):
    """三类结果的汇总与逐条明细都落到日志"""
    import logging
    seq = {
        "a": {"success": True, "path": "/x/a", "message": "安装成功"},
        "b": {"success": True, "path": "/x/b", "message": "已存在"},
        "c": {"success": False, "path": "", "message": "下载失败"},
    }
    monkeypatch.setattr(td, "download_tool", lambda n, lg=None: seq[n])
    with caplog.at_level("INFO", logger="test_dl"):
        out = td.install_missing_tools(["a", "b", "c"], logger=logging.getLogger("test_dl"))
    assert out["installed"] == ["a"] and out["skipped"] == ["b"]
    msgs = [rec.message for rec in caplog.records]
    assert any("--- 安装 a ---" in m for m in msgs)
    assert any("已存在，跳过" in m for m in msgs)
    assert any("安装成功" in m for m in msgs)
    assert any("安装失败" in m for m in msgs)
    assert any("=== 安装汇总 ===" in m for m in msgs)
    assert any("- c: 下载失败" in m for m in msgs)
