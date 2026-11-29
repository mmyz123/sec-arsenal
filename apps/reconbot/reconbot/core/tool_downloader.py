"""
外部工具自动下载模块
从 GitHub Releases 下载缺失工具到本地目录
支持 zip 和 tar.gz 格式
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import logging
import os
import shutil
import ssl
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from typing import Any, cast

from reconbot.core.constants import TOOL_DIR, TOOL_DOWNLOAD_CONFIGS
from reconbot.core.util import run_cmd


def _get_github_context() -> ssl.SSLContext:
    """构建 HTTPS context。

    必须保留证书/主机名校验：这里下载的是即将执行的二进制文件，
    关闭校验等于给供应链投毒开门。
    """
    return ssl.create_default_context()


def _get_latest_release(repo: str, ctx: ssl.SSLContext) -> dict[str, Any]:
    """获取 GitHub 最新 release 信息"""
    url = f"https://api.github.com/repos/{repo}/releases/latest"
    req = urllib.request.Request(url, headers={
        "User-Agent": "reconbot",
        "Accept": "application/vnd.github.v3+json",
    })
    resp = urllib.request.urlopen(req, context=ctx, timeout=30)
    return cast(dict[str, Any], json.loads(resp.read()))


def _find_asset(assets: list[dict[str, Any]], pattern: str) -> dict[str, Any] | None:
    """在 assets 列表中匹配文件名"""
    for asset in assets:
        name = asset.get("name", "")
        if fnmatch.fnmatch(name, pattern):
            return asset
    return None


def _download_file(url: str, dest: str, ctx: ssl.SSLContext) -> int:
    """下载文件到指定路径"""
    req = urllib.request.Request(url, headers={"User-Agent": "reconbot"})
    resp = urllib.request.urlopen(req, context=ctx, timeout=120)
    downloaded = 0
    block_size = 8192

    with open(dest, "wb") as f:
        while True:
            chunk = resp.read(block_size)
            if not chunk:
                break
            f.write(chunk)
            downloaded += len(chunk)

    return downloaded


def _extract_zip(zip_path: str, extract_dir: str, target_name: str) -> str | None:
    """从 zip 中提取指定文件（流式写入，避免把整个归档读进内存）"""
    with zipfile.ZipFile(zip_path, "r") as zf:
        for name in zf.namelist():
            basename = os.path.basename(name)
            match = (
                basename.lower() == target_name.lower()
                or (name.lower().endswith(".exe") and target_name.lower().endswith(".exe"))
            )
            if not match:
                continue
            with zf.open(name) as src, open(os.path.join(extract_dir, target_name), "wb") as dst:
                shutil.copyfileobj(src, dst, length=65536)
            return os.path.join(extract_dir, target_name)
    return None


def _extract_tar_gz(tar_path: str, extract_dir: str, target_name: str) -> str | None:
    """从 tar.gz 中提取指定文件"""
    with tarfile.open(tar_path, "r:gz") as tf:
        for member in tf.getmembers():
            basename = os.path.basename(member.name)
            if basename.lower() == target_name.lower():
                member.name = basename
                tf.extract(member, extract_dir)
                return os.path.join(extract_dir, basename)
    return None


def _verify_sha256(file_path: str, expected: str | None) -> bool:
    """校验文件 sha256；无预期值时直接通过（保持旧行为）"""
    if not expected:
        return True
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower() == expected.lower()


def download_tool(tool_name: str, logger: logging.Logger | None = None) -> dict[str, Any]:
    """
    下载单个工具
    :param tool_name: 工具名
    :param logger: 日志实例
    :return: dict {success, path, message}
    """
    existing = _find_local_tool(tool_name)
    if existing:
        return {"success": True, "path": existing, "message": "已存在"}

    config = TOOL_DOWNLOAD_CONFIGS.get(tool_name)
    if not config:
        return {"success": False, "path": "", "message": f"未知工具: {tool_name}"}

    TOOL_DIR.mkdir(parents=True, exist_ok=True)

    pip_name: str | None = config.get("pip")
    if pip_name:
        return _install_pip(pip_name, tool_name, logger)

    asset_pattern = config.get("asset_pattern")
    if not asset_pattern:
        return {"success": False, "path": "", "message": "无可下载的二进制文件"}

    repo = str(config["github"])
    extract_name = str(config.get("extract_name", tool_name))

    if logger:
        logger.info(f"  [{tool_name}] 获取最新 release 信息...")

    try:
        ctx = _get_github_context()
        release = _get_latest_release(repo, ctx)
    except Exception as e:
        return {"success": False, "path": "", "message": f"获取 release 信息失败: {e}"}

    assets: list[dict[str, Any]] = release.get("assets", [])
    asset = _find_asset(assets, asset_pattern)
    if not asset:
        available = [a.get("name", "") for a in assets[:5]]
        return {
            "success": False,
            "path": "",
            "message": f"未找到匹配资源 (模式: {asset_pattern}), 可用: {available}",
        }

    download_url = asset.get("browser_download_url", "")
    # GitHub API 返回的是 sha256（digest），下载后校验可挡掉被篡改/损坏的二进制
    expected_sha = asset.get("digest")
    asset_name = asset.get("name", "")
    if logger:
        logger.info(f"  [{tool_name}] 下载 {asset_name}...")
    with tempfile.TemporaryDirectory() as tmp_dir:
        archive_path = os.path.join(tmp_dir, asset_name)
        try:
            downloaded = _download_file(download_url, archive_path, ctx)
            if logger:
                logger.info(f"  [{tool_name}] 下载完成 ({downloaded / 1024 / 1024:.1f} MB)")
        except Exception as e:
            return {"success": False, "path": "", "message": f"下载失败: {e}"}

        fmt = config.get("format", "zip")
        extract_dir = str(TOOL_DIR)

        if fmt == "tar.gz":
            extracted = _extract_tar_gz(archive_path, extract_dir, extract_name)
        else:
            extracted = _extract_zip(archive_path, extract_dir, extract_name)

        if not extracted:
            return {"success": False, "path": "", "message": f"解压失败: 未找到 {extract_name}"}

        if os.name != "nt":
            os.chmod(extracted, 0o755)

        final_path = os.path.join(extract_dir, extract_name)
        if not os.path.exists(final_path):
            return {"success": False, "path": "", "message": "安装失败"}

        if not _verify_sha256(final_path, expected_sha):
            return {
                "success": False,
                "path": final_path,
                "message": "校验失败: sha256 与发布记录不一致，已丢弃",
            }

        return {"success": True, "path": final_path, "message": f"安装成功: {final_path}"}


def _install_pip(package_name: str, tool_name: str, logger: logging.Logger | None = None) -> dict[str, Any]:
    """通过 pip 安装 Python 工具"""
    if logger:
        logger.info(f"  [{tool_name}] 通过 pip 安装 {package_name}...")

    # 必须用当前解释器：Windows 上 `python` 可能是商店占位存根，
    # 直接执行会失败（本机实测退出码 1）
    result = run_cmd(
        [sys.executable, "-m", "pip", "install", "--upgrade", package_name],
        timeout=120,
    )
    if result.returncode == 0:
        return {"success": True, "path": package_name, "message": f"pip 安装成功: {package_name}"}
    return {"success": False, "path": "", "message": f"pip 安装失败: {result.stderr[:200]}"}


def _find_local_tool(tool_name: str) -> str | None:
    """在 PATH 和本地工具目录查找工具"""
    on_path = shutil.which(tool_name)
    if on_path:
        return on_path
    for ext in ["", ".exe"]:
        path = TOOL_DIR / f"{tool_name}{ext}"
        if path.exists():
            return str(path)
    return None


def install_missing_tools(tool_names: list[str], logger: logging.Logger | None = None) -> dict[str, list[Any]]:
    """
    批量安装缺失工具
    :param tool_names: 工具名列表
    :param logger: 日志实例
    :return: dict {installed, failed, skipped}
    """
    results: dict[str, list] = {"installed": [], "failed": [], "skipped": []}

    for name in tool_names:
        if logger:
            logger.info(f"\n--- 安装 {name} ---")

        result = download_tool(name, logger)
        if result["message"] == "已存在":
            results["skipped"].append(name)
            if logger:
                logger.info(f"  [{name}] 已存在，跳过")
        elif result["success"]:
            results["installed"].append(name)
            if logger:
                logger.info(f"  [{name}] 安装成功: {result['path']}")
        else:
            results["failed"].append({"name": name, "reason": result["message"]})
            if logger:
                logger.warning(f"  [{name}] 安装失败: {result['message']}")

    if logger:
        logger.info("\n=== 安装汇总 ===")
        logger.info(f"  已安装: {len(results['installed'])}")
        logger.info(f"  已存在: {len(results['skipped'])}")
        logger.info(f"  失败: {len(results['failed'])}")
        if results["failed"]:
            for item in results["failed"]:
                logger.info(f"    - {item['name']}: {item['reason']}")

    return results
