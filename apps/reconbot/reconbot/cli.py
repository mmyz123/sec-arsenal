"""
ReconBot CLI 入口
支持子域名枚举、存活检测、指纹识别、端口扫描、WAF 检测
"""
from __future__ import annotations

import argparse
import contextlib
import json
import logging
import os
import sys
import time
import traceback
from pathlib import Path
from typing import Any

from reconbot.core.audit import setup_logger
from reconbot.core.config import resolve_output_dir
from reconbot.core.util import is_cidr, is_ip
from reconbot.modules.cidr import expand_cidr


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="reconbot",
        description="ReconBot - 授权资产枚举与待办清单生成工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python -m reconbot -d example.com
  python -m reconbot -d example.com -d *.test.com --quick
  python -m reconbot -d 192.168.1.0/24 --no-portscan
  python -m reconbot -d example.com --json-only --output ./results
        """,
    )

    parser.add_argument(
        "-d", "--domain",
        action="append",
        default=None,
        help="授权域名或 CIDR（可多次指定）",
    )
    parser.add_argument(
        "-o", "--output",
        default=None,
        help="输出目录（默认: ./recon_todo，可用 RECONBOT_OUTPUT_DIR 覆盖）",
    )
    parser.add_argument(
        "--quick",
        action="store_true",
        help="快速模式（跳过部分慢速枚举）",
    )
    parser.add_argument(
        "--no-fingerprint",
        action="store_true",
        help="跳过指纹识别",
    )
    parser.add_argument(
        "--no-portscan",
        action="store_true",
        help="跳过端口扫描",
    )
    parser.add_argument(
        "--no-waf",
        action="store_true",
        help="跳过 WAF 检测",
    )
    parser.add_argument(
        "--no-vulnpass",
        action="store_true",
        help="跳过 Phase 7 漏洞类覆盖 pass",
    )
    parser.add_argument(
        "--smoke",
        type=int,
        default=0,
        metavar="N",
        help="冒烟模式: 只取前 N 台主机跑全 Phase（默认 0 关闭，建议 5）",
    )
    parser.add_argument(
        "--no-tsv",
        action="store_true",
        help="关闭 TSV 导出",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="断点续跑: 读取已有 TSV/JSON 报告，跳过已完成主机",
    )
    parser.add_argument(
        "--json-only",
        action="store_true",
        help="仅输出 JSON 报告",
    )
    parser.add_argument(
        "--md-only",
        action="store_true",
        help="仅输出 Markdown 报告",
    )
    parser.add_argument(
        "--vulnpass-concurrency",
        type=int,
        default=1,
        metavar="N",
        help="Phase 7 并发主机的数量（默认 1 = 串行）。"
             "请求发起间隔仍受全局限速约束，并发只重叠网络等待",
    )
    parser.add_argument(
        "--parallel-phases",
        action="store_true",
        help="实验特性(默认关闭): 让 Phase 4 指纹与 Phase 5 端口并行执行。"
             "Phase 3 WAF 仍保持串行——它是唯一消费共享限速器的阶段，"
             "并发会放大瞬时速率并让退避语义失真",
    )
    parser.add_argument(
        "--apk",
        default=None,
        metavar="APK",
        help="APK 攻击面枚举（sec-recon §7）: 传 APK 文件路径，或已安装包名（经 adb 拉取）。"
             "与 -d 互斥，互斥时直接报错退出",
    )
    parser.add_argument(
        "--enable-intranet",
        action="store_true",
        help="内网授权确认: -d 指向私有 IP/CIDR 时必须显式指定，否则只告警并跳过内网专项",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="详细输出",
    )
    parser.add_argument(
        "--install-tools",
        action="store_true",
        help="自动下载缺失的外部工具",
    )

    return parser.parse_args()


def _pid_alive(pid: int) -> bool:
    """跨平台判断进程是否仍存活（不发送信号）"""
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes

            windll = getattr(ctypes, "windll", None)
            if windll is None:
                return False
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            handle = windll.kernel32.OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION, False, pid
            )
            if not handle:
                return False
            windll.kernel32.CloseHandle(handle)
            return True
        except (OSError, AttributeError):
            return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        # 进程存在但当前用户无权限查询
        return True
    except OSError:
        return False
    return True


def _acquire_lock(lock_path: str | Path, logger: logging.Logger) -> bool:
    """
    单实例锁: 输出目录写 .reconbot.lock（含 pid）
    已有实例运行时直接退出，防止并发写同一输出文件

    用 O_CREAT|O_EXCL 原子创建，而不是 exists() 后再 write_text()——后者在
    两个进程同时启动时存在 TOCTOU 窗口，可能都拿到锁。
    """
    lock_path = Path(lock_path)
    lock_path.parent.mkdir(parents=True, exist_ok=True)

    for _ in range(2):
        try:
            fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            try:
                old_pid = int(lock_path.read_text(encoding="utf-8").strip())
            except (ValueError, OSError):
                # 锁文件损坏/读不到，清理后重试一次
                with contextlib.suppress(OSError):
                    lock_path.unlink(missing_ok=True)
                continue
            if _pid_alive(old_pid):
                logger.error(
                    f"检测到已有实例运行 (pid={old_pid})，"
                    f"请等待其完成或删除 {lock_path}"
                )
                return False
            # 进程已不存在，清理残留锁后重试
            with contextlib.suppress(OSError):
                lock_path.unlink(missing_ok=True)
            continue
        else:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(str(os.getpid()))
            return True
    return False


def _release_lock(lock_path: str | Path) -> None:
    """释放单实例锁"""
    try:
        p = Path(lock_path)
        if p.exists():
            p.unlink()
    except OSError:
        pass


def _scope_keys(scope: list[str]) -> list[str]:
    """把授权范围转成文件名匹配词（域名 -> 下划线形式）"""
    keys: list[str] = []
    for s in scope:
        s = s.removeprefix("*.").replace(".", "_")
        if len(s) > 3:
            keys.append(s)
    return keys


def _pick_resume_file(files: list[Path], scope: list[str]) -> Path:
    """优先按 scope 关键词匹配，其次按修改时间取最新"""
    keys = _scope_keys(scope)
    matched = [f for f in files if any(k in f.name for k in keys)]
    return max(matched or files, key=lambda f: f.stat().st_mtime)


def _resume_from_tsv(tsv_path: Path) -> set[str]:
    """TSV: status 列非 ERR 的行视为已完成"""
    completed: set[str] = set()
    for line in tsv_path.read_text(encoding="utf-8").splitlines()[1:]:
        cols = line.split("\t")
        if len(cols) >= 4:
            host, status = cols[0], cols[3]
            if host and status and not status.startswith("ERR") and host != "-":
                completed.add(host)
    return completed


def _resume_from_json(json_path: Path) -> set[str]:
    """JSON: vuln_pass / test_coverage 里出现过的主机视为已完成

    --json-only 不产出 TSV，只认 TSV 会让续跑在这些目录里完全失效。
    """
    data = json.loads(json_path.read_text(encoding="utf-8"))
    completed: set[str] = set()
    for r in data.get("vuln_pass", []) or []:
        if isinstance(r, dict) and r.get("host"):
            completed.add(r["host"])
    for c in data.get("test_coverage", []) or []:
        if isinstance(c, dict) and c.get("host") and c.get("tested"):
            completed.add(c["host"])
    return completed


def _load_resume_hosts(
    output_dir: str | Path, scope: list[str], logger: logging.Logger
) -> set[str] | None:
    """
    断点续跑: 读取已有报告（优先 TSV，其次 JSON），返回已完成主机集合
    """
    output_dir = Path(output_dir)
    tsv_files = list(output_dir.glob("*.hosts.tsv"))
    json_files = list(output_dir.glob("*.json"))

    files = tsv_files or json_files
    if not files:
        logger.info("  断点续跑: 未找到已有 TSV/JSON 报告，全新运行")
        return None

    path = _pick_resume_file(files, scope)
    kind = "tsv" if path.suffix == ".tsv" else "json"

    try:
        completed = (
            _resume_from_tsv(path) if kind == "tsv" else _resume_from_json(path)
        )
    except Exception as e:
        logger.warning(f"  断点续跑: 读取 {path.name} 失败: {e}")
        return None

    if completed:
        logger.info(f"  断点续跑: 从 {path.name} 恢复，已完成 {len(completed)} 台")
    return completed or None


def _resolve_scope(domains: list[str]) -> list[str]:
    """
    解析授权范围，支持:
    - 普通域名: example.com
    - 通配符域名: *.example.com
    - IP 地址: 192.168.1.1
    - CIDR: 192.168.1.0/24
    """
    scope: list[str] = []
    for d in domains:
        d = d.strip()
        if not d:
            continue

        if is_cidr(d):
            ips = expand_cidr(d)
            scope.extend(ips)
        elif is_ip(d):
            scope.append(d)
        else:
            scope.append(d)

    return scope


def _suppress_insecure_warning() -> None:
    """
    仅压制 InsecureRequestWarning，不压其他警告
    延迟到参数解析之后: urllib3 是本项目最重的第三方依赖（实测约 173ms），
    --help / --install-tools / 参数报错三条路径不需要它，放在顶层会让它们白付这笔开销
    """
    try:
        import urllib3

        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    except ImportError:
        pass


# ============================================================
# 内网授权门控（--enable-intranet）
# ============================================================

def _private_scope(scope: list[str]) -> list[str]:
    """从授权范围里挑出私有/保留/回环地址（CIDR 已在 _resolve_scope 里展开成 IP）"""
    from reconbot.modules.cidr import is_private_ip

    return [s for s in scope if is_ip(s) and is_private_ip(s)]


def _apply_intranet_gate(
    scope: list[str], enabled: bool, logger: logging.Logger
) -> tuple[list[str], list[str]]:
    """
    内网授权门控

    - 传了 --enable-intranet: 原样返回，内网专项照常执行
    - 没传: 私有 IP/CIDR **不进入任何扫描**，只告警并跳过——不静默扫描
    - 公网目标不受影响

    :return: (实际扫描范围, 被拦下的内网目标)
    """
    private = _private_scope(scope)
    if not private or enabled:
        return scope, []

    logger.warning(
        "检测到内网目标但未加 --enable-intranet（授权确认）: "
        f"{len(private)} 个私有/回环地址已跳过内网专项，未发起任何扫描"
    )
    logger.warning(f"  已跳过: {', '.join(private[:5])}{'...' if len(private) > 5 else ''}")
    logger.warning("  确认已获授权后，追加 --enable-intranet 重跑")
    public = [s for s in scope if s not in set(private)]
    return public, private


# ============================================================
# APK 攻击面枚举分流（--apk，sec-recon §7）
# ============================================================

def _run_apk(args: argparse.Namespace, logger: logging.Logger) -> None:
    """`--apk` 独立分流: 不走 Scanner 的 Web 主流程，只做 APK 攻击面枚举 + 报告"""
    from reconbot.core.report import generate_json_report, generate_md_report
    from reconbot.modules.mobile import enumerate_apk_attack_surface, resolve_apk_target

    output_dir = resolve_output_dir(args.output)
    lock_path = output_dir / ".reconbot.lock"
    if not _acquire_lock(lock_path, logger):
        sys.exit(1)

    t_start = time.time()
    try:
        try:
            apk_path, source = resolve_apk_target(args.apk, output_dir, logger)
        except FileNotFoundError as e:
            logger.error(f"APK 解析失败: {e}")
            sys.exit(1)

        logger.info("=" * 60)
        logger.info("ReconBot - APK 攻击面枚举")
        logger.info("=" * 60)
        logger.info(f"目标: {args.apk}（{source}: {apk_path}）")
        logger.info("")

        mobile = enumerate_apk_attack_surface(
            apk_path, output_dir, logger=logger, osv=not args.quick
        )

        data: dict[str, Any] = {
            "mobile_assets": mobile,
            "quick_mode": args.quick,
            "source_count": len(mobile.get("libraries", [])),
        }
        # 包名取不到时用文件名主干（Path.name 会被 safe_filename 把 .apk 的点换成 _apk）
        auth_scope = [mobile.get("package_info", {}).get("package") or Path(apk_path).stem]
        elapsed = time.time() - t_start

        written: list[str] = []
        if not args.json_only:
            written.append(generate_md_report(data, auth_scope, elapsed, str(output_dir)))
        if not args.md_only:
            written.append(generate_json_report(data, auth_scope, elapsed, str(output_dir)))

        logger.info("")
        logger.info("=" * 60)
        logger.info("APK 攻击面枚举完成")
        logger.info(f"  组件: {len(mobile.get('components', []))}")
        logger.info(f"  deeplink: {len(mobile.get('deeplinks', []))}")
        logger.info(f"  WebView 风险: {len(mobile.get('webview', []))}")
        logger.info(f"  库 CVE: {sum(c.get('count', 0) for c in mobile.get('cves', []))}")
        for path in written:
            logger.info(f"  报告: {path}")
        logger.info("=" * 60)
    except KeyboardInterrupt:
        logger.warning("\n用户中断，已中止 APK 枚举")
        sys.exit(130)
    except SystemExit:
        raise
    except Exception as e:
        logger.error(f"APK 枚举异常: {e}")
        traceback.print_exc()
        sys.exit(1)
    finally:
        _release_lock(lock_path)


def _setup_logger(args: argparse.Namespace) -> logging.Logger:
    """按 --verbose 决定日志级别"""
    return setup_logger(level=logging.DEBUG if args.verbose else logging.INFO)


def _route_apk(args: argparse.Namespace, logger: logging.Logger) -> bool:
    """`--apk` 与 `-d` 互斥校验 + APK 分流。命中 APK 路径返回 True（main 直接收工）

    互斥校验必须在 `-d` 必填校验之前，否则只传 `--apk` 会先被 "必须指定 -d" 拦下。
    """
    if args.apk and args.domain:
        logger.error("--apk 与 -d/--domain 互斥，请二选一（APK 枚举与 Web 枚举分开执行）")
        sys.exit(2)
    if not args.apk:
        return False
    # APK 分流: 完全绕过 Scanner 的 Web 主流程
    _run_apk(args, logger)
    return True


def _resolve_scope_or_exit(
    args: argparse.Namespace, logger: logging.Logger
) -> tuple[list[str], list[str]]:
    """`-d` 必填校验 → scope 解析 → 内网授权门控

    :return: (实际扫描范围, 被门控拦下的内网目标)
    """
    if not args.domain:
        logger.error("必须指定 -d/--domain 参数")
        sys.exit(1)

    scope = _resolve_scope(args.domain)
    if not scope:
        logger.error("未指定有效的域名或 IP 范围")
        sys.exit(1)

    # 内网授权门控: 无 --enable-intranet 时私有 IP 不进扫描（只告警）
    scope, skipped_intranet = _apply_intranet_gate(scope, args.enable_intranet, logger)
    if not scope:
        logger.error("授权范围内只剩未确认授权的内网目标，已退出（未发起任何扫描）")
        sys.exit(1)
    return scope, skipped_intranet


def _log_scan_banner(
    args: argparse.Namespace,
    scope: list[str],
    skipped_intranet: list[str],
    logger: logging.Logger,
) -> None:
    """打印扫描开场横幅（授权范围 / 内网专项 / 快速模式 / 冒烟）"""
    logger.info("=" * 60)
    logger.info("ReconBot - 授权资产枚举")
    logger.info("=" * 60)
    logger.info(f"授权范围: {', '.join(scope[:5])}{'...' if len(scope) > 5 else ''}")
    if skipped_intranet:
        logger.info(f"内网专项: 跳过 {len(skipped_intranet)} 个未确认授权的私有地址")
    elif args.enable_intranet:
        logger.info("内网专项: 已授权（--enable-intranet），结果将标记内网资产")
    logger.info(f"快速模式: {'是' if args.quick else '否'}")
    if args.smoke > 0:
        logger.info(f"冒烟模式: 前 {args.smoke} 台")
    logger.info("")


def _build_scanner(
    args: argparse.Namespace, scope: list[str], output_dir: Path, logger: logging.Logger
) -> Any:
    """构造 Scanner（延迟导入，避免 --help/--install-tools/参数报错 付导入代价）"""
    # O1: 延迟导入 Scanner，避免 --help/--install-tools/参数报错 三条路径
    # 也付上 scanner -> requests + 9 个 modules 的导入代价
    from reconbot.core.scanner import Scanner

    return Scanner(
        auth_scope=scope,
        output_dir=str(output_dir),
        quick=args.quick,
        skip_fingerprint=args.no_fingerprint,
        skip_portscan=args.no_portscan,
        skip_waf=args.no_waf,
        skip_vulnpass=args.no_vulnpass,
        smoke=args.smoke,
        tsv_output=not args.no_tsv,
        json_output=not args.md_only,
        md_output=not args.json_only,
        logger=logger,
        parallel_phases=args.parallel_phases,
        vulnpass_concurrency=args.vulnpass_concurrency,
    )


def _log_scan_summary(
    args: argparse.Namespace,
    data: dict[str, Any],
    intranet_hosts: list[dict[str, Any]],
    logger: logging.Logger,
) -> None:
    """打印扫描收尾统计"""
    logger.info("")
    logger.info("=" * 60)
    logger.info("扫描完成")
    logger.info(f"  子域名: {len(data.get('subdomains', []))}")
    logger.info(f"  存活: {len(data.get('alive_hosts', []))}")
    logger.info(f"  高价值: {len(data.get('high_value', []))}")
    logger.info(f"  低价值: {len(data.get('low_value', []))}")
    if args.enable_intranet:
        logger.info(f"  内网资产: {len(intranet_hosts)}")
    logger.info(f"  Phase 7 阳性: {sum(1 for r in data.get('vuln_pass', []) if r.get('cors') in ('CORS_REFLECT_ACAC', 'CORS_REFLECT_NO_CREDENTIALS') or r.get('open_redirect') or r.get('xss') or r.get('sensitive') or r.get('leak'))}")
    logger.info("=" * 60)


def _run_web_scan(
    args: argparse.Namespace,
    scope: list[str],
    skipped_intranet: list[str],
    logger: logging.Logger,
) -> None:
    """Web 主流程: 建目录 → 取锁 → 构造 Scanner → run() → 内网后处理 → 收尾统计"""
    # 单实例锁: 防止并发写同一输出文件
    # R9: 输出目录走单一出口 resolve_output_dir（-o > env > 默认 ./recon_todo）
    output_dir = resolve_output_dir(args.output)
    lock_path = output_dir / ".reconbot.lock"
    if not _acquire_lock(lock_path, logger):
        sys.exit(1)

    scope_hosts: list[str] = []
    if args.enable_intranet:
        # 仅内网专项需要：存活阶段空手时可拿授权地址回退探测
        scope_hosts = [s for s in scope if is_ip(s)]

    # 断点续跑: 读取已有 TSV 完成主机
    resume_completed = None
    if args.resume:
        resume_completed = _load_resume_hosts(output_dir, scope, logger)

    _log_scan_banner(args, scope, skipped_intranet, logger)
    scanner = _build_scanner(args, scope, output_dir, logger)

    t_start = time.time()
    try:
        data = scanner.run(resume_completed=resume_completed)
        # 内网专项后处理：放在 run() 返回之后而不是塞进 Scanner kwargs ——
        # Scanner 的 Web 主流程（0-8 Phase）与内网标注彼此独立，后处理能保证
        # Web 路径逐字节不变（未开启时连函数都不调用），也无需给 Scanner 加参数
        intranet_hosts = _post_process_intranet(
            data, args.enable_intranet, logger, scope_hosts
        )
        _log_scan_summary(args, data, intranet_hosts, logger)
    except KeyboardInterrupt:
        logger.warning("\n用户中断，正在生成部分报告...")
        try:
            # 只补跑未完成的收尾阶段；已跑完的不重跑（否则价值列表翻倍、
            # 重复向目标发探测请求、校验因 sources 被裁而误报）
            scanner.finish_partial_report(time.time() - t_start)
        except Exception as e:
            logger.warning(f"中断后生成报告失败: {e}")
        sys.exit(130)
    except Exception as e:
        logger.error(f"扫描异常: {e}")
        traceback.print_exc()
        # 长扫描中途崩溃时也把已采集数据落盘，避免整轮白跑
        try:
            scanner.finish_partial_report(time.time() - t_start)
            logger.warning("已生成部分报告")
        except Exception as report_err:
            logger.warning(f"异常后生成部分报告失败: {report_err}")
        sys.exit(1)
    finally:
        _release_lock(lock_path)


def main() -> None:
    args = _parse_args()
    _suppress_insecure_warning()

    logger = _setup_logger(args)

    if args.install_tools:
        _install_tools(logger)
        return

    # --apk 分流（含与 -d 的互斥校验）
    if _route_apk(args, logger):
        return

    scope, skipped_intranet = _resolve_scope_or_exit(args, logger)
    _run_web_scan(args, scope, skipped_intranet, logger)


def _post_process_intranet(
    data: dict[str, Any],
    enabled: bool,
    logger: logging.Logger,
    scope_hosts: list[str] | None = None,
) -> list[dict[str, Any]]:
    """
    内网专项后处理（scanner.run() 返回后）

    - 未开启 --enable-intranet: 直接返回，不碰任何数据（公网路径零影响）
    - 开启: 跑 detect_intranet 标记私有 IP 资产；Web 存活阶段空手而归时
      用 fallback_alive（并发 TCP 常用端口）回退补活

    注意: 后处理发生在 Phase 8 报告之后，标注只写进内存 data 与日志；
    报告内容不受影响（保持 Web 主流程产出与现状逐字节一致）。
    """
    from reconbot.modules.intranet import detect_intranet, fallback_alive

    if not enabled:
        return []

    logger.info("")
    logger.info("=" * 60)
    logger.info("内网专项（--enable-intranet）")
    hosts = data.get("alive_hosts", []) or []
    if not hosts and scope_hosts:
        alive_scope = [{"host": s, "ip": s} for s in scope_hosts]
        logger.info(f"  存活为空，回退存活探测: {len(alive_scope)} 个授权地址")
        hosts = fallback_alive(alive_scope, logger)

    intranet_hosts = detect_intranet(hosts, logger) if hosts else []
    data["intranet_hosts"] = intranet_hosts
    if intranet_hosts:
        logger.info(f"  内网资产 {len(intranet_hosts)} 台:")
        for h in intranet_hosts[:10]:
            logger.info(f"    - {h.get('host', '')} ({h.get('ip', '')})")
    else:
        logger.info("  未发现内网资产")
    return intranet_hosts


def _install_tools(logger: logging.Logger) -> None:
    """安装缺失工具"""
    logger.info("检查工具可用性...")
    from reconbot.core.tool_checker import check_tools_print
    from reconbot.core.tool_downloader import install_missing_tools

    tools = check_tools_print(logger)

    missing = [name for name, info in tools.items()
               if not info["cmd"] and name in ("subfinder", "naabu", "httpx",
                                                "nuclei", "katana", "dnsx",
                                                "mapcidr", "amass", "theHarvester")]
    if not missing:
        logger.info("所有可下载工具已安装，无需下载")
        return

    logger.info(f"需要安装: {', '.join(missing)}")
    install_missing_tools(missing, logger)

    logger.info("\n重新检查工具可用性...")
    check_tools_print(logger)


if __name__ == "__main__":
    main()
