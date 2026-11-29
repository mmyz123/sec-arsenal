# -*- coding: utf-8 -*-
"""
模拟器与 APP 生命周期管理
================================

对外接口（全部返回统一标准结构 {"success","data","error"}）：
    install_apk(apk_path, ...)   安装 APK + 自动授权运行时权限 + 重置数据，返回包名/主Activity
    reset_app(package_name)      强制清空应用数据/缓存/进程，恢复纯净初始状态
    start_app(package_name, ...) 冷启动 APP 到前台
    stop_app(package_name)       强杀全部进程
    get_device_status()          ADB 状态 / root 状态 / 前台页面

设计要点：
  - 包名获取：默认用"安装前后第三方包列表差集"这一确定性方法求出（机械 diff，
    非猜测）；也允许上层显式传入 package_name（覆盖安装场景差集为空时必须传）。
  - 主 Activity 获取：直接询问系统 `cmd package resolve-activity --brief`，
    返回系统裁决的 LAUNCHER 入口，本层不做任何推断。
  - "初始化权限" = adb install -g（安装时授予全部运行时权限，确定性开关参数）。
  - "重置所有数据" = pm clear（Android 官方语义：清数据+清缓存+杀进程）。
  - 本模块只执行与采集，不判断安装的 APP 是否可测、不生成任何测试思路。
"""

from secdroid import config
from secdroid.core import adb
from secdroid.core.result import SecResult, fail, ok, wrap_call


# ---------------------------------------------------------------------------
# 1. install_apk
# ---------------------------------------------------------------------------
def install_apk(apk_path: str, package_name: str = "", grant_permissions: bool = True,
                reset_data: bool = True, timeout: int | None = None, serial: str | None = None) -> SecResult:
    """
    安装 APK 并初始化环境。

    执行序列（全部确定性步骤）：
      1. 校验 apk_path 文件存在（参数校验，非智能判断）；
      2. 快照 `pm list packages -3`（第三方包）；
      3. adb install -r -t [-g] <apk>   （-r 覆盖, -t 允许测试包, -g 安装即授权运行时权限）
      4. 求包名：上层传入 package_name 优先；否则取安装前后第三方包列表的差集；
      5. reset_data=True 时执行 `pm clear <pkg>` 恢复纯净状态；
      6. `cmd package resolve-activity --brief` 获取系统裁决的主 Activity。

    :param apk_path:          APK 绝对路径
    :param package_name:      可选；已知包名时显式传入（覆盖安装时差集法会失效）
    :param grant_permissions: True=install -g 自动授予全部运行时权限
    :param reset_data:        True=安装后 pm clear 重置应用数据
    :param serial:            目标设备 serial（None 走默认解析；多设备时必传）
    :return data: {"package_name","main_activity","install_output","clear_output",
                   "resolve_output","apk_path","apk_md5","apk_sha256","apk_size"}
    """
    try:
        config.ensure_dirs()
        import os
        apk_path = os.path.abspath(apk_path)
        if not os.path.isfile(apk_path):
            return fail(f"APK 文件不存在: {apk_path}")

        # 完整性哈希（T3 证据链）：拿到路径后立即计算一次，避免重复读大文件
        try:
            apk_hashes = config.file_hashes(apk_path)
        except OSError as e:
            return fail(f"APK 完整性哈希计算失败: {e}")

        # --- 步骤2：安装前快照第三方包列表 ---
        before, err = _list_third_party(serial, stage="安装前")
        if err:
            return err

        # --- 步骤3：安装 ---
        install_output, err = _adb_install(apk_path, grant_permissions, timeout, serial)
        if err:
            return err

        # --- 步骤4：确定包名（机械 diff，不猜测） ---
        pkg, err = _resolve_installed_package(before, package_name, install_output, serial)
        if err:
            return err

        # --- 步骤5：重置数据 ---
        clear_output, err = _reset_app_data(pkg, reset_data, install_output, serial)
        if err:
            return err

        # --- 步骤6：解析主 Activity（系统裁决，非推断） ---
        resolve_output, main_activity = _resolve_main_activity(pkg, serial)

        return ok({
            "package_name": pkg,
            "main_activity": main_activity,
            "install_output": install_output,
            "clear_output": clear_output,
            "resolve_output": resolve_output,
            "apk_path": apk_path,
            "apk_md5": apk_hashes["md5"],
            "apk_sha256": apk_hashes["sha256"],
            "apk_size": apk_hashes["size"],
            "serial": serial or "",
        })
    except Exception as e:
        return fail(f"install_apk 异常: {type(e).__name__}: {e}")


def _list_third_party(serial, stage="安装前"):
    """快照第三方包集合。返回 (set, None) 或 (None, 失败结果)。"""
    code, out, err = adb.shell("pm list packages -3", serial=serial)
    if code != 0:
        return None, fail(f"{stage} pm list packages 失败(code={code}): {err.strip() or out.strip()}")
    return {ln.strip()[8:] for ln in out.splitlines() if ln.strip().startswith("package:")}, None


def _adb_install(apk_path, grant_permissions, timeout, serial):
    """adb install -r -t [-g]。返回 (install_output, None) 或 (None, 失败结果)。"""
    args = ["install", "-r", "-t"]
    if grant_permissions:
        args.append("-g")
    args.append(apk_path)
    code, out, err = adb.host_cmd(args, timeout=timeout or config.ADB_SLOW_TIMEOUT, serial=serial)
    install_output = (out + ("\n" + err if err.strip() else "")).strip()
    if code != 0:
        return None, fail(f"adb install 失败(code={code}): {install_output}",
                          data={"install_output": install_output})
    return install_output, None


def _resolve_installed_package(before, package_name, install_output, serial):
    """求包名：显式传入优先，否则用安装前后第三方包差集（必须唯一）。

    覆盖安装时差集为空，此时必须显式传 package_name（不猜测）。
    """
    after, err = _list_third_party(serial, stage="安装后")
    if err:
        return "", err
    diff = sorted(after - before)
    pkg = package_name.strip() or (diff[0] if len(diff) == 1 else "")
    if not pkg:
        if len(diff) > 1:
            return "", fail(f"安装产生了多个新包，无法唯一确定包名，请显式传入 package_name。新增包: {diff}",
                            data={"new_packages": diff})
        return "", fail("无法通过安装前后差集确定包名（可能是覆盖安装）。请在调用时显式传入 package_name。",
                        data={"install_output": install_output})
    return pkg, None


def _reset_app_data(pkg, reset_data, install_output, serial):
    """reset_data=True 时 pm clear 恢复纯净状态。返回 (clear_output, None) 或 (None, 失败结果)。"""
    if not reset_data:
        return "", None
    code, out, err = adb.shell(f"pm clear {adb.shquote(pkg)}", serial=serial)
    clear_output = (out + ("\n" + err if err.strip() else "")).strip()
    if code != 0:
        return "", fail(f"pm clear 失败(code={code}): {clear_output}",
                        data={"package_name": pkg, "install_output": install_output})
    return clear_output, None


def _resolve_main_activity(pkg, serial):
    """`cmd package resolve-activity --brief` 取系统裁决的主 Activity。返回 (原始输出, 主 Activity)。"""
    code, out, err = adb.shell(
        f"cmd package resolve-activity --brief -c android.intent.category.LAUNCHER {adb.shquote(pkg)}",
        serial=serial)
    resolve_output = (out + ("\n" + err if err.strip() else "")).strip()
    main_activity = ""
    for line in resolve_output.splitlines():
        line = line.strip()
        if "/" in line and not line.startswith(("priority=", "preferredOrder=", "match=", "isDefault=", "action=")):
            main_activity = line
            break
    return resolve_output, main_activity


# ---------------------------------------------------------------------------
# 2. reset_app
# ---------------------------------------------------------------------------
def reset_app(package_name: str, serial: str | None = None) -> SecResult:
    """
    强制恢复应用纯净初始状态：`pm clear <pkg>`。
    Android 官方语义 = 清除全部数据 + 缓存 + 杀死进程 + 清除授权记录。
    只执行、只返回原始输出。
    """
    return wrap_call(_reset_app, package_name, serial)


def _reset_app(package_name: str, serial: str | None = None) -> SecResult:
    if not package_name or not package_name.strip():
        return fail("package_name 不能为空")
    code, out, err = adb.shell(f"pm clear {adb.shquote(package_name.strip())}", serial=serial)
    output = (out + ("\n" + err if err.strip() else "")).strip()
    if code != 0:
        return fail(f"pm clear 失败(code={code}): {output}")
    return ok({"package_name": package_name.strip(), "output": output})


# ---------------------------------------------------------------------------
# 3. start_app
# ---------------------------------------------------------------------------
def start_app(package_name: str, activity: str = "", kill_first: bool = True,
              serial: str | None = None) -> SecResult:
    """
    冷启动 APP 到前台。

    :param kill_first: True（默认）= 先 `am force-stop` 再启动，保证"冷启动"语义；
                       False = 不杀进程直接拉起（热启动/带回前台）。
    :param activity:   可选完整组件名（如 com.foo/.MainActivity）。
                       留空时用 `monkey -p <pkg> -c android.intent.category.LAUNCHER 1`
                       发送系统标准 LAUNCHER Intent（确定性动作，非探索）。
    :return data: {"commands": [实际执行的设备命令列表], "output": 原始输出}
    """
    return wrap_call(_start_app, package_name, activity, kill_first, serial)


def _start_app(package_name: str, activity: str, kill_first: bool, serial: str | None = None) -> SecResult:
    if not package_name or not package_name.strip():
        return fail("package_name 不能为空")
    pkg = package_name.strip()
    commands, outputs = [], []

    if kill_first:
        cmd = f"am force-stop {adb.shquote(pkg)}"
        code, out, err = adb.shell(cmd, serial=serial)
        commands.append(cmd)
        outputs.append(out.strip() or err.strip())
        if code != 0:
            return fail(f"am force-stop 失败(code={code}): {out.strip() or err.strip()}",
                        data={"commands": commands, "output": "\n".join(outputs)})

    if activity.strip():
        cmd = "am start -n {}".format(adb.shquote(f"{pkg}/{activity.strip()}" if "/" not in activity else activity.strip()))
    else:
        cmd = f"monkey -p {adb.shquote(pkg)} -c android.intent.category.LAUNCHER 1"
    code, out, err = adb.shell(cmd, serial=serial)
    commands.append(cmd)
    output = (out + ("\n" + err if err.strip() else "")).strip()
    outputs.append(output)
    if code != 0:
        return fail(f"启动命令失败(code={code}): {output}",
                    data={"commands": commands, "output": "\n".join(outputs)})
    return ok({"commands": commands, "output": "\n".join(outputs)})


# ---------------------------------------------------------------------------
# 4. stop_app
# ---------------------------------------------------------------------------
def stop_app(package_name: str, serial: str | None = None) -> SecResult:
    """强杀 APP 全部进程：`am force-stop <pkg>`。只执行、只返回原始输出。"""
    return wrap_call(_stop_app, package_name, serial)


def _stop_app(package_name: str, serial: str | None = None) -> SecResult:
    if not package_name or not package_name.strip():
        return fail("package_name 不能为空")
    cmd = f"am force-stop {adb.shquote(package_name.strip())}"
    code, out, err = adb.shell(cmd, serial=serial)
    output = (out + ("\n" + err if err.strip() else "")).strip()
    if code != 0:
        return fail(f"am force-stop 失败(code={code}): {output}")
    return ok({"package_name": package_name.strip(), "command": cmd, "output": output})


# ---------------------------------------------------------------------------
# 5. get_device_status
# ---------------------------------------------------------------------------
def get_device_status(serial: str | None = None) -> SecResult:
    """
    采集设备整体状态（纯只读）：
      - ADB：adb 版本、设备列表、本层选定的 serial；
      - root：`id -u` 是否为 0 + `which su` 原始输出；
      - 前台页面：`dumpsys activity activities` 中的 mResumedActivity / topResumedActivity 行
                  与 `dumpsys window` 中的 mCurrentFocus 行（机械按行提取，原样返回）。
    """
    return wrap_call(_get_device_status, serial)


def _get_device_status(serial: str | None = None) -> SecResult:
    config.ensure_dirs()

    adb_path = config.resolve_adb_path()
    if not adb_path:
        return fail("未找到 adb.exe。请设置环境变量 A2_ADB_PATH 指向 adb.exe 绝对路径。")

    # --- adb 版本 ---
    vcode, vout, verr = runner_run([adb_path, "version"])
    adb_version = (vout or verr).strip() if vcode == 0 else ""

    # --- 设备列表 ---
    try:
        devices = adb.device_list()
    except Exception as e:
        return fail(f"获取设备列表失败: {e}", data={"adb_path": adb_path, "adb_version": adb_version})

    # --- 选定 serial ---
    try:
        serial = adb.get_serial(serial)
        serial_error = ""
    except Exception as e:
        serial, serial_error = "", str(e)

    data = {
        "adb_path": adb_path,
        "adb_version": adb_version,
        "devices": devices,
        "selected_serial": serial,
        "serial_error": serial_error,
        "root": None,
        "foreground": None,
    }
    if not serial:
        return fail("无法确定目标设备序列号: {}".format(serial_error or "无可用设备"), data=data)

    # --- root 状态（机械查询，原样返回） ---
    c1, o1, e1 = adb.exec_out("id -u", serial=serial)
    uid_text = o1.strip() if c1 == 0 else ""
    c2, o2, e2 = adb.exec_out("which su", serial=serial)
    su_text = o2.strip() if c2 == 0 else ""
    data["root"] = {
        "uid_raw": uid_text,
        "is_root": uid_text == "0",
        "which_su_raw": su_text,
        "root_mode_config": config.ROOT_MODE,
    }

    # --- 前台页面（按行机械提取关键字段行，其余内容不关心） ---
    fg: dict[str, object] = {"mResumedActivity": "", "topResumedActivity": "",
                             "mCurrentFocus": "", "matched_lines": []}
    matched: list[str] = []
    fg["matched_lines"] = matched
    c3, o3, e3 = adb.exec_out("dumpsys activity activities", serial=serial)
    if c3 == 0:
        for line in o3.splitlines():
            ls = line.strip()
            if ls.startswith("mResumedActivity") or ls.startswith("topResumedActivity"):
                matched.append(ls)
                if ls.startswith("mResumedActivity") and not fg["mResumedActivity"]:
                    fg["mResumedActivity"] = ls
                if ls.startswith("topResumedActivity") and not fg["topResumedActivity"]:
                    fg["topResumedActivity"] = ls
    c4, o4, e4 = adb.exec_out("dumpsys window windows | grep -E 'mCurrentFocus|mFocusedApp'", serial=serial)
    if c4 != 0:
        # grep 在部分 toybox 中不可用 -> 直接拉全量后按行找（仍是机械行提取）
        c4b, o4b, _ = adb.exec_out("dumpsys window windows", serial=serial)
        o4 = o4b if c4b == 0 else ""
    for line in o4.splitlines():
        ls = line.strip()
        if ls.startswith("mCurrentFocus") and not fg["mCurrentFocus"]:
            fg["mCurrentFocus"] = ls
            matched.append(ls)
    data["foreground"] = fg
    return ok(data)


def runner_run(args):
    """内部小工具：直接调用底层 runner（避免循环依赖的别扭写法集中在这里）。"""
    from secdroid.core import runner as _r
    return _r.run_text(args, timeout=config.ADB_TIMEOUT)
