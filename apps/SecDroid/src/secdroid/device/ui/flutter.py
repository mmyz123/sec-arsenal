# -*- coding: utf-8 -*-
"""ui.flutter — Flutter semantics 树转储（dumpsys window + accessibility）。

（S6 拆分自 modules/device/ui.py；函数体原样迁移。）
"""
import re

from secdroid.core import adb
from secdroid.core.result import SecResult, fail, ok, wrap_call


def dump_flutter_semantics(pkg, serial: str | None = None) -> SecResult:
    """
    Flutter 渲染层取证兜底：把「UI 树为空/挂起」和「App 根本没画出来」区分开。

    机械执行 `dumpsys gfxinfo <pkg>`，解析并原样带回
    `Total frames rendered` / `Janky frames` 等数字 + 完整 raw 输出；
    **不做任何漏洞判断**，只提供渲染证据与降级指路：
      - total_frames_rendered > 0 → App 确实在渲染；UI 树拿不到是「无障碍树
        不可用」问题，改走视觉路径（take_screenshot 判读），不要归因为没画；
      - = 0 / 解析不到 → 如实给出 0/None，由上层结合 raw 复核；
      - 返回的 total_frames_rendered 可供**两次调用对比**判断帧数是否增长
        （单次调用看不出增长，不谎报）。

    :param pkg: 包名（非空）
    :return data: {"pkg", "total_frames_rendered": int|None,
                   "janky_frames": int|None, "rendered": bool|None,
                   "exit_code", "raw": dumpsys 完整原始输出, "hint"}
    """
    return wrap_call(_dump_flutter_semantics, pkg, serial)


def _dump_flutter_semantics(pkg, serial=None) -> SecResult:
    if pkg is None or str(pkg).strip() == "":
        return fail("pkg 不能为空")
    pkg = str(pkg).strip()
    cmd = f"dumpsys gfxinfo {adb.shquote(pkg)}"
    code, out, err = adb.shell(cmd, timeout=20, serial=serial)
    out = out or ""
    output = (out + ("\n" + err if err.strip() else "")).strip()
    if code != 0 and not out.strip():
        return fail("dumpsys gfxinfo 执行失败(code={}): {}".format(
            code, output[:300] or "无输出"),
            data={"pkg": pkg, "exit_code": code, "raw": output})
    m_total = re.search(r"Total frames rendered:\s*(\d+)", out)
    m_janky = re.search(r"Janky frames:\s*(\d+)", out)
    total = int(m_total.group(1)) if m_total else None
    janky = int(m_janky.group(1)) if m_janky else None
    rendered = None if total is None else (total > 0)
    if total is None:
        hint = (f"未解析到 Total frames rendered（原始输出在 raw，退出码 {code}）。"
                "可能该包无渲染统计/命令输出格式不同——不要据此断言'App 没渲染'，"
                "先复核 raw，或间隔两次调用对比 total_frames_rendered 是否增长"
                )
    elif total > 0:
        hint = (f"该包有 {total} 帧渲染记录：App 在画。若 uiautomator dump 挂起/为空，"
                "是无障碍树不可用（Flutter 自绘常见），改走视觉路径"
                " take_screenshot 判读")
    else:
        hint = ("Total frames rendered=0：无渲染记录。先确认包名与应用已打开/"
                "已产生交互；仍为 0 时结合 raw 复核，不要单凭此值下结论")
    return ok({"pkg": pkg, "total_frames_rendered": total,
               "janky_frames": janky, "rendered": rendered,
               "exit_code": code, "raw": out.strip(), "hint": hint})
