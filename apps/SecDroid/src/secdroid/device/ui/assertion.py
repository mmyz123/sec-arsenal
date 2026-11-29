# -*- coding: utf-8 -*-
"""ui.assertion — assert_ui 步骤化断言 + 动作执行（click/input/press/swipe/长按拖拽）。

（S6 拆分自 modules/device/ui.py；函数体原样迁移。）
"""
import time

from secdroid.core import adb
from secdroid.core.result import SecResult, fail, ok

from .gesture import _long_press_drag
from .input import _click, _input_text, _press_key, _swipe
from .nodes import _find_nodes
from .screenshot import _check_color_at, _element_center_x, _shot_png, snapshot_delta

# assert_ui(expect=...) 的合法键白名单。前 7 个是 docstring 声明的断言键，
# 后 2 个（region / region_diff_max_region）是 region_diff_max 读取的**辅助键**
# （见 _assert_pixels 里的 expect.get("region") or expect.get("region_diff_max_region")）。
_EXPECT_KEYS = frozenset({
    "text_present", "text_absent", "changed", "region_diff_max",
    "region", "region_diff_max_region", "color_at", "center_x",
    "app_foreground",
})


def assert_ui(actions: list | None = None, expect: dict | None = None, serial: str | None = None,
              settle: float = 1.0) -> SecResult:
    """
    一步执行动作串并做断言，**全程不把截图返回给 Agent**（省 token 的关键）。

    :param actions: 动作列表，按序执行，元素同 _run_actions
        [{"tap": [x,y]}, {"tap_text": "历史记录"}, {"swipe": [x1,y1,x2,y2]},
         {"long_press_drag": {"path": [[x,y],[x2,y2]], "hold_ms": 250}},
         {"input": "abc"}, {"key": 4}, {"sleep": 1}]
    :param expect: 断言字典（全部可选，缺省的不检查）
        - text_present: [str]        UI 树中应存在的文本
        - text_absent:  [str]        UI 树中不应存在的文本
        - changed:      bool         动作前后页面是否变化（防「点了没反应」/「误入别的 App」）
        - region_diff_max: float     指定区域变化率上限（防误入其他页面）
        - color_at:     [[[x,y], expect, tol], ...]  像素色断言
                        （实现解析为 pt=item[0]、expect=item[1]、tol=item[2]；
                          原 docstring 误写成 [[x,y,expect,tol]]，照写会 TypeError）
        - center_x:     {"y":int,"x_from":..,"x_to":..,"expect_center_x":float,"tol":float}
        - app_foreground: str        断言前台包名（防误入其他 App，最高优先级）
        辅助键（仅与 region_diff_max 同用）: region / region_diff_max_region
        **未知键会被直接判失败**（不静默忽略）——传错键名若被忽略，会得到
        all_passed=true 的假绿，反而掩盖「其实什么都没检查」。
    :param settle: 动作后等待界面稳定的秒数（默认 1.0）
    :return data: {"passed": {...}, "failed": {...}, "actions": n, "skipped": {...}}
    """
    if expect is None:
        expect = {}
    # 0) expect 键名校验（fail-fast，放在最前）：白名单外的键此前会被**静默忽略**。
    # 调用方传错键名（如把 text_present 误写成 text_contains）既拿不到断言效果，
    # 又会看到 all_passed=true 的**假绿**——这是危险的静默失败，故直接判失败。
    unknown = sorted(str(k) for k in expect if k not in _EXPECT_KEYS)
    if unknown:
        return fail(
            f"expect 含未知键 {unknown}。原本这些键会被静默忽略（导致假绿：什么都没检查"
            f"却返回 all_passed=true），故直接判失败。可用键: {sorted(_EXPECT_KEYS)}",
            data={"passed": {}, "failed": {"expect_unknown:" + k: {"unknown": True}
                                           for k in unknown},
                  "skipped": {}, "actions": 0, "all_passed": False})
    passed: dict[str, object]
    failed: dict[str, object]
    skipped: dict[str, object]
    passed, failed, skipped = {}, {}, {}
    n_act = 0

    # 0a) 前台包名断言放最前：一旦误入别的 App，后面所有断言都无意义
    abort = _assert_foreground(expect, serial, passed, failed)
    if abort is not None:
        return abort

    # 1) 动作前基准截图（仅在需要像素类断言时拍，省一次是一次）
    need_shot = any(k in expect for k in
                    ("changed", "region_diff_max", "color_at", "center_x"))
    before_png = None
    if need_shot:
        try:
            before_png = _shot_png(serial)
        except Exception as e:
            skipped["screenshot"] = f"基准截图失败: {e}"

    # 2) 执行动作
    if actions:
        ar = _run_actions(actions, serial)
        n_act = len(actions)
        if not ar.get("success"):
            return fail("动作执行失败: {}".format(ar.get("error")),
                        data={"passed": passed, "failed": failed, "skipped": skipped})
        if settle:
            time.sleep(settle)

    # 3) 文本类断言（UI 树）
    _assert_text(expect, serial, passed, failed)

    # 4) 像素类断言（截图差 / 颜色 / 中心 x）
    _assert_pixels(expect, before_png, serial, passed, failed, skipped)

    data = {"passed": passed, "failed": failed, "skipped": skipped,
            "actions": n_act, "all_passed": (not failed)}
    if failed:
        return fail(f"断言未通过 {len(failed)} 项: {list(failed.keys())}", data=data)
    return ok(data)


def _assert_foreground(expect, serial, passed, failed):
    """前台包名断言：误入别的 App 时返回 fail（中止后续），否则返回 None。"""
    want_pkg = expect.get("app_foreground")
    if not want_pkg:
        return None
    r = adb.shell("dumpsys activity activities", timeout=20, serial=serial)
    blob = (r[1] or "") + (r[2] or "")
    top = ""
    for line in blob.splitlines():
        if "topResumedActivity" in line or "mResumedActivity" in line:
            top = line.strip()
            break
    got = want_pkg in blob
    (passed if got else failed)["app_foreground"] = {
        "expect": want_pkg, "ok": got, "top": top[:160]}
    if not got:
        return fail(f"前台包名不是 {want_pkg!r}（疑似误入其他 App），已中止后续断言",
                    data={"passed": passed, "failed": failed,
                          "skipped": {}, "top": top[:160]})
    return None


def _assert_text(expect, serial, passed, failed):
    """文本存在/缺失断言：直接写入 passed/failed。"""
    for t in (expect.get("text_present") or []):
        r = _find_nodes(t, "contains", None, None, None, serial)
        d = r.get("data") or {}
        cnt = int(d.get("count", 0))
        (passed if cnt > 0 else failed)["text_present:" + str(t)] = {"count": cnt}
    for t in (expect.get("text_absent") or []):
        r = _find_nodes(t, "contains", None, None, None, serial)
        d = r.get("data") or {}
        cnt = int(d.get("count", 0))
        (passed if cnt == 0 else failed)["text_absent:" + str(t)] = {
            "count": cnt, "found": (d.get("nodes") or [])[:3]}


def _assert_pixels(expect, before_png, serial, passed, failed, skipped):
    """像素类断言：截图差 / 颜色 / 中心 x；返回 after_png（供调用方复用）。"""
    after_png = None
    if any(k in expect for k in ("changed", "region_diff_max", "color_at", "center_x")):
        try:
            after_png = _shot_png(serial)
        except Exception as e:
            skipped["screenshot_after"] = f"动作后截图失败: {e}"

    if "changed" in expect and before_png and after_png:
        d = snapshot_delta(before_png, after_png)
        dd = d.get("data") or {}
        if dd.get("skipped"):
            skipped["changed"] = dd.get("reason")
        else:
            okc = bool(dd.get("changed"))
            want = bool(expect["changed"])
            (passed if okc == want else failed)["changed"] = {
                "expect": want, "actual": okc, "change_ratio": dd.get("change_ratio"),
                "diff_bbox": dd.get("diff_bbox")}

    if "region_diff_max" in expect and before_png and after_png:
        region = expect.get("region") or expect.get("region_diff_max_region")
        thr = float(expect["region_diff_max"])
        d = snapshot_delta(before_png, after_png, region=region)
        dd = d.get("data") or {}
        if dd.get("skipped"):
            skipped["region_diff_max"] = dd.get("reason")
        else:
            ratio = float(dd.get("change_ratio") or 0)
            (passed if ratio <= thr else failed)["region_diff_max"] = {
                "threshold": thr, "actual": ratio, "region": region,
                "diff_bbox": dd.get("diff_bbox")}

    for item in (expect.get("color_at") or []):
        if not after_png:
            skipped["color_at"] = "无动作后截图"
            break
        pt, exp_c = item[0], (item[1] if len(item) > 1 else None)
        tol = int(item[2]) if len(item) > 2 else 18
        res = _check_color_at(after_png, pt, exp_c, tol)
        if res.get("skipped") or "error" in res:
            skipped[f"color_at:{pt}"] = res
        elif exp_c is None:
            passed[f"color_at:{pt}"] = res
        else:
            key = f"color_at:{pt}"
            (passed if res.get("matched") else failed)[key] = res

    cx = expect.get("center_x")
    if cx and after_png:
        res = _element_center_x(after_png, int(cx["y"]),
                                int(cx.get("x_from", 0)), cx.get("x_to"))
        if res.get("skipped") or "error" in res:
            skipped["center_x"] = res
        else:
            exp_cx = cx.get("expect_center_x")
            if exp_cx is None:
                passed["center_x"] = res
            else:
                tol = float(cx.get("tol", 2))
                got = res.get("center_x")
                okc = got is not None and abs(got - float(exp_cx)) <= tol
                (passed if okc else failed)["center_x"] = {
                    "expect": exp_cx, "actual": got, "tol": tol,
                    "left": res.get("left"), "right": res.get("right")}
    return after_png


# 哨兵：表示"该动作无法识别"。必须由调用方原样返回其 fail，
# 不能再套一层 "第 N 个动作失败"（与原实现的行为保持一致）。
_UNRECOGNIZED = "unrecognized"


def _dispatch_action(act: dict, i: int, serial):
    """执行单个动作。

    返回值：SecResult（正常动作）或 _UNRECOGNIZED（动作无法识别）。
    "sleep" 动作执行后返回 ok（不计入失败判定，与原 continue 等价）。
    分派顺序与原 if/elif 链一致（tap -> tap_text -> swipe -> long_press_drag
    -> input -> key -> sleep），dict 键序在 Python 3.7+ 有保证，故
    "一个动作 dict 同时含多个键" 的歧义行为与原来完全相同。
    """
    if "tap" in act:
        b = act["tap"]
        return _click(b, serial)
    if "tap_text" in act:
        return _click_by_text(act["tap_text"], act.get("index", 0), serial)
    if "swipe" in act:
        s = act["swipe"]
        return _swipe(s[0], s[1], s[2], s[3], int(act.get("duration", 300)), serial)
    if "long_press_drag" in act:
        cfg = act["long_press_drag"]
        return _long_press_drag(cfg["path"], int(cfg.get("hold_ms", 250)), serial)
    if "input" in act:
        return _input_text(act.get("bounds"), act["input"],
                           bool(act.get("clear", True)), None, serial)
    if "key" in act:
        return _press_key(int(act["key"]), "key{}".format(act["key"]), serial)
    if "sleep" in act:
        time.sleep(float(act["sleep"]))
        return ok({})
    return _UNRECOGNIZED


def _run_actions(actions: list, serial=None) -> SecResult:
    """按序执行动作列表。任一动作失败即返回 fail（不静默继续）。"""
    for i, act in enumerate(actions):
        try:
            r = _dispatch_action(act, i, serial)
        except Exception as e:
            return fail(f"第 {i + 1} 个动作异常: {e}")
        if r == _UNRECOGNIZED:
            # 原实现在此处直接 return，不套 "第 N 个动作失败" 外层消息
            return fail(f"第 {i + 1} 个动作无法识别: {list(act.keys())}")
        if not r.get("success"):
            return fail("第 {} 个动作失败: {}".format(i + 1, r.get("error")))
    return ok({"executed": len(actions)})


def _click_by_text(text, index=0, serial=None) -> SecResult:
    """按文本找节点并点击其中心（省掉「看截图估坐标」这一步）。"""
    r = _find_nodes(text, "contains", None, None, None, serial)
    if not r.get("success"):
        return fail(r.get("error") or "查找文本失败")
    nodes = (r.get("data") or {}).get("nodes") or []
    if not nodes:
        return fail(f"未找到文本 {text!r} 对应的可点击节点")
    if index >= len(nodes):
        return fail(f"文本 {text!r} 只命中 {len(nodes)} 个节点，取不到第 {index} 个")
    b = nodes[index].get("bounds")
    if not b:
        return fail(f"节点无 bounds，无法点击: {nodes[index]}")
    res = _click(b, serial)
    res.setdefault("data", {})["matched_text"] = text
    res["data"]["bounds"] = b
    return res
