# -*- coding: utf-8 -*-
"""P8-6：collection/traffic._get_traffic 拆阶段函数的回归测试。

重构前 _get_traffic 是单函数 18 分支（C901=18）：读侧游标快照、JSONL 增量解析、
缓存合并与截断、游标回写、条数上限、body 截断、文件缺失的两种结局全挤在一个函数里。
现在拆成：

  _snapshot_reader_state(serial)   持锁取 (path, offset, cache, running)
  _read_new_entries(path, ...)     游标之后的新增行 -> (new_entries, new_offset, cache)
  _save_reader_state(...)          持锁回写游标与缓存
  _apply_flow_limits(...)          B1 Token 优化：条数上限 + body 截断
  _no_traffic_result(...)          文件缺失：mitm 在跑 -> 空态成功；没跑 -> 失败
  _slot_key(serial)                serial -> 槽位 key（原内联在 _slot 里）

重要约束（本文件的 TestLockDiscipline 专门锁定）：
  _proc_lock 是**非重入**的 threading.Lock。_slot() 内部也要拿这把锁，所以
  _snapshot_reader_state / _save_reader_state 里绝不能再调 _slot()，只能直接
  访问 _pools[key]——否则同线程二次加锁直接死锁。

TestGetTrafficMatchesLegacy 内联复刻重构前实现作为等价性锚点。
"""
import json
import os
import tempfile
import threading
import unittest

from secdroid import config
from secdroid.collection import traffic as tr


def _entry(i, **extra):
    d = {"url": f"https://x.com/{i}", "method": "GET", "status": 200}
    d.update(extra)
    return d


def _write_jsonl(path, entries, mode="a"):
    with open(path, mode, encoding="utf-8") as fh:
        for e in entries:
            fh.write((e if isinstance(e, str) else json.dumps(e, ensure_ascii=False)) + "\n")


class _TrafficFixture:
    """把默认槽重置成"有一个 traffic_file、无进程"的干净状态。"""

    def __init__(self, path="", process=None):
        self.path = path
        self.process = process

    def __enter__(self):
        st = tr._slot()
        self._saved = {k: st[k] for k in ("traffic_file", "process", "key",
                                          "_read_offset", "_read_path", "_entries_cache")}
        st["traffic_file"] = self.path
        st["process"] = self.process
        st["key"] = ""
        st["_read_offset"] = 0
        st["_read_path"] = ""
        st["_entries_cache"] = []
        return st

    def __exit__(self, *exc):
        st = tr._slot()
        st.update(self._saved)
        return False


class _FakeProcess:
    """poll() 返回 None 表示仍在运行。"""

    def __init__(self, alive=True):
        self.alive = alive

    def poll(self):
        return None if self.alive else 0


class _LegacyGetTraffic:
    """重构前 _get_traffic 的逐字复刻（C901=18 的原形态）。"""

    def legacy_get_traffic(self, incremental, max_body_chars=None, max_flows=None,
                           serial=None):
        st = tr._slot(serial)
        with tr._proc_lock:
            path = st["traffic_file"]
            same = st["_read_path"] == path
            offset = st["_read_offset"] if same else 0
            cache = list(st["_entries_cache"]) if same else []
            st["_read_path"] = path
            running = st["process"] is not None and st["process"].poll() is None

        if not path or not os.path.isfile(path):
            if running:
                return tr.ok({"count": 0, "entries": [], "truncated": False,
                              "traffic_file": path, "running": True, "serial": st["key"],
                              "note": "尚无流量记录（模拟器代理未设置或 APP 未产生请求）"})
            return tr.fail(f"流量文件不存在且 mitmdump 未在运行：{path}（请先 proxy_start）")

        new_entries = []
        with open(path, encoding="utf-8", errors="replace") as f:
            if os.path.getsize(path) < offset:
                offset, cache = 0, []
            if offset:
                f.seek(offset)
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    new_entries.append(json.loads(line))
                except json.JSONDecodeError:
                    new_entries.append({"_raw_broken_line": line})
        new_offset = os.path.getsize(path)

        cache = cache + new_entries
        cache_truncated = len(cache) > config.FRIDA_MAX_LOGS
        if cache_truncated:
            cache = cache[-config.FRIDA_MAX_LOGS:]

        with tr._proc_lock:
            st["_read_offset"] = new_offset
            st["_entries_cache"] = cache

        entries = cache if not incremental else new_entries
        truncated = len(entries) > config.FRIDA_MAX_LOGS

        if max_flows:
            try:
                entries = entries[-max(1, int(max_flows)):]
            except (TypeError, ValueError):
                tr._log.debug("max_flows 参数非法(%r)，保留全部流量条目", max_flows)
        if max_body_chars:
            try:
                limit = max(1, int(max_body_chars))
            except (TypeError, ValueError):
                limit = 0
            if limit:
                for flow in entries:
                    if not isinstance(flow, dict):
                        continue
                    for field in ("req_body", "resp_body"):
                        val = flow.get(field)
                        if isinstance(val, str) and len(val) > limit:
                            flow[field] = val[:limit]
                            flow[field + "_truncated"] = True

        return tr.ok({"count": len(entries), "entries": entries[: config.FRIDA_MAX_LOGS],
                      "truncated": truncated or cache_truncated, "traffic_file": path,
                      "serial": st["key"],
                      "running": running})


class TestGetTrafficMatchesLegacy(_LegacyGetTraffic, unittest.TestCase):
    """以重构前实现为基准的逐例等价性。

    每个场景都从"干净槽状态"开始，跑 legacy 与新实现各一次并比对完整返回值，
    同时比对跑完后的槽内游标/缓存（读侧状态也是行为的一部分）。
    """

    def _run_pair(self, setup, process=None, **kwargs):
        """setup(path) 做前置写入；process 注入槽内子进程态。返回 (legacy_result, new_result)。"""
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "traffic.jsonl")
            setup(path)

            # 先跑新实现
            with _TrafficFixture(path=path, process=process):
                got = tr._get_traffic(**kwargs)
                got_state = self._reader_state()

            # 再跑 legacy（同样从干净状态开始）
            with _TrafficFixture(path=path, process=process):
                want = self.legacy_get_traffic(**kwargs)
                want_state = self._reader_state()

        self.assertEqual(got_state, want_state, "读侧游标/缓存状态不一致")
        return want, got

    @staticmethod
    def _reader_state():
        st = tr._slot()
        return {"offset": st["_read_offset"], "path": st["_read_path"],
                "cache_len": len(st["_entries_cache"]),
                "cache": list(st["_entries_cache"])}

    SCENARIOS = {
        "空文件": lambda p: open(p, "w", encoding="utf-8").close(),
        "单条": lambda p: _write_jsonl(p, [_entry(1)], mode="w"),
        "三条": lambda p: _write_jsonl(p, [_entry(i) for i in range(3)], mode="w"),
        "含坏行": lambda p: _write_jsonl(
            p, [_entry(1), "{not json", _entry(3)], mode="w"),
        "含空行": lambda p: open(p, "w", encoding="utf-8").write(
            json.dumps(_entry(1)) + "\n\n\n" + json.dumps(_entry(2)) + "\n"),
        "含非dict条目": lambda p: _write_jsonl(p, [123, "str", _entry(1)], mode="w"),
        "超缓存上限": lambda p: _write_jsonl(
            p, [_entry(i) for i in range(config.FRIDA_MAX_LOGS + 5)], mode="w"),
    }

    def test_full_mode_equivalent(self):
        for label, setup in self.SCENARIOS.items():
            for max_flows, max_body in [(None, None), (2, None), (0, None),
                                        ("bad", None), (None, 5), (None, "bad")]:
                with self.subTest(case=label, max_flows=max_flows, max_body=max_body):
                    want, got = self._run_pair(setup, incremental=False,
                                               max_flows=max_flows,
                                               max_body_chars=max_body)
                    self.assertEqual(got, want)

    def test_incremental_mode_equivalent(self):
        for label, setup in self.SCENARIOS.items():
            with self.subTest(case=label):
                want, got = self._run_pair(setup, incremental=True)
                self.assertEqual(got, want)

    def test_two_calls_incremental_then_full(self):
        """先增量再全量再增量（无新增）：游标与缓存跨调用传递。"""
        def setup(p):
            _write_jsonl(p, [_entry(i) for i in range(3)], mode="w")

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "t.jsonl")
            setup(path)
            results = {}
            for fn in ("legacy", "new"):
                with _TrafficFixture(path=path):
                    fn_get = self.legacy_get_traffic if fn == "legacy" else tr._get_traffic
                    r1 = fn_get(True)       # 首次增量：3 条
                    r2 = fn_get(False)      # 全量：走缓存，仍是 3 条
                    r3 = fn_get(True)       # 无新增 -> 空
                    results[fn] = (r1, r2, r3, self._reader_state())
            self.assertEqual(results["new"], results["legacy"])

    def test_append_between_calls_equivalent(self):
        """两次调用之间追加新行：增量只返回新增。

        setup 必须在每轮迭代内重跑——legacy 那轮会往文件里追加内容，
        若只在循环外写一次，new 那轮的起点文件就与 legacy 不同了。
        """
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "t.jsonl")
            results = {}
            for fn in ("legacy", "new"):
                _write_jsonl(path, [_entry(1)], mode="w")   # 每轮重置文件
                with _TrafficFixture(path=path):
                    fn_get = self.legacy_get_traffic if fn == "legacy" else tr._get_traffic
                    first = fn_get(True)
                    _write_jsonl(path, [_entry(2), _entry(3)])
                    second = fn_get(True)
                    third = fn_get(False)
                    results[fn] = (first, second, third, self._reader_state())
            self.assertEqual(results["new"], results["legacy"])

    def test_truncated_file_equivalent(self):
        """文件被截断（size < offset）时从头重读。"""
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "t.jsonl")
            results = {}
            for fn in ("legacy", "new"):
                # 每轮重置成 20 条的长文件（legacy 那轮会把它截断重建）
                _write_jsonl(path, [_entry(i, blob="x" * 200) for i in range(20)],
                             mode="w")
                with _TrafficFixture(path=path):
                    fn_get = self.legacy_get_traffic if fn == "legacy" else tr._get_traffic
                    _r1 = fn_get(True)
                    # 截断重建：写入更短内容
                    _write_jsonl(path, [_entry(99)], mode="w")
                    r2 = fn_get(True)
                    results[fn] = (r2, self._reader_state())
            self.assertEqual(results["new"], results["legacy"])

    def test_missing_file_equivalent(self):
        """文件缺失时的两种结局：mitm 在跑 -> 空态成功；没跑/已退出 -> 失败。"""
        for process in (None, _FakeProcess(alive=True), _FakeProcess(alive=False)):
            with self.subTest(process=type(process).__name__):
                want, got = self._run_pair(lambda p: None, process=process,
                                           incremental=False)
                self.assertEqual(got, want)

    def test_missing_path_and_no_process(self):
        want, got = self._run_pair(lambda p: None, incremental=True)
        self.assertEqual(got, want)


class TestGetTrafficBehaviour(unittest.TestCase):
    """可读行为断言（不依赖 legacy 复刻）。"""

    def test_no_file_and_not_running_fails(self):
        with _TrafficFixture(path=""):
            r = tr._get_traffic(False)
        self.assertFalse(r["success"])
        self.assertIn("proxy_start", r["error"])

    def test_no_file_but_running_is_empty_success(self):
        with _TrafficFixture(path="", process=_FakeProcess(True)):
            r = tr._get_traffic(False)
        self.assertTrue(r["success"], r.get("error"))
        self.assertEqual(r["data"]["count"], 0)
        self.assertTrue(r["data"]["running"])
        self.assertIn("note", r["data"])

    def test_count_and_truncated(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "t.jsonl")
            _write_jsonl(path, [_entry(i) for i in range(3)], mode="w")
            with _TrafficFixture(path=path):
                r = tr._get_traffic(False)
        self.assertEqual(r["data"]["count"], 3)
        self.assertFalse(r["data"]["truncated"])

    def test_broken_line_kept_as_raw(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "t.jsonl")
            _write_jsonl(path, [_entry(1), "{oops"], mode="w")
            with _TrafficFixture(path=path):
                r = tr._get_traffic(False)
        self.assertEqual(r["data"]["count"], 2)
        self.assertIn("_raw_broken_line", r["data"]["entries"][1])

    def test_max_flows_keeps_tail(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "t.jsonl")
            _write_jsonl(path, [_entry(i) for i in range(10)], mode="w")
            with _TrafficFixture(path=path):
                r = tr._get_traffic(False, max_flows=3)
        self.assertEqual(r["data"]["count"], 3)
        self.assertEqual([e["url"] for e in r["data"]["entries"]],
                         ["https://x.com/7", "https://x.com/8", "https://x.com/9"])

    def test_max_body_chars_truncates_and_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "t.jsonl")
            _write_jsonl(path, [_entry(1, req_body="a" * 50, resp_body="b" * 50)], mode="w")
            with _TrafficFixture(path=path):
                r = tr._get_traffic(False, max_body_chars=10)
        flow = r["data"]["entries"][0]
        self.assertEqual(flow["req_body"], "a" * 10)
        self.assertTrue(flow["req_body_truncated"])
        self.assertEqual(flow["resp_body"], "b" * 10)
        self.assertTrue(flow["resp_body_truncated"])

    def test_max_body_chars_not_truncating_short_body(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "t.jsonl")
            _write_jsonl(path, [_entry(1, req_body="short")], mode="w")
            with _TrafficFixture(path=path):
                r = tr._get_traffic(False, max_body_chars=100)
        self.assertEqual(r["data"]["entries"][0]["req_body"], "short")
        self.assertNotIn("req_body_truncated", r["data"]["entries"][0])

    def test_incremental_returns_only_new(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "t.jsonl")
            _write_jsonl(path, [_entry(1)], mode="w")
            with _TrafficFixture(path=path):
                first = tr._get_traffic(True)
                _write_jsonl(path, [_entry(2)])
                second = tr._get_traffic(True)
                full = tr._get_traffic(False)
        self.assertEqual(first["data"]["count"], 1)
        self.assertEqual(second["data"]["count"], 1)
        # 增量第二次只返回游标之后新增的那条
        self.assertEqual(second["data"]["entries"][0]["url"], "https://x.com/2")
        # 全量走缓存，两条都在
        self.assertEqual(full["data"]["count"], 2)

    def test_traffic_file_and_serial_in_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "t.jsonl")
            _write_jsonl(path, [_entry(1)], mode="w")
            with _TrafficFixture(path=path):
                r = tr._get_traffic(False)
        self.assertEqual(r["data"]["traffic_file"], path)
        self.assertEqual(r["data"]["serial"], "")
        self.assertFalse(r["data"]["running"])


class TestApplyFlowLimits(unittest.TestCase):
    def test_no_limits_returns_same(self):
        entries = [_entry(1), "not-a-dict"]
        self.assertEqual(tr._apply_flow_limits(entries, None, None), entries)

    def test_max_flows_invalid_keeps_all(self):
        entries = [_entry(i) for i in range(5)]
        for bad in ("abc", [], object(), 0):
            with self.subTest(max_flows=bad):
                # 0 是 falsy -> 直接跳过；其余非法值走异常分支
                self.assertEqual(len(tr._apply_flow_limits(entries, bad, None)), 5)

    def test_max_flows_coerced(self):
        entries = [_entry(i) for i in range(5)]
        self.assertEqual(len(tr._apply_flow_limits(entries, "3", None)), 3)
        self.assertEqual(len(tr._apply_flow_limits(entries, 2.7, None)), 2)
        # 负数被 max(1, ...) 抬到 1
        self.assertEqual(len(tr._apply_flow_limits(entries, -5, None)), 1)

    def test_body_limit_invalid_is_noop(self):
        entries = [{"req_body": "a" * 100}]
        for bad in ("abc", [], object()):
            with self.subTest(max_body_chars=bad):
                got = tr._apply_flow_limits(entries, None, bad)
                self.assertEqual(got[0]["req_body"], "a" * 100)

    def test_body_limit_zero_is_noop(self):
        entries = [{"req_body": "a" * 100}]
        self.assertEqual(tr._apply_flow_limits(entries, None, 0)[0]["req_body"], "a" * 100)

    def test_non_dict_entries_skipped(self):
        entries = ["text", 42, None, {"req_body": "a" * 100}]
        tr._apply_flow_limits(entries, None, 10)
        self.assertEqual(entries[0], "text")
        self.assertEqual(entries[3]["req_body"], "a" * 10)

    def test_missing_body_fields_untouched(self):
        entries = [{"url": "x"}]
        tr._apply_flow_limits(entries, None, 5)
        self.assertEqual(entries[0], {"url": "x"})

    def test_max_flows_zero_is_noop(self):
        entries = [_entry(i) for i in range(5)]
        self.assertEqual(len(tr._apply_flow_limits(entries, 0, None)), 5)


class TestReadNewEntries(unittest.TestCase):
    def test_reads_from_offset(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "t.jsonl")
            _write_jsonl(path, [_entry(1), _entry(2)], mode="w")
            offset = os.path.getsize(path)
            _write_jsonl(path, [_entry(3)])
            expected_offset = os.path.getsize(path)   # 追加后的末尾字节偏移
            entries, new_offset, cache = tr._read_new_entries(path, offset, ["old"])
            self.assertEqual(new_offset, expected_offset)
        self.assertEqual([e["url"] for e in entries], ["https://x.com/3"])
        self.assertEqual(cache, ["old"])

    def test_offset_zero_reads_all(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "t.jsonl")
            _write_jsonl(path, [_entry(1), _entry(2)], mode="w")
            entries, _off, cache = tr._read_new_entries(path, 0, ["stale"])
        self.assertEqual(len(entries), 2)
        self.assertEqual(cache, ["stale"])

    def test_offset_beyond_size_resets(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "t.jsonl")
            _write_jsonl(path, [_entry(1)], mode="w")
            entries, _off, cache = tr._read_new_entries(path, 10 ** 6, ["stale"])
        self.assertEqual(len(entries), 1)
        self.assertEqual(cache, [])     # 文件被截断 -> 缓存也清空

    def test_blank_lines_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "t.jsonl")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("\n  \n" + json.dumps(_entry(1)) + "\n\n")
            entries, _off, _c = tr._read_new_entries(path, 0, [])
        self.assertEqual(len(entries), 1)

    def test_partial_json_kept_raw(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "t.jsonl")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write('{"url": "x"' + "\n")
            entries, _off, _c = tr._read_new_entries(path, 0, [])
        self.assertEqual(entries, [{"_raw_broken_line": '{"url": "x"'}])


class TestLockDiscipline(unittest.TestCase):
    """_proc_lock 非重入：读侧状态函数不得在持锁时调 _slot()。"""

    def test_slot_key_matches_slot(self):
        for serial in (None, "", "  ", "abc", " abc "):
            with self.subTest(serial=serial):
                self.assertEqual(tr._slot_key(serial), tr._slot(serial)["key"])

    def test_snapshot_does_not_reenter_lock(self):
        """在持锁状态下调用 _snapshot_reader_state 会死锁——用超时检测。"""
        done = []

        def worker():
            done.append(tr._snapshot_reader_state(None))

        t = threading.Thread(target=worker, daemon=True)
        t.start()
        t.join(timeout=5)
        self.assertFalse(t.is_alive(), "_snapshot_reader_state 似乎重入了 _proc_lock")
        self.assertEqual(len(done[0]), 4)

    def test_save_does_not_reenter_lock(self):
        done = []

        def worker():
            tr._save_reader_state(0, [], None)
            done.append(True)

        t = threading.Thread(target=worker, daemon=True)
        t.start()
        t.join(timeout=5)
        self.assertFalse(t.is_alive(), "_save_reader_state 似乎重入了 _proc_lock")
        self.assertEqual(done, [True])

    def test_slot_key_used_by_slot_itself(self):
        """_slot() 内部改用 _slot_key()，两者不可能漂移。"""
        self.assertEqual(tr._slot("dev1")["key"], "dev1")
        self.assertEqual(tr._slot_key("dev1"), "dev1")


if __name__ == "__main__":
    unittest.main()
