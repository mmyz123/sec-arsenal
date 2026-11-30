# -*- coding: utf-8 -*-
"""P8-3：collection/backup._parse_ab 拆阶段函数的回归测试。

重构前 _parse_ab 是单函数 16 分支（C901=16），还内嵌了一个 _ZlibStream 类
（每次调用重建一次，且无闭包依赖，纯属占用函数体积）。现在拆成：

  _ZlibStream                模块级增量解压 fileobj（原为函数内嵌类）
  _read_ab_header(fh)        头部 4 行 -> (header, err)
  _scan_ab_members(fh, ...)  tar stream 顺序扫描 -> (info_update, note)
  _parse_ab                  仅做编排：打开/头解析/加密短路/成员扫描/收尾

常量化：_AB_MAGIC / _AB_HEADER_LINES / _AB_READLINE_LIMIT。

TestParseAbMatchesLegacy 内联复刻重构前实现作为等价性锚点。
"""
import io
import os
import tarfile
import tempfile
import unittest
import zlib

from secdroid.collection import backup as bk


def _make_ab(compression="1", encryption="none", payload=b"", header_extra=b""):
    """构造一个 .ab 文件字节：4 行头 + （可选）zlib 压缩的 tar 载荷。"""
    head = (b"ANDROID BACKUP\n" + b"5\n" + compression.encode() + b"\n"
            + encryption.encode() + b"\n")
    if header_extra:
        head += header_extra
    if compression == "1" and payload:
        return head + zlib.compress(payload)
    return head + payload


def _make_tar(members):
    """把 [(name, bytes), ...] 打成 tar 字节（uncompressed）。"""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class _LegacyParseAb:
    """重构前 _parse_ab 的逐字复刻（C901=16 的原形态）。"""

    def legacy_parse_ab(self, ab_path, max_members=200):
        import tarfile as _tarfile

        class _ZlibStream:
            __slots__ = ("_buf", "_dec", "_fh")

            def __init__(self, fh):
                self._dec = zlib.decompressobj()
                self._fh = fh
                self._buf = bytearray()

            def read(self, n=-1):
                while n < 0 or len(self._buf) < n:
                    chunk = self._fh.read(1 << 20)
                    if not chunk:
                        break
                    self._buf += self._dec.decompress(chunk)
                if n < 0 or n > len(self._buf):
                    out = bytes(self._buf)
                    self._buf.clear()
                    return out
                out = bytes(self._buf[:n])
                del self._buf[:n]
                return out

        try:
            fh = open(ab_path, "rb")
        except OSError as e:
            return {"valid": False, "note": f"备份文件不可读: {e}"}
        try:
            first = fh.readline(1 << 16)
            if not first.startswith(b"ANDROID BACKUP"):
                return {"valid": False, "note": "非 ab 格式（备份被设备拒绝或未生成）"}
            lines = [first]
            for _ in range(3):
                line = fh.readline(1 << 16)
                if not line:
                    break
                lines.append(line)
            if len(lines) < 4:
                return {"valid": False, "note": "ab 头不完整"}
            header = [l.rstrip(b"\n").decode("ascii", "replace") for l in lines[:4]]
            info = {"valid": True, "magic": header[0], "version": header[1],
                    "compression": header[2], "encryption": header[3],
                    "members": [], "member_count": 0}
            if header[3] != "none":
                info["note"] = "备份已加密（用户设置了加密密码），本层不解密"
                return info
            try:
                stream = _ZlibStream(fh) if header[2] == "1" else fh
                with _tarfile.open(fileobj=stream, mode="r|*") as tf:
                    names = []
                    count = 0
                    total = 0
                    for member in tf:
                        count += 1
                        total += member.size
                        if len(names) < max_members:
                            names.append(member.name)
                info["members"] = names
                info["member_count"] = count
                info["total_size_bytes"] = total
            except zlib.error as e:
                info["note"] = f"解压失败（可能是空备份/受限备份）: {e}"
            except (_tarfile.TarError, EOFError, OSError) as e:
                info["note"] = f"tar 解析失败（可能是空备份）: {e}"
            return info
        finally:
            fh.close()


class TestParseAbMatchesLegacy(_LegacyParseAb, unittest.TestCase):
    """以重构前实现为基准的逐例等价性。"""

    def _ab(self, tmp, data, name="t.ab"):
        path = os.path.join(tmp, name)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def test_equivalent_to_legacy(self):
        tar3 = _make_tar([(f"files/f{i}.dat", b"x" * (i + 1)) for i in range(3)])
        big_tar = _make_tar([(f"big/f{i}.dat", b"y" * 10) for i in range(50)])
        cases = {
            "空文件": b"",
            "只有magic": b"ANDROID BACKUP\n",
            "两行": b"ANDROID BACKUP\n5\n",
            "三行": b"ANDROID BACKUP\n5\n1\n",
            "magic不对": b"SOMETHING ELSE\n5\n1\nnone\n",
            "magic是前缀": b"ANDROID BACKUPX\n5\n1\nnone\n",
            "已加密": _make_ab(encryption="AES-256", payload=tar3),
            "已加密但无载荷": _make_ab(encryption="password"),
            "未压缩有载荷": _make_ab(compression="0", payload=tar3),
            "压缩有载荷": _make_ab(compression="1", payload=tar3),
            "压缩空载荷": _make_ab(compression="1", payload=b""),
            "未压缩空载荷": _make_ab(compression="0", payload=b""),
            "压缩但载荷非tar": _make_ab(compression="1", payload=b"not-a-tar"),
            "未压缩但载荷非tar": _make_ab(compression="0", payload=b"not-a-tar"),
            "压缩但载荷是坏zlib": b"ANDROID BACKUP\n5\n1\nnone\n" + b"\x01\x02\x03garbage",
            "头多一行": _make_ab(compression="1", payload=tar3, header_extra=b"extra\n"),
            "大成员数": _make_ab(compression="1", payload=big_tar),
        }
        with tempfile.TemporaryDirectory() as tmp:
            for label, data in cases.items():
                for mm in (0, 3, 200):
                    with self.subTest(case=label, max_members=mm):
                        path = self._ab(tmp, data, name=f"{abs(hash(label))}.ab")
                        self.assertEqual(bk._parse_ab(path, mm),
                                         self.legacy_parse_ab(path, mm))

    def test_nonexistent_file_matches_legacy(self):
        path = os.path.join(os.getcwd(), "definitely", "missing.ab")
        self.assertEqual(bk._parse_ab(path), self.legacy_parse_ab(path))


class TestParseAbBehaviour(unittest.TestCase):
    """可读行为断言（不依赖 legacy 复刻）。"""

    def _ab(self, tmp, data):
        path = os.path.join(tmp, "t.ab")
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def test_missing_file(self):
        r = bk._parse_ab(os.path.join(os.getcwd(), "nope", "x.ab"))
        self.assertFalse(r["valid"])
        self.assertIn("备份文件不可读", r["note"])

    def test_not_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = bk._parse_ab(self._ab(tmp, b"PK\x03\x04 not a backup"))
        self.assertFalse(r["valid"])
        self.assertIn("非 ab 格式", r["note"])

    def test_truncated_header(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = bk._parse_ab(self._ab(tmp, b"ANDROID BACKUP\n5\n"))
        self.assertFalse(r["valid"])
        self.assertEqual(r["note"], "ab 头不完整")

    def test_encrypted_short_circuits(self):
        tar = _make_tar([("a.txt", b"data")])
        with tempfile.TemporaryDirectory() as tmp:
            r = bk._parse_ab(self._ab(tmp, _make_ab(encryption="password", payload=tar)))
        self.assertTrue(r["valid"])
        self.assertEqual(r["encryption"], "password")
        self.assertEqual(r["members"], [])
        self.assertNotIn("total_size_bytes", r)
        self.assertIn("不解密", r["note"])

    def test_header_fields_populated(self):
        tar = _make_tar([("a.txt", b"abcd")])
        with tempfile.TemporaryDirectory() as tmp:
            r = bk._parse_ab(self._ab(tmp, _make_ab(payload=tar)))
        self.assertEqual(r["magic"], "ANDROID BACKUP")
        self.assertEqual(r["version"], "5")
        self.assertEqual(r["compression"], "1")
        self.assertEqual(r["encryption"], "none")

    def test_members_and_sizes(self):
        tar = _make_tar([("files/0.dat", b"aa"), ("files/1.dat", b"bbb")])
        with tempfile.TemporaryDirectory() as tmp:
            r = bk._parse_ab(self._ab(tmp, _make_ab(payload=tar)))
        self.assertEqual(r["members"], ["files/0.dat", "files/1.dat"])
        self.assertEqual(r["member_count"], 2)
        self.assertEqual(r["total_size_bytes"], 5)

    def test_max_members_caps_list_but_not_count(self):
        tar = _make_tar([(f"f{i}.dat", b"z") for i in range(10)])
        with tempfile.TemporaryDirectory() as tmp:
            r = bk._parse_ab(self._ab(tmp, _make_ab(payload=tar)), max_members=4)
        self.assertEqual(len(r["members"]), 4)
        self.assertEqual(r["member_count"], 10)
        self.assertEqual(r["total_size_bytes"], 10)

    def test_max_members_zero_keeps_none(self):
        tar = _make_tar([("a.txt", b"data")])
        with tempfile.TemporaryDirectory() as tmp:
            r = bk._parse_ab(self._ab(tmp, _make_ab(payload=tar)), max_members=0)
        self.assertEqual(r["members"], [])
        self.assertEqual(r["member_count"], 1)

    def test_uncompressed_payload(self):
        tar = _make_tar([("a.txt", b"hello")])
        with tempfile.TemporaryDirectory() as tmp:
            r = bk._parse_ab(self._ab(tmp, _make_ab(compression="0", payload=tar)))
        self.assertEqual(r["members"], ["a.txt"])
        self.assertEqual(r["total_size_bytes"], 5)

    def test_bad_zlib_note(self):
        data = b"ANDROID BACKUP\n5\n1\nnone\n" + b"garbage-not-zlib"
        with tempfile.TemporaryDirectory() as tmp:
            r = bk._parse_ab(self._ab(tmp, data))
        self.assertTrue(r["valid"])
        self.assertIn("解压失败", r["note"])
        self.assertEqual(r["member_count"], 0)

    def test_non_tar_payload_note(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = bk._parse_ab(self._ab(tmp, _make_ab(compression="0", payload=b"hello")))
        self.assertTrue(r["valid"])
        self.assertIn("tar 解析失败", r["note"])

    def test_empty_compressed_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = bk._parse_ab(self._ab(tmp, _make_ab(compression="1", payload=b"")))
        self.assertTrue(r["valid"])
        self.assertEqual(r["member_count"], 0)
        self.assertNotIn("total_size_bytes", r)

    def test_keys_present_for_success(self):
        tar = _make_tar([("a.txt", b"b")])
        with tempfile.TemporaryDirectory() as tmp:
            r = bk._parse_ab(self._ab(tmp, _make_ab(payload=tar)))
        self.assertEqual(set(r), {"valid", "magic", "version", "compression",
                                  "encryption", "members", "member_count",
                                  "total_size_bytes"})


class TestReadAbHeader(unittest.TestCase):
    def test_good_header(self):
        fh = io.BytesIO(b"ANDROID BACKUP\n5\n1\nnone\npayload")
        header, err = bk._read_ab_header(fh)
        self.assertIsNone(err)
        self.assertEqual(header, ["ANDROID BACKUP", "5", "1", "none"])

    def test_bad_magic(self):
        fh = io.BytesIO(b"NOPE\n5\n1\nnone\n")
        self.assertIsNone(bk._read_ab_header(fh)[0])
        self.assertFalse(bk._read_ab_header(fh)[1]["valid"])

    def test_truncated(self):
        fh = io.BytesIO(b"ANDROID BACKUP\n5\n")
        header, err = bk._read_ab_header(fh)
        self.assertIsNone(header)
        self.assertEqual(err["note"], "ab 头不完整")

    def test_constants(self):
        self.assertEqual(bk._AB_MAGIC, b"ANDROID BACKUP")
        self.assertEqual(bk._AB_HEADER_LINES, 4)


class TestZlibStream(unittest.TestCase):
    def test_streaming_matches_decompress(self):
        payload = os.urandom(3 << 20)
        blob = zlib.compress(payload)
        fh = io.BytesIO(blob)
        stream = bk._ZlibStream(fh)
        got = b""
        while True:
            chunk = stream.read(1 << 16)
            if not chunk:
                break
            got += chunk
        self.assertEqual(got, payload)

    def test_partial_reads(self):
        payload = b"A" * 5000 + b"B" * 5000
        stream = bk._ZlibStream(io.BytesIO(zlib.compress(payload)))
        got = b""
        while True:
            chunk = stream.read(777)
            if not chunk:
                break
            got += chunk
        self.assertEqual(got, payload)

    def test_read_all_at_once(self):
        payload = b"xyz" * 1000
        stream = bk._ZlibStream(io.BytesIO(zlib.compress(payload)))
        self.assertEqual(stream.read(-1), payload)
        self.assertEqual(stream.read(-1), b"")

    def test_truncated_stream_yields_partial_data(self):
        """zlib 截断流不抛异常：decompressobj 返回已完成部分，EOF 处自然收尾。

        真正的解压失败（坏字节）会抛 zlib.error，这层由 _scan_ab_members 接住。
        """
        payload = os.urandom(1 << 20)
        blob = zlib.compress(payload)
        stream = bk._ZlibStream(io.BytesIO(blob[:len(blob) // 2]))
        got = stream.read(-1)
        self.assertGreater(len(got), 0)
        self.assertLess(len(got), len(payload))
        self.assertEqual(got, payload[:len(got)])


if __name__ == "__main__":
    unittest.main()
