# -*- coding: utf-8 -*-
"""config 门面契约测试（P4 模块边界清理）。

config 是被 _ConfigFacade 重写的模块对象（赋值双写到子模块），其读写语义
与"普通模块"不同，必须通过真实接口验证：
  - 门面物化的关键常量存在且类型正确（LOG_DIR 实际为 pathlib.Path）；
  - 同名赋值双写到子模块（paths/adb 内部读者看到新值）；
  - 子模块内部名可经门面转发读出；
  - 未知名读取抛 AttributeError（不静默返回 None）。

注意：不做任何落盘改写（授权目标配置属用户态数据，测试只读不改）。
"""
import unittest
from pathlib import Path

import secdroid.config as config


class TestConfigFacadeContract(unittest.TestCase):
    def test_top_level_constants_exist(self):
        self.assertIsInstance(config.ADB_SERIAL, (str, type(None)))
        self.assertIsInstance(config.ENCODINGS, (list, tuple))
        self.assertIsInstance(config.LOG_DIR, (str, Path))
        self.assertTrue(callable(config.ensure_dirs))

    def test_set_serial_propagates_to_submodule(self):
        old = config.ADB_SERIAL
        try:
            config.ADB_SERIAL = "secdroid-facade-test-serial"
            from secdroid.config import adb as _adb
            self.assertEqual(_adb.ADB_SERIAL, "secdroid-facade-test-serial")
            self.assertEqual(config.get_default_serial(), "secdroid-facade-test-serial")
        finally:
            config.ADB_SERIAL = old
        self.assertEqual(config.ADB_SERIAL, old)

    def test_unknown_attribute_read_raises(self):
        with self.assertRaises(AttributeError):
            _ = config.THIS_ATTRIBUTE_SHOULD_NOT_EXIST

    def test_submodule_names_are_forwarded(self):
        # 子模块内部名（非 __all__ 物化项）也应能经门面读到，避免两套门面语义
        from secdroid.config import network as _network
        self.assertEqual(config.MITM_LISTEN_PORT, _network.MITM_LISTEN_PORT)

    def test_targets_api_available(self):
        self.assertTrue(callable(config.load_target_config))
        self.assertTrue(callable(config.save_target_config))
        self.assertTrue(callable(config.set_authorized_target))


if __name__ == "__main__":
    unittest.main()
