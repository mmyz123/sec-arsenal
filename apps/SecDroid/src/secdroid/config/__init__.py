# -*- coding: utf-8 -*-
r"""
A2 论文架构专用 Android 漏洞挖掘底层底座 —— 全局配置包
=========================================================

S4：原 config.py 按职责拆分为子模块后，本文件作为**透明门面**统一重导出，
全部 `import config` 调用点（22 处）零改动：

  config/paths.py     项目根 / data 目录 / ensure_dirs / file_hashes / cleanup_data
  config/adb.py       超时·并发·serial·候选路径·root·编码·adb 路径解析
  config/network.py   mitm 监听·FastAPI 服务·auto_local_ip
  config/tools.py     Frida·jadx/fernflower/dex2jar/apktool/mitmdump 解析
  config/targets.py   已授权目标配置持久化（C8）

门面语义（与原单文件模块完全一致）：
  - 名称在导入期全部物化到本模块字典（普通属性访问 + mock.patch 友好）；
  - 写：`config.ADB_SERIAL = ...` 等赋值「双写」到对应子模块，
    保持 paths.ensure_dirs 等内部读者与门面读者一致；
  - 兜底：未物化名称按子模块顺序转发（PEP 562 __getattr__）。

所有配置项都可通过环境变量覆盖（前缀 A2_），例如：
    set A2_ADB_PATH=D:\soft\adb\adb.exe
    set A2_SERIAL=127.0.0.1:16384
    set A2_ROOT_MODE=su
"""
import sys
from types import ModuleType

from . import adb as _adb
from . import network as _network
from . import paths as _paths
from . import targets as _targets
from . import tools as _tools

_SUBS = (_paths, _adb, _network, _tools, _targets)

# 名称物化：普通属性访问零开销，且 mock.patch.object(config, X) 的
# is_local/delattr 语义与原单文件模块一致。
from .adb import (  # noqa: E402,F401
    ADB_CANDIDATE_PATHS,
    ADB_SERIAL,
    ADB_SLOW_TIMEOUT,
    ADB_TIMEOUT,
    EMULATOR_DEFAULT_PORTS,
    ENCODINGS,
    JOB_POOL_SIZE,
    LOGCAT_BUFFER_MAX_LINES,
    MAX_ADB_CONCURRENCY,
    MAX_CLEAR_KEYS,
    ROOT_MODE,
    SERVER_CONCURRENCY_LIMIT,
    SU_CMD,
    UI_DUMP_DEVICE_PATH,
    get_default_serial,
    resolve_adb_path,
    set_default_serial,
)
from .network import (  # noqa: E402,F401
    API_TOKEN,
    DEVICE_PROXY_HOST,
    MITM_LISTEN_HOST,
    MITM_LISTEN_PORT,
    SERVER_HOST,
    SERVER_PORT,
    auto_local_ip,
)
from .paths import (  # noqa: E402,F401
    BINARY_DUMP_DIR,
    DATA_DIR,
    LOG_DIR,
    PROJECT_ROOT,
    SCREENSHOT_DIR,
    STATIC_DIR,
    TRAFFIC_DIR,
    cleanup_data,
    ensure_dirs,
    file_hashes,
)
from .targets import (  # noqa: E402,F401
    load_target_config,
    save_target_config,
    set_authorized_target,
)
from .tools import (  # noqa: E402,F401
    DEX2JAR_PATH,
    FERNFLOWER_PATH,
    FRIDA_DEVICE_TIMEOUT,
    FRIDA_MAX_LOGS,
    FRIDA_WAIT_SECS,
    JADX_PATH,
    JADX_TIMEOUT,
    MAX_STRING_LITERALS,
    MAX_TEXT_RETURN_BYTES,
    VINEFLOWER_PATH,
    resolve_apktool_cmd,
    resolve_dex2jar_path,
    resolve_fernflower_path,
    resolve_jadx_path,
    resolve_mitmdump_cmd,
)

__all__ = sorted({n for sub in _SUBS for n in getattr(sub, "__all__", ())})


class _ConfigFacade(ModuleType):
    """双写门面：赋值同步到对应子模块，未物化名称兜底转发。"""

    def __setattr__(self, name: str, value) -> None:
        ModuleType.__setattr__(self, name, value)
        for sub in _SUBS:
            if name in vars(sub):
                setattr(sub, name, value)
                return

    def __getattr__(self, name: str):
        if name.startswith("__"):
            raise AttributeError(name)
        for sub in _SUBS:
            if name in vars(sub):
                return getattr(sub, name)
        raise AttributeError(f"module 'config' has no attribute {name!r}")

    def __dir__(self):
        return sorted(set(super().__dir__()) | set(__all__))


sys.modules[__name__].__class__ = _ConfigFacade
