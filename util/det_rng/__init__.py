"""
确定性随机数生成器（Deterministic RNG）—— Python 封装模块

基于 liboqs 的自定义 RNG 注册接口，通过 ctypes 调用 C 共享库 libdet_rng.so，
提供确定性随机数设置/恢复功能以及上下文管理器。

典型用法：:

    from util.det_rng import set_deterministic_rng, restore_default_rng, DeterministicRNGContext

    # 方式一：手动管理
    set_deterministic_rng(seed_bytes)
    # ... 执行密钥生成验证 ...
    restore_default_rng()

    # 方式二：上下文管理器（推荐）
    with DeterministicRNGContext(seed_bytes):
        # ... 此范围内的随机数完全由种子控制 ...
        pass
    # 退出上下文后自动恢复默认 RNG

注意：
    liboqs 的 RNG 是全局的，设置后所有后续操作（密钥生成、签名等）都会受影响。
    因此务必在使用后恢复默认 RNG，推荐使用上下文管理器自动完成。
"""

import ctypes
import logging
import os
from types import TracebackType
from typing import Optional, Type

logger = logging.getLogger(__name__)

# ================================================================
# 加载共享库
# ================================================================

_LIB_NAME = "libdet_rng.so"


def _find_library(name: str, search_dirs: list) -> str:
    """在指定目录列表中查找共享库"""
    for d in search_dirs:
        path = os.path.join(d, name)
        if os.path.isfile(path):
            return path
    return ""


def _resolve_liboqs() -> bool:
    """尝试在标准/常见路径下找到并预加载 liboqs 共享库

    libdet_rng.so 依赖于 liboqs，需先加载 liboqs 并标记 RTLD_GLOBAL
    以确保链接器能解析符号。
    """
    liboqs_names = ["liboqs.so.9", "liboqs.so"]

    # 搜索路径优先级
    search_dirs = [
        # LD_LIBRARY_PATH 中的路径
        *(os.environ.get("LD_LIBRARY_PATH", "").split(":")),
        # 常见安装位置
        "/home/dj/_oqs/lib",
        "/usr/local/lib",
        "/usr/lib",
        "/usr/lib/x86_64-linux-gnu",
    ]

    for name in liboqs_names:
        path = _find_library(name, search_dirs)
        if path:
            try:
                ctypes.CDLL(path, mode=ctypes.RTLD_GLOBAL)
                logger.debug("预加载 liboqs: %s", path)
                return True
            except OSError:
                continue
    return False


def _find_det_rng() -> str:
    """查找 libdet_rng.so 的路径

    查找顺序：
    1. 本模块所在目录（util/det_rng/）
    2. 项目根目录

    Raises:
        FileNotFoundError: 找不到共享库时抛出。
    """
    here = os.path.dirname(os.path.abspath(__file__))
    candidates = [
        os.path.join(here, _LIB_NAME),
    ]

    # 尝试从项目根目录查找（__file__ 向上三级）
    project_root = os.path.dirname(os.path.dirname(os.path.dirname(here)))
    if project_root != here:
        candidates.append(os.path.join(project_root, _LIB_NAME))

    for path in candidates:
        if os.path.isfile(path):
            logger.debug("找到共享库: %s", path)
            return path

    raise FileNotFoundError(
        f"找不到 {_LIB_NAME}。"
        f" 已搜索路径：{candidates}。"
        f" 请先编译共享库：cd util/det_rng && "
        f"gcc -shared -fPIC -I/usr/local/include -L/usr/local/lib "
        f"det_rng.c -loqs -o {_LIB_NAME}"
    )


# 预加载 liboqs（确保符号可被 libdet_rng.so 解析）
if not _resolve_liboqs():
    logger.warning("未找到 liboqs 共享库，请确保 LD_LIBRARY_PATH 包含 liboqs 路径")

# 加载共享库
_lib_path = _find_det_rng()
_lib = ctypes.cdll.LoadLibrary(_lib_path)

# ================================================================
# 设置函数参数类型和返回类型
# ================================================================

# void set_deterministic_rng(const uint8_t *seed, size_t seed_len)
_set_rng = _lib.set_deterministic_rng
_set_rng.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t]
_set_rng.restype = None

# void restore_default_rng(void)
_restore_rng = _lib.restore_default_rng
_restore_rng.argtypes = []
_restore_rng.restype = None

# ================================================================
# 公开接口
# ================================================================


def set_deterministic_rng(seed: bytes) -> None:
    """设置 liboqs 使用确定性随机数生成器

    注册后，所有 liboqs 内部的随机数请求（密钥生成等）都会基于该种子
    产生确定性输出。

    Args:
        seed: 种子数据（约定 32 字节，ML-DSA 标准种子长度）。
              传入 bytes，内部自动转换为 ctypes 指针。

    Raises:
        TypeError: seed 不是 bytes 类型。
    """
    if not isinstance(seed, bytes):
        raise TypeError(f"seed 必须是 bytes，收到 {type(seed).__name__}")

    seed_array = (ctypes.c_uint8 * len(seed)).from_buffer_copy(seed)
    _set_rng(seed_array, len(seed))
    logger.debug("确定性 RNG 已设置（种子 %d 字节）", len(seed))


def restore_default_rng() -> None:
    """恢复 liboqs 默认随机数生成器（系统随机源）

    应在每次确定性 RNG 使用完毕后立即调用，避免影响其他模块。
    """
    _restore_rng()
    logger.debug("已恢复默认 RNG（系统随机源）")


# ================================================================
# 上下文管理器
# ================================================================


class DeterministicRNGContext:
    """确定性 RNG 上下文管理器

    进入上下文时设置确定性 RNG，退出时自动恢复默认 RNG。
    即使上下文中抛出异常，退出时也会确保恢复。

    用法::

        with DeterministicRNGContext(seed_bytes):
            # 所有随机操作在此范围内是确定性的
            sig = oqs.Signature("ML-DSA-65")
            pubkey = sig.generate_keypair()  # 确定性输出
    """

    def __init__(self, seed: bytes) -> None:
        """初始化上下文

        Args:
            seed: 种子数据（约定 32 字节）。
        """
        self._seed = seed

    def __enter__(self) -> "DeterministicRNGContext":
        """进入上下文：设置确定性 RNG"""
        set_deterministic_rng(self._seed)
        return self

    def __exit__(
        self,
        exc_type: Optional[Type[BaseException]],
        exc_val: Optional[BaseException],
        exc_tb: Optional[TracebackType],
    ) -> None:
        """退出上下文：恢复默认 RNG"""
        restore_default_rng()
