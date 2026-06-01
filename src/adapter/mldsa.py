"""ML-DSA 算法适配器实现（双后端：crsyspqc → liboqs）"""

import logging
import time
from typing import Dict, Optional

from src.adapter.base import SignatureAdapter
from src.models import TestCase, VerificationResult
from src.exceptions import AlgorithmNotSupportedError, LibraryError

logger = logging.getLogger(__name__)


# ── 算法标识映射 ────────────────────────────────────────────

# 统一算法标识 → crsyspqc Alg 代码
CRSYS_ALG_MAP = {}

# 统一算法标识 → liboqs 名称
LIBOQS_ALG_MAP = {
    "ML-DSA-44": "ML-DSA-44",
    "ML-DSA-65": "ML-DSA-65",
    "ML-DSA-87": "ML-DSA-87",
}


def _try_import_crsyspqc():
    """尝试导入 crsyspqc，失败返回 None"""
    try:
        import crsyspqc
        # 检查本地库是否可用
        _ = crsyspqc.General.version()
        return crsyspqc
    except Exception:
        return None


def _try_import_liboqs():
    """尝试导入 liboqs-python，失败返回 None"""
    try:
        import oqs
        _ = oqs.Signature("ML-DSA-65")
        _.free()
        return oqs
    except Exception:
        return None


# ── 全局探测可用后端 ─────────────────────────────────────────

CRSYS_MODULE = _try_import_crsyspqc()
LIBOQS_MODULE = _try_import_liboqs()


class MLDSAAdapter(SignatureAdapter):
    """ML-DSA (FIPS 204) 签名验证适配器

    双后端设计：
      1. crsyspqc（优先）— 支持预哈希模式和确定性验证
      2. liboqs-python（回退）— 仅标准模式，预哈希模式返回技术性不通过

    调试模式下尝试输出中间值（取决于后端能力）。
    """

    ALGORITHM_MAP = {
        "ML-DSA-44": "ML-DSA-44",
        "ML-DSA-44-PREHASH": "ML-DSA-44",
        "ML-DSA-65": "ML-DSA-65",
        "ML-DSA-65-PREHASH": "ML-DSA-65",
        "ML-DSA-87": "ML-DSA-87",
        "ML-DSA-87-PREHASH": "ML-DSA-87",
    }

    # crsyspqc 算法常量
    _CRSYS_DSA_ALGS = {
        "ML-DSA-44": 0x20,
        "ML-DSA-65": 0x21,
        "ML-DSA-87": 0x22,
    }

    def __init__(self, algorithm: str):
        """
        Args:
            algorithm: 算法标识，如 "ML-DSA-65"。

        Raises:
            AlgorithmNotSupportedError: 不支持的算法。
        """
        algo_upper = algorithm.upper()
        if algo_upper not in self.ALGORITHM_MAP:
            raise AlgorithmNotSupportedError(f"不支持的算法: {algorithm}")

        self._algorithm = algorithm
        self._is_prehash = algo_upper.endswith("-PREHASH")
        self._base_algo = self.ALGORITHM_MAP.get(algo_upper, algo_upper)

        # 选择后端
        self._use_crsyspqc = CRSYS_MODULE is not None
        self._backend_name = "crsyspqc" if self._use_crsyspqc else "liboqs"

        if not self._use_crsyspqc and LIBOQS_MODULE is None:
            logger.warning("无可用的算法后端（crsyspqc 和 liboqs 均不可用）")

    # ── 公共方法 ─────────────────────────────────────────────

    def verify(self, test_case: TestCase, debug: bool = False) -> VerificationResult:
        """
        执行 ML-DSA 签名验证。

        使用 crsyspqc（优先）或 liboqs（回退）后端。

        Args:
            test_case: 测试用例。
            debug: 是否返回中间值。

        Returns:
            VerificationResult: 验证结果。
        """
        if self._use_crsyspqc:
            return self._verify_crsyspqc(test_case, debug)
        else:
            return self._verify_liboqs(test_case, debug)

    # ── crsyspqc 后端 ────────────────────────────────────────

    def _verify_crsyspqc(self, test_case: TestCase,
                          debug: bool = False) -> VerificationResult:
        """使用 crsyspqc 后端验证"""
        start = time.monotonic()
        import crsyspqc

        alg_code = self._CRSYS_DSA_ALGS[self._base_algo]

        try:
            if self._is_prehash:
                # crsyspqc 支持预哈希模式
                # 使用 SHAKE256/512 作为默认预哈希算法
                is_valid = crsyspqc.Dsa.verify_prehash(
                    alg_code,
                    test_case.signature,
                    test_case.message,
                    crsyspqc.Dsa.PreHashAlg.SHAKE256_512,
                    test_case.public_key,
                )
            else:
                # 标准模式，开启确定性选项
                opts = crsyspqc.Dsa.SigOpts.DETERMINISTIC
                is_valid = crsyspqc.Dsa.verify(
                    alg_code,
                    test_case.signature,
                    test_case.message,
                    test_case.public_key,
                    opts=opts,
                )

            technical = False
            failure_reason = ""
            detail_location = ""

        except crsyspqc.Error as e:
            error_code = e.args[0] if e.args else 0
            is_valid = False
            technical = True
            failure_reason = "LE_VERIFY_API_CALL"
            detail_location = f"crsyspqc 错误(#{error_code}): {e}"
            logger.warning(detail_location)

        elapsed = (time.monotonic() - start) * 1000

        # 调试中间值
        intermediate: Dict = {}
        if debug:
            intermediate = self._extract_intermediate_values_crsyspqc()
            logger.debug("crsyspqc 后端验证完成（调试模式）")

        return VerificationResult(
            is_valid=is_valid,
            technical_failure=technical,
            failure_reason=failure_reason,
            detail_location=detail_location,
            intermediate_values=intermediate,
            elapsed_ms=round(elapsed, 2),
        )

    # ── liboqs 后端（回退） ──────────────────────────────────

    def _verify_liboqs(self, test_case: TestCase,
                        debug: bool = False) -> VerificationResult:
        """使用 liboqs-python 后端验证（回退方案）"""
        start = time.monotonic()

        # 预哈希模式：liboqs 不支持
        if self._is_prehash:
            elapsed = (time.monotonic() - start) * 1000
            return VerificationResult(
                is_valid=False,
                technical_failure=True,
                failure_reason="US_PREHASH_MODE",
                detail_location="liboqs 后端不支持预哈希模式",
                intermediate_values={},
                elapsed_ms=elapsed,
            )

        import oqs

        try:
            sig = oqs.Signature(self._base_algo)
        except Exception as e:
            elapsed = (time.monotonic() - start) * 1000
            detail = f"算法 {self._base_algo} 创建失败: {e}"
            logger.warning(detail)
            return VerificationResult(
                is_valid=False,
                technical_failure=True,
                failure_reason="LE_CONTEXT_CREATE",
                detail_location=detail,
                intermediate_values={},
                elapsed_ms=elapsed,
            )

        try:
            is_valid = sig.verify(
                test_case.message,
                test_case.signature,
                test_case.public_key,
            )
            technical = False
            failure_reason = ""
            detail_location = ""
        except Exception as e:
            is_valid = False
            technical = True
            failure_reason = "LE_VERIFY_API_CALL"
            detail_location = f"liboqs verify 异常: {e}"
            logger.warning(detail_location)
        finally:
            try:
                sig.free()
            except Exception:
                pass

        elapsed = (time.monotonic() - start) * 1000

        intermediate: Dict = {}
        if debug:
            intermediate = self._extract_intermediate_values_liboqs()
            logger.debug("liboqs 后端验证完成（调试模式）")

        return VerificationResult(
            is_valid=is_valid,
            technical_failure=technical,
            failure_reason=failure_reason,
            detail_location=detail_location,
            intermediate_values=intermediate,
            elapsed_ms=round(elapsed, 2),
        )

    # ── 中间值提取 ───────────────────────────────────────────

    def _extract_intermediate_values_crsyspqc(self) -> Dict:
        """
        从 crsyspqc 提取中间值。

        crsyspqc Python API 当前不暴露验证过程的中间值。
        预留此接口供后续版本升级。

        Returns:
            Dict: 空字典（或未来版本的中间值）。
        """
        return {}

    def _extract_intermediate_values_liboqs(self) -> Dict:
        """
        从 liboqs-python 提取中间值。

        liboqs-python 不暴露中间值。

        Returns:
            Dict: 空字典。
        """
        return {}

    # ── 保持接口兼容 ─────────────────────────────────────────

    def _handle_prehash(self, message: bytes) -> bytes:
        """
        处理预哈希模式下的消息。

        使用 crsyspqc 后端时通过 verify_prehash 原生支持；
        使用 liboqs 后端时不支持。

        Raises:
            AlgorithmNotSupportedError: 当使用 liboqs 后端时。
        """
        if self._use_crsyspqc:
            # crsyspqc 的预哈希在 verify 中直接处理
            return message
        raise AlgorithmNotSupportedError(
            "预哈希模式在 liboqs 后端不支持",
        )

    def _setup_deterministic_mode(self) -> None:
        """设置确定性模式（验证过程不需要随机数）"""
        pass
