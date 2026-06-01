"""ML-DSA 算法适配器实现（基于 liboqs-python）"""

import logging
import time
from typing import Dict, Optional

from src.adapter.base import SignatureAdapter
from src.models import TestCase, VerificationResult
from src.exceptions import AlgorithmNotSupportedError, LibraryError

logger = logging.getLogger(__name__)


class MLDSAAdapter(SignatureAdapter):
    """ML-DSA (FIPS 204) 签名验证适配器

    封装 liboqs-python 的 Signature 类，提供 ML-DSA 签名验证功能。
    支持 ML-DSA-44/65/87 标准模式，预哈希模式当前暂不支持。
    """

    ALGORITHM_MAP = {
        "ML-DSA-44": "ML-DSA-44",
        "ML-DSA-44-PREHASH": "ML-DSA-44",
        "ML-DSA-65": "ML-DSA-65",
        "ML-DSA-65-PREHASH": "ML-DSA-65",
        "ML-DSA-87": "ML-DSA-87",
        "ML-DSA-87-PREHASH": "ML-DSA-87",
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
        self._base_algo = self.ALGORITHM_MAP[algo_upper]

    def verify(self, test_case: TestCase, debug: bool = False) -> VerificationResult:
        """
        执行 ML-DSA 签名验证。

        Args:
            test_case: 测试用例。
            debug: 是否返回中间值。

        Returns:
            VerificationResult: 验证结果。
        """
        start_time = time.monotonic()

        # ── 预哈希模式检查 ────────────────────────────────────
        if self._is_prehash:
            elapsed = (time.monotonic() - start_time) * 1000
            return VerificationResult(
                is_valid=False,
                technical_failure=True,
                failure_reason="US_PREHASH_MODE",
                detail_location="MLDSAAdapter.verify: liboqs 不支持独立预哈希模式",
                intermediate_values={},
                elapsed_ms=elapsed,
            )

        # ── 初始化 liboqs ────────────────────────────────────
        try:
            import oqs
        except ImportError as e:
            elapsed = (time.monotonic() - start_time) * 1000
            return VerificationResult(
                is_valid=False,
                technical_failure=True,
                failure_reason="LE_INIT_FAIL",
                detail_location=f"liboqs-python 未安装: {e}",
                intermediate_values={},
                elapsed_ms=elapsed,
            )

        try:
            sig = oqs.Signature(self._base_algo)
        except Exception as e:
            elapsed = (time.monotonic() - start_time) * 1000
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

        # ── 执行验证 ──────────────────────────────────────────
        try:
            is_valid = sig.verify(
                test_case.message,
                test_case.signature,
                test_case.public_key,
            )
            technical_failure = False
            failure_reason = ""
            detail_location = ""
        except Exception as e:
            is_valid = False
            technical_failure = True
            failure_reason = "LE_VERIFY_API_CALL"
            detail_location = f"liboqs verify 调用异常: {e}"
            logger.warning(detail_location)
        finally:
            try:
                sig.free()
            except Exception:
                pass

        elapsed = (time.monotonic() - start_time) * 1000

        # ── 中间值（调试模式） ────────────────────────────────
        intermediate: Dict = {}
        if debug:
            logger.debug("调试模式已开启，但 liboqs-python 不提供中间值接口")

        return VerificationResult(
            is_valid=is_valid,
            technical_failure=technical_failure,
            failure_reason=failure_reason,
            detail_location=detail_location,
            intermediate_values=intermediate,
            elapsed_ms=round(elapsed, 2),
        )

    def _setup_deterministic_mode(self) -> None:
        """设置确定性模式（验证过程不需要随机数）"""
        pass

    def _handle_prehash(self, message: bytes) -> bytes:
        """
        处理预哈希模式下的消息。

        Raises:
            AlgorithmNotSupportedError: liboqs 不支持独立预哈希模式。
        """
        raise AlgorithmNotSupportedError("预哈希模式当前不支持")

    def _extract_intermediate_values(self) -> Dict:
        """
        尝试从底层库提取中间值。

        liboqs-python 不暴露中间值，返回空字典。

        Returns:
            Dict: 空字典。
        """
        return {}
