"""ML-DSA 算法适配器实现"""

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

    # 算法标识 → liboqs 内部名称映射
    ALGORITHM_MAP = {
        "ML-DSA-44": "ML-DSA-44",
        "ML-DSA-65": "ML-DSA-65",
        "ML-DSA-87": "ML-DSA-87",
        "ML-DSA-44-PREHASH": "ML-DSA-44",
        "ML-DSA-65-PREHASH": "ML-DSA-65",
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
        self._liboqs_name = self.ALGORITHM_MAP[algo_upper]
        self._sig_instance: Optional["oqs.Signature"] = None

    def verify(self, test_case: TestCase, debug: bool = False) -> VerificationResult:
        """
        执行 ML-DSA 签名验证。

        步骤：
          1. 检查预哈希模式（当前不支持，返回技术性不通过）。
          2. 初始化 liboqs Signature 对象。
          3. 调用 sig.verify(message, signature, public_key) 验证。
          4. 记录验证耗时。
          5. 处理异常，映射到对应的 failure_reason。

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
                detail_location="MLDSAAdapter.verify",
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
            sig = oqs.Signature(self._liboqs_name)
        except Exception as e:
            elapsed = (time.monotonic() - start_time) * 1000
            error_msg = str(e)
            detail = f"算法 {self._liboqs_name} 创建失败: {error_msg}"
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
            # liboqs verify: sig.verify(message, signature, public_key) -> bool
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
            error_msg = str(e)
            logger.warning(f"验证调用异常: {error_msg}")
            failure_reason = "LE_VERIFY_API_CALL"
            detail_location = f"verify 调用异常: {error_msg}"
        finally:
            try:
                sig.free()
            except Exception:
                pass

        elapsed = (time.monotonic() - start_time) * 1000

        # ── 中间值（调试模式） ────────────────────────────────
        intermediate: Dict = {}
        if debug:
            # liboqs-python 不暴露中间值，返回空字典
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
        """
        设置确定性模式。

        验证过程不需要随机数，此方法保留为接口兼容性。
        实际在 verify() 中不调用。
        """
        pass

    def _handle_prehash(self, message: bytes) -> bytes:
        """
        处理预哈希模式下的消息。

        当前预哈希模式不支持，保留为接口扩展。

        Raises:
            AlgorithmNotSupportedError: 预哈希模式不支持。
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
