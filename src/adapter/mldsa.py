"""ML-DSA 算法适配器实现"""

from typing import Dict

from src.adapter.base import SignatureAdapter, VerificationResult
from src.parser.input_parser import TestCase
from src.exceptions import LibraryError


class MLDSAAdapter(SignatureAdapter):
    """ML-DSA (FIPS 204) 签名验证适配器"""

    # 算法标识与 liboqs 名称映射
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
        self._algorithm = algorithm
        self._is_prehash = algorithm.upper().endswith("-PREHASH")
        raise NotImplementedError

    def verify(self, test_case: TestCase, debug: bool = False) -> VerificationResult:
        """
        执行 ML-DSA 签名验证。

        Args:
            test_case: 测试用例。
            debug: 是否返回中间值。

        Returns:
            VerificationResult: 验证结果。
        """
        raise NotImplementedError

    def _setup_deterministic_mode(self) -> None:
        """设置确定性模式（固定随机数种子）"""
        raise NotImplementedError

    def _handle_prehash(self, message: bytes) -> bytes:
        """处理预哈希模式下的消息"""
        raise NotImplementedError

    def _extract_intermediate_values(self) -> Dict:
        """尝试从底层库提取中间值"""
        raise NotImplementedError
