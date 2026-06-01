"""算法适配器抽象基类"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Dict

from src.parser.input_parser import TestCase


@dataclass
class VerificationResult:
    """算法适配器验证结果"""
    is_valid: bool                          # 实际签名验证结果：True=签名有效，False=无效
    technical_failure: bool                 # 是否为技术性不通过
    failure_reason: str                     # 失败原因分类代码
    detail_location: str                    # 具体定位信息（如字节偏移）
    intermediate_values: Dict = field(default_factory=dict)  # 调试模式下的中间值
    elapsed_ms: float = 0.0                 # 验证耗时（毫秒）


class SignatureAdapter(ABC):
    """签名验证算法适配器抽象基类"""

    @abstractmethod
    def verify(self, test_case: TestCase, debug: bool = False) -> VerificationResult:
        """
        执行签名验证。

        Args:
            test_case: 包含公钥、消息、签名的测试用例。
            debug: 是否开启调试模式（返回中间值）。

        Returns:
            VerificationResult: 验证结果。

        Raises:
            LibraryError: 算法库调用失败。
        """
        pass
