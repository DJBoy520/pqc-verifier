"""算法适配器抽象基类"""

from abc import ABC, abstractmethod

from src.models import TestCase, VerificationResult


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
