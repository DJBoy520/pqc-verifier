"""验证引擎模块 - 编排适配器调用、比较结果、生成结论"""

from src.adapter.factory import AdapterFactory
from src.models import FinalConclusion, TestCase, VerificationResult


class VerificationEngine:
    """签名验证引擎"""

    def run(self, test_case: TestCase, debug: bool = False) -> FinalConclusion:
        """
        执行一次完整的签名验证。

        步骤：
          1. 通过 AdapterFactory 获取算法适配器。
          2. 调用 adapter.verify() 得到 VerificationResult。
          3. 比较 is_valid 与 expected_valid，确定 consistency 和 final_status。
          4. 组装 FinalConclusion 并返回。

        Args:
            test_case: 测试用例。
            debug: 是否开启调试模式。

        Returns:
            FinalConclusion: 验证结论。

        Raises:
            AlgorithmNotSupportedError: 算法不支持。
        """
        adapter = AdapterFactory.get_adapter(test_case.algorithm)
        verification_detail = adapter.verify(test_case, debug=debug)

        final_status, consistency = self._determine_status(
            is_valid=verification_detail.is_valid,
            expected_valid=test_case.expected_valid,
            technical_failure=verification_detail.technical_failure,
        )

        return FinalConclusion(
            test_case=test_case,
            actual_valid=verification_detail.is_valid,
            expected_valid=test_case.expected_valid,
            consistency=consistency,
            final_status=final_status,
            verification_detail=verification_detail,
        )

    @staticmethod
    def _determine_status(
        is_valid: bool,
        expected_valid: bool,
        technical_failure: bool,
    ) -> tuple:
        """
        根据验证结果确定 final_status 和 consistency。

        Returns:
            tuple: (final_status, consistency)
        """
        if technical_failure:
            return ("技术性不通过", "不一致")

        if is_valid == expected_valid:
            return ("通过", "一致")

        return ("预期不符", "不一致")
