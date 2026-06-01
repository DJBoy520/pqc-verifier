"""报告生成模块 - 生成简要和详细验证报告"""

from typing import List, Optional

from src.models import FAILURE_REASON_CN, FinalConclusion


class ReportGenerator:
    """验证报告生成器"""

    @staticmethod
    def generate_brief(conclusion: FinalConclusion) -> str:
        """
        生成 B 级（简要）验证结果描述。

        Args:
            conclusion: 验证结论。

        Returns:
            str: 简要描述，如 "通过"、"技术性不通过: 签名长度错误"。
        """
        raise NotImplementedError

    @staticmethod
    def generate_detailed(
        conclusions: List[FinalConclusion],
        output_dir: str,
        engineer_name: Optional[str] = None,
        per_case_file: bool = True,
    ) -> None:
        """
        生成 C 级（详细）验证报告。

        若 per_case_file == True，每个用例生成独立 JSON 文件；
        否则生成一个汇总文件 summary_{timestamp}.json。

        Args:
            conclusions: 验证结论列表。
            output_dir: 输出目录。
            engineer_name: 检测认证工程师姓名（可选）。
            per_case_file: 是否每个用例生成独立文件。
        """
        raise NotImplementedError
