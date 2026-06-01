"""报告生成模块 - 生成简要和详细验证报告"""

import json
import os
import time
from typing import List, Optional

from src.models import FAILURE_REASON_CN, FinalConclusion

# 算法库版本（硬编码，后续可从 Config 获取）
LIBOQS_VERSION = "liboqs 0.9.0"


class ReportGenerator:
    """验证报告生成器"""

    # ── B 级：简要 ────────────────────────────────────────────

    @staticmethod
    def generate_brief(conclusion: FinalConclusion) -> str:
        """
        生成 B 级（简要）验证结果描述。

        Args:
            conclusion: 验证结论。

        Returns:
            str: 简要描述。
        """
        detail = conclusion.verification_detail
        status = conclusion.final_status

        if status == "通过":
            return "通过"

        if status == "技术性不通过":
            reason_code = detail.failure_reason
            reason_cn = FAILURE_REASON_CN.get(reason_code, reason_code)
            return f"技术性不通过: {reason_cn}"

        if status == "预期不符":
            return (
                f"预期不符"
                f"（预期{conclusion.expected_valid}"
                f"实际{conclusion.actual_valid}）"
            )

        return f"未知状态: {status}"

    # ── C 级：详细 ────────────────────────────────────────────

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
        os.makedirs(output_dir, exist_ok=True)
        timestamp = time.strftime("%Y%m%d_%H%M%S")

        if per_case_file:
            for conclusion in conclusions:
                report = ReportGenerator._build_report(conclusion, engineer_name)
                source = conclusion.test_case.source_file
                # 去掉 .json 后缀
                base = source.rsplit(".", 1)[0] if "." in source else source
                group_id = conclusion.test_case.group_id
                case_id = conclusion.test_case.case_id
                filename = f"{base}_case_{group_id}_{case_id}.json"
                filepath = os.path.join(output_dir, filename)
                ReportGenerator._write_json(filepath, report)
        else:
            reports = [
                ReportGenerator._build_report(c, engineer_name)
                for c in conclusions
            ]
            filename = f"summary_{timestamp}.json"
            filepath = os.path.join(output_dir, filename)
            ReportGenerator._write_json(filepath, reports)

    # ── 内部方法 ──────────────────────────────────────────────

    @staticmethod
    def _build_report(
        conclusion: FinalConclusion,
        engineer_name: Optional[str] = None,
    ) -> dict:
        """构造单个用例的详细报告字典（4.4 结构）"""
        tc = conclusion.test_case
        vd = conclusion.verification_detail
        reason_code = vd.failure_reason
        reason_cn = FAILURE_REASON_CN.get(reason_code, reason_code)

        report = {
            "文件标识": tc.source_file,
            "测试组编号": tc.group_id,
            "用例编号": tc.case_id,
            "验证时间": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "算法库版本": LIBOQS_VERSION,
            "最终结论": conclusion.final_status,
            "实际验证结果": conclusion.actual_valid,
            "预期有效": conclusion.expected_valid,
            "一致性": conclusion.consistency,
            "失败原因分类": reason_cn,
            "具体定位信息": vd.detail_location,
            "验证耗时毫秒": vd.elapsed_ms,
        }

        if engineer_name:
            report["检测认证工程师"] = engineer_name

        # 调试模式下有中间值才写入
        if vd.intermediate_values:
            report["中间值"] = vd.intermediate_values

        return report

    @staticmethod
    def _write_json(filepath: str, data) -> None:
        """写入 JSON 文件（确保目录存在）"""
        os.makedirs(os.path.dirname(filepath) or ".", exist_ok=True)
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
