"""报告生成模块 - 生成简要和详细验证报告"""

from typing import List, Optional

from src.engine.verification_engine import FinalConclusion


class ReportGenerator:
    """验证报告生成器"""

    FAILURE_REASON_MAP = {
        "PE_JSON_INVALID": "JSON格式错误",
        "PE_JSON_MISSING_FIELD": "缺少必填字段",
        "PE_JSON_TYPE_ERROR": "字段类型错误",
        "PE_BASE64_DECODE_FAIL": "Base64解码失败",
        "PE_HEX_DECODE_FAIL": "十六进制解码失败",
        "PE_KEY_LENGTH_INVALID": "公钥长度无效",
        "PE_SIG_LENGTH_INVALID": "签名长度无效",
        "PE_MESSAGE_TOO_LONG": "消息长度超限",
        "PE_TEST_GROUP_STRUCTURE": "测试组结构不完整",
        "PE_UNKNOWN_ENCODING": "未知的编码格式",
        "US_ALGORITHM": "不支持的算法",
        "US_PARAMETER_SET": "不支持的参数集",
        "US_PREHASH_MODE": "预哈希模式不支持",
        "US_HASH_FUNCTION": "哈希函数不支持",
        "US_DETERMINISTIC_MODE": "确定性模式不可用",
        "US_DEBUG_MODE": "调试模式不可用",
        "LE_INIT_FAIL": "算法库初始化失败",
        "LE_VERSION_MISMATCH": "算法库版本不匹配",
        "LE_MISSING_SYMBOL": "库函数缺失",
        "LE_CONTEXT_CREATE": "创建算法上下文失败",
        "LE_VERIFY_API_CALL": "验证API调用失败",
        "LE_MEMORY": "内存分配失败",
        "LE_TIMEOUT": "验证超时",
        "VF_SIGNATURE_INVALID": "签名数学验证失败",
        "VF_SIGNATURE_MALFORMED": "签名结构损坏",
        "VF_PUBLIC_KEY_MALFORMED": "公钥结构异常",
        "VF_MESSAGE_DIGEST_MISMATCH": "消息哈希不匹配",
        "VF_RANDOMNESS_TEST_FAIL": "随机性测试失败",
        "VF_HINT_COUNT_MISMATCH": "提示向量数量错误",
        "VF_CHALLENGE_C_INVALID": "挑战哈希c无效",
        "VF_Z_NORM_EXCEEDED": "签名向量z范数超限",
        "IE_UNEXPECTED_EXCEPTION": "未捕获的内部异常",
        "IE_CONFIG_CORRUPT": "配置文件损坏",
        "IE_FILE_IO": "文件读写失败",
        "IE_ADAPTER_NOT_FOUND": "适配器未找到",
        "IE_DATA_CONVERSION": "数据转换失败",
    }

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
