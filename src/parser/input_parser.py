"""输入解析模块 - 解析 JSON 格式的测试向量文件"""

from typing import List
from dataclasses import dataclass, field
from typing import Optional, Dict


from src.exceptions import ParseError


@dataclass
class TestCase:
    """统一测试用例数据结构"""
    source_file: str                        # 源文件名
    group_id: int                           # 测试组编号（批量时有效，单次为0）
    case_id: int                            # 用例编号（批量时有效，单次为0）
    algorithm: str                          # 算法标识，如 "ML-DSA-65"
    mode: str                               # "standard" 或 "prehash"
    public_key: bytes                       # 公钥（原始二进制）
    message: bytes                          # 消息（原始二进制）
    signature: bytes                        # 签名（原始二进制）
    expected_valid: bool                    # 预期有效标志
    engineer_name: Optional[str] = None     # 检测认证工程师（可选）
    metadata: Dict = field(default_factory=dict)  # 其他元数据（如备注）


class InputParser:
    """JSON 格式测试向量解析器"""

    SUPPORTED_ALGORITHMS = [
        "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
        "ML-DSA-44-PREHASH", "ML-DSA-65-PREHASH", "ML-DSA-87-PREHASH",
    ]

    @staticmethod
    def parse_file(file_path: str) -> List[TestCase]:
        """
        解析 JSON 文件，支持单用例和批量格式。

        Args:
            file_path: JSON 文件路径。

        Returns:
            List[TestCase]: 解析得到的测试用例列表。

        Raises:
            ParseError: 文件不存在、JSON 错误、字段缺失、编码错误。
        """
        raise NotImplementedError

    @staticmethod
    def _parse_batch_format(data: dict, source_file: str) -> List[TestCase]:
        """解析批量格式（含"测试组"结构）"""
        raise NotImplementedError

    @staticmethod
    def _parse_single_format(data: dict, source_file: str) -> List[TestCase]:
        """解析单次验证格式（无测试组）"""
        raise NotImplementedError

    @staticmethod
    def _decode_public_key(raw: str) -> bytes:
        """解码公钥（Base64）"""
        raise NotImplementedError

    @staticmethod
    def _decode_message(raw: str) -> bytes:
        """解码消息（十六进制字符串，无 0x 前缀）"""
        raise NotImplementedError

    @staticmethod
    def _decode_signature(raw: str) -> bytes:
        """解码签名（Base64）"""
        raise NotImplementedError

    @staticmethod
    def _validate_test_case(data: dict) -> None:
        """验证单条测试用例数据完整性"""
        raise NotImplementedError
