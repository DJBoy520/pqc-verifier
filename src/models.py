"""应用程序共享数据模型"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional


# ── 4.1 TestCase ─────────────────────────────────────────────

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


# ── 4.2 VerificationResult ───────────────────────────────────

@dataclass
class VerificationResult:
    """算法适配器验证结果"""
    is_valid: bool                          # 实际签名验证结果：True=有效，False=无效
    technical_failure: bool                 # 是否为技术性不通过
    failure_reason: str                     # 失败原因分类代码
    detail_location: str                    # 具体定位信息（如字节偏移）
    intermediate_values: Dict = field(default_factory=dict)  # 调试模式下的中间值
    elapsed_ms: float = 0.0                 # 验证耗时（毫秒）


# ── 4.3 FinalConclusion ──────────────────────────────────────

@dataclass
class FinalConclusion:
    """验证引擎最终结论"""
    test_case: TestCase
    actual_valid: bool                      # 实际验证结果
    expected_valid: bool                    # 预期有效
    consistency: str                        # "一致" 或 "不一致"
    final_status: str                       # "通过" | "技术性不通过" | "预期不符"
    verification_detail: VerificationResult # 详细的验证结果


# ── 4.4 KeyGenTestCase ───────────────────────────────────────

@dataclass
class KeyGenTestCase:
    """密钥生成验证测试用例"""
    source_file: str                        # 源文件名
    group_id: int                           # 测试组编号（批量时有效，单次为0）
    case_id: int                            # 用例编号（批量时有效，单次为0）
    algorithm: str                          # 算法标识，如 "ML-DSA-65"
    seed: bytes                             # 种子（原始二进制，32字节）
    expected_public_key: bytes              # 预期公钥（原始二进制）
    expected_private_key: Optional[bytes] = None   # 预期私钥（原始二进制，可选）
    verify_private_key: bool = False        # 是否验证私钥
    test_message: Optional[bytes] = None    # 自洽性测试消息（可选）
    engineer_name: Optional[str] = None     # 检测认证工程师（可选）
    metadata: Dict = field(default_factory=dict)  # 其他元数据


# ── 4.5 KeyGenResult ─────────────────────────────────────────

@dataclass
class KeyGenResult:
    """密钥生成适配器验证结果"""
    computed_public_key: bytes              # 计算出的公钥
    computed_private_key: Optional[bytes] = None   # 计算出的私钥（如需验证则包含）
    pubkey_match: bool = True               # 公钥是否匹配
    privkey_match: bool = True              # 私钥是否匹配
    internal_consistent: bool = True        # 内部一致性（私钥导出公钥是否一致）
    self_consistent: bool = True            # 自洽性（签名验签是否通过）
    technical_failure: bool = False         # 是否为技术性不通过
    failure_reason: str = ""                # 失败原因分类代码
    detail_location: str = ""               # 具体定位信息（如字节偏移）
    intermediate_values: Dict = field(default_factory=dict)  # 调试模式下的中间值
    elapsed_ms: float = 0.0                 # 验证耗时（毫秒）


# ── 4.6 KeyGenFinalConclusion ────────────────────────────────

@dataclass
class KeyGenFinalConclusion:
    """密钥生成验证最终结论"""
    test_case: KeyGenTestCase
    actual_result: KeyGenResult
    final_status: str                       # "通过" | "密钥对不匹配" | "技术性不通过"
    consistency: str                        # "一致" 或 "不一致"（与预期对比）


# ── 失败原因中文映射 ─────────────────────────────────────────

FAILURE_REASON_CN: Dict[str, str] = {
    "PE_JSON_INVALID": "JSON格式错误",
    "PE_JSON_MISSING_FIELD": "缺少必填字段",
    "PE_JSON_TYPE_ERROR": "字段类型错误",
    "PE_BASE64_DECODE_FAIL": "Base64解码失败",
    "PE_HEX_DECODE_FAIL": "十六进制解码失败",
    "PE_KEY_LENGTH_INVALID": "公钥长度无效",
    "PE_PRIVKEY_LENGTH_INVALID": "私钥长度无效",
    "PE_SIG_LENGTH_INVALID": "签名长度无效",
    "PE_MESSAGE_TOO_LONG": "消息长度超限",
    "PE_TEST_GROUP_STRUCTURE": "测试组结构不完整",
    "PE_UNKNOWN_ENCODING": "未知的编码格式",
    "PE_SEED_LENGTH_INVALID": "种子长度无效",
    "PE_EXPECTED_PRIVKEY_MISSING": "缺少预期私钥但验证私钥为真",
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
    "VF_INTERNAL_INCONSISTENCY": "密钥对内部不一致（私钥导出的公钥不匹配）",
    "VF_SELF_CONSISTENCY_FAIL": "自洽性验证失败（签名验证未通过）",
    "IE_UNEXPECTED_EXCEPTION": "未捕获的内部异常",
    "IE_CONFIG_CORRUPT": "配置文件损坏",
    "IE_FILE_IO": "文件读写失败",
    "IE_ADAPTER_NOT_FOUND": "适配器未找到",
    "IE_DATA_CONVERSION": "数据转换失败",
}

# 支持的标准算法列表
STANDARD_ALGORITHMS = [
    "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
]

# 支持的预哈希算法列表
PREHASH_ALGORITHMS = [
    "ML-DSA-44-PREHASH", "ML-DSA-65-PREHASH", "ML-DSA-87-PREHASH",
]

# 全部支持的算法
ALL_ALGORITHMS = STANDARD_ALGORITHMS + PREHASH_ALGORITHMS
