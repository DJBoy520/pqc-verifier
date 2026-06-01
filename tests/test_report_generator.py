"""ReportGenerator 单元测试"""

import json
import os
import tempfile

import pytest

from src.models import (
    FAILURE_REASON_CN,
    FinalConclusion,
    TestCase,
    VerificationResult,
)
from src.reporter.report_generator import ReportGenerator


# ── 工具函数 ────────────────────────────────────────────────

def _make_conclusion(
    algorithm: str = "ML-DSA-65",
    group_id: int = 0,
    case_id: int = 0,
    expected_valid: bool = True,
    actual_valid: bool = True,
    technical_failure: bool = False,
    failure_reason: str = "",
    detail_location: str = "",
    elapsed_ms: float = 0.0,
    intermediate_values: dict = None,
    source_file: str = "test.json",
    engineer_name: str = None,
) -> FinalConclusion:
    """构造 FinalConclusion 测试数据"""
    tc = TestCase(
        source_file=source_file,
        group_id=group_id,
        case_id=case_id,
        algorithm=algorithm,
        mode="standard",
        public_key=b"pk",
        message=b"msg",
        signature=b"sig",
        expected_valid=expected_valid,
        engineer_name=engineer_name,
    )
    vd = VerificationResult(
        is_valid=actual_valid,
        technical_failure=technical_failure,
        failure_reason=failure_reason,
        detail_location=detail_location,
        intermediate_values=intermediate_values or {},
        elapsed_ms=elapsed_ms,
    )
    if technical_failure:
        final_status = "技术性不通过"
        consistency = "不一致"
    elif actual_valid == expected_valid:
        final_status = "通过"
        consistency = "一致"
    else:
        final_status = "预期不符"
        consistency = "不一致"

    return FinalConclusion(
        test_case=tc,
        actual_valid=actual_valid,
        expected_valid=expected_valid,
        consistency=consistency,
        final_status=final_status,
        verification_detail=vd,
    )


# ── 测试类 ──────────────────────────────────────────────────

class TestGenerateBrief:
    """测试 generate_brief"""

    def test_pass(self):
        c = _make_conclusion()
        assert ReportGenerator.generate_brief(c) == "通过"

    def test_technical_failure(self):
        c = _make_conclusion(
            technical_failure=True,
            failure_reason="LE_INIT_FAIL",
        )
        expected = "技术性不通过: LE_INIT_FAIL"
        assert ReportGenerator.generate_brief(c) == expected

    def test_technical_failure_unknown_code(self):
        """未知错误码应直接显示代码本身"""
        c = _make_conclusion(
            technical_failure=True,
            failure_reason="UNKNOWN_CODE_XYZ",
        )
        assert ReportGenerator.generate_brief(c) == "技术性不通过: UNKNOWN_CODE_XYZ"

    def test_mismatch_true_false(self):
        c = _make_conclusion(expected_valid=False, actual_valid=True)
        assert ReportGenerator.generate_brief(c) == "预期不符（预期False实际True）"

    def test_mismatch_false_true(self):
        c = _make_conclusion(expected_valid=True, actual_valid=False)
        assert ReportGenerator.generate_brief(c) == "预期不符（预期True实际False）"


class TestGenerateDetailedPerCase:
    """测试 generate_detailed (per_case_file=True)"""

    @pytest.fixture(autouse=True)
    def temp_output(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            self.output_dir = tmpdir
            yield

    def test_generates_separate_files(self):
        conclusions = [
            _make_conclusion(group_id=1, case_id=1, source_file="batch.json"),
            _make_conclusion(group_id=1, case_id=2, source_file="batch.json"),
        ]
        ReportGenerator.generate_detailed(conclusions, self.output_dir)
        files = os.listdir(self.output_dir)
        assert len(files) == 2
        assert "batch.json_case_1_1.json" in files
        assert "batch.json_case_1_2.json" in files

    def test_per_case_content_structure(self):
        c = _make_conclusion(
            source_file="single.json",
            group_id=0,
            case_id=0,
            actual_valid=True,
            expected_valid=True,
        )
        ReportGenerator.generate_detailed([c], self.output_dir, engineer_name="张三")
        filepath = os.path.join(self.output_dir, "single.json_case_0_0.json")
        assert os.path.isfile(filepath)
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)

        assert data["文件标识"] == "single.json"
        assert data["测试组编号"] == 0
        assert data["用例编号"] == 0
        assert data["最终结论"] == "通过"
        assert data["实际验证结果"] is True
        assert data["预期有效"] is True
        assert data["一致性"] == "一致"
        assert data["失败原因分类"] == ""
        assert data["具体定位信息"] == ""
        assert data["算法库版本"] == "liboqs 0.9.0"
        assert "验证时间" in data
        assert isinstance(data["验证耗时毫秒"], float)
        assert data["检测认证工程师"] == "张三"

    def test_engineer_not_included_when_none(self):
        c = _make_conclusion()
        ReportGenerator.generate_detailed([c], self.output_dir)
        filepath = os.path.join(self.output_dir, "test.json_case_0_0.json")
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
        assert "检测认证工程师" not in data

    def test_intermediate_values_in_report(self):
        c = _make_conclusion(
            intermediate_values={"challenge_c": "0x1a2b", "masked_y": "..."},
        )
        ReportGenerator.generate_detailed([c], self.output_dir)
        filepath = os.path.join(self.output_dir, "test.json_case_0_0.json")
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
        assert "中间值" in data
        assert data["中间值"]["challenge_c"] == "0x1a2b"

    def test_no_intermediate_when_empty(self):
        c = _make_conclusion(intermediate_values={})
        ReportGenerator.generate_detailed([c], self.output_dir)
        filepath = os.path.join(self.output_dir, "test.json_case_0_0.json")
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
        assert "中间值" not in data

    def test_different_algorithms(self):
        conclusions = [
            _make_conclusion(algorithm="ML-DSA-44", group_id=1, case_id=1),
            _make_conclusion(algorithm="ML-DSA-87", group_id=2, case_id=1),
        ]
        ReportGenerator.generate_detailed(conclusions, self.output_dir)
        for fname in ("test.json_case_1_1.json", "test.json_case_2_1.json"):
            assert os.path.isfile(os.path.join(self.output_dir, fname))

    def test_verify_encoding(self):
        """中文内容和浮点数应正确序列化"""
        c = _make_conclusion(elapsed_ms=12.34)
        ReportGenerator.generate_detailed([c], self.output_dir)
        filepath = os.path.join(self.output_dir, "test.json_case_0_0.json")
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
        assert data["验证耗时毫秒"] == 12.34


class TestGenerateDetailedSummary:
    """测试 generate_detailed (per_case_file=False)"""

    @pytest.fixture(autouse=True)
    def temp_output(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            self.output_dir = tmpdir
            yield

    def test_generates_single_summary_file(self):
        conclusions = [
            _make_conclusion(group_id=1, case_id=1),
            _make_conclusion(group_id=2, case_id=1),
        ]
        ReportGenerator.generate_detailed(
            conclusions, self.output_dir, per_case_file=False,
        )
        files = os.listdir(self.output_dir)
        assert len(files) == 1
        assert files[0].startswith("summary_")
        assert files[0].endswith(".json")

    def test_summary_is_array(self):
        conclusions = [_make_conclusion(), _make_conclusion()]
        ReportGenerator.generate_detailed(
            conclusions, self.output_dir, per_case_file=False,
        )
        filepath = os.path.join(self.output_dir, os.listdir(self.output_dir)[0])
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
        assert isinstance(data, list)
        assert len(data) == 2

    def test_summary_with_engineer_name(self):
        conclusions = [_make_conclusion()]
        ReportGenerator.generate_detailed(
            conclusions, self.output_dir,
            engineer_name="赵六", per_case_file=False,
        )
        filepath = os.path.join(self.output_dir, os.listdir(self.output_dir)[0])
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
        assert data[0]["检测认证工程师"] == "赵六"


class TestOutputDirectory:
    """测试目录创建"""

    def test_creates_directory_if_not_exists(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            output_dir = os.path.join(tmpdir, "deep/nested/reports")
            c = _make_conclusion()
            ReportGenerator.generate_detailed([c], output_dir)
            assert os.path.isdir(output_dir)
            assert len(os.listdir(output_dir)) == 1

    def test_reuses_existing_directory(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            c1 = _make_conclusion(group_id=1, case_id=1)
            c2 = _make_conclusion(group_id=1, case_id=2)
            ReportGenerator.generate_detailed([c1], tmpdir)
            before = len(os.listdir(tmpdir))
            ReportGenerator.generate_detailed([c2], tmpdir)
            after = len(os.listdir(tmpdir))
            assert after == before + 1


class TestFailureReasonMapping:
    """失败原因中文映射测试"""

    def test_all_failure_codes_have_translation(self):
        """所有定义在 FAILURE_REASON_CN 中的代码都应翻译"""
        codes = [
            "PE_JSON_INVALID", "PE_JSON_MISSING_FIELD", "PE_JSON_TYPE_ERROR",
            "PE_BASE64_DECODE_FAIL", "PE_HEX_DECODE_FAIL",
            "PE_KEY_LENGTH_INVALID", "PE_SIG_LENGTH_INVALID",
            "PE_MESSAGE_TOO_LONG", "PE_TEST_GROUP_STRUCTURE",
            "PE_UNKNOWN_ENCODING",
            "US_ALGORITHM", "US_PARAMETER_SET", "US_PREHASH_MODE",
            "US_HASH_FUNCTION", "US_DETERMINISTIC_MODE", "US_DEBUG_MODE",
            "LE_INIT_FAIL", "LE_VERSION_MISMATCH", "LE_MISSING_SYMBOL",
            "LE_CONTEXT_CREATE", "LE_VERIFY_API_CALL", "LE_MEMORY",
            "LE_TIMEOUT",
            "VF_SIGNATURE_INVALID", "VF_SIGNATURE_MALFORMED",
            "VF_PUBLIC_KEY_MALFORMED", "VF_MESSAGE_DIGEST_MISMATCH",
            "VF_RANDOMNESS_TEST_FAIL", "VF_HINT_COUNT_MISMATCH",
            "VF_CHALLENGE_C_INVALID", "VF_Z_NORM_EXCEEDED",
            "IE_UNEXPECTED_EXCEPTION", "IE_CONFIG_CORRUPT", "IE_FILE_IO",
            "IE_ADAPTER_NOT_FOUND", "IE_DATA_CONVERSION",
        ]
        for code in codes:
            assert code in FAILURE_REASON_CN, f"缺少 {code} 的翻译"
            assert FAILURE_REASON_CN[code], f"{code} 翻译为空字符串"

    def test_unknown_code_in_brief(self):
        """未知错误码在 generate_brief 中应原样显示"""
        c = _make_conclusion(
            technical_failure=True,
            failure_reason="VF_MAGIC_FAILURE",
        )
        result = ReportGenerator.generate_brief(c)
        assert "VF_MAGIC_FAILURE" in result
