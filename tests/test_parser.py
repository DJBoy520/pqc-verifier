"""InputParser 模块单元测试"""

import json
import os
import tempfile

import pytest

from src.exceptions import ParseError
from src.parser.input_parser import InputParser

# 测试数据目录
DATA_DIR = os.path.join(os.path.dirname(__file__), "data")


class TestParseSingleFormat:
    """测试单用例格式解析"""

    def test_parse_single_file(self):
        path = os.path.join(DATA_DIR, "single_case.json")
        cases = InputParser.parse_file(path)
        assert len(cases) == 1

        tc = cases[0]
        assert tc.source_file == "single_case.json"
        assert tc.group_id == 0
        assert tc.case_id == 0
        assert tc.algorithm == "ML-DSA-44"
        assert tc.mode == "standard"
        assert tc.expected_valid is True
        assert tc.public_key == b"single-test-pkey-0044"
        assert tc.message == b"This is a test message"
        assert tc.signature == b"single-test-sig-using-ml-dsa-44"

    def test_parsed_single_metadata(self):
        path = os.path.join(DATA_DIR, "single_case.json")
        cases = InputParser.parse_file(path)
        tc = cases[0]
        assert tc.metadata.get("备注") == "单用例测试"

    def test_parse_single_prehash(self):
        """预哈希模式应自动检测 mode=prehash"""
        path = os.path.join(DATA_DIR, "single_prehash.json")
        cases = InputParser.parse_file(path)
        assert len(cases) == 1
        tc = cases[0]
        assert tc.algorithm == "ML-DSA-65-PREHASH"
        assert tc.mode == "prehash"
        assert tc.engineer_name == "王五"

    def test_multiple_single_fields(self):
        path = os.path.join(DATA_DIR, "single_prehash.json")
        cases = InputParser.parse_file(path)
        tc = cases[0]
        assert tc.public_key == b"prehash-mode-ml-dsa-65"
        assert tc.message == bytes.fromhex("0123456789abcdef0123456789abcdef")
        assert tc.signature == b"prehash-signature-for-prehash-test"


class TestParseBatchFormat:
    """测试批量格式解析"""

    def test_parse_batch_file(self):
        path = os.path.join(DATA_DIR, "batch_cases.json")
        cases = InputParser.parse_file(path)
        assert len(cases) == 3  # 2 + 1

    def test_first_group_first_case(self):
        path = os.path.join(DATA_DIR, "batch_cases.json")
        cases = InputParser.parse_file(path)
        tc = cases[0]
        assert tc.source_file == "batch_cases.json"
        assert tc.group_id == 1
        assert tc.case_id == 1
        assert tc.algorithm == "ML-DSA-65"
        assert tc.mode == "standard"
        assert tc.expected_valid is True
        assert tc.engineer_name == "张三"  # 全局工程师
        assert tc.metadata.get("备注") == "正常签名"

    def test_first_group_second_case(self):
        path = os.path.join(DATA_DIR, "batch_cases.json")
        cases = InputParser.parse_file(path)
        tc = cases[1]
        assert tc.group_id == 1
        assert tc.case_id == 2
        assert tc.expected_valid is False
        assert tc.metadata.get("备注") == "签名被篡改"

    def test_second_group_inherits_engineer(self):
        """第二组有自己的检测认证工程师，应覆盖全局"""
        path = os.path.join(DATA_DIR, "batch_cases.json")
        cases = InputParser.parse_file(path)
        tc = cases[2]
        assert tc.group_id == 2
        assert tc.case_id == 1
        assert tc.algorithm == "ML-DSA-87"
        assert tc.mode == "standard"
        assert tc.engineer_name == "李四"  # 组级覆盖全局
        assert tc.metadata.get("备注") == "预哈希模式测试"


class TestEdgeCases:
    """边界情况测试"""

    def test_file_not_found(self):
        with pytest.raises(ParseError, match="文件不存在"):
            InputParser.parse_file("/tmp/nonexistent_file_xyz.json")

    def test_invalid_json_syntax(self):
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False,
        ) as f:
            f.write("{invalid json content!!!}")
            tmp_path = f.name
        try:
            with pytest.raises(ParseError, match="JSON.*错误"):
                InputParser.parse_file(tmp_path)
        finally:
            os.unlink(tmp_path)

    def test_not_a_dict(self):
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False,
        ) as f:
            json.dump(["not", "a", "dict"], f)
            tmp_path = f.name
        try:
            with pytest.raises(ParseError, match="必须是一个对象"):
                InputParser.parse_file(tmp_path)
        finally:
            os.unlink(tmp_path)

    def test_missing_required_fields_single(self):
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False,
        ) as f:
            json.dump({"规范标识": "CCTCC"}, f)  # 缺少 算法标识、公钥
            tmp_path = f.name
        try:
            with pytest.raises(ParseError, match="缺少必填字段") as exc:
                InputParser.parse_file(tmp_path)
            err_msg = str(exc.value)
            assert "算法标识" in err_msg
            assert "公钥" in err_msg
        finally:
            os.unlink(tmp_path)

    def test_unsupported_algorithm(self):
        path = os.path.join(DATA_DIR, "unsupported_algo.json")
        with pytest.raises(ParseError, match="不支持的算法标识"):
            InputParser.parse_file(path)


class TestDecodeErrors:
    """解码错误测试"""

    def test_invalid_base64_public_key(self):
        path = os.path.join(DATA_DIR, "invalid_base64.json")
        with pytest.raises(ParseError, match="Base64.*失败"):
            InputParser.parse_file(path)

    def test_invalid_hex_message(self):
        path = os.path.join(DATA_DIR, "invalid_hex.json")
        with pytest.raises(ParseError, match="十六进制解码失败"):
            InputParser.parse_file(path)


class TestDecodeInternals:
    """测试内部解码方法"""

    def test_decode_public_key(self):
        raw = "dGVzdC1wdWJsaWMta2V5"
        result = InputParser._decode_public_key(raw)
        assert result == b"test-public-key"

    def test_decode_message_hex(self):
        raw = "48656c6c6f"
        result = InputParser._decode_message(raw)
        assert result == b"Hello"

    def test_decode_message_empty(self):
        result = InputParser._decode_message("")
        assert result == b""

    def test_decode_message_with_0x_prefix(self):
        result = InputParser._decode_message("0x48656c6c6f")
        assert result == b"Hello"

    def test_decode_message_with_0X_prefix(self):
        result = InputParser._decode_message("0X48656c6c6f")
        assert result == b"Hello"

    def test_decode_signature(self):
        raw = "dGVzdC1zaWduYXR1cmU="
        result = InputParser._decode_signature(raw)
        assert result == b"test-signature"

    def test_decode_signature_empty(self):
        result = InputParser._decode_signature("")
        assert result == b""

    def test_detect_mode_standard(self):
        assert InputParser._detect_mode("ML-DSA-65") == "standard"

    def test_detect_mode_prehash(self):
        assert InputParser._detect_mode("ML-DSA-65-PREHASH") == "prehash"
        assert InputParser._detect_mode("ML-DSA-44-PREHASH") == "prehash"
        assert InputParser._detect_mode("ML-DSA-87-PREHASH") == "prehash"


class TestBatchGroupStructure:
    """批量格式结构错误测试"""

    def test_missing_group_algorithm(self):
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False,
        ) as f:
            json.dump({
                "规范标识": "CCTCC",
                "支持的算法": ["ML-DSA-65"],
                "测试组": [{"测试用例": [{"消息": "00", "签名": "AA==", "预期有效": True}]}],
            }, f)
            tmp_path = f.name
        try:
            with pytest.raises(ParseError, match="缺少必填字段"):
                InputParser.parse_file(tmp_path)
        finally:
            os.unlink(tmp_path)

    def test_group_cases_not_list(self):
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False,
        ) as f:
            json.dump({
                "规范标识": "CCTCC",
                "支持的算法": ["ML-DSA-65"],
                "测试组": [{"算法标识": "ML-DSA-65", "测试用例": "not_a_list"}],
            }, f)
            tmp_path = f.name
        try:
            with pytest.raises(ParseError, match="必须是数组"):
                InputParser.parse_file(tmp_path)
        finally:
            os.unlink(tmp_path)

    def test_missing_pk_in_case_and_group(self):
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False,
        ) as f:
            json.dump({
                "规范标识": "CCTCC",
                "支持的算法": ["ML-DSA-65"],
                "测试组": [{
                    "算法标识": "ML-DSA-65",
                    "测试用例": [{"消息": "00", "签名": "AA==", "预期有效": True}],
                }],
            }, f)
            tmp_path = f.name
        try:
            with pytest.raises(ParseError, match="缺少公钥"):
                InputParser.parse_file(tmp_path)
        finally:
            os.unlink(tmp_path)

    def test_expected_valid_not_bool(self):
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False,
        ) as f:
            json.dump({
                "规范标识": "CCTCC",
                "支持的算法": ["ML-DSA-65"],
                "测试组": [{
                    "算法标识": "ML-DSA-65",
                    "公钥": "dGVzdC1rZXk=",
                    "测试用例": [{"消息": "00", "签名": "AA==", "预期有效": "not_bool"}],
                }],
            }, f)
            tmp_path = f.name
        try:
            with pytest.raises(ParseError, match="必须是布尔值"):
                InputParser.parse_file(tmp_path)
        finally:
            os.unlink(tmp_path)


class TestParserEdgeCases:
    """更多边界情况测试"""

    def test_empty_file(self):
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False,
        ) as f:
            f.write("")
            tmp_path = f.name
        try:
            with pytest.raises(ParseError, match="JSON.*错误"):
                InputParser.parse_file(tmp_path)
        finally:
            os.unlink(tmp_path)

    def test_empty_json_object(self):
        """空对象既不是单用例也不是批量格式，应报缺少必填字段"""
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False,
        ) as f:
            json.dump({}, f)
            tmp_path = f.name
        try:
            with pytest.raises(ParseError, match="缺少必填字段"):
                InputParser.parse_file(tmp_path)
        finally:
            os.unlink(tmp_path)

    def test_empty_batch_no_groups(self):
        """批量格式但测试组为空列表"""
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False,
        ) as f:
            json.dump({
                "规范标识": "CCTCC",
                "支持的算法": ["ML-DSA-65"],
                "测试组": [],
            }, f)
            tmp_path = f.name
        try:
            cases = InputParser.parse_file(tmp_path)
            assert len(cases) == 0
        finally:
            os.unlink(tmp_path)

    def test_batch_group_not_dict(self):
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False,
        ) as f:
            json.dump({
                "规范标识": "CCTCC",
                "支持的算法": ["ML-DSA-65"],
                "测试组": ["not_a_dict"],
            }, f)
            tmp_path = f.name
        try:
            with pytest.raises(ParseError, match="必须是对象"):
                InputParser.parse_file(tmp_path)
        finally:
            os.unlink(tmp_path)

    def test_case_not_dict(self):
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False,
        ) as f:
            json.dump({
                "规范标识": "CCTCC",
                "支持的算法": ["ML-DSA-65"],
                "测试组": [{
                    "算法标识": "ML-DSA-65",
                    "公钥": "dGVzdC1rZXk=",
                    "测试用例": ["not_a_dict"],
                }],
            }, f)
            tmp_path = f.name
        try:
            with pytest.raises(ParseError, match="必须是对象"):
                InputParser.parse_file(tmp_path)
        finally:
            os.unlink(tmp_path)

    def test_long_message(self):
        """长消息应正常解析"""
        long_msg = "01" * 10000  # 10000 bytes
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False,
        ) as f:
            json.dump({
                "规范标识": "CCTCC",
                "算法标识": "ML-DSA-65",
                "公钥": "dGVzdC1rZXk=",
                "消息": long_msg,
                "签名": "dGVzdC1zaWc=",
                "预期有效": True,
            }, f)
            tmp_path = f.name
        try:
            cases = InputParser.parse_file(tmp_path)
            assert len(cases) == 1
            assert len(cases[0].message) == 10000
        finally:
            os.unlink(tmp_path)

    def test_extra_unknown_fields_single(self):
        """额外的未知字段应被忽略"""
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False,
        ) as f:
            json.dump({
                "规范标识": "CCTCC",
                "算法标识": "ML-DSA-65",
                "公钥": "dGVzdC1rZXk=",
                "消息": "48656c6c6f",
                "签名": "dGVzdC1zaWc=",
                "预期有效": True,
                "额外字段1": "任意值",
                "额外字段2": 12345,
            }, f)
            tmp_path = f.name
        try:
            cases = InputParser.parse_file(tmp_path)
            assert len(cases) == 1
            assert cases[0].metadata.get("额外字段1") is None  # 不自动收录
        finally:
            os.unlink(tmp_path)

    def test_batch_supported_algorithms_not_list(self):
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False,
        ) as f:
            json.dump({
                "规范标识": "CCTCC",
                "支持的算法": "NOT_A_LIST",
                "测试组": [{
                    "算法标识": "ML-DSA-65",
                    "公钥": "dGVzdC1rZXk=",
                    "测试用例": [{"消息": "00", "签名": "AA==", "预期有效": True}],
                }],
            }, f)
            tmp_path = f.name
        try:
            with pytest.raises(ParseError, match="必须是数组"):
                InputParser.parse_file(tmp_path)
        finally:
            os.unlink(tmp_path)

    def test_single_expected_valid_not_bool(self):
        """单用例格式「预期有效」非布尔值应报错"""
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False,
        ) as f:
            json.dump({
                "规范标识": "CCTCC",
                "算法标识": "ML-DSA-65",
                "公钥": "dGVzdC1rZXk=",
                "消息": "48656c6c6f",
                "签名": "dGVzdC1zaWc=",
                "预期有效": "true",
            }, f)
            tmp_path = f.name
        try:
            with pytest.raises(ParseError, match="布尔值"):
                InputParser.parse_file(tmp_path)
        finally:
            os.unlink(tmp_path)
