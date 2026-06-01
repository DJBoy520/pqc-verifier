"""VerificationEngine 单元测试

使用模拟适配器测试各种场景，不依赖实际 liboqs 库。
"""

import pytest

from src.adapter.base import SignatureAdapter
from src.adapter.factory import AdapterFactory
from src.engine.verification_engine import VerificationEngine
from src.exceptions import AlgorithmNotSupportedError
from src.models import FinalConclusion, TestCase, VerificationResult


# ── 模拟适配器 ──────────────────────────────────────────────

class MockAdapter(SignatureAdapter):
    """模拟适配器，返回预设的 VerificationResult"""

    def __init__(self, algorithm: str, preset_result: VerificationResult = None):
        self.algorithm = algorithm
        self.preset = preset_result
        self.called_with = None  # 记录调用参数

    def verify(self, test_case: TestCase, debug: bool = False) -> VerificationResult:
        self.called_with = (test_case, debug)
        if self.preset is not None:
            return self.preset
        # 默认：验证成功
        return VerificationResult(
            is_valid=True,
            technical_failure=False,
            failure_reason="",
            detail_location="",
        )


class MockAdapterFactory:
    """辅助工具：注册/注销模拟适配器"""

    _saved: dict = {}

    @classmethod
    def register(cls, algorithm: str, adapter_cls: type):
        cls._saved[algorithm] = AdapterFactory._adapter_registry.get(algorithm)
        AdapterFactory._adapter_registry[algorithm] = adapter_cls

    @classmethod
    def restore(cls, algorithm: str):
        old = cls._saved.pop(algorithm, None)
        if old is not None:
            AdapterFactory._adapter_registry[algorithm] = old
        else:
            AdapterFactory._adapter_registry.pop(algorithm, None)


# ── 工具函数 ────────────────────────────────────────────────

def _make_tc(algorithm: str = "ML-DSA-65",
             expected: bool = True) -> TestCase:
    return TestCase(
        source_file="test.json",
        group_id=0,
        case_id=0,
        algorithm=algorithm,
        mode="standard",
        public_key=b"pk",
        message=b"msg",
        signature=b"sig",
        expected_valid=expected,
    )


# ── 测试类 ──────────────────────────────────────────────────

class TestDetermineStatus:
    """测试 _determine_status 静态方法"""

    def test_technical_failure(self):
        status, cons = VerificationEngine._determine_status(
            is_valid=False, expected_valid=True, technical_failure=True,
        )
        assert status == "技术性不通过"
        assert cons == "不一致"

    def test_technical_failure_even_if_match(self):
        """技术性不通过优先于任何结果匹配"""
        status, cons = VerificationEngine._determine_status(
            is_valid=False, expected_valid=False, technical_failure=True,
        )
        assert status == "技术性不通过"
        assert cons == "不一致"

    def test_pass_true_true(self):
        status, cons = VerificationEngine._determine_status(
            is_valid=True, expected_valid=True, technical_failure=False,
        )
        assert status == "通过"
        assert cons == "一致"

    def test_pass_false_false(self):
        status, cons = VerificationEngine._determine_status(
            is_valid=False, expected_valid=False, technical_failure=False,
        )
        assert status == "通过"
        assert cons == "一致"

    def test_mismatch_true_false(self):
        """预期 false 实际 true"""
        status, cons = VerificationEngine._determine_status(
            is_valid=True, expected_valid=False, technical_failure=False,
        )
        assert status == "预期不符"
        assert cons == "不一致"

    def test_mismatch_false_true(self):
        """预期 true 实际 false"""
        status, cons = VerificationEngine._determine_status(
            is_valid=False, expected_valid=True, technical_failure=False,
        )
        assert status == "预期不符"
        assert cons == "不一致"


class TestVerificationEngineRun:
    """测试 VerificationEngine.run() 完整流程"""

    @pytest.fixture(autouse=True)
    def setup_mock(self):
        """注册模拟适配器，测试后恢复"""
        MockAdapterFactory.register("ML-DSA-44", MockAdapter)
        MockAdapterFactory.register("ML-DSA-65", MockAdapter)
        MockAdapterFactory.register("ML-DSA-65-PREHASH", MockAdapter)
        yield
        MockAdapterFactory.restore("ML-DSA-44")
        MockAdapterFactory.restore("ML-DSA-65")
        MockAdapterFactory.restore("ML-DSA-65-PREHASH")

    def test_run_passes_result(self):
        engine = VerificationEngine()
        tc = _make_tc(expected=True)
        conclusion = engine.run(tc)
        assert isinstance(conclusion, FinalConclusion)
        assert conclusion.final_status == "通过"
        assert conclusion.consistency == "一致"
        assert conclusion.actual_valid is True
        assert conclusion.expected_valid is True

    def test_expected_mismatch(self):
        engine = VerificationEngine()
        tc = _make_tc(expected=False)  # 预期 false，但 mock 默认返回 True
        conclusion = engine.run(tc)
        assert conclusion.final_status == "预期不符"
        assert conclusion.consistency == "不一致"
        assert conclusion.actual_valid is True
        assert conclusion.expected_valid is False

    def test_technical_failure_from_adapter(self):
        """模拟适配器返回技术性不通过"""
        preset = VerificationResult(
            is_valid=False,
            technical_failure=True,
            failure_reason="LE_INIT_FAIL",
            detail_location="模拟: 算法库初始化失败",
        )
        # 用预设结果的 MockAdapter 覆盖
        adapter = MockAdapter("ML-DSA-65", preset_result=preset)
        AdapterFactory._adapter_registry["ML-DSA-65"] = lambda alg: adapter

        engine = VerificationEngine()
        tc = _make_tc(expected=True)
        conclusion = engine.run(tc)
        assert conclusion.final_status == "技术性不通过"
        assert conclusion.consistency == "不一致"
        assert conclusion.verification_detail.failure_reason == "LE_INIT_FAIL"

    def test_debug_mode_passed_to_adapter(self):
        """debug 参数应透传给适配器"""
        adapter = MockAdapter("ML-DSA-65")
        AdapterFactory._adapter_registry["ML-DSA-65"] = lambda alg: adapter

        engine = VerificationEngine()
        tc = _make_tc()
        engine.run(tc, debug=True)
        assert adapter.called_with is not None
        _tc, debug_flag = adapter.called_with
        assert debug_flag is True

    def test_already_registered_algorithm(self):
        engine = VerificationEngine()
        tc = _make_tc(algorithm="ML-DSA-65-PREHASH")
        conclusion = engine.run(tc)
        assert conclusion.final_status == "通过"

    def test_unsupported_algorithm_raises(self):
        engine = VerificationEngine()
        tc = _make_tc(algorithm="RSA-2048")
        with pytest.raises(AlgorithmNotSupportedError):
            engine.run(tc)

    def test_intermediate_values_in_detail(self):
        """中间值应在 VerificationResult 中保留"""
        preset = VerificationResult(
            is_valid=True,
            technical_failure=False,
            failure_reason="",
            detail_location="",
            intermediate_values={"challenge_c": "0x1a2b"},
        )
        adapter = MockAdapter("ML-DSA-65", preset_result=preset)
        AdapterFactory._adapter_registry["ML-DSA-65"] = lambda alg: adapter

        engine = VerificationEngine()
        tc = _make_tc()
        conclusion = engine.run(tc, debug=True)
        iv = conclusion.verification_detail.intermediate_values
        assert iv.get("challenge_c") == "0x1a2b"

    def test_elapsed_ms_preserved(self):
        """验证耗时应在结果中保留"""
        preset = VerificationResult(
            is_valid=True,
            technical_failure=False,
            failure_reason="",
            detail_location="",
            elapsed_ms=12.5,
        )
        adapter = MockAdapter("ML-DSA-65", preset_result=preset)
        AdapterFactory._adapter_registry["ML-DSA-65"] = lambda alg: adapter

        engine = VerificationEngine()
        tc = _make_tc()
        conclusion = engine.run(tc)
        assert conclusion.verification_detail.elapsed_ms == 12.5

    def test_actual_valid_matches_verification(self):
        """actual_valid 应与 VerificationResult.is_valid 一致"""
        preset = VerificationResult(
            is_valid=False, technical_failure=False,
            failure_reason="", detail_location="",
        )
        adapter = MockAdapter("ML-DSA-65", preset_result=preset)
        AdapterFactory._adapter_registry["ML-DSA-65"] = lambda alg: adapter

        engine = VerificationEngine()
        tc = _make_tc(expected=False)
        conclusion = engine.run(tc)
        assert conclusion.actual_valid is False
        assert conclusion.final_status == "通过"
