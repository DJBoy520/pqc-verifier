"""MLDSAAdapter 单元测试

使用 liboqs-python 生成真实密钥对和签名进行验证测试。
"""

import os
import time

import pytest

from src.adapter.base import SignatureAdapter
from src.adapter.mldsa import MLDSAAdapter
from src.adapter.factory import AdapterFactory
from src.exceptions import AlgorithmNotSupportedError
from src.models import TestCase


# ── 工具函数 ────────────────────────────────────────────────

def _generate_test_vector(algorithm: str) -> dict:
    """使用 liboqs 生成真实的密钥对和签名"""
    import oqs
    sig = oqs.Signature(algorithm)
    pk = sig.generate_keypair()
    msg = b"Test message for ML-DSA verification"
    signature = sig.sign(msg)
    sig.free()
    return {"pk": pk, "msg": msg, "sig": signature}


def _make_test_case(algorithm: str, pk: bytes, msg: bytes,
                    sig: bytes, expected: bool = True) -> TestCase:
    return TestCase(
        source_file="test",
        group_id=0,
        case_id=0,
        algorithm=algorithm,
        mode="standard",
        public_key=pk,
        message=msg,
        signature=sig,
        expected_valid=expected,
    )


# ── 模块级夹具（所有测试类共享） ───────────────────────────

@pytest.fixture(scope="module")
def tv44():
    return _generate_test_vector("ML-DSA-44")

@pytest.fixture(scope="module")
def tv65():
    return _generate_test_vector("ML-DSA-65")

@pytest.fixture(scope="module")
def tv87():
    return _generate_test_vector("ML-DSA-87")


# ── 测试类 ──────────────────────────────────────────────────

class TestMLDSAAdapter:

    # ── 标准模式验证 ──────────────────────────────────────────

    def test_verify_valid_ml_dsa_44(self, tv44):
        adapter = MLDSAAdapter("ML-DSA-44")
        tc = _make_test_case("ML-DSA-44", tv44["pk"], tv44["msg"], tv44["sig"])
        result = adapter.verify(tc)
        assert result.is_valid is True
        assert result.technical_failure is False
        assert result.elapsed_ms > 0

    def test_verify_valid_ml_dsa_65(self, tv65):
        adapter = MLDSAAdapter("ML-DSA-65")
        tc = _make_test_case("ML-DSA-65", tv65["pk"], tv65["msg"], tv65["sig"])
        result = adapter.verify(tc)
        assert result.is_valid is True
        assert result.technical_failure is False

    def test_verify_valid_ml_dsa_87(self, tv87):
        adapter = MLDSAAdapter("ML-DSA-87")
        tc = _make_test_case("ML-DSA-87", tv87["pk"], tv87["msg"], tv87["sig"])
        result = adapter.verify(tc)
        assert result.is_valid is True
        assert result.technical_failure is False

    # ── 篡改签名验证 ──────────────────────────────────────────

    def test_verify_tampered_signature(self, tv65):
        bad_sig = bytearray(tv65["sig"])
        bad_sig[0] ^= 0xFF  # 翻转第一个字节
        adapter = MLDSAAdapter("ML-DSA-65")
        tc = _make_test_case(
            "ML-DSA-65", tv65["pk"], tv65["msg"], bytes(bad_sig), expected=False,
        )
        result = adapter.verify(tc)
        assert result.is_valid is False
        assert result.technical_failure is False

    def test_verify_wrong_message(self, tv65):
        """使用正确的密钥对和签名，但消息不同"""
        wrong_msg = b"Different message"
        adapter = MLDSAAdapter("ML-DSA-65")
        tc = _make_test_case(
            "ML-DSA-65", tv65["pk"], wrong_msg, tv65["sig"], expected=False,
        )
        result = adapter.verify(tc)
        assert result.is_valid is False
        assert result.technical_failure is False

    def test_verify_wrong_public_key(self, tv65):
        """使用不同的公钥验证"""
        import oqs
        sig2 = oqs.Signature("ML-DSA-65")
        wrong_pk = sig2.generate_keypair()
        sig2.free()
        adapter = MLDSAAdapter("ML-DSA-65")
        tc = _make_test_case(
            "ML-DSA-65", wrong_pk, tv65["msg"], tv65["sig"], expected=False,
        )
        result = adapter.verify(tc)
        assert result.is_valid is False

    # ── 预哈希模式 ────────────────────────────────────────────

    def test_prehash_mode_returns_technical_failure(self):
        adapter = MLDSAAdapter("ML-DSA-65-PREHASH")
        tc = _make_test_case(
            "ML-DSA-65-PREHASH", b"pk", b"msg", b"sig",
        )
        result = adapter.verify(tc)
        assert result.technical_failure is True
        assert result.failure_reason == "US_PREHASH_MODE"

    # ── 调试模式 ──────────────────────────────────────────────

    def test_debug_mode_returns_empty_intermediate(self, tv65):
        adapter = MLDSAAdapter("ML-DSA-65")
        tc = _make_test_case("ML-DSA-65", tv65["pk"], tv65["msg"], tv65["sig"])
        result = adapter.verify(tc, debug=True)
        assert result.is_valid is True
        # liboqs 不提供中间值，预期为空字典
        assert result.intermediate_values == {}

    # ── 异常处理 ──────────────────────────────────────────────

    def test_invalid_public_key_handled_gracefully(self):
        """传入无效长度公钥，liboqs 不抛异常，返回无效结果"""
        adapter = MLDSAAdapter("ML-DSA-65")
        tc = _make_test_case(
            "ML-DSA-65", b"too-short", b"msg", b"sig",
        )
        result = adapter.verify(tc)
        # liboqs 会处理短公钥并返回 False，不会抛异常
        assert result.is_valid is False
        assert result.technical_failure is False

    def test_unsupported_algorithm_raises(self):
        with pytest.raises(AlgorithmNotSupportedError):
            MLDSAAdapter("UNSUPPORTED-ALGO-999")


class TestAdapterFactory:

    def test_get_ml_dsa_adapter(self):
        adapter = AdapterFactory.get_adapter("ML-DSA-65")
        assert isinstance(adapter, MLDSAAdapter)

    def test_get_adapter_case_insensitive(self):
        adapter = AdapterFactory.get_adapter("ml-dsa-65")
        assert isinstance(adapter, MLDSAAdapter)

    def test_get_adapter_prehash(self):
        adapter = AdapterFactory.get_adapter("ML-DSA-65-PREHASH")
        assert isinstance(adapter, MLDSAAdapter)

    def test_unsupported_algorithm_raises(self):
        with pytest.raises(AlgorithmNotSupportedError):
            AdapterFactory.get_adapter("RSA-2048")

    def test_register_new_algorithm(self):
        """测试扩展接口"""
        class DummyAdapter(SignatureAdapter):
            def __init__(self, algorithm):
                pass
            def verify(self, test_case, debug=False):
                pass
        AdapterFactory.register("DUMMY-1", DummyAdapter)
        adapter = AdapterFactory.get_adapter("DUMMY-1")
        assert isinstance(adapter, DummyAdapter)
        # 清理
        AdapterFactory._adapter_registry.pop("DUMMY-1", None)


class TestRealWorldScenarios:

    def test_multiple_verifications_same_adapter(self, tv65):
        """同一个适配器实例多次验证"""
        adapter = MLDSAAdapter("ML-DSA-65")
        tc1 = _make_test_case("ML-DSA-65", tv65["pk"], tv65["msg"], tv65["sig"])
        r1 = adapter.verify(tc1)
        assert r1.is_valid is True

        # 篡改后再次验证
        bad_sig = bytearray(tv65["sig"])
        bad_sig[-1] ^= 0x01
        tc2 = _make_test_case(
            "ML-DSA-65", tv65["pk"], tv65["msg"], bytes(bad_sig), expected=False,
        )
        r2 = adapter.verify(tc2)
        assert r2.is_valid is False

    def test_verify_different_messages_same_key(self, tv65):
        """同一密钥对验证不同消息"""
        adapter = MLDSAAdapter("ML-DSA-65")
        import oqs
        sig = oqs.Signature("ML-DSA-65")
        pk = sig.generate_keypair()
        msg1 = b"First message"
        msg2 = b"Second message"
        sig1 = sig.sign(msg1)
        sig2 = sig.sign(msg2)
        sig.free()

        tc1 = _make_test_case("ML-DSA-65", pk, msg1, sig1)
        assert adapter.verify(tc1).is_valid is True

        tc2 = _make_test_case("ML-DSA-65", pk, msg2, sig2)
        assert adapter.verify(tc2).is_valid is True

        # 交叉验证应失败
        tc3 = _make_test_case("ML-DSA-65", pk, msg2, sig1, expected=False)
        assert adapter.verify(tc3).is_valid is False
