"""确定性 RNG 与密钥生成适配器单元测试"""

import json
import os

import pytest

from src.adapter.mldsa_keygen import MLDSAKeyGenAdapter
from src.exceptions import AlgorithmNotSupportedError
from src.models import KeyGenTestCase
from util.det_rng import set_deterministic_rng, restore_default_rng

# ── 测试向量路径 ──────────────────────────────────────────────
_VECTORS_DIR = os.path.join(os.path.dirname(__file__), "vectors")
_KEYGEN_VALID_JSON = os.path.join(_VECTORS_DIR, "keygen_valid_cases.json")


# ── 辅助函数 ──────────────────────────────────────────────

def _load_keygen_vectors() -> list[dict]:
    """从 JSON 测试向量文件加载密钥生成用例"""
    with open(_KEYGEN_VALID_JSON, "r", encoding="utf-8") as f:
        data = json.load(f)
    return data["测试用例"]


def _hex(s: str) -> bytes:
    return bytes.fromhex(s)


# ══════════════════════════════════════════════════════════════
# 测试类
# ══════════════════════════════════════════════════════════════

class TestDeterministicRNG:
    """确定性 RNG 基础行为测试"""

    _SEED = b"\xAA" * 32

    def test_same_seed_same_public_key(self):
        """相同种子生成相同公钥"""
        adapter = MLDSAKeyGenAdapter("ML-DSA-65")

        tc = KeyGenTestCase(
            source_file="test.json", group_id=0, case_id=0,
            algorithm="ML-DSA-65", seed=self._SEED,
            expected_public_key=b"",
        )
        r1 = adapter.generate(tc)
        r2 = adapter.generate(tc)

        assert not r1.technical_failure
        assert not r2.technical_failure
        assert r1.computed_public_key == r2.computed_public_key
        assert r1.computed_private_key == r2.computed_private_key

    def test_different_seed_different_public_key(self):
        """不同种子生成不同公钥（极小概率碰撞可忽略）"""
        adapter = MLDSAKeyGenAdapter("ML-DSA-65")

        tc1 = KeyGenTestCase(
            source_file="test.json", group_id=0, case_id=0,
            algorithm="ML-DSA-65", seed=b"\xAA" * 32,
            expected_public_key=b"",
        )
        tc2 = KeyGenTestCase(
            source_file="test.json", group_id=0, case_id=0,
            algorithm="ML-DSA-65", seed=b"\xBB" * 32,
            expected_public_key=b"",
        )
        r1 = adapter.generate(tc1)
        r2 = adapter.generate(tc2)

        assert not r1.technical_failure
        assert not r2.technical_failure
        assert r1.computed_public_key != r2.computed_public_key

    def test_restore_default_rng_no_error(self):
        """设置并恢复默认 RNG 不会报错"""

        # 设置确定性 RNG
        set_deterministic_rng(b"\xCC" * 32)

        # 恢复默认 RNG（不应抛出异常）
        restore_default_rng()

        # 再次设置和恢复
        set_deterministic_rng(b"\xDD" * 32)
        restore_default_rng()

        assert True  # 只要不抛异常就算通过

    def test_invalid_seed_length_returns_error(self):
        """错误长度的种子应返回 PE_SEED_LENGTH_INVALID"""
        adapter = MLDSAKeyGenAdapter("ML-DSA-65")

        # 1 字节种子（无效）
        tc = KeyGenTestCase(
            source_file="test.json", group_id=0, case_id=0,
            algorithm="ML-DSA-65", seed=b"\x01",
            expected_public_key=b"",
        )
        result = adapter.generate(tc)

        assert result.technical_failure
        assert result.failure_reason == "PE_SEED_LENGTH_INVALID"

    def test_invalid_seed_length_31(self):
        """31 字节种子（非 32）也应返回错误"""
        adapter = MLDSAKeyGenAdapter("ML-DSA-65")

        tc = KeyGenTestCase(
            source_file="test.json", group_id=0, case_id=0,
            algorithm="ML-DSA-65", seed=b"\x01" * 31,
            expected_public_key=b"",
        )
        result = adapter.generate(tc)

        assert result.technical_failure
        assert result.failure_reason == "PE_SEED_LENGTH_INVALID"


class TestKeyGenAdapter:
    """密钥生成适配器功能测试"""

    def test_all_algorithms_supported(self):
        """三个 ML-DSA 级别都应支持"""
        for alg in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]:
            adapter = MLDSAKeyGenAdapter(alg)
            tc = KeyGenTestCase(
                source_file="test.json", group_id=0, case_id=0,
                algorithm=alg, seed=b"\x11" * 32,
                expected_public_key=b"",
            )
            result = adapter.generate(tc)
            assert not result.technical_failure, f"{alg} 密钥生成失败"
            assert len(result.computed_public_key) > 0
            assert len(result.computed_private_key) > 0

    def test_invalid_algorithm_raises(self):
        """不支持的算法应抛出异常"""
        with pytest.raises(AlgorithmNotSupportedError):
            MLDSAKeyGenAdapter("ML-DSA-999")

    def test_internal_consistency_check(self):
        """内部一致性：私钥非空且长度合理"""
        adapter = MLDSAKeyGenAdapter("ML-DSA-65")
        tc = KeyGenTestCase(
            source_file="test.json", group_id=0, case_id=0,
            algorithm="ML-DSA-65", seed=b"\x22" * 32,
            expected_public_key=b"",
        )
        result = adapter.generate(tc)
        assert result.internal_consistent

    def test_self_consistency_with_message(self):
        """自洽性：密钥对签名+验签应通过"""
        adapter = MLDSAKeyGenAdapter("ML-DSA-65")
        tc = KeyGenTestCase(
            source_file="test.json", group_id=0, case_id=0,
            algorithm="ML-DSA-65", seed=b"\x33" * 32,
            expected_public_key=b"",
            test_message=b"Self-consistency test message",
        )
        result = adapter.generate(tc)
        assert result.self_consistent


class TestKeyGenIntegration:
    """密钥生成集成测试 —— 使用 JSON 测试向量"""

    @pytest.fixture(scope="class")
    def vectors(self) -> list[dict]:
        return _load_keygen_vectors()

    def test_from_vector_public_key_match(self, vectors: list[dict]):
        """对于 JSON 测试向量的每一条，生成的公钥应与预期一致"""
        for case in vectors:
            alg = case["算法标识"]
            seed = _hex(case["种子"])
            expected_pk = _hex(case["预期公钥"])

            adapter = MLDSAKeyGenAdapter(alg)
            tc = KeyGenTestCase(
                source_file=_KEYGEN_VALID_JSON,
                group_id=0, case_id=0,
                algorithm=alg, seed=seed,
                expected_public_key=expected_pk,
            )
            result = adapter.generate(tc)

            assert not result.technical_failure, (
                f"{alg}: 技术性失败 {result.failure_reason}"
            )
            assert result.pubkey_match, (
                f"{alg}: 公钥不匹配"
            )

    def test_from_vector_self_consistent(self, vectors: list[dict]):
        """JSON 测试向量中的密钥对应具备自洽性"""
        for case in vectors:
            alg = case["算法标识"]
            seed = _hex(case["种子"])
            msg_hex = case.get("测试消息", "")
            test_msg = _hex(msg_hex) if msg_hex else None

            if test_msg is None:
                continue

            adapter = MLDSAKeyGenAdapter(alg)
            tc = KeyGenTestCase(
                source_file=_KEYGEN_VALID_JSON,
                group_id=0, case_id=0,
                algorithm=alg, seed=seed,
                expected_public_key=b"",
                test_message=test_msg,
            )
            result = adapter.generate(tc)

            assert not result.technical_failure
            assert result.self_consistent, (
                f"{alg}: 自洽性校验失败"
            )
