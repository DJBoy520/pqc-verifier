"""ML-DSA 密钥生成验证适配器

基于 liboqs 实现 ML-DSA (FIPS 204) 的确定性密钥生成，
用于验证密钥对是否与预期一致。

使用确定性 RNG 上下文包裹密钥生成调用，确保相同种子产生相同密钥对。
"""

import logging
import time
from typing import Dict

from src.models import KeyGenResult, KeyGenTestCase
from src.exceptions import AlgorithmNotSupportedError
from util.det_rng import DeterministicRNGContext

logger = logging.getLogger(__name__)


class MLDSAKeyGenAdapter:
    """ML-DSA 密钥生成验证适配器

    封装 liboqs-python 的 Signature 类，提供确定性密钥生成功能。
    算法名称直接映射为 liboqs 接受的标识符（如 "ML-DSA-65"）。
    """

    # liboqs 接受的算法名称映射
    ALGORITHM_MAP: Dict[str, str] = {
        "ML-DSA-44": "ML-DSA-44",
        "ML-DSA-65": "ML-DSA-65",
        "ML-DSA-87": "ML-DSA-87",
    }

    def __init__(self, algorithm: str) -> None:
        """初始化适配器

        Args:
            algorithm: 算法标识，如 "ML-DSA-65"。

        Raises:
            AlgorithmNotSupportedError: 不支持的算法。
        """
        algo_upper = algorithm.upper().replace("_", "-")
        if algo_upper not in self.ALGORITHM_MAP:
            raise AlgorithmNotSupportedError(
                f"不支持的算法: {algorithm}。"
                f" 支持的算法: {list(self.ALGORITHM_MAP.keys())}"
            )
        self._algorithm = algo_upper
        self._liboqs_alg = self.ALGORITHM_MAP[algo_upper]

    def generate(self, test_case: KeyGenTestCase, debug: bool = False) -> KeyGenResult:
        """执行确定性密钥生成

        使用 test_case.seed 设置确定性 RNG，调用 liboqs 生成密钥对，
        然后自动恢复默认 RNG。

        Args:
            test_case: 密钥生成验证测试用例。
            debug: 是否返回中间值（当前不实现）。

        Returns:
            KeyGenResult: 密钥生成验证结果。
        """
        start_time = time.monotonic()

        # ── 种子长度校验（ML-DSA 种子固定为 32 字节） ──────
        if len(test_case.seed) != 32:
            elapsed = (time.monotonic() - start_time) * 1000
            return KeyGenResult(
                computed_public_key=b"",
                technical_failure=True,
                failure_reason="PE_SEED_LENGTH_INVALID",
                detail_location=(
                    f"种子长度应为 32 字节，实际为 {len(test_case.seed)} 字节"
                ),
                elapsed_ms=round(elapsed, 2),
            )

        # ── 导入 liboqs ──────────────────────────────────────
        try:
            import oqs
        except ImportError as e:
            elapsed = (time.monotonic() - start_time) * 1000
            return KeyGenResult(
                computed_public_key=b"",
                technical_failure=True,
                failure_reason="LE_INIT_FAIL",
                detail_location=f"liboqs-python 未安装: {e}",
                elapsed_ms=round(elapsed, 2),
            )

        # ── 确定性密钥生成 ────────────────────────────────────
        try:
            with DeterministicRNGContext(test_case.seed):
                sig = oqs.Signature(self._liboqs_alg)
                try:
                    public_key = sig.generate_keypair()
                    private_key = sig.export_secret_key()
                finally:
                    sig.free()
        except Exception as e:
            elapsed = (time.monotonic() - start_time) * 1000
            logger.warning("密钥生成失败: %s", e)
            return KeyGenResult(
                computed_public_key=b"",
                technical_failure=True,
                failure_reason="LE_VERIFY_API_CALL",
                detail_location=f"liboqs 密钥生成异常: {e}",
                elapsed_ms=round(elapsed, 2),
            )

        elapsed = (time.monotonic() - start_time) * 1000

        # ── 内部一致性校验（私钥非空且长度合理） ──────────
        internal_consistent = bool(private_key) and len(private_key) > 0

        # ── 自洽性校验（签名→验签） ─────────────────────
        # 注意：liboqs-python 的 sign() 使用对象内部生成的密钥对，
        #       没有加载外部私钥的接口。因此使用相同种子重新生成密钥对。
        self_consistent = True
        if internal_consistent and test_case.test_message is not None:
            try:
                with DeterministicRNGContext(test_case.seed):
                    sig2 = oqs.Signature(self._liboqs_alg)
                    try:
                        sig2.generate_keypair()  # 内部加载相同密钥
                        signature = sig2.sign(test_case.test_message)
                        self_consistent = sig2.verify(
                            test_case.test_message, signature,
                            public_key  # 或用 sig2 自身的公钥
                        )
                    finally:
                        sig2.free()
            except Exception as e:
                logger.warning("自洽性校验跳过: %s", e)
                self_consistent = False

        # ── 与预期值比对 ────────────────────────────────────
        pubkey_match = public_key == test_case.expected_public_key

        privkey_match = True  # 默认不检查私钥
        if test_case.verify_private_key:
            if test_case.expected_private_key is not None:
                privkey_match = private_key == test_case.expected_private_key
            else:
                privkey_match = False  # 要求验证但未提供预期私钥

        return KeyGenResult(
            computed_public_key=public_key,
            computed_private_key=private_key,
            pubkey_match=pubkey_match,
            privkey_match=privkey_match,
            internal_consistent=internal_consistent,
            self_consistent=self_consistent,
            technical_failure=False,
            elapsed_ms=round(elapsed, 2),
        )
