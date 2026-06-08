"""密钥生成验证引擎 —— 编排适配器调用、比较结果、生成结论"""

import logging

from src.adapter.mldsa_keygen import MLDSAKeyGenAdapter
from src.exceptions import AlgorithmNotSupportedError
from src.models import KeyGenFinalConclusion, KeyGenResult, KeyGenTestCase

logger = logging.getLogger(__name__)


class KeyGenVerificationEngine:
    """密钥生成验证引擎

    接收 KeyGenTestCase，使用 MLDSAKeyGenAdapter 执行确定性密钥生成，
    比较计算出的公钥/私钥与预期值，生成最终结论。

    适配器内部已集成 DeterministicRNGContext，密钥生成时自动启用
    确定性 RNG，完成后自动恢复默认 RNG。
    """

    def run(
        self, test_case: KeyGenTestCase, debug: bool = False
    ) -> KeyGenFinalConclusion:
        """执行一次密钥生成验证

        Args:
            test_case: 密钥生成验证测试用例。
            debug: 是否开启调试模式。

        Returns:
            KeyGenFinalConclusion: 密钥生成验证结论。

        Raises:
            AlgorithmNotSupportedError: 算法不支持。
        """
        # ── 获取适配器 ──────────────────────────────────────
        adapter = MLDSAKeyGenAdapter(test_case.algorithm)

        # ── 执行密钥生成 ────────────────────────────────────
        actual_result: KeyGenResult = adapter.generate(
            test_case, debug=debug
        )

        # ── 确定状态 ────────────────────────────────────────
        final_status, consistency = self._determine_status(
            actual_result, test_case
        )

        return KeyGenFinalConclusion(
            test_case=test_case,
            actual_result=actual_result,
            final_status=final_status,
            consistency=consistency,
        )

    # ──────────────────────────────────────────────────────────

    @staticmethod
    def _determine_status(
        result: KeyGenResult, test_case: KeyGenTestCase
    ) -> tuple:
        """根据验证结果确定 final_status 和 consistency

        Args:
            result: 密钥生成验证结果。
            test_case: 原始测试用例。

        Returns:
            tuple: (final_status, consistency)
        """
        # 技术性不通过优先
        if result.technical_failure:
            return ("技术性不通过", "不一致")

        # 检查公钥是否匹配
        pubkey_ok = result.pubkey_match

        # 检查私钥匹配（仅在要求验证时）
        privkey_ok = (
            result.privkey_match
            if test_case.verify_private_key
            else True
        )

        if pubkey_ok and privkey_ok:
            return ("通过", "一致")
        else:
            return ("密钥对不匹配", "不一致")
