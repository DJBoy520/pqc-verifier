"""集成测试：使用真实 liboqs 密钥对验证完整数据流"""

import json
import os
import tempfile

import pytest

from src.engine.verification_engine import VerificationEngine
from src.models import TestCase
from src.parser.input_parser import InputParser
from src.reporter.report_generator import ReportGenerator
from src.config.config_manager import Config


# ── 条件跳过：liboqs 不可用时跳过集成测试 ──────────────────

def _liboqs_available() -> bool:
    try:
        import oqs
        sig = oqs.Signature("ML-DSA-65")
        sig.free()
        return True
    except Exception:
        return False


requires_liboqs = pytest.mark.skipif(
    not _liboqs_available(),
    reason="liboqs 不可用，跳过需要真实密钥生成的集成测试",
)


# ── 集成测试 ────────────────────────────────────────────────

class TestFullPipelineIntegration:
    """完整端到端流程测试"""

    def _generate_real_test_vector(self, algorithm: str = "ML-DSA-65",
                                    tamper: bool = False) -> dict:
        """生成真实的测试向量"""
        import oqs
        sig = oqs.Signature(algorithm)
        pk = sig.generate_keypair()
        msg = b"Integration test message for ML-DSA"
        signature = sig.sign(msg)
        sig.free()

        if tamper:
            sig_bytes = bytearray(signature)
            sig_bytes[42] ^= 0xFF
            signature = bytes(sig_bytes)

        return {
            "public_key": pk,
            "message": msg,
            "signature": signature,
        }

    def _write_test_vector_json(self, tv: dict, file_path: str,
                                 algorithm: str = "ML-DSA-65",
                                 expected_valid: bool = True) -> None:
        """将测试向量写入 JSON 文件（单用例格式）"""
        import base64
        data = {
            "规范标识": "CCTCC-SIG-VER-V1.0",
            "算法标识": algorithm,
            "公钥": base64.b64encode(tv["public_key"]).decode(),
            "消息": tv["message"].hex(),
            "签名": base64.b64encode(tv["signature"]).decode(),
            "预期有效": expected_valid,
        }
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)

    # ── 单用例流程 ────────────────────────────────────────────

    @requires_liboqs
    def test_single_valid_signature_pipeline(self):
        """完整的单用例流程：生成 → 解析 → 验证 → 报告"""
        Config._reset()
        tv = self._generate_real_test_vector()

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False,
        ) as f:
            json_path = f.name

        try:
            self._write_test_vector_json(tv, json_path, expected_valid=True)

            # 1. 解析
            cases = InputParser.parse_file(json_path)
            assert len(cases) == 1
            tc = cases[0]
            assert tc.algorithm == "ML-DSA-65"
            assert tc.expected_valid is True

            # 2. 验证
            engine = VerificationEngine()
            conclusion = engine.run(tc)
            assert conclusion.actual_valid is True
            assert conclusion.final_status == "通过"
            assert conclusion.consistency == "一致"

            # 3. 报告
            config = Config()
            with tempfile.TemporaryDirectory() as report_dir:
                ReportGenerator.generate_detailed(
                    [conclusion], report_dir,
                    engineer_name="测试工程师",
                )
                files = os.listdir(report_dir)
                assert len(files) == 1
                report_path = os.path.join(report_dir, files[0])
                with open(report_path, "r", encoding="utf-8") as f:
                    report = json.load(f)
                assert report["最终结论"] == "通过"
                assert report["实际验证结果"] is True
                assert report["预期有效"] is True
                assert report["检测认证工程师"] == "测试工程师"
                assert isinstance(report["验证耗时毫秒"], (int, float))
                assert report["验证耗时毫秒"] > 0
        finally:
            os.unlink(json_path)

    # ── 篡改签名流程 ──────────────────────────────────────────

    @requires_liboqs
    def test_tampered_signature_pipeline(self):
        """篡改签名：预期有效=True，实际=False → 预期不符"""
        Config._reset()
        tv = self._generate_real_test_vector(tamper=True)

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False,
        ) as f:
            json_path = f.name

        try:
            self._write_test_vector_json(tv, json_path, expected_valid=True)

            cases = InputParser.parse_file(json_path)
            tc = cases[0]

            engine = VerificationEngine()
            conclusion = engine.run(tc)
            assert conclusion.actual_valid is False
            assert conclusion.final_status == "预期不符"
            assert conclusion.consistency == "不一致"

            brief = ReportGenerator.generate_brief(conclusion)
            assert "预期不符" in brief
            assert "True" in brief
            assert "False" in brief
        finally:
            os.unlink(json_path)

    # ── 技术性不通过流程 ──────────────────────────────────────

    @requires_liboqs
    def test_prehash_technical_failure_pipeline(self):
        """预哈希模式 → 技术性不通过"""
        Config._reset()
        tv = self._generate_real_test_vector()

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False,
        ) as f:
            json_path = f.name

        try:
            self._write_test_vector_json(
                tv, json_path, algorithm="ML-DSA-65-PREHASH",
                expected_valid=True,
            )

            cases = InputParser.parse_file(json_path)
            assert cases[0].mode == "prehash"

            engine = VerificationEngine()
            conclusion = engine.run(cases[0])
            assert conclusion.final_status == "技术性不通过"
            assert conclusion.consistency == "不一致"
            assert conclusion.verification_detail.failure_reason == "US_PREHASH_MODE"
        finally:
            os.unlink(json_path)

    # ── 批量流程 ──────────────────────────────────────────────

    @requires_liboqs
    def test_batch_pipeline(self):
        """批量格式：一个有效签名 + 一个篡改签名"""
        Config._reset()
        import base64

        # 生成两组测试数据
        tv1 = self._generate_real_test_vector(tamper=False)
        tv2 = self._generate_real_test_vector(tamper=True)

        batch = {
            "规范标识": "CCTCC-SIG-VER-V1.0",
            "支持的算法": ["ML-DSA-65"],
            "测试组": [{
                "测试组编号": 1,
                "算法标识": "ML-DSA-65",
                "公钥": base64.b64encode(tv1["public_key"]).decode(),
                "测试用例总数": 2,
                "测试用例": [
                    {
                        "用例编号": 1,
                        "消息": tv1["message"].hex(),
                        "签名": base64.b64encode(tv1["signature"]).decode(),
                        "预期有效": True,
                        "备注": "有效签名",
                    },
                    {
                        "用例编号": 2,
                        "消息": tv2["message"].hex(),
                        "签名": base64.b64encode(tv2["signature"]).decode(),
                        "预期有效": False,
                        "备注": "篡改签名",
                    },
                ],
            }],
        }

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False,
        ) as f:
            json.dump(batch, f, ensure_ascii=False, indent=2)
            json_path = f.name

        try:
            cases = InputParser.parse_file(json_path)
            assert len(cases) == 2

            engine = VerificationEngine()

            # 第一个：有效签名 → 通过
            c1 = engine.run(cases[0])
            assert c1.final_status == "通过", f"预期通过, 得到 {c1.final_status}"
            assert c1.actual_valid is True

            # 第二个：篡改签名，预期 false → 通过（因为实际 false == 预期 false）
            c2 = engine.run(cases[1])
            assert c2.final_status == "通过"
            assert c2.actual_valid is False
        finally:
            os.unlink(json_path)

    # ── 文件夹批量流程 ────────────────────────────────────────

    @requires_liboqs
    def test_folder_pipeline(self):
        """文件夹批量：多个文件，逐一处理并生成汇总报告"""
        Config._reset()
        import base64
        from main import process_folder

        # 生成两个测试文件
        tv_good = self._generate_real_test_vector(tamper=False)
        tv_bad = self._generate_real_test_vector(tamper=True)

        with tempfile.TemporaryDirectory() as folder:
            file1 = os.path.join(folder, "alice.json")
            file2 = os.path.join(folder, "bob.json")

            for fname, tv, expected in [
                (file1, tv_good, True),
                (file2, tv_bad, False),
            ]:
                with open(fname, "w", encoding="utf-8") as f:
                    json.dump({
                        "规范标识": "CCTCC-SIG-VER-V1.0",
                        "算法标识": "ML-DSA-65",
                        "公钥": base64.b64encode(tv["public_key"]).decode(),
                        "消息": tv["message"].hex(),
                        "签名": base64.b64encode(tv["signature"]).decode(),
                        "预期有效": expected,
                    }, f, ensure_ascii=False)

            config = Config()
            logger = config.get_logger("integration_test")
            sig_engine = VerificationEngine()
            keygen_engine = None  # 签名测试不需要
            reporter = ReportGenerator()

            with tempfile.TemporaryDirectory() as report_dir:
                config.detailed_report_dir = report_dir

                conclusions, file_count = process_folder(
                    folder, "集成测试", config,
                    sig_engine, keygen_engine, reporter, logger,
                )

                assert file_count == 2
                assert len(conclusions) == 2

                # 验证统计：一个通过（有效签名 true），一个通过（篡改签名 false）
                passed = sum(1 for c in conclusions if c.final_status == "通过")
                assert passed == 2

                # 手动生成详细报告并验证
                reporter.generate_detailed(
                    conclusions, report_dir, engineer_name="集成测试",
                )
                report_files = os.listdir(report_dir)
                assert len(report_files) == 2
                # 验证报告文件名符合格式
                assert any("alice.json_case_0_0.json" in f for f in report_files)
                assert any("bob.json_case_0_0.json" in f for f in report_files)
                # 验证报告内容
                for fname in report_files:
                    fpath = os.path.join(report_dir, fname)
                    with open(fpath, "r", encoding="utf-8") as f:
                        report = json.load(f)
                    assert report["最终结论"] == "通过"
                    assert "验证耗时毫秒" in report
                    assert report["验证耗时毫秒"] > 0
