"""输入解析模块 - 解析 JSON 格式的测试向量文件"""

import base64
import json
import os
from typing import Dict, List, Optional, Union

from src.exceptions import ParseError
from src.models import (
    ALL_ALGORITHMS,
    KeyGenTestCase,
    TestCase,
)


class InputParser:
    """JSON 格式测试向量解析器"""

    # 必填顶层字段（单用例格式）
    _SINGLE_REQUIRED = {"规范标识", "算法标识", "公钥", "消息", "签名", "预期有效"}
    # 批量格式必填字段
    _BATCH_REQUIRED = {"规范标识", "支持的算法", "测试组"}
    # 测试组内必填字段
    _GROUP_REQUIRED = {"算法标识", "测试用例"}
    # 单个用例必填字段
    _CASE_REQUIRED = {"消息", "签名", "预期有效"}

    @staticmethod
    def detect_file_type(data: dict) -> str:
        """检测 JSON 文件的测试类型

        通过「规范标识」或「算法」字段判断：
        - "keygen"  → 密钥生成验证
        - "signature" → 签名验证（默认）

        Args:
            data: 解析后的 JSON 数据。

        Returns:
            str: "keygen" 或 "signature"。
        """
        spec_id = data.get("规范标识", "")
        if isinstance(spec_id, str) and "KEYGEN" in spec_id.upper():
            return "keygen"
        if data.get("算法") == "keygen":
            return "keygen"
        return "signature"

    @staticmethod
    def parse_file(
        file_path: str,
    ) -> Union[List[TestCase], List[KeyGenTestCase]]:
        """
        解析 JSON 文件，支持单用例和批量格式。

        Args:
            file_path: JSON 文件路径。

        Returns:
            List[TestCase]: 解析得到的测试用例列表。

        Raises:
            ParseError: 文件不存在、JSON 错误、字段缺失、编码错误。
        """
        # 检查文件是否存在
        if not os.path.isfile(file_path):
            raise ParseError(f"文件不存在: {file_path}")

        # 读取并解析 JSON
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except json.JSONDecodeError as e:
            raise ParseError(f"JSON 格式错误: {e}")
        except OSError as e:
            raise ParseError(f"文件读取失败: {e}")

        if not isinstance(data, dict):
            raise ParseError("JSON 顶层必须是一个对象")

        source_file = os.path.basename(file_path)

        # 根据文件类型分流
        file_type = InputParser.detect_file_type(data)
        if file_type == "keygen":
            return InputParser._parse_keygen_format(data, source_file)

        # 签名验证：判断格式（批量或单用例）
        if "测试组" in data:
            return InputParser._parse_batch_format(data, source_file)
        else:
            return InputParser._parse_single_format(data, source_file)

    # ── 密钥生成解析 ─────────────────────────────────────────

    @staticmethod
    def _parse_keygen_format(data: dict, source_file: str) -> List[KeyGenTestCase]:
        """解析密钥生成验证格式的 JSON

        格式参考 tests/vectors/keygen_valid_cases.json：
        {
          "规范标识": "CCTCC-KEYGEN-V1.0",
          "算法": "keygen",
          "测试用例": [
            {
              "算法标识": "ML-DSA-65",
              "种子": "hex...",
              "预期公钥": "hex...",
              "预期私钥": "hex...",
              "测试消息": "hex..."
            }
          ]
        }

        Args:
            data: 解析后的 JSON 数据。
            source_file: 源文件名。

        Returns:
            List[KeyGenTestCase]: 解析得到的密钥生成测试用例。

        Raises:
            ParseError: 字段缺失或格式错误。
        """
        cases_raw = data.get("测试用例", [])
        if not isinstance(cases_raw, list):
            raise ParseError("「测试用例」必须是数组")

        results: List[KeyGenTestCase] = []
        for ci, case in enumerate(cases_raw):
            alg = case.get("算法标识", "")
            if not alg:
                raise ParseError(f"用例 #{ci} 缺少「算法标识」")

            seed_hex = case.get("种子", "")
            if not seed_hex:
                raise ParseError(f"用例 #{ci} 缺少「种子」")

            expected_sk_hex = case.get("预期私钥", "")
            test_msg_hex = case.get("测试消息", "")

            results.append(KeyGenTestCase(
                source_file=source_file,
                group_id=0,
                case_id=ci + 1,
                algorithm=alg,
                seed=bytes.fromhex(seed_hex),
                expected_public_key=bytes.fromhex(case.get("预期公钥", "")),
                expected_private_key=(
                    bytes.fromhex(expected_sk_hex) if expected_sk_hex else None
                ),
                verify_private_key=bool(expected_sk_hex),
                test_message=(
                    bytes.fromhex(test_msg_hex) if test_msg_hex else None
                ),
            ))

        return results

    # ── 格式识别与解析 ─────────────────────────────────────────

    @staticmethod
    def _parse_single_format(data: dict, source_file: str) -> List[TestCase]:
        """解析单次验证格式（无测试组）"""
        # 检查必填字段
        missing = InputParser._check_missing(data, InputParser._SINGLE_REQUIRED)
        if missing:
            raise ParseError(f"缺少必填字段: {', '.join(sorted(missing))}")

        algorithm = data["算法标识"]
        InputParser._validate_algorithm(algorithm)
        mode = InputParser._detect_mode(algorithm)
        engineer_name = data.get("检测认证工程师")

        public_key = InputParser._decode_public_key(data["公钥"])
        message = InputParser._decode_message(data["消息"])
        signature = InputParser._decode_signature(data["签名"])

        expected_valid = data["预期有效"]
        if not isinstance(expected_valid, bool):
            raise ParseError("「预期有效」必须是布尔值")

        # 提取备注等元数据
        metadata = {}
        for key in ("备注", "备注信息", "comment", "commentary"):
            if key in data:
                metadata[key] = data[key]

        test_case = TestCase(
            source_file=source_file,
            group_id=0,
            case_id=0,
            algorithm=algorithm,
            mode=mode,
            public_key=public_key,
            message=message,
            signature=signature,
            expected_valid=expected_valid,
            engineer_name=engineer_name,
            metadata=metadata,
        )
        return [test_case]

    @staticmethod
    def _parse_batch_format(data: dict, source_file: str) -> List[TestCase]:
        """解析批量格式（含"测试组"结构）"""
        # 检查必填字段
        missing = InputParser._check_missing(data, InputParser._BATCH_REQUIRED)
        if missing:
            raise ParseError(f"缺少必填字段: {', '.join(sorted(missing))}")

        supported = data["支持的算法"]
        if not isinstance(supported, list):
            raise ParseError("「支持的算法」必须是数组")

        groups = data["测试组"]
        if not isinstance(groups, list):
            raise ParseError("「测试组」必须是数组")

        results: List[TestCase] = []

        # 全局的检测认证工程师（作为顶层字段）
        global_engineer = data.get("检测认证工程师")

        for gi, group in enumerate(groups):
            if not isinstance(group, dict):
                raise ParseError(f"测试组 #{gi} 必须是对象")

            missing_g = InputParser._check_missing(
                group, InputParser._GROUP_REQUIRED,
            )
            if missing_g:
                raise ParseError(
                    f"测试组 #{gi} 缺少必填字段: {', '.join(sorted(missing_g))}",
                )

            algorithm = group["算法标识"]
            InputParser._validate_algorithm(algorithm)
            mode = InputParser._detect_mode(algorithm)

            # 组级公钥（可选，如果用例内没有则使用组级）
            group_pk_raw = group.get("公钥", "")
            group_engineer = group.get("检测认证工程师") or global_engineer

            cases = group["测试用例"]
            if not isinstance(cases, list):
                raise ParseError(f"测试组 #{gi} 的「测试用例」必须是数组")

            for ci, case in enumerate(cases):
                if not isinstance(case, dict):
                    raise ParseError(f"测试组 #{gi} 用例 #{ci} 必须是对象")

                missing_c = InputParser._check_missing(
                    case, InputParser._CASE_REQUIRED,
                )
                if missing_c:
                    raise ParseError(
                        f"测试组 #{gi} 用例 #{ci} "
                        f"缺少必填字段: {', '.join(sorted(missing_c))}",
                    )

                # 公钥：优先用例级，否则组级
                pk_raw = case.get("公钥", group_pk_raw)
                if not pk_raw:
                    raise ParseError(
                        f"测试组 #{gi} 用例 #{ci} 缺少公钥",
                    )

                expected_valid = case["预期有效"]
                if not isinstance(expected_valid, bool):
                    raise ParseError(
                        f"测试组 #{gi} 用例 #{ci} 「预期有效」必须是布尔值",
                    )

                # 用例级检测认证工程师覆盖
                case_engineer = (
                    case.get("检测认证工程师")
                    or group_engineer
                )

                # 元数据
                metadata = {}
                for key in ("备注",):
                    if key in case:
                        metadata[key] = case[key]

                test_case = TestCase(
                    source_file=source_file,
                    group_id=group.get("测试组编号", gi + 1),
                    case_id=case.get("用例编号", ci + 1),
                    algorithm=algorithm,
                    mode=mode,
                    public_key=InputParser._decode_public_key(pk_raw),
                    message=InputParser._decode_message(case["消息"]),
                    signature=InputParser._decode_signature(case["签名"]),
                    expected_valid=expected_valid,
                    engineer_name=case_engineer,
                    metadata=metadata,
                )
                results.append(test_case)

        return results

    # ── 解码方法 ──────────────────────────────────────────────

    @staticmethod
    def _decode_public_key(raw: str) -> bytes:
        """解码公钥（Base64）"""
        try:
            return base64.b64decode(raw)
        except (ValueError, TypeError) as e:
            raise ParseError(f"公钥 Base64 解码失败: {e}")

    @staticmethod
    def _decode_message(raw: str) -> bytes:
        """解码消息（十六进制字符串，无 0x 前缀）"""
        if not raw:
            return b""
        # 去除可能的 0x/0X 前缀
        hex_str = raw.strip()
        if hex_str.startswith(("0x", "0X")):
            hex_str = hex_str[2:]
        if not hex_str:
            return b""
        try:
            return bytes.fromhex(hex_str)
        except ValueError as e:
            raise ParseError(f"消息十六进制解码失败: {e}")

    @staticmethod
    def _decode_signature(raw: str) -> bytes:
        """解码签名（Base64）"""
        if not raw:
            return b""
        try:
            return base64.b64decode(raw)
        except (ValueError, TypeError) as e:
            raise ParseError(f"签名 Base64 解码失败: {e}")

    # ── 校验方法 ──────────────────────────────────────────────

    @staticmethod
    def _validate_algorithm(algorithm: str) -> None:
        """验证算法标识是否支持"""
        if algorithm not in ALL_ALGORITHMS:
            raise ParseError(f"不支持的算法标识: {algorithm}")

    @staticmethod
    def _detect_mode(algorithm: str) -> str:
        """根据算法标识自动判断模式"""
        return "prehash" if algorithm.upper().endswith("-PREHASH") else "standard"

    @staticmethod
    def _check_missing(data: dict, required: set) -> set:
        """检查必填字段缺失"""
        return {f for f in required if f not in data}
