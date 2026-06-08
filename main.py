#!/usr/bin/env python3
"""
抗量子签名算法正确性验证程序 - 命令行入口

支持 --file 和 --dir 两种模式。
"""

import argparse
import json
import os
import sys
from typing import List, Optional, Tuple, Union

from src.parser.input_parser import InputParser
from src.engine.keygen_engine import KeyGenVerificationEngine
from src.engine.verification_engine import VerificationEngine
from src.models import (
    FinalConclusion,
    KeyGenFinalConclusion,
    KeyGenTestCase,
    TestCase,
)
from src.reporter.report_generator import ReportGenerator
from src.config.config_manager import Config
from src.exceptions import CryptoValidatorError, ParseError


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    """解析命令行参数"""
    parser = argparse.ArgumentParser(
        description="抗量子签名算法正确性验证程序",
    )
    parser.add_argument(
        "--file", type=str, help="指定单个 JSON 文件进行验证",
    )
    parser.add_argument(
        "--dir", type=str, help="指定文件夹路径，验证该文件夹下所有 .json 文件",
    )
    parser.add_argument(
        "--debug", action="store_true", help="开启调试模式",
    )
    parser.add_argument(
        "--engineer", type=str, help="检测认证工程师姓名",
    )
    parser.add_argument(
        "--config", type=str, default=None, help="配置文件路径（默认 config.json）",
    )
    return parser.parse_args(argv)


def process_single_file(
    file_path: str,
    engineer_name: Optional[str],
    config: Config,
    sig_engine: VerificationEngine,
    keygen_engine: KeyGenVerificationEngine,
    reporter: ReportGenerator,
    logger,
) -> Tuple[List[Union[FinalConclusion, KeyGenFinalConclusion]], int]:
    """
    处理单个 JSON 文件，根据文件类型自动选择签名验证或密钥生成验证引擎。

    Args:
        file_path: JSON 文件路径。
        engineer_name: 检测认证工程师姓名（可选）。
        config: 配置实例。
        sig_engine: 签名验证引擎。
        keygen_engine: 密钥生成验证引擎。
        reporter: 报告生成器实例。
        logger: 日志记录器。

    Returns:
        Tuple[List[Union[FinalConclusion, KeyGenFinalConclusion]], int]:
            (结论列表, 解析到的用例数)
    """
    logger.info(f"正在处理文件: {file_path}")

    # 先读 JSON 文件检测类型
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            raw_data = json.load(f)
    except (json.JSONDecodeError, OSError) as e:
        logger.error(f"文件读取失败: {file_path} - {e}")
        print(f"  文件读取失败: {e}", file=sys.stderr)
        return [], 0

    if not isinstance(raw_data, dict):
        logger.error(f"JSON 顶层必须是一个对象: {file_path}")
        return [], 0

    file_type = InputParser.detect_file_type(raw_data)
    is_keygen = file_type == "keygen"

    # 解析测试用例
    try:
        raw_cases = InputParser.parse_file(file_path)
    except ParseError as e:
        logger.error(f"文件解析失败: {file_path} - {e}")
        print(f"  文件解析失败: {e}", file=sys.stderr)
        return [], 0

    if not raw_cases:
        logger.warning(f"文件中没有有效的测试用例: {file_path}")
        print(f"  警告: 文件中没有有效的测试用例")
        return [], 0

    conclusions: List[Union[FinalConclusion, KeyGenFinalConclusion]] = []
    engine = keygen_engine if is_keygen else sig_engine

    for i, tc in enumerate(raw_cases):
        try:
            conclusion = engine.run(tc, debug=config.debug_mode)
        except Exception as e:
            logger.error(f"验证异常 (文件 {tc.source_file}, "
                         f"组 {tc.group_id}, 用例 {tc.case_id}): {e}")
            print(f"  验证异常: {e}")
            continue

        conclusions.append(conclusion)

        # 打印简要结果
        brief = reporter.generate_brief(conclusion)
        prefix = f"  [{i + 1}/{len(raw_cases)}]"
        print(f"{prefix} {brief}")

    return conclusions, len(raw_cases)


def process_folder(
    folder_path: str,
    engineer_name: Optional[str],
    config: Config,
    sig_engine: VerificationEngine,
    keygen_engine: KeyGenVerificationEngine,
    reporter: ReportGenerator,
    logger,
) -> Tuple[List[Union[FinalConclusion, KeyGenFinalConclusion]], int]:
    """
    处理文件夹下所有 .json 文件。

    Args:
        folder_path: 文件夹路径。
        engineer_name: 检测认证工程师姓名（可选）。
        config: 配置实例。
        sig_engine: 签名验证引擎。
        keygen_engine: 密钥生成验证引擎。
        reporter: 报告生成器实例。
        logger: 日志记录器。

    Returns:
        Tuple[List[Union[FinalConclusion, KeyGenFinalConclusion]], int]:
            (所有结论列表, 处理的文件数)
    """
    if not os.path.isdir(folder_path):
        logger.error(f"文件夹不存在: {folder_path}")
        print(f"  文件夹不存在: {folder_path}", file=sys.stderr)
        return [], 0

    # 收集所有 .json 文件（非递归，按文件名排序）
    json_files = sorted(
        f for f in os.listdir(folder_path)
        if f.lower().endswith(".json") and os.path.isfile(
            os.path.join(folder_path, f),
        )
    )

    if not json_files:
        print(f"  指定文件夹中没有 .json 文件")
        return [], 0

    logger.info(f"在文件夹中发现 {len(json_files)} 个 .json 文件: {folder_path}")

    all_conclusions: List[Union[FinalConclusion, KeyGenFinalConclusion]] = []
    total_files = 0

    for filename in json_files:
        file_path = os.path.join(folder_path, filename)
        logger.info(f"处理文件 ({total_files + 1}/{len(json_files)}): {filename}")

        conclusions, case_count = process_single_file(
            file_path, engineer_name, config,
            sig_engine, keygen_engine, reporter, logger,
        )
        all_conclusions.extend(conclusions)
        total_files += 1

    return all_conclusions, total_files


def print_statistics(
    conclusions: List[Union[FinalConclusion, KeyGenFinalConclusion]],
) -> None:
    """打印统计信息"""
    if not conclusions:
        return

    total = len(conclusions)
    passed = sum(1 for c in conclusions if c.final_status == "通过")
    technical = sum(1 for c in conclusions if c.final_status == "技术性不通过")
    mismatch = sum(1 for c in conclusions if c.final_status == "预期不符")
    keygen_mismatch = sum(1 for c in conclusions
                          if c.final_status == "密钥对不匹配")

    print()
    print("=" * 40)
    print(f"验证统计")
    print("=" * 40)
    print(f"  总用例数:        {total}")
    print(f"  通过:            {passed}")
    print(f"  技术性不通过:    {technical}")
    print(f"  预期不符:        {mismatch}")
    print(f"  密钥对不匹配:    {keygen_mismatch}")
    print(f"  通过率:          {passed / total * 100:.1f}%")
    print("=" * 40)


def main(argv: Optional[List[str]] = None) -> None:
    """主入口"""
    args = parse_args(argv)
    config = Config()

    # 加载配置
    if args.config:
        try:
            config.load_config(args.config)
        except ParseError as e:
            print(f"配置文件加载失败: {e}", file=sys.stderr)
            sys.exit(1)

    if args.debug:
        config.debug_mode = True

    logger = config.get_logger("main")
    reporter = ReportGenerator()
    sig_engine = VerificationEngine()
    keygen_engine = KeyGenVerificationEngine()

    all_conclusions: List[Union[FinalConclusion, KeyGenFinalConclusion]] = []

    try:
        if args.file:
            print(f"处理文件: {args.file}")
            conclusions, _ = process_single_file(
                args.file, args.engineer, config,
                sig_engine, keygen_engine, reporter, logger,
            )
            all_conclusions.extend(conclusions)

        elif args.dir:
            print(f"处理文件夹: {args.dir}")
            conclusions, _ = process_folder(
                args.dir, args.engineer, config,
                sig_engine, keygen_engine, reporter, logger,
            )
            all_conclusions.extend(conclusions)

        else:
            print("请指定 --file 或 --dir")
            sys.exit(1)

    except CryptoValidatorError as e:
        logger.error(f"程序执行失败: {e}")
        print(f"错误: {e}", file=sys.stderr)
        sys.exit(1)

    # 生成详细报告
    if all_conclusions:
        output_dir = config.detailed_report_dir
        try:
            reporter.generate_detailed(
                all_conclusions,
                output_dir=output_dir,
                engineer_name=args.engineer,
                per_case_file=True,
            )
            logger.info(f"详细报告已生成至: {output_dir}")
            print(f"\n详细报告已生成至: {output_dir}")
        except Exception as e:
            logger.error(f"生成详细报告失败: {e}")
            print(f"  警告: 详细报告生成失败: {e}", file=sys.stderr)

        # 打印统计
        print_statistics(all_conclusions)
    else:
        print("\n没有生成任何验证结论。")


if __name__ == "__main__":
    main()
