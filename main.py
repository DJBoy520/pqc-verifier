#!/usr/bin/env python3
"""
抗量子签名算法正确性验证程序 - 命令行入口

支持 --file 和 --dir 两种模式。
"""

import argparse
import sys
from typing import List, Optional

from src.parser.input_parser import InputParser
from src.adapter.factory import AdapterFactory
from src.engine.verification_engine import VerificationEngine
from src.models import FinalConclusion, TestCase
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
    engine: VerificationEngine,
    reporter: ReportGenerator,
    logger,
) -> None:
    """处理单个 JSON 文件"""
    raise NotImplementedError


def process_folder(
    folder_path: str,
    engineer_name: Optional[str],
    config: Config,
    engine: VerificationEngine,
    reporter: ReportGenerator,
    logger,
) -> None:
    """处理文件夹下所有 .json 文件"""
    raise NotImplementedError


def main(argv: Optional[List[str]] = None) -> None:
    """主入口"""
    args = parse_args(argv)
    config = Config()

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
    engine = VerificationEngine()

    try:
        if args.file:
            process_single_file(
                args.file, args.engineer, config, engine, reporter, logger,
            )
        elif args.dir:
            process_folder(
                args.dir, args.engineer, config, engine, reporter, logger,
            )
        else:
            print("请指定 --file 或 --dir")
            sys.exit(1)
    except CryptoValidatorError as e:
        logger.error(f"程序执行失败: {e}")
        print(f"错误: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
