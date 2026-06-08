"""main.py 命令行入口单元测试"""

import os
import tempfile

import pytest

from main import main, parse_args, print_statistics
from src.models import FinalConclusion, TestCase, VerificationResult


class TestParseArgs:
    """测试命令行参数解析"""

    def test_file_arg(self):
        args = parse_args(["--file", "test.json"])
        assert args.file == "test.json"
        assert args.dir is None
        assert args.debug is False
        assert args.engineer is None

    def test_dir_arg(self):
        args = parse_args(["--dir", "/some/path"])
        assert args.dir == "/some/path"
        assert args.file is None

    def test_debug_flag(self):
        args = parse_args(["--file", "test.json", "--debug"])
        assert args.debug is True

    def test_engineer(self):
        args = parse_args(["--file", "test.json", "--engineer", "张三"])
        assert args.engineer == "张三"

    def test_config(self):
        args = parse_args(["--file", "test.json", "--config", "my_config.json"])
        assert args.config == "my_config.json"

    def test_no_args(self):
        args = parse_args([])
        assert args.file is None
        assert args.dir is None

    def test_all_args(self):
        args = parse_args([
            "--file", "input.json",
            "--dir", "inputs/",
            "--debug",
            "--engineer", "李四",
            "--config", "custom.json",
        ])
        assert args.file == "input.json"
        assert args.dir == "inputs/"
        assert args.debug is True
        assert args.engineer == "李四"
        assert args.config == "custom.json"


class TestPrintStatistics:
    """测试统计信息打印"""

    def test_empty_list(self, capsys):
        print_statistics([])
        captured = capsys.readouterr()
        assert captured.out == ""

    def _make_conclusion(self, status: str) -> FinalConclusion:
        tc = TestCase(
            source_file="test.json", group_id=0, case_id=0,
            algorithm="ML-DSA-65", mode="standard",
            public_key=b"pk", message=b"msg", signature=b"sig",
            expected_valid=True,
        )
        vd = VerificationResult(
            is_valid=(status == "通过"),
            technical_failure=(status == "技术性不通过"),
            failure_reason="",
            detail_location="",
        )
        return FinalConclusion(
            test_case=tc, actual_valid=vd.is_valid,
            expected_valid=True,
            consistency="一致" if status == "通过" else "不一致",
            final_status=status,
            verification_detail=vd,
        )

    def test_all_pass(self, capsys):
        conclusions = [self._make_conclusion("通过") for _ in range(3)]
        print_statistics(conclusions)
        captured = capsys.readouterr()
        assert "总用例数:" in captured.out
        assert "通过:" in captured.out
        assert "技术性不通过:" in captured.out
        assert "预期不符:" in captured.out
        assert "密钥对不匹配:" in captured.out
        assert "100.0%" in captured.out

    def test_mixed(self, capsys):
        conclusions = [
            self._make_conclusion("通过"),
            self._make_conclusion("技术性不通过"),
            self._make_conclusion("预期不符"),
            self._make_conclusion("通过"),
        ]
        print_statistics(conclusions)
        captured = capsys.readouterr()
        assert "总用例数:" in captured.out
        assert "通过:" in captured.out
        assert "技术性不通过:" in captured.out
        assert "预期不符:" in captured.out
        assert "密钥对不匹配:" in captured.out
        assert "50.0%" in captured.out


class TestMainEntry:
    """测试 main() 入口"""

    @pytest.fixture(autouse=True)
    def setup(self):
        # 重置 Config 单例
        from src.config.config_manager import Config
        Config._reset()
        yield

    def test_no_args_exits(self):
        """无参数应退出"""
        with pytest.raises(SystemExit):
            main([])

    def test_nonexistent_file(self, capsys):
        """不存在的文件应报错但不退出"""
        main(["--file", "/tmp/nonexistent_file_xyz.json"])
        captured = capsys.readouterr()
        assert "文件读取失败" in captured.err or "文件解析失败" in captured.err

    def test_nonexistent_dir(self, capsys):
        """不存在的文件夹应提示但不退出"""
        main(["--dir", "/tmp/nonexistent_dir_xyz"])
        captured = capsys.readouterr()
        assert "文件夹不存在" in captured.err

    def test_dir_no_json_files(self, capsys):
        """空文件夹应提示但不退出"""
        with tempfile.TemporaryDirectory() as tmpdir:
            main(["--dir", tmpdir])
            captured = capsys.readouterr()
            assert "没有 .json 文件" in captured.out

    def test_file_parse_error(self, capsys):
        """解析失败的 JSON 文件应输出错误但不退出"""
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False,
        ) as f:
            f.write("{invalid json}")
            tmp_path = f.name
        try:
            main(["--file", tmp_path])
            captured = capsys.readouterr()
            assert "文件读取失败" in captured.err or "文件解析失败" in captured.err
        finally:
            os.unlink(tmp_path)
