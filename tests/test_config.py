"""Config 模块单元测试"""

import json
import logging
import os
import tempfile
from pathlib import Path

import pytest

from src.config.config_manager import Config, DEFAULT_CONFIG
from src.exceptions import ParseError


class TestConfigSingleton:
    """测试单例模式"""

    def test_singleton_returns_same_instance(self):
        c1 = Config()
        c2 = Config()
        assert c1 is c2

    def test_singleton_shared_state(self):
        c1 = Config()
        c2 = Config()
        c1.debug_mode = True
        assert c2.debug_mode is True


class TestConfigDefaults:

    @pytest.fixture(autouse=True)
    def reset_config(self):
        Config._reset()
        yield
    """测试默认配置"""

    def test_default_values(self):
        config = Config()
        assert config.debug_mode is False
        assert config.deterministic is True
        assert config.detailed_report_dir == "./验证报告"
        assert config.log_level == "INFO"
        assert config.intermediate_values_enabled is False
        assert config.large_field_skip == ["matrix_A"]

    def test_debug_mode_enables_intermediate(self):
        config = Config()
        config.debug_mode = True
        assert config.intermediate_values_enabled is True

    def test_debug_mode_disabled_keeps_intermediate_off(self):
        config = Config()
        # 确保默认 intermediate 是 False
        config.intermediate_values_enabled = False
        config.debug_mode = False
        assert config.intermediate_values_enabled is False

    def test_turn_off_debug_preserves_intermediate_setting(self):
        """关闭调试模式不应自动关闭中间值（用户可能手动开启）"""
        config = Config()
        config.intermediate_values_enabled = True
        config.debug_mode = False
        assert config.intermediate_values_enabled is True

    def test_log_level_case_insensitive(self):
        config = Config()
        config.log_level = "debug"
        assert config.log_level == "DEBUG"
        config.log_level = "Info"
        assert config.log_level == "INFO"

    def test_invalid_log_level_falls_back(self):
        config = Config()
        config.log_level = "INVALID_LEVEL"
        assert config.log_level == "INFO"


class TestConfigLoad:

    @pytest.fixture(autouse=True)
    def reset_config(self):
        Config._reset()
        yield
    """测试从文件加载配置"""

    @pytest.fixture
    def temp_config(self):
        """创建临时配置文件"""
        data = {
            "debug_mode": True,
            "deterministic": False,
            "detailed_report_dir": "./测试报告",
            "log_level": "DEBUG",
            "intermediate_values_enabled": True,
            "large_field_skip": ["matrix_A", "matrix_B"],
        }
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False,
        ) as f:
            json.dump(data, f)
            tmp_path = f.name
        yield tmp_path
        os.unlink(tmp_path)

    def test_load_from_file(self, temp_config):
        config = Config()
        config.load_config(temp_config)
        assert config.debug_mode is True
        assert config.deterministic is False
        assert config.detailed_report_dir == "./测试报告"
        assert config.log_level == "DEBUG"
        assert config.intermediate_values_enabled is True
        assert config.large_field_skip == ["matrix_A", "matrix_B"]

    def test_load_partial_config(self):
        """部分覆盖应只修改指定字段"""
        config = Config()
        # 先设置一个基线
        original_report_dir = config.detailed_report_dir

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False,
        ) as f:
            json.dump({"debug_mode": True}, f)
            tmp_path = f.name

        try:
            config.load_config(tmp_path)
            assert config.debug_mode is True  # 被覆盖
            assert config.detailed_report_dir == original_report_dir  # 保持默认
        finally:
            os.unlink(tmp_path)

    def test_nonexistent_file(self):
        """不存在的文件应静默保留默认值"""
        config = Config()
        config.load_config("/tmp/nonexistent_config_xyz.json")
        assert config.debug_mode is False  # 仍为默认值

    def test_invalid_json_raises_error(self):
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False,
        ) as f:
            f.write("{invalid json}")
            tmp_path = f.name

        try:
            config = Config()
            with pytest.raises(ParseError, match="JSON.*错误"):
                config.load_config(tmp_path)
        finally:
            os.unlink(tmp_path)

    def test_non_dict_json_raises_error(self):
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", encoding="utf-8", delete=False,
        ) as f:
            json.dump(["not", "a", "dict"], f)
            tmp_path = f.name

        try:
            config = Config()
            with pytest.raises(ParseError, match="JSON 对象"):
                config.load_config(tmp_path)
        finally:
            os.unlink(tmp_path)

    def test_to_dict(self):
        """to_dict 应准确反映当前配置"""
        config = Config()
        d = config.to_dict()
        assert d["debug_mode"] is False
        assert d["deterministic"] is True
        assert d["log_level"] == "INFO"


class TestConfigLogger:

    @pytest.fixture(autouse=True)
    def reset_config(self):
        Config._reset()
        yield
    """测试日志生成"""

    @pytest.fixture(autouse=True)
    def reset_loggers(self):
        """每个测试前清空 logger 缓存，避免跨测试干扰"""
        config = Config()
        config._loggers = {}
        # 清理 logging 模块中的 handlers
        for name in list(logging.Logger.manager.loggerDict.keys()):
            logger = logging.getLogger(name)
            logger.handlers = []
            logger.setLevel(logging.NOTSET)
        yield

    def test_get_logger_returns_logger(self):
        config = Config()
        logger = config.get_logger("test")
        assert isinstance(logger, logging.Logger)
        assert logger.name == "test"

    def test_logger_reuses_instance(self):
        config = Config()
        l1 = config.get_logger("reuse_test")
        l2 = config.get_logger("reuse_test")
        assert l1 is l2

    def test_logger_writes_to_console_and_file(self, capsys):
        config = Config()
        config.log_level = "DEBUG"
        logger = config.get_logger("io_test")

        # 发送一条日志
        test_msg = "这是一条测试日志消息"
        logger.info(test_msg)

        # 检查控制台输出
        captured = capsys.readouterr()
        assert test_msg in captured.out

        # 检查文件输出
        log_path = Path("logs/app.log")
        assert log_path.exists()
        content = log_path.read_text(encoding="utf-8")
        assert test_msg in content

    def test_logger_level_respected(self, capsys):
        """DEBUG 级别的日志在 INFO 级别下不应输出"""
        config = Config()
        config.log_level = "INFO"
        logger = config.get_logger("level_test")

        logger.debug("这条 debug 信息不应出现")

        captured = capsys.readouterr()
        assert "不应出现" not in captured.out

    def test_logger_file_rotation(self):
        """确认文件 handler 配置了轮转"""
        config = Config()
        logger = config.get_logger("rotation_test")
        file_handlers = [
            h for h in logger.handlers
            if isinstance(h, logging.handlers.RotatingFileHandler)
        ]
        assert len(file_handlers) == 1
        assert file_handlers[0].maxBytes == 5 * 1024 * 1024
        assert file_handlers[0].backupCount == 3

    @pytest.fixture(autouse=True)
    def cleanup_logs(self):
        """测试后清理日志文件"""
        yield
        log_path = Path("logs/app.log")
        if log_path.exists():
            log_path.unlink()
        log_dir = Path("logs")
        if log_dir.exists() and not any(log_dir.iterdir()):
            log_dir.rmdir()
