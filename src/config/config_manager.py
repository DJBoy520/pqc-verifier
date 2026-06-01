"""配置与日志模块 - 单例模式管理应用配置"""

import json
import logging
import os
import sys
from logging.handlers import RotatingFileHandler
from typing import List, Optional

from src.exceptions import ParseError


# 默认配置（与 config.json 保持一致）
DEFAULT_CONFIG = {
    "debug_mode": False,
    "deterministic": True,
    "detailed_report_dir": "./验证报告",
    "log_level": "INFO",
    "intermediate_values_enabled": False,
    "large_field_skip": ["matrix_A"],
}


class Config:
    """应用配置（单例模式）"""

    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self):
        if self._initialized:
            return
        self._initialized = True

        # 先加载默认值
        self._apply_defaults()
        self._loggers: dict = {}

        # 自动加载默认配置路径
        self.load_config()

    # ── 配置属性 ──────────────────────────────────────────────

    @property
    def debug_mode(self) -> bool:
        return self._debug_mode

    @debug_mode.setter
    def debug_mode(self, value: bool) -> None:
        self._debug_mode = bool(value)
        # 调试模式下强制开启中间值输出
        if self._debug_mode:
            self._intermediate_values_enabled = True

    @property
    def deterministic(self) -> bool:
        return self._deterministic

    @deterministic.setter
    def deterministic(self, value: bool) -> None:
        self._deterministic = bool(value)

    @property
    def detailed_report_dir(self) -> str:
        return self._detailed_report_dir

    @detailed_report_dir.setter
    def detailed_report_dir(self, value: str) -> None:
        self._detailed_report_dir = str(value)

    @property
    def log_level(self) -> str:
        return self._log_level

    @log_level.setter
    def log_level(self, value: str) -> None:
        value = str(value).upper()
        if value not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
            value = "INFO"
        self._log_level = value

    @property
    def intermediate_values_enabled(self) -> bool:
        return self._intermediate_values_enabled

    @intermediate_values_enabled.setter
    def intermediate_values_enabled(self, value: bool) -> None:
        self._intermediate_values_enabled = bool(value)

    @property
    def large_field_skip(self) -> List[str]:
        return list(self._large_field_skip)

    @large_field_skip.setter
    def large_field_skip(self, value: List[str]) -> None:
        self._large_field_skip = list(value)

    # ── 加载配置 ──────────────────────────────────────────────

    def _apply_defaults(self) -> None:
        """应用默认配置"""
        for key, val in DEFAULT_CONFIG.items():
            priv = f"_{key}"
            setattr(self, priv, val)

    def load_config(self, config_file: Optional[str] = None) -> None:
        """
        从 JSON 配置文件加载设置。

        若文件不存在或 config_file 为 None，使用默认值。
        若文件存在但内容不合法，抛出 ParseError。

        Args:
            config_file: 配置文件路径。为 None 时不加载文件。

        Raises:
            ParseError: 配置文件解析失败。
        """
        if config_file is None:
            return

        if not os.path.isfile(config_file):
            # 文件不存在，保留默认值，静默处理
            return

        try:
            with open(config_file, "r", encoding="utf-8") as f:
                data = json.load(f)
        except json.JSONDecodeError as e:
            raise ParseError(f"配置文件 JSON 格式错误: {e}")
        except OSError as e:
            raise ParseError(f"配置文件读取失败: {e}")

        if not isinstance(data, dict):
            raise ParseError("配置文件顶层必须是一个 JSON 对象")

        # 映射到内部属性
        field_map = {
            "debug_mode": "debug_mode",
            "deterministic": "deterministic",
            "detailed_report_dir": "detailed_report_dir",
            "log_level": "log_level",
            "intermediate_values_enabled": "intermediate_values_enabled",
            "large_field_skip": "large_field_skip",
        }

        for json_key, attr_name in field_map.items():
            if json_key in data:
                setattr(self, attr_name, data[json_key])

    # ── 日志 ──────────────────────────────────────────────────

    def get_logger(self, name: str) -> logging.Logger:
        """
        获取或创建日志记录器（同时输出到控制台和文件）。

        日志文件写入 logs/app.log，支持自动轮转。
        控制台输出的格式比文件简洁。

        Args:
            name: 日志记录器名称。

        Returns:
            logging.Logger: 日志记录器实例。
        """
        if name in self._loggers:
            return self._loggers[name]

        logger = logging.getLogger(name)
        level = getattr(logging, self.log_level, logging.INFO)
        logger.setLevel(level)

        # 避免重复添加 handler
        if logger.handlers:
            self._loggers[name] = logger
            return logger

        formatter_file = logging.Formatter(
            "[%(asctime)s] [%(name)s] [%(levelname)-7s] %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        formatter_console = logging.Formatter(
            "[%(levelname)-7s] %(message)s",
        )

        # ── 文件日志（自动创建 logs/ 目录） ──
        log_dir = "logs"
        os.makedirs(log_dir, exist_ok=True)
        log_path = os.path.join(log_dir, "app.log")

        file_handler = RotatingFileHandler(
            log_path,
            maxBytes=5 * 1024 * 1024,  # 5MB
            backupCount=3,
            encoding="utf-8",
        )
        file_handler.setLevel(level)
        file_handler.setFormatter(formatter_file)
        logger.addHandler(file_handler)

        # ── 控制台日志 ──
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(level)
        console_handler.setFormatter(formatter_console)
        logger.addHandler(console_handler)

        self._loggers[name] = logger
        return logger

    # ── 工具方法 ──────────────────────────────────────────────

    @classmethod
    def _reset(cls) -> None:
        """
        重置单例状态（仅用于测试）。
        将 _instance 设为 None，下次访问时重新创建。
        """
        cls._instance = None

    def to_dict(self) -> dict:
        """将当前配置导出为字典（便于序列化/测试）"""
        return {
            "debug_mode": self.debug_mode,
            "deterministic": self.deterministic,
            "detailed_report_dir": self.detailed_report_dir,
            "log_level": self.log_level,
            "intermediate_values_enabled": self.intermediate_values_enabled,
            "large_field_skip": self.large_field_skip,
        }
