"""配置与日志模块 - 单例模式管理应用配置"""

import logging
from typing import List, Optional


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

        # 默认配置
        self.debug_mode: bool = False
        self.deterministic: bool = True
        self.detailed_report_dir: str = "./验证报告"
        self.log_level: str = "INFO"
        self.intermediate_values_enabled: bool = False
        self.large_field_skip: List[str] = ["matrix_A"]

        self._loggers: dict = {}

    def load_config(self, config_file: str = "config.json") -> None:
        """
        从 JSON 配置文件加载设置。

        Args:
            config_file: 配置文件路径。

        Raises:
            ParseError: 配置文件解析失败。
        """
        raise NotImplementedError

    def get_logger(self, name: str) -> logging.Logger:
        """
        获取或创建日志记录器（同时输出到控制台和文件）。

        Args:
            name: 日志记录器名称。

        Returns:
            logging.Logger: 日志记录器实例。
        """
        raise NotImplementedError
