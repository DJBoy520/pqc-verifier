"""pytest 全局配置"""

import pytest

from src.config.config_manager import Config


@pytest.fixture(autouse=True)
def reset_config_before_test():
    """每个测试前重置 Config 单例，避免状态污染"""
    Config._reset()
    yield
