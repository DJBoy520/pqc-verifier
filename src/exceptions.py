"""抗量子签名算法验证程序 - 自定义异常模块"""


class CryptoValidatorError(Exception):
    """所有自定义异常的基类"""
    pass


class ParseError(CryptoValidatorError):
    """JSON解析或字段格式错误"""
    pass


class AlgorithmNotSupportedError(CryptoValidatorError):
    """不支持的算法标识"""
    pass


class LibraryError(CryptoValidatorError):
    """底层算法库调用失败"""
    pass


class VerificationError(CryptoValidatorError):
    """验证过程中内部错误"""
    pass
