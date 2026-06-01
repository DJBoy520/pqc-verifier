"""算法适配器工厂"""

from typing import Dict, Type

from src.adapter.base import SignatureAdapter
from src.adapter.mldsa import MLDSAAdapter
from src.exceptions import AlgorithmNotSupportedError


class AdapterFactory:
    """算法适配器工厂 - 根据算法标识返回对应的适配器实例"""

    _adapter_registry: Dict[str, Type[SignatureAdapter]] = {
        "ML-DSA-44": MLDSAAdapter,
        "ML-DSA-65": MLDSAAdapter,
        "ML-DSA-87": MLDSAAdapter,
        "ML-DSA-44-PREHASH": MLDSAAdapter,
        "ML-DSA-65-PREHASH": MLDSAAdapter,
        "ML-DSA-87-PREHASH": MLDSAAdapter,
    }

    @classmethod
    def get_adapter(cls, algorithm: str) -> SignatureAdapter:
        """
        根据算法标识返回对应适配器实例。

        Args:
            algorithm: 算法标识，如 "ML-DSA-65"。

        Returns:
            SignatureAdapter: 算法适配器实例。

        Raises:
            AlgorithmNotSupportedError: 算法不支持。
        """
        algo_upper = algorithm.upper()
        if algo_upper not in cls._adapter_registry:
            raise AlgorithmNotSupportedError(f"不支持的算法: {algorithm}")
        adapter_cls = cls._adapter_registry[algo_upper]
        return adapter_cls(algorithm)

    @classmethod
    def register(cls, algorithm: str, adapter_cls: Type[SignatureAdapter]) -> None:
        """
        注册新的算法适配器（扩展接口）。

        Args:
            algorithm: 算法标识。
            adapter_cls: 适配器类。
        """
        cls._adapter_registry[algorithm.upper()] = adapter_cls
