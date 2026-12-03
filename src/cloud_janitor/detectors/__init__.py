"""Importing this package registers every detector in ``REGISTRY``."""

from .base import REGISTRY, Detector, ScanConfig, ScanContext

__all__ = ["REGISTRY", "Detector", "ScanConfig", "ScanContext"]
