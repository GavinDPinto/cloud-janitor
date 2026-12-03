"""Importing this package registers every detector in ``REGISTRY``."""

from . import ebs, ec2, network, security, storage  # noqa: F401
from .base import REGISTRY, Detector, ScanConfig, ScanContext

__all__ = ["REGISTRY", "Detector", "ScanConfig", "ScanContext"]
