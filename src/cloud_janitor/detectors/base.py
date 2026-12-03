"""Detector registry and the context object passed to every detector."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from ..aws import ClientFactory
from ..models import Finding, utcnow
from ..pricing import PriceTable


@dataclass
class ScanConfig:
    """Thresholds that decide what counts as "waste"."""

    snapshot_age_days: int = 90
    stopped_days: int = 30
    ami_age_days: int = 90
    # Window for CloudWatch-based idleness checks (LBs, NAT, RDS, S3).
    lookback_days: int = 7
    # RDS: flag when peak connections over the window is <= this.
    rds_max_connections: float = 0
    # S3: flag non-empty buckets with fewer requests than this over the window
    # (only when S3 request metrics are enabled on the bucket).
    s3_max_requests: float = 10
    # S3: buckets smaller than this many bytes count as "tiny".
    s3_tiny_bytes: int = 1024 * 1024


@dataclass
class ScanContext:
    """Everything a detector needs to scan one region."""

    clients: ClientFactory
    region: str
    pricing: PriceTable
    config: ScanConfig = field(default_factory=ScanConfig)
    now: datetime = field(default_factory=utcnow)
    # Every region in this scan (used by global detectors such as S3).
    regions: tuple[str, ...] = ()
    # Non-fatal problems (e.g. AccessDenied on a single bucket).
    warnings: list[str] = field(default_factory=list)

    def warn(self, message: str) -> None:
        self.warnings.append(message)

    def client(self, service: str, region: str | None = None) -> Any:
        return self.clients.client(service, region or self.region)

    def paginate(self, service: str, operation: str, key: str, **kwargs: Any) -> Iterable[Any]:
        paginator = self.client(service).get_paginator(operation)
        for page in paginator.paginate(**kwargs):
            yield from page.get(key, [])

    # -- CloudWatch ---------------------------------------------------------
    def metric(
        self,
        namespace: str,
        metric_name: str,
        dimensions: dict[str, str],
        statistic: str = "Sum",
        days: int | None = None,
        region: str | None = None,
    ) -> float | None:
        """Aggregate a metric over the lookback window.

        Returns ``None`` when CloudWatch has no datapoints at all, so callers
        can tell "zero activity" apart from "metric not published".
        """
        days = days or self.config.lookback_days
        cw = self.client("cloudwatch", region)
        resp = cw.get_metric_statistics(
            Namespace=namespace,
            MetricName=metric_name,
            Dimensions=[{"Name": k, "Value": v} for k, v in dimensions.items()],
            StartTime=self.now - timedelta(days=days),
            EndTime=self.now,
            Period=86400,
            Statistics=[statistic],
        )
        points = [p[statistic] for p in resp.get("Datapoints", []) if statistic in p]
        if not points:
            return None
        if statistic == "Maximum":
            return max(points)
        if statistic == "Minimum":
            return min(points)
        if statistic == "Average":
            return sum(points) / len(points)
        return sum(points)


DetectorFn = Callable[[ScanContext], Iterable[Finding]]


@dataclass(frozen=True)
class Detector:
    resource_type: str
    title: str
    fn: DetectorFn
    # Global detectors run once per scan instead of once per region.
    is_global: bool = False

    def run(self, ctx: ScanContext) -> list[Finding]:
        return list(self.fn(ctx))


REGISTRY: dict[str, Detector] = {}


def detector(resource_type: str, title: str, *, is_global: bool = False) -> Callable[[DetectorFn], DetectorFn]:
    def wrap(fn: DetectorFn) -> DetectorFn:
        REGISTRY[resource_type] = Detector(resource_type, title, fn, is_global)
        return fn

    return wrap
