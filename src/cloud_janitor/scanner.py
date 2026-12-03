"""Run detectors across regions in parallel and collect the results."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

from botocore.exceptions import BotoCoreError, ClientError

from .aws import ClientFactory
from .detectors import REGISTRY, Detector, ScanConfig, ScanContext
from .filters import TagRule, is_excluded
from .models import ALL_RESOURCE_TYPES, Finding, ScanError, ScanResult, utcnow
from .pricing import PriceTable


def select_detectors(only: Iterable[str] | None = None) -> list[Detector]:
    wanted = list(only) if only else list(ALL_RESOURCE_TYPES)
    unknown = [t for t in wanted if t not in REGISTRY]
    if unknown:
        raise ValueError(
            f"Unknown resource type(s): {', '.join(unknown)}. Valid types: {', '.join(ALL_RESOURCE_TYPES)}"
        )
    return [REGISTRY[t] for t in wanted]


def _describe_error(exc: Exception) -> str:
    if isinstance(exc, ClientError):
        err = exc.response.get("Error", {})
        return f"{err.get('Code', 'Error')}: {err.get('Message', str(exc))}"
    return f"{type(exc).__name__}: {exc}"


def run_scan(
    clients: ClientFactory,
    regions: list[str],
    pricing: PriceTable,
    config: ScanConfig | None = None,
    only: Iterable[str] | None = None,
    exclude: list[TagRule] | None = None,
    now: datetime | None = None,
    max_workers: int = 8,
    on_progress: Callable[[str, str], None] | None = None,
) -> ScanResult:
    """Scan ``regions`` with the selected detectors. Never modifies anything."""
    config = config or ScanConfig()
    now = now or utcnow()
    detectors = select_detectors(only)
    result = ScanResult(regions=list(regions), generated_at=now)
    if not regions:
        return result

    jobs: list[tuple[Detector, ScanContext]] = []
    for det in detectors:
        targets = [regions[0]] if det.is_global else regions
        for region in targets:
            ctx = ScanContext(
                clients=clients,
                region=region,
                pricing=pricing,
                config=config,
                now=now,
                regions=tuple(regions),
            )
            jobs.append((det, ctx))

    findings: list[Finding] = []
    with ThreadPoolExecutor(max_workers=max(1, max_workers)) as pool:
        futures = {pool.submit(det.run, ctx): (det, ctx) for det, ctx in jobs}
        for future in as_completed(futures):
            det, ctx = futures[future]
            label = "global" if det.is_global else ctx.region
            try:
                findings.extend(future.result())
            except (ClientError, BotoCoreError) as exc:
                result.errors.append(ScanError(label, det.resource_type, _describe_error(exc)))
            except Exception as exc:  # noqa: BLE001 - one bad detector must not kill the scan
                result.errors.append(ScanError(label, det.resource_type, _describe_error(exc)))
            for warning in ctx.warnings:
                result.errors.append(ScanError(label, det.resource_type, warning))
            if on_progress:
                on_progress(det.resource_type, label)

    rules = exclude or []
    for finding in findings:
        (result.excluded if is_excluded(finding.tags, rules) else result.findings).append(finding)
    result.findings.sort(key=lambda f: (-f.monthly_cost, f.resource_type, f.region, f.resource_id))
    result.errors.sort(key=lambda e: (e.region, e.detector))
    return result
