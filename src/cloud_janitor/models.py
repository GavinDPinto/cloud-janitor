"""Core data structures shared by detectors, reports and the cleaner."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

# Resource type identifiers. These are used on the command line (--only),
# in reports, and to look up clean-up actions.
EBS_VOLUME = "ebs-volume"
EBS_SNAPSHOT = "ebs-snapshot"
ELASTIC_IP = "elastic-ip"
LOAD_BALANCER = "load-balancer"
STOPPED_INSTANCE = "stopped-instance"
AMI = "ami"
NAT_GATEWAY = "nat-gateway"
S3_BUCKET = "s3-bucket"
RDS_INSTANCE = "rds-instance"
SECURITY_GROUP = "security-group"

ALL_RESOURCE_TYPES = (
    EBS_VOLUME,
    EBS_SNAPSHOT,
    ELASTIC_IP,
    LOAD_BALANCER,
    STOPPED_INSTANCE,
    AMI,
    NAT_GATEWAY,
    S3_BUCKET,
    RDS_INSTANCE,
    SECURITY_GROUP,
)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def age_in_days(created: datetime | None, now: datetime) -> int | None:
    if created is None:
        return None
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    return max(0, (now - created).days)


def tags_to_dict(tags: list[dict[str, str]] | None) -> dict[str, str]:
    """Convert AWS ``[{"Key": k, "Value": v}]`` tag lists into a dict."""
    return {t["Key"]: t.get("Value", "") for t in (tags or []) if "Key" in t}


@dataclass
class Finding:
    """A single resource flagged as (probably) wasted spend."""

    resource_type: str
    resource_id: str
    region: str
    reason: str
    monthly_cost: float
    created_at: datetime | None = None
    age_days: int | None = None
    tags: dict[str, str] = field(default_factory=dict)
    # Extra data a clean-up action needs (ARNs, allocation IDs, ...).
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def name(self) -> str | None:
        return self.tags.get("Name") or self.details.get("name")

    def to_dict(self) -> dict[str, Any]:
        return {
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "name": self.name,
            "region": self.region,
            "age_days": self.age_days,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "estimated_monthly_cost_usd": round(self.monthly_cost, 2),
            "reason": self.reason,
            "tags": dict(self.tags),
            "details": {k: _jsonable(v) for k, v in self.details.items()},
        }


def _jsonable(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    if isinstance(value, dict):
        return {k: _jsonable(v) for k, v in value.items()}
    return value


@dataclass
class ScanError:
    """A non-fatal error hit while scanning (e.g. AccessDenied in one region)."""

    region: str
    detector: str
    message: str


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    errors: list[ScanError] = field(default_factory=list)
    regions: list[str] = field(default_factory=list)
    excluded: list[Finding] = field(default_factory=list)
    generated_at: datetime = field(default_factory=utcnow)
    account_id: str | None = None

    @property
    def total_monthly_cost(self) -> float:
        return sum(f.monthly_cost for f in self.findings)

    def cost_by_type(self) -> dict[str, tuple[int, float]]:
        out: dict[str, tuple[int, float]] = {}
        for f in self.findings:
            count, cost = out.get(f.resource_type, (0, 0.0))
            out[f.resource_type] = (count + 1, cost + f.monthly_cost)
        return dict(sorted(out.items(), key=lambda kv: -kv[1][1]))
