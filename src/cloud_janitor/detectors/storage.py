"""S3 buckets and RDS instances."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import timedelta
from typing import Any

from botocore.exceptions import ClientError

from ..models import RDS_INSTANCE, S3_BUCKET, Finding, age_in_days, tags_to_dict
from .base import ScanContext, detector


def bucket_region(location: str | None) -> str:
    # us-east-1 reports no LocationConstraint; very old buckets report "EU".
    if not location:
        return "us-east-1"
    if location == "EU":
        return "eu-west-1"
    return location


def _error_code(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Code", "")


def has_lifecycle_rules(s3: Any, bucket: str) -> bool:
    try:
        return bool(s3.get_bucket_lifecycle_configuration(Bucket=bucket).get("Rules"))
    except ClientError as exc:
        if _error_code(exc) == "NoSuchLifecycleConfiguration":
            return False
        raise


def bucket_is_empty(s3: Any, bucket: str) -> bool:
    """True when the bucket holds no objects, versions or delete markers."""
    if s3.list_objects_v2(Bucket=bucket, MaxKeys=1).get("KeyCount", 0) > 0:
        return False
    versions = s3.list_object_versions(Bucket=bucket, MaxKeys=1)
    return not versions.get("Versions") and not versions.get("DeleteMarkers")


def _bucket_tags(s3: Any, bucket: str) -> dict[str, str]:
    try:
        return tags_to_dict(s3.get_bucket_tagging(Bucket=bucket).get("TagSet"))
    except ClientError as exc:
        if _error_code(exc) in ("NoSuchTagSet", "NoSuchTagSetError"):
            return {}
        raise


@detector(S3_BUCKET, "Empty or low-traffic S3 buckets without lifecycle rules", is_global=True)
def idle_buckets(ctx: ScanContext) -> Iterable[Finding]:
    wanted = set(ctx.regions or (ctx.region,))
    cfg = ctx.config
    days = cfg.lookback_days
    for bucket in ctx.client("s3").list_buckets().get("Buckets", []):
        name = bucket["Name"]
        try:
            location = ctx.client("s3").get_bucket_location(Bucket=name).get("LocationConstraint")
            region = bucket_region(location)
            if region not in wanted:
                continue
            s3 = ctx.client("s3", region)
            if has_lifecycle_rules(s3, name):
                continue

            size_bytes = ctx.metric(
                "AWS/S3",
                "BucketSizeBytes",
                {"BucketName": name, "StorageType": "StandardStorage"},
                statistic="Maximum",
                days=max(days, 3),  # storage metrics are published once a day
                region=region,
            )
            empty = bucket_is_empty(s3, name)
            reason = None
            if empty:
                reason = "Bucket is empty and has no lifecycle rules"
            else:
                # Needs S3 request metrics (filter "EntireBucket") to be enabled.
                requests = ctx.metric(
                    "AWS/S3",
                    "AllRequests",
                    {"BucketName": name, "FilterId": "EntireBucket"},
                    region=region,
                )
                if requests is not None and requests < cfg.s3_max_requests:
                    reason = (
                        f"Only {int(requests)} request(s) in the last {days} days "
                        "and no lifecycle rules to expire or tier the data"
                    )
            if not reason:
                continue
            yield Finding(
                resource_type=S3_BUCKET,
                resource_id=name,
                region=region,
                reason=reason,
                monthly_cost=ctx.pricing.s3_storage(region, size_bytes or 0),
                created_at=bucket.get("CreationDate"),
                age_days=age_in_days(bucket.get("CreationDate"), ctx.now),
                tags=_bucket_tags(s3, name),
                details={"empty": empty, "size_bytes": size_bytes},
            )
        except ClientError as exc:
            ctx.warn(f"s3 bucket {name}: {_error_code(exc)} {exc.response.get('Error', {}).get('Message', '')}".strip())


@detector(RDS_INSTANCE, "RDS instances with ~0 connections")
def idle_rds_instances(ctx: ScanContext) -> Iterable[Finding]:
    cfg = ctx.config
    days = cfg.lookback_days
    cutoff = ctx.now - timedelta(days=days)
    for db in ctx.paginate("rds", "describe_db_instances", "DBInstances"):
        if db.get("DBInstanceStatus") != "available":
            continue
        created = db.get("InstanceCreateTime")
        if created is None or created > cutoff:
            continue  # too new to judge
        db_id = db["DBInstanceIdentifier"]
        peak = ctx.metric(
            "AWS/RDS",
            "DatabaseConnections",
            {"DBInstanceIdentifier": db_id},
            statistic="Maximum",
        )
        if peak is not None and peak > cfg.rds_max_connections:
            continue
        if peak is None:
            reason = f"No DatabaseConnections datapoints in the last {days} days"
        else:
            reason = f"Peak of {peak:g} connection(s) in the last {days} days"
        instance_class = db.get("DBInstanceClass", "")
        yield Finding(
            resource_type=RDS_INSTANCE,
            resource_id=db_id,
            region=ctx.region,
            reason=reason,
            monthly_cost=ctx.pricing.rds_instance(
                ctx.region,
                instance_class,
                db.get("AllocatedStorage", 0),
                db.get("StorageType", "gp2"),
                bool(db.get("MultiAZ")),
            ),
            created_at=created,
            age_days=age_in_days(created, ctx.now),
            tags=tags_to_dict(db.get("TagList")),
            details={
                "engine": db.get("Engine"),
                "instance_class": instance_class,
                "multi_az": bool(db.get("MultiAZ")),
                "storage_gb": db.get("AllocatedStorage"),
            },
        )
