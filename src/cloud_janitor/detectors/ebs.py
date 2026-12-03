"""EBS: unattached volumes and old snapshots that don't back an AMI."""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import timedelta

from ..models import EBS_SNAPSHOT, EBS_VOLUME, Finding, age_in_days, tags_to_dict
from .base import ScanContext, detector

_AMI_IN_DESCRIPTION = re.compile(r"\b(ami-[0-9a-f]+)\b")


@detector(EBS_VOLUME, "Unattached EBS volumes")
def unattached_volumes(ctx: ScanContext) -> Iterable[Finding]:
    volumes = ctx.paginate(
        "ec2",
        "describe_volumes",
        "Volumes",
        Filters=[{"Name": "status", "Values": ["available"]}],
    )
    for vol in volumes:
        vtype = vol.get("VolumeType", "gp2")
        size = vol.get("Size", 0)
        yield Finding(
            resource_type=EBS_VOLUME,
            resource_id=vol["VolumeId"],
            region=ctx.region,
            reason=f"Not attached to any instance; still billed for {size} GiB {vtype}",
            monthly_cost=ctx.pricing.ebs_volume(ctx.region, size, vtype, vol.get("Iops")),
            created_at=vol.get("CreateTime"),
            age_days=age_in_days(vol.get("CreateTime"), ctx.now),
            tags=tags_to_dict(vol.get("Tags")),
            details={"size_gb": size, "volume_type": vtype, "availability_zone": vol.get("AvailabilityZone")},
        )


def ami_snapshot_ids(ctx: ScanContext) -> set[str]:
    """Snapshot IDs referenced by any AMI owned by this account."""
    ids: set[str] = set()
    for image in ctx.paginate("ec2", "describe_images", "Images", Owners=["self"]):
        for bdm in image.get("BlockDeviceMappings", []):
            sid = bdm.get("Ebs", {}).get("SnapshotId")
            if sid:
                ids.add(sid)
    return ids


def _existing_images(ctx: ScanContext, image_ids: set[str]) -> set[str]:
    """Which of ``image_ids`` are still registered (filter avoids NotFound errors)."""
    found: set[str] = set()
    ids = sorted(image_ids)
    for i in range(0, len(ids), 100):
        resp = ctx.client("ec2").describe_images(Filters=[{"Name": "image-id", "Values": ids[i : i + 100]}])
        found.update(img["ImageId"] for img in resp.get("Images", []))
    return found


@detector(EBS_SNAPSHOT, "Old EBS snapshots not backing an AMI")
def old_snapshots(ctx: ScanContext) -> Iterable[Finding]:
    threshold = ctx.config.snapshot_age_days
    cutoff = ctx.now - timedelta(days=threshold)
    backing_amis = ami_snapshot_ids(ctx)

    candidates = []
    for snap in ctx.paginate("ec2", "describe_snapshots", "Snapshots", OwnerIds=["self"]):
        if snap["SnapshotId"] in backing_amis:
            continue  # AMI in use or not, the AMI detector accounts for it.
        started = snap.get("StartTime")
        if started is None or started > cutoff:
            continue
        candidates.append(snap)

    # "Created by CreateImage(...) for ami-123" -- if that AMI still exists
    # (e.g. shared from another account) treat the snapshot as in use.
    source_amis = {}
    for snap in candidates:
        match = _AMI_IN_DESCRIPTION.search(snap.get("Description") or "")
        if match:
            source_amis[snap["SnapshotId"]] = match.group(1)
    live_amis = _existing_images(ctx, set(source_amis.values())) if source_amis else set()

    for snap in candidates:
        sid = snap["SnapshotId"]
        source_ami = source_amis.get(sid)
        if source_ami and source_ami in live_amis:
            continue
        size = snap.get("VolumeSize", 0)
        age = age_in_days(snap.get("StartTime"), ctx.now)
        reason = f"Snapshot is {age} days old (threshold {threshold}) and backs no registered AMI"
        if source_ami:
            reason += f"; its source AMI {source_ami} was deregistered"
        yield Finding(
            resource_type=EBS_SNAPSHOT,
            resource_id=sid,
            region=ctx.region,
            reason=reason,
            monthly_cost=ctx.pricing.ebs_snapshot(ctx.region, size),
            created_at=snap.get("StartTime"),
            age_days=age,
            tags=tags_to_dict(snap.get("Tags")),
            details={"size_gb": size, "volume_id": snap.get("VolumeId"), "description": snap.get("Description")},
        )
