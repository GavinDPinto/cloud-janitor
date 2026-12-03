"""EC2: long-stopped instances and unused AMIs."""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from typing import Any

from ..models import AMI, STOPPED_INSTANCE, Finding, age_in_days, tags_to_dict
from .base import ScanContext, detector

# e.g. "User initiated (2024-01-31 10:22:01 GMT)"
_STOP_TIME = re.compile(r"\((\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (?:GMT|UTC)\)")

LIVE_INSTANCE_STATES = ["pending", "running", "shutting-down", "stopping", "stopped"]


def stopped_since(instance: dict[str, Any]) -> datetime | None:
    match = _STOP_TIME.search(instance.get("StateTransitionReason") or "")
    if match:
        return datetime.strptime(match.group(1), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    return None


def _instances(ctx: ScanContext, states: list[str]) -> Iterable[dict[str, Any]]:
    for reservation in ctx.paginate(
        "ec2",
        "describe_instances",
        "Reservations",
        Filters=[{"Name": "instance-state-name", "Values": states}],
    ):
        yield from reservation.get("Instances", [])


def launch_template_data(ctx: ScanContext) -> list[dict[str, Any]]:
    """LaunchTemplateData for every version of every launch template."""
    data = []
    for template in ctx.paginate("ec2", "describe_launch_templates", "LaunchTemplates"):
        for version in ctx.paginate(
            "ec2",
            "describe_launch_template_versions",
            "LaunchTemplateVersions",
            LaunchTemplateId=template["LaunchTemplateId"],
        ):
            data.append(version.get("LaunchTemplateData", {}))
    return data


def launch_configurations(ctx: ScanContext) -> list[dict[str, Any]]:
    return list(ctx.paginate("autoscaling", "describe_launch_configurations", "LaunchConfigurations"))


@detector(STOPPED_INSTANCE, "EC2 instances stopped for a long time")
def stopped_instances(ctx: ScanContext) -> Iterable[Finding]:
    threshold = ctx.config.stopped_days
    cutoff = ctx.now - timedelta(days=threshold)
    stopped = []
    for inst in _instances(ctx, ["stopped"]):
        since = stopped_since(inst) or inst.get("LaunchTime")
        if since and since <= cutoff:
            stopped.append((inst, since))
    if not stopped:
        return

    # Storage and public IPs keep billing while an instance is stopped.
    volume_ids = [
        bdm["Ebs"]["VolumeId"] for inst, _ in stopped for bdm in inst.get("BlockDeviceMappings", []) if "Ebs" in bdm
    ]
    volumes: dict[str, dict[str, Any]] = {}
    for i in range(0, len(volume_ids), 200):
        resp = ctx.client("ec2").describe_volumes(Filters=[{"Name": "volume-id", "Values": volume_ids[i : i + 200]}])
        volumes.update({v["VolumeId"]: v for v in resp.get("Volumes", [])})
    eips_by_instance: dict[str, int] = {}
    for addr in ctx.client("ec2").describe_addresses().get("Addresses", []):
        if addr.get("InstanceId"):
            eips_by_instance[addr["InstanceId"]] = eips_by_instance.get(addr["InstanceId"], 0) + 1

    for inst, since in stopped:
        iid = inst["InstanceId"]
        cost = 0.0
        total_gb = 0
        for bdm in inst.get("BlockDeviceMappings", []):
            vol = volumes.get(bdm.get("Ebs", {}).get("VolumeId", ""))
            if vol:
                total_gb += vol.get("Size", 0)
                cost += ctx.pricing.ebs_volume(
                    ctx.region, vol.get("Size", 0), vol.get("VolumeType", "gp2"), vol.get("Iops")
                )
        eip_count = eips_by_instance.get(iid, 0)
        cost += eip_count * ctx.pricing.public_ipv4(ctx.region)
        days = age_in_days(since, ctx.now)
        reason = f"Stopped for {days} days (threshold {threshold}); still paying for {total_gb} GiB of EBS"
        if eip_count:
            reason += f" and {eip_count} Elastic IP(s)"
        yield Finding(
            resource_type=STOPPED_INSTANCE,
            resource_id=iid,
            region=ctx.region,
            reason=reason,
            monthly_cost=cost,
            created_at=inst.get("LaunchTime"),
            age_days=days,
            tags=tags_to_dict(inst.get("Tags")),
            details={
                "instance_type": inst.get("InstanceType"),
                "stopped_since": since,
                "volume_gb": total_gb,
            },
        )


def _parse_aws_time(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


@detector(AMI, "AMIs not used by any instance or launch template")
def unused_amis(ctx: ScanContext) -> Iterable[Finding]:
    threshold = ctx.config.ami_age_days
    images = list(ctx.paginate("ec2", "describe_images", "Images", Owners=["self"]))
    if not images:
        return

    in_use = {inst.get("ImageId") for inst in _instances(ctx, LIVE_INSTANCE_STATES)}
    in_use.update(d.get("ImageId") for d in launch_template_data(ctx))
    in_use.update(lc.get("ImageId") for lc in launch_configurations(ctx))

    for image in images:
        image_id = image["ImageId"]
        if image_id in in_use:
            continue
        created = _parse_aws_time(image.get("CreationDate"))
        age = age_in_days(created, ctx.now)
        if age is None or age < threshold:
            continue
        # A public or shared AMI may be used by accounts we can't see.
        if image.get("Public"):
            continue
        perms = ctx.client("ec2").describe_image_attribute(ImageId=image_id, Attribute="launchPermission")
        if perms.get("LaunchPermissions"):
            continue

        snapshots = [
            (bdm["Ebs"]["SnapshotId"], bdm["Ebs"].get("VolumeSize", 0))
            for bdm in image.get("BlockDeviceMappings", [])
            if bdm.get("Ebs", {}).get("SnapshotId")
        ]
        total_gb = sum(size for _, size in snapshots)
        yield Finding(
            resource_type=AMI,
            resource_id=image_id,
            region=ctx.region,
            reason=(
                f"AMI is {age} days old (threshold {threshold}) and not used by any instance, "
                f"launch template or launch configuration; backing snapshots hold {total_gb} GiB"
            ),
            monthly_cost=ctx.pricing.ebs_snapshot(ctx.region, total_gb),
            created_at=created,
            age_days=age,
            tags=tags_to_dict(image.get("Tags")),
            details={"name": image.get("Name"), "snapshot_ids": [sid for sid, _ in snapshots]},
        )
