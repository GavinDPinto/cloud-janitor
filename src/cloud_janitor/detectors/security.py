"""Security groups that nothing uses."""

from __future__ import annotations

from collections.abc import Iterable

from ..models import SECURITY_GROUP, Finding, tags_to_dict
from .base import ScanContext, detector
from .ec2 import launch_configurations, launch_template_data


def security_groups_in_use(ctx: ScanContext) -> set[str]:
    used: set[str] = set()
    # Every ENI (EC2, RDS, ELB, Lambda, EFS, ...) lists its security groups.
    for eni in ctx.paginate("ec2", "describe_network_interfaces", "NetworkInterfaces"):
        used.update(g["GroupId"] for g in eni.get("Groups", []))
    for data in launch_template_data(ctx):
        used.update(data.get("SecurityGroupIds", []))
        for ni in data.get("NetworkInterfaces", []):
            used.update(ni.get("Groups", []))
    for lc in launch_configurations(ctx):
        used.update(lc.get("SecurityGroups", []))
    return used


@detector(SECURITY_GROUP, "Unused security groups")
def unused_security_groups(ctx: ScanContext) -> Iterable[Finding]:
    groups = list(ctx.paginate("ec2", "describe_security_groups", "SecurityGroups"))
    used = security_groups_in_use(ctx)
    # Groups referenced by another group's rules can't be deleted anyway.
    for group in groups:
        for perm in group.get("IpPermissions", []) + group.get("IpPermissionsEgress", []):
            for pair in perm.get("UserIdGroupPairs", []):
                if pair.get("GroupId") and pair["GroupId"] != group["GroupId"]:
                    used.add(pair["GroupId"])

    for group in groups:
        if group.get("GroupName") == "default" or group["GroupId"] in used:
            continue
        yield Finding(
            resource_type=SECURITY_GROUP,
            resource_id=group["GroupId"],
            region=ctx.region,
            reason=(
                "Not attached to any network interface or launch template and not referenced "
                "by other groups (no direct cost; clutter and audit risk)"
            ),
            monthly_cost=0.0,
            tags=tags_to_dict(group.get("Tags")),
            details={"name": group.get("GroupName"), "vpc_id": group.get("VpcId")},
        )
