"""Networking: Elastic IPs, load balancers and NAT gateways."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import timedelta
from typing import Any

from ..models import ELASTIC_IP, LOAD_BALANCER, NAT_GATEWAY, Finding, age_in_days, tags_to_dict
from .base import ScanContext, detector


@detector(ELASTIC_IP, "Unassociated Elastic IPs")
def unassociated_eips(ctx: ScanContext) -> Iterable[Finding]:
    for addr in ctx.client("ec2").describe_addresses().get("Addresses", []):
        if addr.get("AssociationId") or addr.get("InstanceId") or addr.get("NetworkInterfaceId"):
            continue
        yield Finding(
            resource_type=ELASTIC_IP,
            resource_id=addr.get("AllocationId") or addr["PublicIp"],
            region=ctx.region,
            reason=f"Elastic IP {addr.get('PublicIp')} is not associated with any instance or interface",
            monthly_cost=ctx.pricing.public_ipv4(ctx.region),
            tags=tags_to_dict(addr.get("Tags")),
            details={
                "public_ip": addr.get("PublicIp"),
                "allocation_id": addr.get("AllocationId"),
                "domain": addr.get("Domain"),
            },
        )


def _is_old_enough(ctx: ScanContext, created: Any) -> bool:
    """Traffic checks only make sense for resources older than the lookback window."""
    return created is not None and created <= ctx.now - timedelta(days=ctx.config.lookback_days)


def _elbv2_tags(ctx: ScanContext, arns: list[str]) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for i in range(0, len(arns), 20):
        resp = ctx.client("elbv2").describe_tags(ResourceArns=arns[i : i + 20])
        for desc in resp.get("TagDescriptions", []):
            out[desc["ResourceArn"]] = tags_to_dict(desc.get("Tags"))
    return out


# Which CloudWatch metric proves an ELBv2 load balancer is serving traffic.
_V2_TRAFFIC_METRIC = {
    "application": ("AWS/ApplicationELB", "RequestCount"),
    "network": ("AWS/NetworkELB", "NewFlowCount"),
    "gateway": ("AWS/GatewayELB", "NewFlowCount"),
}


def _elbv2_findings(ctx: ScanContext) -> Iterable[Finding]:
    lbs = list(ctx.paginate("elbv2", "describe_load_balancers", "LoadBalancers"))
    if not lbs:
        return
    tags = _elbv2_tags(ctx, [lb["LoadBalancerArn"] for lb in lbs])
    elbv2 = ctx.client("elbv2")
    days = ctx.config.lookback_days
    groups_by_lb: dict[str, list[dict[str, Any]]] = {}
    for tg in ctx.paginate("elbv2", "describe_target_groups", "TargetGroups"):
        for lb_arn in tg.get("LoadBalancerArns", []):
            groups_by_lb.setdefault(lb_arn, []).append(tg)

    for lb in lbs:
        arn, lb_type = lb["LoadBalancerArn"], lb.get("Type", "application")
        target_groups = groups_by_lb.get(arn, [])
        targets = sum(
            len(elbv2.describe_target_health(TargetGroupArn=tg["TargetGroupArn"]).get("TargetHealthDescriptions", []))
            for tg in target_groups
        )
        reason = None
        if targets == 0:
            reason = (
                f"{lb_type.capitalize()} load balancer has no registered targets ({len(target_groups)} target group(s))"
            )
        elif _is_old_enough(ctx, lb.get("CreatedTime")):
            namespace, metric = _V2_TRAFFIC_METRIC.get(lb_type, _V2_TRAFFIC_METRIC["application"])
            # Dimension value is the ARN suffix: app/<name>/<id>
            dim = arn.split(":loadbalancer/", 1)[-1]
            value = ctx.metric(namespace, metric, {"LoadBalancer": dim}) or 0
            if value <= 0:
                reason = f"{lb_type.capitalize()} load balancer has {targets} target(s) but no traffic ({metric}) in the last {days} days"
        if reason:
            yield Finding(
                resource_type=LOAD_BALANCER,
                resource_id=lb["LoadBalancerName"],
                region=ctx.region,
                reason=reason,
                monthly_cost=ctx.pricing.load_balancer(ctx.region, lb_type),
                created_at=lb.get("CreatedTime"),
                age_days=age_in_days(lb.get("CreatedTime"), ctx.now),
                tags=tags.get(arn, {}),
                details={"kind": "elbv2", "type": lb_type, "arn": arn, "targets": targets},
            )


def _classic_findings(ctx: ScanContext) -> Iterable[Finding]:
    lbs = list(ctx.paginate("elb", "describe_load_balancers", "LoadBalancerDescriptions"))
    if not lbs:
        return
    names = [lb["LoadBalancerName"] for lb in lbs]
    tags: dict[str, dict[str, str]] = {}
    for i in range(0, len(names), 20):
        resp = ctx.client("elb").describe_tags(LoadBalancerNames=names[i : i + 20])
        for desc in resp.get("TagDescriptions", []):
            tags[desc["LoadBalancerName"]] = tags_to_dict(desc.get("Tags"))
    days = ctx.config.lookback_days

    for lb in lbs:
        name = lb["LoadBalancerName"]
        instances = len(lb.get("Instances", []))
        reason = None
        if instances == 0:
            reason = "Classic load balancer has no registered instances"
        elif _is_old_enough(ctx, lb.get("CreatedTime")):
            dims = {"LoadBalancerName": name}
            # HTTP listeners report RequestCount; TCP listeners only report bytes.
            requests = ctx.metric("AWS/ELB", "RequestCount", dims) or 0
            processed = ctx.metric("AWS/ELB", "EstimatedProcessedBytes", dims) or 0
            if requests <= 0 and processed <= 0:
                reason = f"Classic load balancer has {instances} instance(s) but no traffic in the last {days} days"
        if reason:
            yield Finding(
                resource_type=LOAD_BALANCER,
                resource_id=name,
                region=ctx.region,
                reason=reason,
                monthly_cost=ctx.pricing.load_balancer(ctx.region, "classic"),
                created_at=lb.get("CreatedTime"),
                age_days=age_in_days(lb.get("CreatedTime"), ctx.now),
                tags=tags.get(name, {}),
                details={"kind": "classic", "type": "classic", "targets": instances},
            )


@detector(LOAD_BALANCER, "Idle load balancers (no targets or no traffic)")
def idle_load_balancers(ctx: ScanContext) -> Iterable[Finding]:
    yield from _elbv2_findings(ctx)
    yield from _classic_findings(ctx)


@detector(NAT_GATEWAY, "Unused NAT gateways")
def unused_nat_gateways(ctx: ScanContext) -> Iterable[Finding]:
    gateways = list(
        ctx.paginate(
            "ec2",
            "describe_nat_gateways",
            "NatGateways",
            Filters=[{"Name": "state", "Values": ["available"]}],
        )
    )
    if not gateways:
        return
    routed = {
        route["NatGatewayId"]
        for table in ctx.paginate("ec2", "describe_route_tables", "RouteTables")
        for route in table.get("Routes", [])
        if route.get("NatGatewayId")
    }
    days = ctx.config.lookback_days

    for gw in gateways:
        gid = gw["NatGatewayId"]
        reason = None
        if gid not in routed:
            reason = "No route table sends traffic to this NAT gateway"
        elif _is_old_enough(ctx, gw.get("CreateTime")):
            dims = {"NatGatewayId": gid}
            out_bytes = ctx.metric("AWS/NATGateway", "BytesOutToDestination", dims) or 0
            in_bytes = ctx.metric("AWS/NATGateway", "BytesInFromSource", dims) or 0
            if out_bytes <= 0 and in_bytes <= 0:
                reason = f"NAT gateway processed no traffic in the last {days} days"
        if not reason:
            continue
        public = gw.get("ConnectivityType", "public") == "public"
        public_ips = sum(1 for a in gw.get("NatGatewayAddresses", []) if a.get("AllocationId")) if public else 0
        cost = ctx.pricing.nat_gateway(ctx.region) + public_ips * ctx.pricing.public_ipv4(ctx.region)
        yield Finding(
            resource_type=NAT_GATEWAY,
            resource_id=gid,
            region=ctx.region,
            reason=reason,
            monthly_cost=cost,
            created_at=gw.get("CreateTime"),
            age_days=age_in_days(gw.get("CreateTime"), ctx.now),
            tags=tags_to_dict(gw.get("Tags")),
            details={
                "vpc_id": gw.get("VpcId"),
                "subnet_id": gw.get("SubnetId"),
                "routed": gid in routed,
                "allocation_ids": [
                    a["AllocationId"] for a in gw.get("NatGatewayAddresses", []) if a.get("AllocationId")
                ],
            },
        )
