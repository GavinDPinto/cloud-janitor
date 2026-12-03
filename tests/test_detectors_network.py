from __future__ import annotations

from datetime import timedelta

import boto3
import pytest

from cloud_janitor.models import ELASTIC_IP, LOAD_BALANCER, NAT_GATEWAY
from helpers import FUTURE, REGION, ids, launch_instance, subnet_ids


def put_metric(namespace, name, dims, value, when):
    boto3.client("cloudwatch", region_name=REGION).put_metric_data(
        Namespace=namespace,
        MetricData=[
            {
                "MetricName": name,
                "Dimensions": [{"Name": k, "Value": v} for k, v in dims.items()],
                "Value": value,
                "Timestamp": when,
            }
        ],
    )


# --- Elastic IPs --------------------------------------------------------------
def test_unassociated_eip_is_flagged(ec2, scan):
    alloc = ec2.allocate_address(Domain="vpc")
    ec2.create_tags(Resources=[alloc["AllocationId"]], Tags=[{"Key": "owner", "Value": "ops"}])

    result = scan(ELASTIC_IP)

    assert ids(result) == {alloc["AllocationId"]}
    finding = result.findings[0]
    assert finding.monthly_cost == pytest.approx(3.65)  # $0.005/h * 730h
    assert finding.details["public_ip"] == alloc["PublicIp"]
    assert finding.tags == {"owner": "ops"}
    assert finding.age_days is None  # AWS doesn't expose allocation time


def test_associated_eip_is_not_flagged(ec2, scan):
    instance = launch_instance(ec2)
    alloc = ec2.allocate_address(Domain="vpc")["AllocationId"]
    ec2.associate_address(AllocationId=alloc, InstanceId=instance)
    assert scan(ELASTIC_IP).findings == []


# --- Load balancers -----------------------------------------------------------
@pytest.fixture
def elbv2(aws):
    return boto3.client("elbv2", region_name=REGION)


def _alb(ec2, elbv2, name="web-alb", targets=0, tags=None):
    extra = {"Tags": tags} if tags else {}
    lb = elbv2.create_load_balancer(Name=name, Subnets=subnet_ids(ec2), **extra)["LoadBalancers"][0]
    if targets:
        vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
        tg = elbv2.create_target_group(Name=f"{name}-tg", Protocol="HTTP", Port=80, VpcId=vpc)["TargetGroups"][0]
        elbv2.create_listener(
            LoadBalancerArn=lb["LoadBalancerArn"],
            Protocol="HTTP",
            Port=80,
            DefaultActions=[{"Type": "forward", "TargetGroupArn": tg["TargetGroupArn"]}],
        )
        instances = [launch_instance(ec2) for _ in range(targets)]
        elbv2.register_targets(TargetGroupArn=tg["TargetGroupArn"], Targets=[{"Id": i} for i in instances])
    return lb


def test_alb_without_targets_is_flagged(ec2, elbv2, scan):
    lb = _alb(ec2, elbv2, tags=[{"Key": "env", "Value": "dev"}])

    result = scan(LOAD_BALANCER)

    assert ids(result) == {"web-alb"}
    finding = result.findings[0]
    assert "no registered targets" in finding.reason
    assert finding.monthly_cost == pytest.approx(0.0225 * 730)
    assert finding.details["arn"] == lb["LoadBalancerArn"]
    assert finding.tags == {"env": "dev"}


def test_alb_with_targets_and_traffic_is_not_flagged(ec2, elbv2, scan):
    lb = _alb(ec2, elbv2, targets=1)
    dim = lb["LoadBalancerArn"].split(":loadbalancer/")[1]
    put_metric("AWS/ApplicationELB", "RequestCount", {"LoadBalancer": dim}, 1234, FUTURE - timedelta(days=1))
    assert scan(LOAD_BALANCER, now=FUTURE).findings == []


def test_alb_with_targets_but_no_traffic_is_flagged(ec2, elbv2, scan):
    _alb(ec2, elbv2, targets=2)
    result = scan(LOAD_BALANCER, now=FUTURE)
    assert ids(result) == {"web-alb"}
    assert "2 target(s) but no traffic" in result.findings[0].reason


def test_new_alb_with_targets_is_not_judged_on_traffic(ec2, elbv2, scan):
    _alb(ec2, elbv2, targets=1)
    assert scan(LOAD_BALANCER).findings == []


def test_classic_elb_without_instances_is_flagged(aws, scan):
    elb = boto3.client("elb", region_name=REGION)
    elb.create_load_balancer(
        LoadBalancerName="legacy-clb",
        Listeners=[{"Protocol": "HTTP", "LoadBalancerPort": 80, "InstancePort": 80}],
        AvailabilityZones=[f"{REGION}a"],
    )
    result = scan(LOAD_BALANCER)
    assert ids(result) == {"legacy-clb"}
    assert result.findings[0].monthly_cost == pytest.approx(0.025 * 730)
    assert result.findings[0].details["kind"] == "classic"


def test_classic_elb_with_traffic_is_not_flagged(ec2, scan):
    elb = boto3.client("elb", region_name=REGION)
    elb.create_load_balancer(
        LoadBalancerName="busy-clb",
        Listeners=[{"Protocol": "TCP", "LoadBalancerPort": 443, "InstancePort": 443}],
        AvailabilityZones=[f"{REGION}a"],
    )
    elb.register_instances_with_load_balancer(
        LoadBalancerName="busy-clb", Instances=[{"InstanceId": launch_instance(ec2)}]
    )
    # TCP listeners publish bytes, not requests.
    put_metric("AWS/ELB", "EstimatedProcessedBytes", {"LoadBalancerName": "busy-clb"}, 5e6, FUTURE - timedelta(days=2))
    assert scan(LOAD_BALANCER, now=FUTURE).findings == []


# --- NAT gateways -------------------------------------------------------------
def _nat(ec2, routed=True):
    subnet = ec2.describe_subnets()["Subnets"][0]
    alloc = ec2.allocate_address(Domain="vpc")["AllocationId"]
    nat = ec2.create_nat_gateway(SubnetId=subnet["SubnetId"], AllocationId=alloc)["NatGateway"]["NatGatewayId"]
    if routed:
        rt = ec2.create_route_table(VpcId=subnet["VpcId"])["RouteTable"]["RouteTableId"]
        ec2.create_route(RouteTableId=rt, DestinationCidrBlock="0.0.0.0/0", NatGatewayId=nat)
    return nat


def test_unrouted_nat_gateway_is_flagged_with_ip_cost(ec2, scan):
    nat = _nat(ec2, routed=False)
    result = scan(NAT_GATEWAY)
    assert ids(result) == {nat}
    finding = result.findings[0]
    assert "No route table" in finding.reason
    assert finding.monthly_cost == pytest.approx(0.045 * 730 + 0.005 * 730)


def test_routed_nat_gateway_with_traffic_is_not_flagged(ec2, scan):
    nat = _nat(ec2)
    put_metric("AWS/NATGateway", "BytesOutToDestination", {"NatGatewayId": nat}, 1e9, FUTURE - timedelta(days=1))
    assert scan(NAT_GATEWAY, now=FUTURE).findings == []


def test_routed_nat_gateway_without_traffic_is_flagged(ec2, scan):
    nat = _nat(ec2)
    result = scan(NAT_GATEWAY, now=FUTURE)
    assert ids(result) == {nat}
    assert "no traffic" in result.findings[0].reason


def test_new_routed_nat_gateway_is_not_flagged(ec2, scan):
    _nat(ec2)
    assert scan(NAT_GATEWAY).findings == []
