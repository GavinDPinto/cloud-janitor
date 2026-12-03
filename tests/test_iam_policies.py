"""Check the shipped IAM policies cover every API call the tool makes.

We record each AWS operation made during a full scan and a full clean of a
mocked account and map it to its IAM action.
"""

from __future__ import annotations

import json
from pathlib import Path

import boto3
import pytest

from cloud_janitor.aws import ClientFactory, account_id, enabled_regions
from cloud_janitor.cleaner import Cleaner, Outcome
from cloud_janitor.models import ALL_RESOURCE_TYPES
from cloud_janitor.pricing import PriceTable
from cloud_janitor.scanner import run_scan
from helpers import FUTURE, REGION, launch_instance, subnet_ids

IAM_DIR = Path(__file__).resolve().parents[1] / "iam"

IAM_PREFIX = {"monitoring": "cloudwatch"}
S3_ACTIONS = {
    "ListBuckets": "ListAllMyBuckets",
    "ListObjectsV2": "ListBucket",
    "ListObjectVersions": "ListBucketVersions",
    "GetBucketLifecycleConfiguration": "GetLifecycleConfiguration",
}


def allowed_actions(name: str) -> set[str]:
    policy = json.loads((IAM_DIR / f"{name}-policy.json").read_text())
    actions: set[str] = set()
    for stmt in policy["Statement"]:
        if stmt["Effect"] != "Allow":
            continue
        acts = stmt["Action"]
        actions.update([acts] if isinstance(acts, str) else acts)
    return actions


def iam_action(operation_model) -> str:
    service = operation_model.service_model.signing_name
    prefix = IAM_PREFIX.get(service, service)
    name = operation_model.name
    if prefix == "s3":
        name = S3_ACTIONS.get(name, name)
    return f"{prefix}:{name}"


@pytest.fixture
def recorded_session(aws):
    session = boto3.Session(region_name=REGION)
    calls: set[str] = set()
    session.events.register("before-call", lambda model, **kw: calls.add(iam_action(model)))
    return session, calls


def build_wasteful_account():
    ec2 = boto3.client("ec2", region_name=REGION)
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    # EBS
    ec2.create_volume(Size=10, AvailabilityZone=f"{REGION}a")
    vol = ec2.create_volume(Size=10, AvailabilityZone=f"{REGION}a")["VolumeId"]
    ec2.create_snapshot(VolumeId=vol)
    # Stopped instance with an Elastic IP, plus an unused AMI
    inst = launch_instance(ec2)
    ec2.associate_address(AllocationId=ec2.allocate_address(Domain="vpc")["AllocationId"], InstanceId=inst)
    image = ec2.create_image(InstanceId=inst, Name="unused-image")["ImageId"]
    ec2.stop_instances(InstanceIds=[inst])
    ec2.create_launch_template(LaunchTemplateName="lt", LaunchTemplateData={"ImageId": "ami-12345678"})
    boto3.client("autoscaling", region_name=REGION).create_launch_configuration(
        LaunchConfigurationName="lc", ImageId="ami-12345678", InstanceType="t3.micro"
    )
    assert image
    # Elastic IP
    ec2.allocate_address(Domain="vpc")
    # Load balancers: one empty ALB, one with targets, one classic with an instance
    elbv2 = boto3.client("elbv2", region_name=REGION)
    elbv2.create_load_balancer(Name="empty-alb", Subnets=subnet_ids(ec2))
    busy = elbv2.create_load_balancer(Name="busy-alb", Subnets=subnet_ids(ec2))["LoadBalancers"][0]
    tg = elbv2.create_target_group(Name="tg", Protocol="HTTP", Port=80, VpcId=vpc)["TargetGroups"][0]
    elbv2.create_listener(
        LoadBalancerArn=busy["LoadBalancerArn"],
        Protocol="HTTP",
        Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg["TargetGroupArn"]}],
    )
    elbv2.register_targets(TargetGroupArn=tg["TargetGroupArn"], Targets=[{"Id": launch_instance(ec2)}])
    elb = boto3.client("elb", region_name=REGION)
    elb.create_load_balancer(
        LoadBalancerName="clb",
        Listeners=[{"Protocol": "HTTP", "LoadBalancerPort": 80, "InstancePort": 80}],
        AvailabilityZones=[f"{REGION}a"],
    )
    elb.register_instances_with_load_balancer(LoadBalancerName="clb", Instances=[{"InstanceId": launch_instance(ec2)}])
    # NAT gateway (unrouted)
    ec2.create_nat_gateway(
        SubnetId=subnet_ids(ec2, 1)[0], AllocationId=ec2.allocate_address(Domain="vpc")["AllocationId"]
    )
    # S3: an empty bucket and a quiet one
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="empty-bucket-x")
    s3.create_bucket(Bucket="quiet-bucket-x")
    s3.put_object(Bucket="quiet-bucket-x", Key="k", Body=b"v")
    s3.put_bucket_tagging(Bucket="quiet-bucket-x", Tagging={"TagSet": [{"Key": "a", "Value": "b"}]})
    # RDS
    boto3.client("rds", region_name=REGION).create_db_instance(
        DBInstanceIdentifier="idle-db",
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        AllocatedStorage=20,
        MasterUsername="admin",
        MasterUserPassword="not-a-real-password",
    )
    # Security group
    ec2.create_security_group(GroupName="unused", Description="unused", VpcId=vpc)


def test_scan_policy_is_read_only():
    for action in allowed_actions("scan"):
        verb = action.split(":", 1)[1]
        assert verb.startswith(("Describe", "Get", "List")), action


def test_clean_policy_is_superset_of_scan_policy():
    assert allowed_actions("scan") <= allowed_actions("clean")


def test_policies_cover_every_api_call(recorded_session):
    session, calls = recorded_session
    build_wasteful_account()
    clients = ClientFactory(session)

    enabled_regions(clients)
    account_id(clients)
    result = run_scan(clients, [REGION], PriceTable.load(), now=FUTURE, max_workers=2)
    assert result.errors == []
    # Every detector found something, so every code path ran.
    assert {f.resource_type for f in result.findings} == set(ALL_RESOURCE_TYPES)

    scan_calls = set(calls)
    # Sanity check that the recorder works.
    assert {"ec2:DescribeVolumes", "cloudwatch:GetMetricStatistics", "s3:ListAllMyBuckets"} <= scan_calls
    missing = scan_calls - allowed_actions("scan")
    assert not missing, f"scan-policy.json is missing: {sorted(missing)}"

    calls.clear()
    results = Cleaner(clients, apply=True, confirm=lambda f, p: True).run(result.findings)
    assert not [r for r in results if r.outcome == Outcome.FAILED]
    assert {r.outcome for r in results} >= {Outcome.DELETED, Outcome.MANUAL}
    assert {"ec2:CreateSnapshot", "ec2:DeleteVolume", "elasticloadbalancing:DeleteLoadBalancer"} <= calls
    missing = set(calls) - allowed_actions("clean")
    assert not missing, f"clean-policy.json is missing: {sorted(missing)}"
