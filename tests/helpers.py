"""Small helpers shared by tests."""

from __future__ import annotations

from datetime import timedelta

from cloud_janitor.models import utcnow

REGION = "us-east-1"
# moto stamps resources with the current time, so tests "travel" forward to
# make them look old instead of back-dating them.
FUTURE = utcnow() + timedelta(days=200)


def ids(result) -> set[str]:
    return {f.resource_id for f in result.findings}


def subnet_ids(ec2, count: int = 2) -> list[str]:
    return [s["SubnetId"] for s in ec2.describe_subnets()["Subnets"][:count]]


def launch_instance(ec2, image_id: str = "ami-12345678", **kwargs) -> str:
    return ec2.run_instances(ImageId=image_id, MinCount=1, MaxCount=1, InstanceType="t3.micro", **kwargs)["Instances"][
        0
    ]["InstanceId"]
