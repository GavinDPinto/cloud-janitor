from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from cloud_janitor.detectors import ScanConfig
from cloud_janitor.models import EBS_SNAPSHOT, EBS_VOLUME
from helpers import FUTURE, REGION, ids, launch_instance


# --- EBS volumes ------------------------------------------------------------
def test_unattached_volume_is_flagged_with_cost(ec2, scan):
    vol = ec2.create_volume(
        Size=100,
        VolumeType="gp2",
        AvailabilityZone=f"{REGION}a",
        TagSpecifications=[{"ResourceType": "volume", "Tags": [{"Key": "Name", "Value": "old-data"}]}],
    )["VolumeId"]

    result = scan(EBS_VOLUME)

    assert ids(result) == {vol}
    finding = result.findings[0]
    assert finding.region == REGION
    assert finding.monthly_cost == pytest.approx(10.0)  # 100 GiB * $0.10
    assert finding.tags == {"Name": "old-data"}
    assert finding.name == "old-data"
    assert finding.age_days == 0
    assert "Not attached" in finding.reason


def test_attached_volume_is_not_flagged(ec2, scan):
    instance = launch_instance(ec2)
    vol = ec2.create_volume(Size=10, AvailabilityZone=f"{REGION}a")["VolumeId"]
    ec2.attach_volume(VolumeId=vol, InstanceId=instance, Device="/dev/sdf")

    assert vol not in ids(scan(EBS_VOLUME))


def test_io1_volume_cost_includes_provisioned_iops(ec2, scan):
    ec2.create_volume(Size=100, VolumeType="io1", Iops=1000, AvailabilityZone=f"{REGION}a")
    finding = scan(EBS_VOLUME).findings[0]
    assert finding.monthly_cost == pytest.approx(100 * 0.125 + 1000 * 0.065)


# --- EBS snapshots ----------------------------------------------------------
def _snapshot(ec2, size=50, description="nightly backup"):
    vol = ec2.create_volume(Size=size, AvailabilityZone=f"{REGION}a")["VolumeId"]
    return ec2.create_snapshot(VolumeId=vol, Description=description)["SnapshotId"]


def test_old_snapshot_is_flagged(ec2, scan):
    snap = _snapshot(ec2, size=50)
    result = scan(EBS_SNAPSHOT, now=FUTURE)
    assert ids(result) == {snap}
    finding = result.findings[0]
    assert finding.monthly_cost == pytest.approx(2.5)  # 50 GiB * $0.05
    assert finding.age_days >= 199
    assert "threshold 90" in finding.reason


def test_recent_snapshot_is_not_flagged(ec2, scan):
    _snapshot(ec2)
    assert scan(EBS_SNAPSHOT).findings == []


def test_snapshot_age_threshold_is_configurable(ec2, scan):
    snap = _snapshot(ec2)
    soon = datetime.now(timezone.utc) + timedelta(days=10)
    assert scan(EBS_SNAPSHOT, now=soon).findings == []
    assert ids(scan(EBS_SNAPSHOT, now=soon, config=ScanConfig(snapshot_age_days=5))) == {snap}


def test_snapshot_backing_an_ami_is_not_flagged(ec2, scan):
    instance = launch_instance(ec2)
    image = ec2.create_image(InstanceId=instance, Name="golden-image")["ImageId"]
    backing = ec2.describe_images(ImageIds=[image])["Images"][0]["BlockDeviceMappings"][0]["Ebs"]["SnapshotId"]

    assert backing not in ids(scan(EBS_SNAPSHOT, now=FUTURE))


def test_snapshot_of_deregistered_ami_is_flagged_as_orphan(ec2, scan):
    instance = launch_instance(ec2)
    image = ec2.create_image(InstanceId=instance, Name="old-image")["ImageId"]
    backing = ec2.describe_images(ImageIds=[image])["Images"][0]["BlockDeviceMappings"][0]["Ebs"]["SnapshotId"]
    ec2.deregister_image(ImageId=image)

    result = scan(EBS_SNAPSHOT, now=FUTURE)
    finding = next(f for f in result.findings if f.resource_id == backing)
    assert f"source AMI {image} was deregistered" in finding.reason
