"""Safety tests for the clean-up logic."""

from __future__ import annotations

import boto3
import pytest
from botocore.exceptions import WaiterError

from cloud_janitor import cleaner as cleaner_mod
from cloud_janitor.cleaner import AbortClean, Cleaner, CleanOptions, Outcome
from cloud_janitor.filters import TagRule
from cloud_janitor.models import (
    AMI,
    EBS_SNAPSHOT,
    EBS_VOLUME,
    ELASTIC_IP,
    LOAD_BALANCER,
    NAT_GATEWAY,
    RDS_INSTANCE,
    S3_BUCKET,
    SECURITY_GROUP,
    STOPPED_INSTANCE,
)
from helpers import FUTURE, REGION, launch_instance, subnet_ids


def yes(finding, plan):
    return True


def no(finding, plan):
    return False


def volume_ids(ec2):
    return {v["VolumeId"] for v in ec2.describe_volumes()["Volumes"]}


@pytest.fixture
def volume(ec2):
    return ec2.create_volume(
        Size=20,
        AvailabilityZone=f"{REGION}a",
        TagSpecifications=[{"ResourceType": "volume", "Tags": [{"Key": "Name", "Value": "scratch"}]}],
    )["VolumeId"]


# --- the core guarantees ------------------------------------------------------
def test_dry_run_never_calls_any_action(ec2, volume, scan, clients, monkeypatch):
    ec2.allocate_address(Domain="vpc")
    findings = scan().findings
    assert {f.resource_type for f in findings} >= {EBS_VOLUME, ELASTIC_IP}

    def boom(*args, **kwargs):
        raise AssertionError("an action ran during a dry run")

    for rtype, action in list(cleaner_mod.ACTIONS.items()):
        monkeypatch.setitem(cleaner_mod.ACTIONS, rtype, cleaner_mod.Action(action.describe, boom, action.service))

    # Even a confirm callback that says yes must not matter without apply=True.
    results = Cleaner(clients, apply=False, confirm=yes).run(findings)

    assert {r.outcome for r in results} <= {Outcome.WOULD_DELETE, Outcome.MANUAL}
    assert volume in volume_ids(ec2)
    assert len(ec2.describe_addresses()["Addresses"]) == 1


def test_default_cleaner_is_dry_run(ec2, volume, scan, clients):
    results = Cleaner(clients).run(scan(EBS_VOLUME).findings)
    assert [r.outcome for r in results] == [Outcome.WOULD_DELETE]
    assert volume in volume_ids(ec2)


def test_apply_requires_a_confirm_callback(clients):
    with pytest.raises(ValueError):
        Cleaner(clients, apply=True)


def test_declined_confirmation_deletes_nothing(ec2, volume, scan, clients):
    results = Cleaner(clients, apply=True, confirm=no).run(scan(EBS_VOLUME).findings)
    assert [r.outcome for r in results] == [Outcome.SKIPPED]
    assert volume in volume_ids(ec2)
    assert ec2.describe_snapshots(OwnerIds=["self"])["Snapshots"] == []


def test_confirm_is_asked_once_per_resource(ec2, scan, clients):
    for _ in range(3):
        ec2.create_volume(Size=1, AvailabilityZone=f"{REGION}a")
    asked = []

    def record(finding, plan):
        asked.append(finding.resource_id)
        return False

    Cleaner(clients, apply=True, confirm=record).run(scan(EBS_VOLUME).findings)
    assert sorted(asked) == sorted(volume_ids(ec2))


def test_confirmed_volume_is_snapshotted_before_delete(ec2, volume, scan, clients, monkeypatch):
    calls = []
    real_client = clients.client

    def spy_client(service, region):
        client = real_client(service, region)
        if service == "ec2" and not getattr(client, "_spied", False):
            for name in ("create_snapshot", "delete_volume"):
                original = getattr(client, name)

                def wrapper(*a, _name=name, _orig=original, **kw):
                    calls.append(_name)
                    return _orig(*a, **kw)

                setattr(client, name, wrapper)
            client._spied = True
        return client

    monkeypatch.setattr(clients, "client", spy_client)
    results = Cleaner(clients, apply=True, confirm=yes).run(scan(EBS_VOLUME).findings)

    assert results[0].outcome == Outcome.DELETED
    assert calls == ["create_snapshot", "delete_volume"]
    assert volume not in volume_ids(ec2)
    snaps = ec2.describe_snapshots(OwnerIds=["self"])["Snapshots"]
    assert len(snaps) == 1 and snaps[0]["VolumeId"] == volume
    tags = {t["Key"]: t["Value"] for t in snaps[0]["Tags"]}
    assert tags["cloud-janitor:source-volume"] == volume
    assert tags["Name"] == "scratch"  # original tags are carried over
    assert snaps[0]["SnapshotId"] in results[0].message


def test_no_snapshot_option_skips_backup(ec2, volume, scan, clients):
    results = Cleaner(clients, apply=True, confirm=yes, options=CleanOptions(snapshot_volumes=False)).run(
        scan(EBS_VOLUME).findings
    )
    assert results[0].outcome == Outcome.DELETED
    assert volume not in volume_ids(ec2)
    assert ec2.describe_snapshots(OwnerIds=["self"])["Snapshots"] == []


def test_volume_is_kept_if_backup_snapshot_fails(ec2, volume, scan, clients, monkeypatch):
    def fail(self, **kwargs):
        raise WaiterError(name="SnapshotCompleted", reason="timed out", last_response={})

    monkeypatch.setattr("botocore.waiter.Waiter.wait", fail)
    results = Cleaner(clients, apply=True, confirm=yes).run(scan(EBS_VOLUME).findings)

    assert results[0].outcome == Outcome.FAILED
    assert "nothing deleted" in results[0].message
    assert volume in volume_ids(ec2)


def test_volume_attached_after_scan_is_not_deleted(ec2, volume, scan, clients):
    findings = scan(EBS_VOLUME).findings
    ec2.attach_volume(VolumeId=volume, InstanceId=launch_instance(ec2), Device="/dev/sdf")

    results = Cleaner(clients, apply=True, confirm=yes).run(findings)

    assert results[0].outcome == Outcome.SKIPPED
    assert "safety check" in results[0].message
    assert volume in volume_ids(ec2)
    assert ec2.describe_snapshots(OwnerIds=["self"])["Snapshots"] == []


def test_exclude_tag_wins_over_confirmation(ec2, scan, clients):
    keep = ec2.create_volume(
        Size=5,
        AvailabilityZone=f"{REGION}a",
        TagSpecifications=[{"ResourceType": "volume", "Tags": [{"Key": "keep", "Value": "True"}]}],
    )["VolumeId"]
    asked = []

    def record(finding, plan):
        asked.append(finding.resource_id)
        return True

    results = Cleaner(clients, apply=True, confirm=record, exclude=[TagRule.parse("keep=true")]).run(
        scan(EBS_VOLUME).findings
    )

    assert [r.outcome for r in results] == [Outcome.EXCLUDED]
    assert asked == []
    assert keep in volume_ids(ec2)


def test_report_only_types_are_never_deleted(ec2, scan, clients, aws):
    instance = launch_instance(ec2)
    ec2.stop_instances(InstanceIds=[instance])
    boto3.client("rds", region_name=REGION).create_db_instance(
        DBInstanceIdentifier="idle-db",
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        AllocatedStorage=20,
        MasterUsername="admin",
        MasterUserPassword="not-a-real-password",
    )
    findings = scan([STOPPED_INSTANCE, RDS_INSTANCE], now=FUTURE).findings
    assert {f.resource_type for f in findings} == {STOPPED_INSTANCE, RDS_INSTANCE}
    asked = []

    results = Cleaner(clients, apply=True, confirm=lambda f, p: asked.append(f) or True).run(findings)

    assert {r.outcome for r in results} == {Outcome.MANUAL}
    assert asked == []
    state = ec2.describe_instances(InstanceIds=[instance])["Reservations"][0]["Instances"][0]["State"]["Name"]
    assert state == "stopped"
    assert boto3.client("rds", region_name=REGION).describe_db_instances()["DBInstances"]


def test_abort_skips_all_remaining_resources(ec2, scan, clients):
    for _ in range(3):
        ec2.create_volume(Size=1, AvailabilityZone=f"{REGION}a")

    def abort(finding, plan):
        raise AbortClean()

    results = Cleaner(clients, apply=True, confirm=abort).run(scan(EBS_VOLUME).findings)
    assert [r.outcome for r in results] == [Outcome.SKIPPED] * 3
    assert len(volume_ids(ec2)) == 3


def test_api_failure_is_reported_and_processing_continues(ec2, scan, clients, monkeypatch):
    for _ in range(2):
        ec2.allocate_address(Domain="vpc")
    findings = scan(ELASTIC_IP).findings
    original = cleaner_mod.ACTIONS[ELASTIC_IP]
    calls = {"n": 0}

    def flaky(client, finding, opts):
        calls["n"] += 1
        if calls["n"] == 1:
            from botocore.exceptions import ClientError

            raise ClientError({"Error": {"Code": "AuthFailure", "Message": "nope"}}, "ReleaseAddress")
        return original.run(client, finding, opts)

    monkeypatch.setitem(cleaner_mod.ACTIONS, ELASTIC_IP, cleaner_mod.Action(original.describe, flaky))
    results = Cleaner(clients, apply=True, confirm=yes).run(findings)

    assert [r.outcome for r in results] == [Outcome.FAILED, Outcome.DELETED]
    assert "AuthFailure" in results[0].message
    assert len(ec2.describe_addresses()["Addresses"]) == 1


# --- per-type actions -------------------------------------------------------------
def test_release_unassociated_eip(ec2, scan, clients):
    ec2.allocate_address(Domain="vpc")
    results = Cleaner(clients, apply=True, confirm=yes).run(scan(ELASTIC_IP).findings)
    assert results[0].outcome == Outcome.DELETED
    assert ec2.describe_addresses()["Addresses"] == []


def test_eip_associated_after_scan_is_kept(ec2, scan, clients):
    alloc = ec2.allocate_address(Domain="vpc")["AllocationId"]
    findings = scan(ELASTIC_IP).findings
    ec2.associate_address(AllocationId=alloc, InstanceId=launch_instance(ec2))
    results = Cleaner(clients, apply=True, confirm=yes).run(findings)
    assert results[0].outcome == Outcome.SKIPPED
    assert len(ec2.describe_addresses()["Addresses"]) == 1


def test_delete_old_snapshot(ec2, scan, clients):
    vol = ec2.create_volume(Size=1, AvailabilityZone=f"{REGION}a")["VolumeId"]
    ec2.create_snapshot(VolumeId=vol)
    results = Cleaner(clients, apply=True, confirm=yes).run(scan(EBS_SNAPSHOT, now=FUTURE).findings)
    assert results[0].outcome == Outcome.DELETED
    assert ec2.describe_snapshots(OwnerIds=["self"])["Snapshots"] == []


def test_deregister_ami_and_its_snapshots(ec2, scan, clients):
    instance = launch_instance(ec2)
    image = ec2.create_image(InstanceId=instance, Name="old-build")["ImageId"]
    ec2.terminate_instances(InstanceIds=[instance])
    results = Cleaner(clients, apply=True, confirm=yes).run(scan(AMI, now=FUTURE).findings)
    assert results[0].outcome == Outcome.DELETED
    assert ec2.describe_images(Owners=["self"])["Images"] == []
    assert ec2.describe_snapshots(OwnerIds=["self"])["Snapshots"] == []
    assert image in results[0].finding.resource_id


def test_ami_snapshot_delete_failure_is_reported(ec2, scan, clients, monkeypatch):
    from botocore.exceptions import ClientError

    instance = launch_instance(ec2)
    ec2.create_image(InstanceId=instance, Name="old-build")
    ec2.terminate_instances(InstanceIds=[instance])
    findings = scan(AMI, now=FUTURE).findings
    client = clients.client("ec2", REGION)

    def denied(**kwargs):
        raise ClientError({"Error": {"Code": "UnauthorizedOperation", "Message": "no"}}, "DeleteSnapshot")

    monkeypatch.setattr(client, "delete_snapshot", denied)
    results = Cleaner(clients, apply=True, confirm=yes).run(findings)

    assert results[0].outcome == Outcome.FAILED
    assert "deregistered" in results[0].message and "could NOT delete" in results[0].message


def test_ami_put_into_use_after_scan_is_kept(ec2, scan, clients):
    instance = launch_instance(ec2)
    image = ec2.create_image(InstanceId=instance, Name="old-build")["ImageId"]
    ec2.terminate_instances(InstanceIds=[instance])
    findings = scan(AMI, now=FUTURE).findings
    launch_instance(ec2, image_id=image)
    results = Cleaner(clients, apply=True, confirm=yes).run(findings)
    assert results[0].outcome == Outcome.SKIPPED
    assert len(ec2.describe_images(Owners=["self"])["Images"]) == 1


def test_delete_idle_load_balancer(ec2, scan, clients, aws):
    elbv2 = boto3.client("elbv2", region_name=REGION)
    elbv2.create_load_balancer(Name="idle-alb", Subnets=subnet_ids(ec2))
    results = Cleaner(clients, apply=True, confirm=yes).run(scan(LOAD_BALANCER).findings)
    assert results[0].outcome == Outcome.DELETED
    assert elbv2.describe_load_balancers()["LoadBalancers"] == []


def test_delete_idle_classic_load_balancer(scan, clients, aws):
    elb = boto3.client("elb", region_name=REGION)
    elb.create_load_balancer(
        LoadBalancerName="idle-clb",
        Listeners=[{"Protocol": "HTTP", "LoadBalancerPort": 80, "InstancePort": 80}],
        AvailabilityZones=[f"{REGION}a"],
    )
    results = Cleaner(clients, apply=True, confirm=yes).run(scan(LOAD_BALANCER).findings)
    assert results[0].outcome == Outcome.DELETED
    assert elb.describe_load_balancers()["LoadBalancerDescriptions"] == []


def test_delete_unrouted_nat_gateway(ec2, scan, clients):
    subnet = ec2.describe_subnets()["Subnets"][0]["SubnetId"]
    alloc = ec2.allocate_address(Domain="vpc")["AllocationId"]
    nat = ec2.create_nat_gateway(SubnetId=subnet, AllocationId=alloc)["NatGateway"]["NatGatewayId"]
    results = Cleaner(clients, apply=True, confirm=yes).run(scan(NAT_GATEWAY).findings)
    assert results[0].outcome == Outcome.DELETED
    state = ec2.describe_nat_gateways(NatGatewayIds=[nat])["NatGateways"][0]["State"]
    assert state in ("deleting", "deleted")


def test_routed_nat_gateway_is_kept(ec2, scan, clients):
    subnet = ec2.describe_subnets()["Subnets"][0]
    alloc = ec2.allocate_address(Domain="vpc")["AllocationId"]
    nat = ec2.create_nat_gateway(SubnetId=subnet["SubnetId"], AllocationId=alloc)["NatGateway"]["NatGatewayId"]
    rt = ec2.create_route_table(VpcId=subnet["VpcId"])["RouteTable"]["RouteTableId"]
    ec2.create_route(RouteTableId=rt, DestinationCidrBlock="0.0.0.0/0", NatGatewayId=nat)
    findings = scan(NAT_GATEWAY, now=FUTURE).findings  # flagged for no traffic
    assert findings

    results = Cleaner(clients, apply=True, confirm=yes).run(findings)

    assert results[0].outcome == Outcome.SKIPPED
    assert rt in results[0].message
    assert ec2.describe_nat_gateways(NatGatewayIds=[nat])["NatGateways"][0]["State"] == "available"


def test_delete_empty_bucket(scan, clients, aws):
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="empty-bucket")
    results = Cleaner(clients, apply=True, confirm=yes).run(scan(S3_BUCKET).findings)
    assert results[0].outcome == Outcome.DELETED
    assert s3.list_buckets()["Buckets"] == []


def test_bucket_that_gained_objects_is_kept(scan, clients, aws):
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="empty-bucket")
    findings = scan(S3_BUCKET).findings
    s3.put_object(Bucket="empty-bucket", Key="new.txt", Body=b"data")
    results = Cleaner(clients, apply=True, confirm=yes).run(findings)
    assert results[0].outcome == Outcome.SKIPPED
    assert "never deletes objects" in results[0].message
    assert s3.list_objects_v2(Bucket="empty-bucket")["KeyCount"] == 1


def test_delete_unused_security_group(ec2, scan, clients):
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    sg = ec2.create_security_group(GroupName="stale", Description="stale", VpcId=vpc)["GroupId"]
    results = Cleaner(clients, apply=True, confirm=yes).run(scan(SECURITY_GROUP).findings)
    assert results[0].outcome == Outcome.DELETED
    assert sg not in {g["GroupId"] for g in ec2.describe_security_groups()["SecurityGroups"]}


def test_every_cleanable_type_has_a_plan():
    from cloud_janitor.models import ALL_RESOURCE_TYPES

    for rtype in ALL_RESOURCE_TYPES:
        assert rtype in cleaner_mod.ACTIONS or rtype in cleaner_mod.MANUAL_ADVICE
