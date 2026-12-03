from __future__ import annotations

from datetime import timedelta

import boto3
import pytest

from cloud_janitor.detectors.storage import bucket_region
from cloud_janitor.models import RDS_INSTANCE, S3_BUCKET, SECURITY_GROUP
from helpers import FUTURE, REGION, ids, launch_instance


def put_metric(namespace, name, dims, value, when, region=REGION):
    boto3.client("cloudwatch", region_name=region).put_metric_data(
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


# --- S3 -------------------------------------------------------------------------
@pytest.fixture
def s3(aws):
    return boto3.client("s3", region_name=REGION)


def test_bucket_region_normalisation():
    assert bucket_region(None) == "us-east-1"
    assert bucket_region("EU") == "eu-west-1"
    assert bucket_region("ap-south-1") == "ap-south-1"


def test_empty_bucket_without_lifecycle_is_flagged(s3, scan):
    s3.create_bucket(Bucket="forgotten-bucket")
    s3.put_bucket_tagging(Bucket="forgotten-bucket", Tagging={"TagSet": [{"Key": "team", "Value": "web"}]})

    result = scan(S3_BUCKET)

    assert ids(result) == {"forgotten-bucket"}
    finding = result.findings[0]
    assert finding.region == REGION
    assert "empty" in finding.reason
    assert finding.monthly_cost == 0
    assert finding.tags == {"team": "web"}


def test_empty_bucket_with_lifecycle_rules_is_not_flagged(s3, scan):
    s3.create_bucket(Bucket="managed-bucket")
    s3.put_bucket_lifecycle_configuration(
        Bucket="managed-bucket",
        LifecycleConfiguration={
            "Rules": [{"ID": "expire", "Status": "Enabled", "Filter": {"Prefix": ""}, "Expiration": {"Days": 30}}]
        },
    )
    assert scan(S3_BUCKET).findings == []


def test_non_empty_bucket_without_request_metrics_is_not_flagged(s3, scan):
    s3.create_bucket(Bucket="data-bucket")
    s3.put_object(Bucket="data-bucket", Key="a.txt", Body=b"hello")
    assert scan(S3_BUCKET).findings == []


def test_bucket_with_only_delete_markers_is_not_empty(s3, scan):
    s3.create_bucket(Bucket="versioned-bucket")
    s3.put_bucket_versioning(Bucket="versioned-bucket", VersioningConfiguration={"Status": "Enabled"})
    s3.put_object(Bucket="versioned-bucket", Key="a.txt", Body=b"hello")
    s3.delete_object(Bucket="versioned-bucket", Key="a.txt")  # leaves a version + delete marker
    assert scan(S3_BUCKET).findings == []


def test_low_traffic_bucket_is_flagged_with_storage_cost(s3, scan):
    s3.create_bucket(Bucket="quiet-bucket")
    s3.put_object(Bucket="quiet-bucket", Key="a.txt", Body=b"hello")
    when = FUTURE - timedelta(days=1)
    put_metric("AWS/S3", "AllRequests", {"BucketName": "quiet-bucket", "FilterId": "EntireBucket"}, 2, when)
    put_metric(
        "AWS/S3",
        "BucketSizeBytes",
        {"BucketName": "quiet-bucket", "StorageType": "StandardStorage"},
        100 * 1024**3,
        when,
    )

    result = scan(S3_BUCKET, now=FUTURE)

    assert ids(result) == {"quiet-bucket"}
    finding = result.findings[0]
    assert "Only 2 request(s)" in finding.reason
    assert finding.monthly_cost == pytest.approx(100 * 0.023)


def test_busy_bucket_is_not_flagged(s3, scan):
    s3.create_bucket(Bucket="busy-bucket")
    s3.put_object(Bucket="busy-bucket", Key="a.txt", Body=b"hello")
    put_metric(
        "AWS/S3",
        "AllRequests",
        {"BucketName": "busy-bucket", "FilterId": "EntireBucket"},
        50_000,
        FUTURE - timedelta(days=1),
    )
    assert scan(S3_BUCKET, now=FUTURE).findings == []


def test_buckets_outside_scanned_regions_are_ignored(aws, scan):
    eu = boto3.client("s3", region_name="eu-west-1")
    eu.create_bucket(Bucket="eu-bucket", CreateBucketConfiguration={"LocationConstraint": "eu-west-1"})
    assert scan(S3_BUCKET, regions=[REGION]).findings == []

    result = scan(S3_BUCKET, regions=[REGION, "eu-west-1"])
    assert ids(result) == {"eu-bucket"}
    assert result.findings[0].region == "eu-west-1"


# --- RDS ------------------------------------------------------------------------
@pytest.fixture
def rds(aws):
    return boto3.client("rds", region_name=REGION)


def _db(rds, name="orders-db", cls="db.t3.medium", multi_az=False):
    rds.create_db_instance(
        DBInstanceIdentifier=name,
        DBInstanceClass=cls,
        Engine="postgres",
        AllocatedStorage=100,
        MasterUsername="admin",
        MasterUserPassword="not-a-real-password",
        MultiAZ=multi_az,
        Tags=[{"Key": "app", "Value": "orders"}],
    )


def test_rds_with_zero_connections_is_flagged_with_cost(rds, scan):
    _db(rds)
    put_metric("AWS/RDS", "DatabaseConnections", {"DBInstanceIdentifier": "orders-db"}, 0, FUTURE - timedelta(days=1))

    result = scan(RDS_INSTANCE, now=FUTURE)

    assert ids(result) == {"orders-db"}
    finding = result.findings[0]
    assert finding.monthly_cost == pytest.approx(0.068 * 730 + 100 * 0.115)
    assert "Peak of 0 connection(s)" in finding.reason
    assert finding.tags == {"app": "orders"}


def test_rds_without_metrics_is_flagged_with_explanation(rds, scan):
    _db(rds, multi_az=True)
    result = scan(RDS_INSTANCE, now=FUTURE)
    finding = result.findings[0]
    assert "No DatabaseConnections datapoints" in finding.reason
    assert finding.monthly_cost == pytest.approx(2 * (0.068 * 730 + 100 * 0.115))


def test_rds_with_connections_is_not_flagged(rds, scan):
    _db(rds)
    put_metric("AWS/RDS", "DatabaseConnections", {"DBInstanceIdentifier": "orders-db"}, 12, FUTURE - timedelta(days=2))
    assert scan(RDS_INSTANCE, now=FUTURE).findings == []


def test_new_rds_is_not_flagged(rds, scan):
    _db(rds)
    assert scan(RDS_INSTANCE).findings == []


def test_unknown_rds_class_uses_default_rate(rds, scan):
    _db(rds, cls="db.x2g.16xlarge")
    finding = scan(RDS_INSTANCE, now=FUTURE).findings[0]
    assert finding.monthly_cost == pytest.approx(0.10 * 730 + 100 * 0.115)


# --- Security groups ------------------------------------------------------------
def _sg(ec2, name):
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    return ec2.create_security_group(GroupName=name, Description=name, VpcId=vpc)["GroupId"]


def test_unused_security_group_is_flagged(ec2, scan):
    sg = _sg(ec2, "old-bastion")
    result = scan(SECURITY_GROUP)
    assert ids(result) == {sg}
    assert result.findings[0].monthly_cost == 0
    assert result.findings[0].name == "old-bastion"


def test_default_group_is_never_flagged(ec2, scan):
    assert scan(SECURITY_GROUP).findings == []


def test_group_attached_to_instance_is_not_flagged(ec2, scan):
    sg = _sg(ec2, "web")
    launch_instance(ec2, SecurityGroupIds=[sg])
    assert sg not in ids(scan(SECURITY_GROUP))


def test_group_referenced_by_another_group_is_not_flagged(ec2, scan):
    db_sg = _sg(ec2, "db")
    app_sg = _sg(ec2, "app")
    ec2.authorize_security_group_ingress(
        GroupId=db_sg,
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "UserIdGroupPairs": [{"GroupId": app_sg}]}
        ],
    )
    flagged = ids(scan(SECURITY_GROUP))
    assert app_sg not in flagged
    assert db_sg in flagged  # nothing uses or references the db group itself


def test_group_in_launch_template_is_not_flagged(ec2, scan):
    sg = _sg(ec2, "asg-web")
    ec2.create_launch_template(
        LaunchTemplateName="asg-web", LaunchTemplateData={"ImageId": "ami-12345678", "SecurityGroupIds": [sg]}
    )
    assert sg not in ids(scan(SECURITY_GROUP))
