"""Sessions, regions, pricing, filters and the scanner itself."""

from __future__ import annotations

import json
import os

import boto3
import pytest

from cloud_janitor import scanner as scanner_mod
from cloud_janitor.aws import AuthOptions, ClientFactory, build_session, enabled_regions
from cloud_janitor.detectors.base import Detector
from cloud_janitor.filters import TagRule, is_excluded
from cloud_janitor.models import EBS_VOLUME, ELASTIC_IP
from cloud_janitor.pricing import PriceTable
from cloud_janitor.scanner import run_scan, select_detectors
from helpers import REGION, ids


# --- sessions & regions -------------------------------------------------------
def test_assume_role_returns_temporary_credentials(aws):
    session = build_session(
        AuthOptions(
            role_arn="arn:aws:iam::123456789012:role/janitor", external_id="ext", role_session_name="janitor-test"
        )
    )
    creds = session.get_credentials()
    assert creds.access_key != os.environ["AWS_ACCESS_KEY_ID"]
    assert creds.token
    who = session.client("sts", region_name=REGION).get_caller_identity()
    assert "assumed-role/janitor/janitor-test" in who["Arn"]


def test_session_without_role_uses_default_chain(aws):
    session = build_session(AuthOptions())
    assert session.get_credentials().access_key == os.environ["AWS_ACCESS_KEY_ID"]


def test_enabled_regions(aws):
    regions = enabled_regions(ClientFactory(boto3.Session(region_name=REGION)))
    assert REGION in regions
    assert regions == sorted(regions)


def test_client_factory_caches(aws):
    factory = ClientFactory(boto3.Session(region_name=REGION))
    assert factory.client("ec2", REGION) is factory.client("ec2", REGION)
    assert factory.client("ec2", REGION) is not factory.client("ec2", "eu-west-1")


# --- pricing ------------------------------------------------------------------
def test_region_multiplier_applies():
    pricing = PriceTable.load()
    base = pricing.ebs_volume("us-east-1", 100, "gp2")
    assert pricing.ebs_volume("sa-east-1", 100, "gp2") == pytest.approx(base * 1.5)
    assert pricing.ebs_volume("xx-unknown-1", 100, "gp2") == pytest.approx(base * 1.15)


def test_gp3_iops_above_baseline_are_billed():
    pricing = PriceTable.load()
    assert pricing.ebs_volume(REGION, 100, "gp3", iops=3000) == pytest.approx(8.0)
    assert pricing.ebs_volume(REGION, 100, "gp3", iops=4000) == pytest.approx(8.0 + 1000 * 0.005)


def test_pricing_override_file(tmp_path):
    override = tmp_path / "prices.json"
    override.write_text(json.dumps({"public_ipv4_hour": 0.01, "region_multipliers": {"us-east-1": 2.0}}))
    pricing = PriceTable.load(override)
    assert pricing.public_ipv4("us-east-1") == pytest.approx(0.01 * 730 * 2)
    # Untouched keys survive the merge.
    assert pricing.nat_gateway("us-west-2") == pytest.approx(0.045 * 730)


# --- filters ------------------------------------------------------------------
@pytest.mark.parametrize(
    "rule, tags, expected",
    [
        ("keep=true", {"keep": "true"}, True),
        ("keep=true", {"keep": "TRUE"}, True),
        ("keep=true", {"keep": "false"}, False),
        ("keep=true", {}, False),
        ("keep", {"keep": "anything"}, True),
        ("keep", {"Keep": "true"}, False),  # keys are case-sensitive, like AWS
        ("env=prod", {"env": " prod "}, True),
    ],
)
def test_tag_rules(rule, tags, expected):
    assert is_excluded(tags, [TagRule.parse(rule)]) is expected


def test_invalid_tag_rule():
    with pytest.raises(ValueError):
        TagRule.parse("=x")


# --- scanner ------------------------------------------------------------------
def test_select_detectors_rejects_unknown():
    with pytest.raises(ValueError):
        select_detectors(["nope"])


def test_scan_multiple_regions(aws, scan):
    boto3.client("ec2", region_name="eu-west-1").create_volume(Size=1, AvailabilityZone="eu-west-1a")
    boto3.client("ec2", region_name=REGION).create_volume(Size=1, AvailabilityZone=f"{REGION}a")
    result = scan(EBS_VOLUME, regions=[REGION, "eu-west-1"])
    assert sorted(f.region for f in result.findings) == ["eu-west-1", REGION]


def test_exclude_moves_findings_aside(ec2, scan):
    kept = ec2.create_volume(
        Size=1,
        AvailabilityZone=f"{REGION}a",
        TagSpecifications=[{"ResourceType": "volume", "Tags": [{"Key": "keep", "Value": "true"}]}],
    )["VolumeId"]
    result = scan(EBS_VOLUME, exclude=[TagRule.parse("keep=true")])
    assert kept not in ids(result)
    assert [f.resource_id for f in result.excluded] == [kept]


def test_findings_sorted_by_cost(ec2, scan):
    ec2.allocate_address(Domain="vpc")
    ec2.create_volume(Size=500, AvailabilityZone=f"{REGION}a")
    ec2.create_volume(Size=1, AvailabilityZone=f"{REGION}a")
    costs = [f.monthly_cost for f in scan([EBS_VOLUME, ELASTIC_IP]).findings]
    assert costs == sorted(costs, reverse=True)


def test_failing_detector_is_reported_not_fatal(ec2, scan, monkeypatch):
    from botocore.exceptions import ClientError

    def denied(ctx):
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "DescribeAddresses")

    monkeypatch.setitem(scanner_mod.REGISTRY, ELASTIC_IP, Detector(ELASTIC_IP, "x", denied))
    ec2.create_volume(Size=1, AvailabilityZone=f"{REGION}a")

    result = scan([EBS_VOLUME, ELASTIC_IP], allow_errors=True)

    assert len(result.findings) == 1
    assert len(result.errors) == 1
    assert result.errors[0].detector == ELASTIC_IP
    assert "AccessDenied" in result.errors[0].message


def test_empty_region_list(clients, pricing):
    result = run_scan(clients, [], pricing)
    assert result.findings == [] and result.errors == []
