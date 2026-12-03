from __future__ import annotations

import csv
import io
import json

import boto3
import pytest
from typer.testing import CliRunner

from cloud_janitor import cli
from helpers import REGION

runner = CliRunner()


def invoke(*args, input=None):
    return runner.invoke(cli.app, list(args), input=input, catch_exceptions=False)


@pytest.fixture
def waste(ec2):
    """Two unattached volumes (one tagged keep=true) and an idle Elastic IP."""
    vol = ec2.create_volume(Size=100, AvailabilityZone=f"{REGION}a")["VolumeId"]
    kept = ec2.create_volume(
        Size=50,
        AvailabilityZone=f"{REGION}a",
        TagSpecifications=[{"ResourceType": "volume", "Tags": [{"Key": "keep", "Value": "true"}]}],
    )["VolumeId"]
    eip = ec2.allocate_address(Domain="vpc")["AllocationId"]
    return {"volume": vol, "kept": kept, "eip": eip}


def volumes(ec2):
    return {v["VolumeId"] for v in ec2.describe_volumes()["Volumes"]}


# --- scan -----------------------------------------------------------------------
def test_scan_prints_table_and_total(waste):
    result = invoke("scan", "--region", REGION)
    assert result.exit_code == 0, result.output
    assert waste["volume"] in result.output
    assert waste["eip"] in result.output
    # 100 GiB + 50 GiB gp2 + one EIP = $15.00 + $3.65
    assert "Total estimated monthly waste: $18.65" in result.output
    assert "APPROXIMATE" in result.output
    assert "123456789012" in result.output  # account id


def test_scan_exclude_tag_hides_resources(waste):
    result = invoke("scan", "--region", REGION, "--exclude-tag", "keep=true")
    assert waste["kept"] not in result.output
    assert "1 resource(s) hidden by --exclude-tag" in result.output
    assert "$13.65" in result.output


def test_scan_only_filters_types(waste):
    result = invoke("scan", "--region", REGION, "--only", "elastic-ip")
    assert waste["eip"] in result.output
    assert waste["volume"] not in result.output


def test_scan_rejects_unknown_type(aws):
    result = invoke("scan", "--region", REGION, "--only", "lambda")
    assert result.exit_code == 2
    assert "unknown type" in result.output


def test_scan_is_default_command_and_uses_enabled_regions(waste, monkeypatch):
    called = {}

    def fake_regions(clients):
        called["yes"] = True
        return [REGION, "eu-west-1"]

    monkeypatch.setattr(cli, "enabled_regions", fake_regions)
    result = invoke()
    assert result.exit_code == 0, result.output
    assert called == {"yes": True}
    assert waste["volume"] in result.output
    assert "2 region(s)" in result.output


def test_scan_with_assume_role(waste):
    result = invoke(
        "scan", "--region", REGION, "--role-arn", "arn:aws:iam::123456789012:role/janitor", "--external-id", "xyz"
    )
    assert result.exit_code == 0, result.output
    assert waste["volume"] in result.output


def test_unknown_profile_is_a_clean_error(aws):
    result = invoke("scan", "--region", REGION, "--profile", "does-not-exist")
    assert result.exit_code == 2
    assert "does-not-exist" in result.output


def test_bad_exclude_tag_is_rejected(aws):
    result = invoke("scan", "--region", REGION, "--exclude-tag", "=oops")
    assert result.exit_code == 2


# --- report ---------------------------------------------------------------------
def test_report_json(waste):
    result = invoke("report", "--format", "json", "--region", REGION)
    assert result.exit_code == 0
    doc = json.loads(result.stdout)
    assert doc["summary"]["findings"] == 3
    assert doc["summary"]["estimated_monthly_waste_usd"] == pytest.approx(18.65)
    assert "APPROXIMATE" in doc["disclaimer"]
    finding = next(f for f in doc["findings"] if f["resource_id"] == waste["kept"])
    assert finding["tags"] == {"keep": "true"}
    assert finding["region"] == REGION
    assert finding["age_days"] == 0
    assert finding["reason"]


def test_report_csv(waste):
    result = invoke("report", "-f", "csv", "--region", REGION)
    rows = list(csv.DictReader(io.StringIO(result.stdout)))
    assert {r["resource_id"] for r in rows} == set(waste.values())
    assert {"resource_type", "region", "age_days", "estimated_monthly_cost_usd", "reason", "tags"} <= set(rows[0])
    kept = next(r for r in rows if r["resource_id"] == waste["kept"])
    assert kept["tags"] == "keep=true"
    assert kept["estimated_monthly_cost_usd"] == "5.00"


def test_report_html_to_file(waste, tmp_path):
    out = tmp_path / "report.html"
    result = invoke("report", "--format", "html", "--output", str(out), "--region", REGION)
    assert result.exit_code == 0
    html = out.read_text()
    assert html.startswith("<!doctype html>")
    assert waste["volume"] in html
    assert "$18.65" in html
    assert "APPROXIMATE" in html


def test_report_html_escapes_tag_values(ec2):
    ec2.create_volume(
        Size=1,
        AvailabilityZone=f"{REGION}a",
        TagSpecifications=[{"ResourceType": "volume", "Tags": [{"Key": "Name", "Value": "<script>x</script>"}]}],
    )
    result = invoke("report", "--format", "html", "--region", REGION)
    assert "<script>x</script>" not in result.stdout
    assert "&lt;script&gt;" in result.stdout


# --- clean ----------------------------------------------------------------------
def test_clean_defaults_to_dry_run(waste, ec2):
    result = invoke("clean", "--region", REGION)
    assert result.exit_code == 0
    assert "DRY RUN" in result.output
    assert "Nothing was changed" in result.output
    assert volumes(ec2) == {waste["volume"], waste["kept"]}
    assert len(ec2.describe_addresses()["Addresses"]) == 1


def test_explicit_dry_run_changes_nothing(waste, ec2):
    result = invoke("clean", "--dry-run", "--region", REGION)
    assert result.exit_code == 0
    assert "would delete" in result.output
    assert volumes(ec2) == {waste["volume"], waste["kept"]}


def test_yes_and_dry_run_are_mutually_exclusive(waste, ec2):
    result = invoke("clean", "--yes", "--dry-run", "--region", REGION)
    assert result.exit_code == 2
    assert volumes(ec2) == {waste["volume"], waste["kept"]}


def test_clean_yes_but_declined_deletes_nothing(waste, ec2):
    result = invoke("clean", "--yes", "--region", REGION, input="n\nn\nn\n")
    assert result.exit_code == 0
    assert "Deleted 0 resource(s)" in result.output
    assert volumes(ec2) == {waste["volume"], waste["kept"]}
    assert len(ec2.describe_addresses()["Addresses"]) == 1


def test_clean_yes_with_empty_answer_defaults_to_no(waste, ec2):
    invoke("clean", "--yes", "--region", REGION, input="\n\n\n")
    assert volumes(ec2) == {waste["volume"], waste["kept"]}


def test_clean_yes_without_input_aborts_safely(waste, ec2):
    result = invoke("clean", "--yes", "--region", REGION, input="")
    assert result.exit_code == 0
    assert volumes(ec2) == {waste["volume"], waste["kept"]}
    assert len(ec2.describe_addresses()["Addresses"]) == 1


def test_clean_yes_quit_stops_immediately(waste, ec2):
    result = invoke("clean", "--yes", "--region", REGION, input="q\ny\ny\n")
    assert "aborted by user" in result.output
    assert volumes(ec2) == {waste["volume"], waste["kept"]}


def test_clean_yes_confirmed_deletes_with_backup_and_respects_exclude(waste, ec2):
    result = invoke("clean", "--yes", "--exclude-tag", "keep=true", "--region", REGION, input="y\ny\ny\n")
    assert result.exit_code == 0, result.output
    assert "DELETE MODE" in result.output
    assert volumes(ec2) == {waste["kept"]}
    assert ec2.describe_addresses()["Addresses"] == []
    snaps = ec2.describe_snapshots(OwnerIds=["self"])["Snapshots"]
    assert [s["VolumeId"] for s in snaps] == [waste["volume"]]
    assert "Deleted 2 resource(s)" in result.output


def test_clean_only_limits_what_is_deleted(waste, ec2):
    invoke("clean", "--yes", "--only", "elastic-ip", "--region", REGION, input="y\n")
    assert ec2.describe_addresses()["Addresses"] == []
    assert volumes(ec2) == {waste["volume"], waste["kept"]}


def test_clean_with_nothing_to_do(aws):
    result = invoke("clean", "--yes", "--region", REGION)
    assert result.exit_code == 0
    assert "Nothing to clean" in result.output


def test_version():
    result = invoke("--version")
    assert result.exit_code == 0
    assert "cloud-janitor" in result.output


def test_bucket_in_other_region_cleaned_with_regional_client(aws):
    s3 = boto3.client("s3", region_name="eu-west-1")
    s3.create_bucket(Bucket="eu-empty-bucket", CreateBucketConfiguration={"LocationConstraint": "eu-west-1"})
    result = invoke("clean", "--yes", "--only", "s3-bucket", "--region", "eu-west-1", input="y\n")
    assert result.exit_code == 0, result.output
    assert s3.list_buckets()["Buckets"] == []


def test_markup_in_tags_is_printed_literally(ec2):
    ec2.create_volume(
        Size=1,
        AvailabilityZone=f"{REGION}a",
        TagSpecifications=[{"ResourceType": "volume", "Tags": [{"Key": "Name", "Value": "[red]legacy[/red]"}]}],
    )
    result = invoke("scan", "--region", REGION)
    assert "Name=[red]legacy[/red]" in result.output


def test_scan_warnings_show_region(ec2, monkeypatch):
    from botocore.exceptions import ClientError

    from cloud_janitor import scanner
    from cloud_janitor.detectors.base import Detector

    def denied(ctx):
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "DescribeAddresses")

    monkeypatch.setitem(scanner.REGISTRY, "elastic-ip", Detector("elastic-ip", "x", denied))
    result = invoke("scan", "--region", REGION, "--only", "elastic-ip")
    assert f"[{REGION}] elastic-ip: AccessDenied" in result.output
    assert "may be incomplete" in result.output
