from __future__ import annotations

import os
from collections.abc import Iterator

import boto3
import pytest

# Make sure tests can never touch a real account.
os.environ.update(
    AWS_ACCESS_KEY_ID="testing",
    AWS_SECRET_ACCESS_KEY="testing",
    AWS_SECURITY_TOKEN="testing",
    AWS_SESSION_TOKEN="testing",
    AWS_DEFAULT_REGION="us-east-1",
    MOTO_EC2_LOAD_DEFAULT_AMIS="false",
    COLUMNS="200",
)
os.environ.pop("AWS_PROFILE", None)

from moto import mock_aws  # noqa: E402

from cloud_janitor.aws import ClientFactory  # noqa: E402
from cloud_janitor.detectors import ScanConfig  # noqa: E402
from cloud_janitor.pricing import PriceTable  # noqa: E402
from cloud_janitor.scanner import run_scan  # noqa: E402
from helpers import REGION  # noqa: E402


@pytest.fixture
def aws() -> Iterator[None]:
    with mock_aws():
        yield


@pytest.fixture
def session(aws) -> boto3.Session:
    return boto3.Session(region_name=REGION)


@pytest.fixture
def clients(session) -> ClientFactory:
    return ClientFactory(session)


@pytest.fixture
def ec2(aws):
    return boto3.client("ec2", region_name=REGION)


@pytest.fixture
def pricing() -> PriceTable:
    return PriceTable.load()


@pytest.fixture
def scan(clients, pricing):
    """Run one detector type (or all) against the mocked region."""

    def _scan(only=None, now=None, regions=None, config=None, exclude=None, allow_errors=False):
        if isinstance(only, str):
            only = [only]
        result = run_scan(
            clients,
            regions or [REGION],
            pricing,
            config or ScanConfig(),
            only=only,
            exclude=exclude,
            now=now,
            max_workers=2,
        )
        # A swallowed detector error would make "not flagged" assertions pass
        # vacuously, so fail loudly unless the test expects errors.
        if not allow_errors:
            assert result.errors == [], result.errors
        return result

    return _scan
