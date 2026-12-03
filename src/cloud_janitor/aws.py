"""AWS session handling: profiles, assume-role and region discovery."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any

import boto3
from botocore.config import Config

# Conservative retry policy: scanning many regions can trip API throttling.
BOTO_CONFIG = Config(retries={"max_attempts": 8, "mode": "adaptive"}, user_agent_extra="cloud-janitor")

DEFAULT_REGION = "us-east-1"


@dataclass
class AuthOptions:
    profile: str | None = None
    role_arn: str | None = None
    external_id: str | None = None
    role_session_name: str = "cloud-janitor"
    mfa_serial: str | None = None
    mfa_token: str | None = None


def build_session(auth: AuthOptions) -> boto3.Session:
    """Create a boto3 session, optionally assuming an IAM role."""
    base = boto3.Session(profile_name=auth.profile) if auth.profile else boto3.Session()
    if not auth.role_arn:
        return base

    sts = base.client("sts", region_name=base.region_name or DEFAULT_REGION, config=BOTO_CONFIG)
    params: dict[str, Any] = {
        "RoleArn": auth.role_arn,
        "RoleSessionName": auth.role_session_name,
    }
    if auth.external_id:
        params["ExternalId"] = auth.external_id
    if auth.mfa_serial:
        params["SerialNumber"] = auth.mfa_serial
        params["TokenCode"] = auth.mfa_token
    creds = sts.assume_role(**params)["Credentials"]
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name=base.region_name,
    )


class ClientFactory:
    """Thread-safe, cached boto3 client creation.

    ``boto3.Session`` is not thread-safe for client creation, so access is
    serialised. Created clients themselves are safe to share across threads.
    """

    def __init__(self, session: boto3.Session):
        self.session = session
        self._lock = threading.Lock()
        self._cache: dict[tuple[str, str], Any] = {}

    def client(self, service: str, region: str) -> Any:
        key = (service, region)
        with self._lock:
            if key not in self._cache:
                self._cache[key] = self.session.client(service, region_name=region, config=BOTO_CONFIG)
            return self._cache[key]


def enabled_regions(clients: ClientFactory) -> list[str]:
    """Return every region enabled for the account (opted-in or default)."""
    home = clients.session.region_name or DEFAULT_REGION
    ec2 = clients.client("ec2", home)
    resp = ec2.describe_regions(Filters=[{"Name": "opt-in-status", "Values": ["opt-in-not-required", "opted-in"]}])
    return sorted(r["RegionName"] for r in resp["Regions"])


def account_id(clients: ClientFactory) -> str | None:
    try:
        sts = clients.client("sts", clients.session.region_name or DEFAULT_REGION)
        return sts.get_caller_identity()["Account"]
    except Exception:  # noqa: BLE001 - purely informational
        return None
