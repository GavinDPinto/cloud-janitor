"""Clean-up actions.

Safety model (enforced here, not just in the CLI):

1. Nothing is modified unless the ``Cleaner`` is created with ``apply=True``
   (the CLI only does that for ``clean --yes``).
2. Even then, every resource must be approved by the ``confirm`` callback.
3. Resources matching an exclude-tag rule are always skipped.
4. Each action re-reads the live resource and refuses to proceed if it is no
   longer idle (e.g. a volume got attached after the scan).
5. EBS volumes are snapshotted (and the snapshot must complete) before deletion.
6. Stopped EC2 instances and RDS databases are report-only: deleting them
   risks data loss that a cost tool shouldn't decide on.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError, WaiterError

from .aws import ClientFactory
from .detectors.storage import bucket_is_empty
from .filters import TagRule, is_excluded
from .models import (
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
    Finding,
)


class Outcome(str, Enum):
    WOULD_DELETE = "would delete"
    DELETED = "deleted"
    SKIPPED = "skipped"
    EXCLUDED = "excluded"
    MANUAL = "manual review"
    FAILED = "failed"


class SafetyCheckFailed(Exception):
    """The live resource no longer looks safe to delete."""


class PartialFailure(Exception):
    """Part of a multi-step action succeeded; the message says what is left."""


class AbortClean(Exception):
    """Raised by a confirm callback to stop processing the remaining resources."""


@dataclass
class CleanOptions:
    snapshot_volumes: bool = True
    snapshot_wait_delay: int = 15
    snapshot_wait_attempts: int = 120  # 30 minutes at 15s


@dataclass
class CleanResult:
    finding: Finding
    outcome: Outcome
    message: str


ActionFn = Callable[[Any, Finding, CleanOptions], str]


@dataclass(frozen=True)
class Action:
    describe: str  # human-readable plan shown in dry-run and in the prompt
    run: ActionFn
    service: str = "ec2"


# --- actions ---------------------------------------------------------------
def _user_tags(tags: dict[str, str]) -> list[dict[str, str]]:
    return [{"Key": k, "Value": v} for k, v in tags.items() if not k.startswith("aws:")][:45]


def _delete_volume(ec2: Any, f: Finding, opts: CleanOptions) -> str:
    vols = ec2.describe_volumes(Filters=[{"Name": "volume-id", "Values": [f.resource_id]}])["Volumes"]
    if not vols:
        raise SafetyCheckFailed("volume no longer exists")
    vol = vols[0]
    if vol.get("State") != "available" or vol.get("Attachments"):
        raise SafetyCheckFailed(f"volume is now '{vol.get('State')}' / attached; leaving it alone")

    backup = None
    if opts.snapshot_volumes:
        tags = _user_tags(f.tags) + [
            {"Key": "cloud-janitor:source-volume", "Value": f.resource_id},
            {"Key": "cloud-janitor:reason", "Value": "backup-before-delete"},
        ]
        snap = ec2.create_snapshot(
            VolumeId=f.resource_id,
            Description=f"cloud-janitor backup of {f.resource_id} before deletion",
            TagSpecifications=[{"ResourceType": "snapshot", "Tags": tags}],
        )
        backup = snap["SnapshotId"]
        # Never delete the volume until its backup is complete.
        ec2.get_waiter("snapshot_completed").wait(
            SnapshotIds=[backup],
            WaiterConfig={"Delay": opts.snapshot_wait_delay, "MaxAttempts": opts.snapshot_wait_attempts},
        )
    ec2.delete_volume(VolumeId=f.resource_id)
    return f"deleted (backup snapshot {backup})" if backup else "deleted (no backup snapshot: --no-snapshot)"


def _delete_snapshot(ec2: Any, f: Finding, opts: CleanOptions) -> str:
    users = ec2.describe_images(
        Owners=["self"], Filters=[{"Name": "block-device-mapping.snapshot-id", "Values": [f.resource_id]}]
    )["Images"]
    if users:
        raise SafetyCheckFailed(f"snapshot now backs AMI {users[0]['ImageId']}")
    ec2.delete_snapshot(SnapshotId=f.resource_id)
    return "deleted"


def _release_eip(ec2: Any, f: Finding, opts: CleanOptions) -> str:
    alloc = f.details.get("allocation_id")
    if alloc:
        addrs = ec2.describe_addresses(AllocationIds=[alloc])["Addresses"]
    else:
        addrs = ec2.describe_addresses(PublicIps=[f.details["public_ip"]])["Addresses"]
    if not addrs:
        raise SafetyCheckFailed("address no longer exists")
    if addrs[0].get("AssociationId") or addrs[0].get("InstanceId"):
        raise SafetyCheckFailed("address is now associated")
    if alloc:
        ec2.release_address(AllocationId=alloc)
    else:
        ec2.release_address(PublicIp=f.details["public_ip"])
    return "released"


def _delete_load_balancer(client: Any, f: Finding, opts: CleanOptions) -> str:
    # ``client`` is a ClientFactory-bound getter so we can pick elb vs elbv2.
    if f.details.get("kind") == "classic":
        elb = client("elb")
        desc = elb.describe_load_balancers(LoadBalancerNames=[f.resource_id])["LoadBalancerDescriptions"]
        if f.details.get("targets") == 0 and desc and desc[0].get("Instances"):
            raise SafetyCheckFailed("instances have been registered since the scan")
        elb.delete_load_balancer(LoadBalancerName=f.resource_id)
        return "deleted"
    elbv2 = client("elbv2")
    arn = f.details["arn"]
    if f.details.get("targets") == 0:
        try:
            groups = elbv2.describe_target_groups(LoadBalancerArn=arn).get("TargetGroups", [])
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "TargetGroupNotFound":
                raise
            groups = []
        for tg in groups:
            if elbv2.describe_target_health(TargetGroupArn=tg["TargetGroupArn"]).get("TargetHealthDescriptions"):
                raise SafetyCheckFailed("targets have been registered since the scan")
    elbv2.delete_load_balancer(LoadBalancerArn=arn)
    return "deleted (target groups are left in place)"


def _deregister_ami(ec2: Any, f: Finding, opts: CleanOptions) -> str:
    running = ec2.describe_instances(
        Filters=[
            {"Name": "image-id", "Values": [f.resource_id]},
            {"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]},
        ]
    )["Reservations"]
    if running:
        raise SafetyCheckFailed("an instance is now using this AMI")
    ec2.deregister_image(ImageId=f.resource_id)
    deleted, failed = [], []
    for sid in f.details.get("snapshot_ids", []):
        try:
            ec2.delete_snapshot(SnapshotId=sid)
            deleted.append(sid)
        except ClientError as exc:
            failed.append(f"{sid} ({exc.response.get('Error', {}).get('Code')})")
    message = f"deregistered; deleted snapshot(s) {', '.join(deleted) or 'none'}"
    if failed:
        raise PartialFailure(f"{message}; could NOT delete {', '.join(failed)}")
    return message


def _delete_nat_gateway(ec2: Any, f: Finding, opts: CleanOptions) -> str:
    tables = ec2.describe_route_tables(Filters=[{"Name": "route.nat-gateway-id", "Values": [f.resource_id]}])[
        "RouteTables"
    ]
    if tables:
        ids = ", ".join(t["RouteTableId"] for t in tables)
        raise SafetyCheckFailed(f"still referenced by route table(s) {ids}; remove those routes first")
    ec2.delete_nat_gateway(NatGatewayId=f.resource_id)
    return "deletion started (its Elastic IP is kept; release it separately if unused)"


def _delete_bucket(s3: Any, f: Finding, opts: CleanOptions) -> str:
    if not bucket_is_empty(s3, f.resource_id):
        raise SafetyCheckFailed("bucket is not empty; cloud-janitor never deletes objects")
    s3.delete_bucket(Bucket=f.resource_id)
    return "deleted"


def _delete_security_group(ec2: Any, f: Finding, opts: CleanOptions) -> str:
    enis = ec2.describe_network_interfaces(Filters=[{"Name": "group-id", "Values": [f.resource_id]}])[
        "NetworkInterfaces"
    ]
    if enis:
        raise SafetyCheckFailed("security group is now attached to a network interface")
    ec2.delete_security_group(GroupId=f.resource_id)
    return "deleted"


ACTIONS: dict[str, Action] = {
    EBS_VOLUME: Action("snapshot the volume, wait for the snapshot, then delete the volume", _delete_volume),
    EBS_SNAPSHOT: Action("delete the snapshot", _delete_snapshot),
    ELASTIC_IP: Action("release the Elastic IP", _release_eip),
    LOAD_BALANCER: Action("delete the load balancer", _delete_load_balancer, service="*"),
    AMI: Action("deregister the AMI and delete its backing snapshots", _deregister_ami),
    NAT_GATEWAY: Action("delete the NAT gateway", _delete_nat_gateway),
    S3_BUCKET: Action("delete the bucket (only if still empty)", _delete_bucket, service="s3"),
    SECURITY_GROUP: Action("delete the security group", _delete_security_group),
}

MANUAL_ADVICE: dict[str, str] = {
    STOPPED_INSTANCE: "report-only: create an AMI/snapshots, then terminate it yourself if no longer needed",
    RDS_INSTANCE: "report-only: take a final snapshot and delete or stop it yourself if no longer needed",
}


def plan_for(finding: Finding) -> str:
    action = ACTIONS.get(finding.resource_type)
    return action.describe if action else MANUAL_ADVICE.get(finding.resource_type, "report-only")


ConfirmFn = Callable[[Finding, str], bool]


class Cleaner:
    def __init__(
        self,
        clients: ClientFactory,
        *,
        apply: bool = False,
        confirm: ConfirmFn | None = None,
        exclude: list[TagRule] | None = None,
        options: CleanOptions | None = None,
        on_result: Callable[[CleanResult], None] | None = None,
    ):
        if apply and confirm is None:
            raise ValueError("apply=True requires a confirm callback")
        self.clients = clients
        self.apply = apply
        self.confirm = confirm
        self.exclude = exclude or []
        self.options = options or CleanOptions()
        self.on_result = on_result

    def _client_for(self, action: Action, finding: Finding) -> Any:
        if action.service == "*":
            return lambda service: self.clients.client(service, finding.region)
        return self.clients.client(action.service, finding.region)

    def _process(self, finding: Finding) -> CleanResult:
        if is_excluded(finding.tags, self.exclude):
            return CleanResult(finding, Outcome.EXCLUDED, "matches --exclude-tag")
        action = ACTIONS.get(finding.resource_type)
        if action is None:
            return CleanResult(finding, Outcome.MANUAL, plan_for(finding))
        if not self.apply:
            return CleanResult(finding, Outcome.WOULD_DELETE, action.describe)
        assert self.confirm is not None
        if not self.confirm(finding, action.describe):
            return CleanResult(finding, Outcome.SKIPPED, "not confirmed")
        try:
            message = action.run(self._client_for(action, finding), finding, self.options)
            return CleanResult(finding, Outcome.DELETED, message)
        except SafetyCheckFailed as exc:
            return CleanResult(finding, Outcome.SKIPPED, f"safety check: {exc}")
        except PartialFailure as exc:
            return CleanResult(finding, Outcome.FAILED, str(exc))
        except WaiterError as exc:
            return CleanResult(finding, Outcome.FAILED, f"backup snapshot did not complete, nothing deleted: {exc}")
        except ClientError as exc:
            err = exc.response.get("Error", {})
            return CleanResult(finding, Outcome.FAILED, f"{err.get('Code')}: {err.get('Message')}")
        except BotoCoreError as exc:
            return CleanResult(finding, Outcome.FAILED, str(exc))

    def run(self, findings: list[Finding]) -> list[CleanResult]:
        results: list[CleanResult] = []
        aborted = False
        for finding in findings:
            if aborted:
                result = CleanResult(finding, Outcome.SKIPPED, "aborted by user")
            else:
                try:
                    result = self._process(finding)
                except AbortClean:
                    aborted = True
                    result = CleanResult(finding, Outcome.SKIPPED, "aborted by user")
            results.append(result)
            if self.on_result:
                self.on_result(result)
        return results
