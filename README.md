# cloud-janitor

Find wasted AWS spend: unattached volumes, forgotten snapshots, idle load balancers,
unused NAT gateways, empty buckets, idle databases and more. It works across every
enabled region and gives each finding an estimated monthly cost.

**Read-only by default.** Nothing is ever deleted unless you run `clean --yes`
*and* confirm each resource one by one.

```bash
pipx install git+https://github.com/gavindpinto/cloud-janitor.git
cloud-janitor                      # same as: cloud-janitor scan
```

## What it finds

| Type (`--only`)    | Flagged when | Estimated cost based on |
|--------------------|--------------|-------------------------|
| `ebs-volume`       | Volume is `available` (attached to nothing) | GB-month by volume type, plus provisioned IOPS |
| `ebs-snapshot`     | Older than `--snapshot-age-days` (default 90) and backs no registered AMI (includes orphans from deregistered AMIs) | Snapshot GB-month (upper bound, since snapshots are incremental) |
| `elastic-ip`       | Not associated with an instance or network interface | Public IPv4 hourly charge |
| `load-balancer`    | ALB/NLB/GWLB/Classic with no registered targets, **or** no traffic in CloudWatch over `--lookback-days` (default 7) | LB hourly charge |
| `stopped-instance` | Stopped longer than `--stopped-days` (default 30) | Attached EBS volumes + associated Elastic IPs |
| `ami`              | Older than `--ami-age-days` (default 90), not used by any instance, launch template version or launch configuration, and not public/shared | Backing snapshot storage |
| `nat-gateway`      | No route table points at it, **or** no traffic in CloudWatch over the lookback window | NAT hourly charge + its public IP |
| `s3-bucket`        | No lifecycle rules **and** either empty (no objects, versions or delete markers) or fewer than 10 requests in the window (needs S3 request metrics) | Standard storage from `BucketSizeBytes` |
| `rds-instance`     | Peak `DatabaseConnections` is 0 over the lookback window | Instance class hourly (x2 for Multi-AZ) + storage |
| `security-group`   | Not on any network interface, launch template or launch configuration, and not referenced by another group's rules (`default` groups are skipped) | $0: listed for hygiene and audit risk |

Each finding has the resource ID, region, age, tags, estimated monthly cost and the
reason it was flagged.

Traffic-based checks only apply to resources older than the lookback window, so a
load balancer created yesterday isn't called "idle".

### About the cost numbers

Costs come from a **bundled, approximate price table**
([`src/cloud_janitor/data/prices.json`](src/cloud_janitor/data/prices.json)):
us-east-1 on-demand list prices, scaled by a per-region multiplier. They ignore
Savings Plans, Reserved Instances, the free tier, data transfer and tax. Use them
to rank what to look at first, not as a bill. To use your own rates, pass
`--pricing-file my-prices.json`. Any keys you provide are merged over the bundled
table:

```json
{ "nat_gateway_hour": 0.059, "region_multipliers": { "eu-west-1": 1.0 } }
```

## Usage

### `scan` (default, read-only)

```bash
cloud-janitor scan                                   # all enabled regions
cloud-janitor scan -r us-east-1 -r eu-west-1         # specific regions
cloud-janitor scan --only ebs-volume --only elastic-ip
cloud-janitor scan --exclude-tag keep=true --snapshot-age-days 180
```

Sample output:

```text
                                                         Wasted resources
┏━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━┳━━━━━━┳━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Type             ┃ Resource ID                ┃ Region    ┃  Age ┃ Est. $/mo ┃ Tags                   ┃ Why flagged            ┃
┡━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━╇━━━━━━╇━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━┩
│ rds-instance     │ reporting-replica          │ us-east-1 │ 120d │   $187.25 │ team=analytics         │ No DatabaseConnections │
│                  │                            │           │      │           │                        │ datapoints in the last │
│                  │                            │           │      │           │                        │ 7 days                 │
│ ebs-snapshot     │ snap-2ae8b31a623f98087     │ us-east-1 │ 120d │    $50.00 │ Name=pre-migration     │ Snapshot is 120 days   │
│                  │ pre-migration              │           │      │           │                        │ old (threshold 90) and │
│                  │                            │           │      │           │                        │ backs no registered    │
│                  │                            │           │      │           │                        │ AMI                    │
│ ebs-volume       │ vol-e9917c978218c5d79      │ us-east-1 │ 120d │    $40.00 │ Name=old-db-data;      │ Not attached to any    │
│                  │ old-db-data                │           │      │           │ team=data              │ instance; still billed │
│                  │                            │           │      │           │                        │ for 500 GiB gp3        │
│ nat-gateway      │ nat-8dfef4606fb80effd      │ us-east-1 │ 120d │    $36.50 │ Name=legacy-vpc-nat    │ No route table sends   │
│                  │ legacy-vpc-nat             │           │      │           │                        │ traffic to this NAT    │
│                  │                            │           │      │           │                        │ gateway                │
│ load-balancer    │ staging-alb                │ us-east-1 │ 120d │    $16.43 │ env=staging            │ Application load       │
│                  │                            │           │      │           │                        │ balancer has no        │
│                  │                            │           │      │           │                        │ registered targets (0  │
│                  │                            │           │      │           │                        │ target group(s))       │
│ stopped-instance │ i-dda7998cc9462722d        │ us-east-1 │ 120d │     $4.45 │ Name=jenkins-old;      │ Stopped for 120 days   │
│                  │ jenkins-old                │           │      │           │ team=platform          │ (threshold 30); still  │
│                  │                            │           │      │           │                        │ paying for 8 GiB of    │
│                  │                            │           │      │           │                        │ EBS and 1 Elastic      │
│                  │                            │           │      │           │                        │ IP(s)                  │
│ elastic-ip       │ eipalloc-7edc274fa67cde071 │ us-east-1 │    - │     $3.65 │                        │ Elastic IP             │
│                  │                            │           │      │           │                        │ 127.125.228.247 is not │
│                  │                            │           │      │           │                        │ associated with any    │
│                  │                            │           │      │           │                        │ instance or interface  │
│ ami              │ ami-496420ab81087c79c      │ us-east-1 │ 120d │     $0.75 │                        │ AMI is 120 days old    │
│                  │ jenkins-2023-golden        │           │      │           │                        │ (threshold 90) and not │
│                  │                            │           │      │           │                        │ used by any instance,  │
│                  │                            │           │      │           │                        │ launch template or     │
│                  │                            │           │      │           │                        │ launch configuration;  │
│                  │                            │           │      │           │                        │ backing snapshots hold │
│                  │                            │           │      │           │                        │ 15 GiB                 │
│ s3-bucket        │ tmp-upload-test-2023       │ us-east-1 │ 120d │     $0.00 │                        │ Bucket is empty and    │
│                  │                            │           │      │           │                        │ has no lifecycle rules │
│ security-group   │ sg-37f4b67e50f41d304       │ us-east-1 │    - │     $0.00 │                        │ Not attached to any    │
│                  │ old-bastion                │           │      │           │                        │ network interface or   │
│                  │                            │           │      │           │                        │ launch template and    │
│                  │                            │           │      │           │                        │ not referenced by      │
│                  │                            │           │      │           │                        │ other groups (no       │
│                  │                            │           │      │           │                        │ direct cost; clutter   │
│                  │                            │           │      │           │                        │ and audit risk)        │
└──────────────────┴────────────────────────────┴───────────┴──────┴───────────┴────────────────────────┴────────────────────────┘
                Summary
┏━━━━━━━━━━━━━━━━━━┳━━━━━━━┳━━━━━━━━━━━┓
┃ Type             ┃ Count ┃ Est. $/mo ┃
┡━━━━━━━━━━━━━━━━━━╇━━━━━━━╇━━━━━━━━━━━┩
│ rds-instance     │     1 │   $187.25 │
│ ebs-snapshot     │     1 │    $50.00 │
│ ebs-volume       │     1 │    $40.00 │
│ nat-gateway      │     1 │    $36.50 │
│ load-balancer    │     1 │    $16.43 │
│ stopped-instance │     1 │     $4.45 │
│ elastic-ip       │     1 │     $3.65 │
│ ami              │     1 │     $0.75 │
│ s3-bucket        │     1 │     $0.00 │
│ security-group   │     1 │     $0.00 │
├──────────────────┼───────┼───────────┤
│ TOTAL            │    10 │   $339.02 │
└──────────────────┴───────┴───────────┘

Total estimated monthly waste: $339.02 across 10 resource(s) in 1 region(s) of account 123456789012.
1 resource(s) hidden by --exclude-tag.
Note: Costs are APPROXIMATE estimates from a bundled on-demand price table (us-east-1 list prices scaled per region). They ignore
discounts, free tier, data transfer and taxes. Verify in AWS Cost Explorer before acting.
```

### `report` (read-only)

```bash
cloud-janitor report --format html -o waste.html
cloud-janitor report --format csv  -o waste.csv
cloud-janitor report --format json | jq '.summary'
```

The HTML report is a single self-contained file, so you can attach it to a ticket
or email it. It supports dark mode and works on a phone. See
[`docs/sample-report.html`](docs/sample-report.html) for an example.
JSON includes the summary, every finding with tags and details, and any scan warnings.
CSV has one row per finding.

### `clean`

```bash
cloud-janitor clean                    # dry run (the default): shows the plan, changes nothing
cloud-janitor clean --dry-run          # same, explicitly
cloud-janitor clean --yes --exclude-tag keep=true
cloud-janitor clean --yes --only elastic-ip -r us-east-1
```

Dry-run output:

```text
DRY RUN: nothing will be modified. Re-run with --yes to delete (each resource is confirmed).
                                                          Clean-up plan
┏━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━┳━━━━━━━━━━━┳━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Type             ┃ Resource ID                ┃ Region    ┃ Est. $/mo ┃ Status        ┃ Detail                                 ┃
┡━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━╇━━━━━━━━━━━╇━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ rds-instance     │ reporting-replica          │ us-east-1 │   $187.25 │ manual review │ report-only: take a final snapshot and │
│                  │                            │           │           │               │ delete or stop it yourself if no       │
│                  │                            │           │           │               │ longer needed                          │
│ ebs-snapshot     │ snap-37317620a8be51277     │ us-east-1 │    $50.00 │ would delete  │ delete the snapshot                    │
│ ebs-volume       │ vol-ffb37131e4452aacb      │ us-east-1 │    $40.00 │ would delete  │ snapshot the volume, wait for the      │
│                  │                            │           │           │               │ snapshot, then delete the volume       │
│ nat-gateway      │ nat-ec667316b14a55dfd      │ us-east-1 │    $36.50 │ would delete  │ delete the NAT gateway                 │
│ load-balancer    │ staging-alb                │ us-east-1 │    $16.43 │ would delete  │ delete the load balancer               │
│ stopped-instance │ i-e2101a5f9ab701299        │ us-east-1 │     $4.45 │ manual review │ report-only: create an AMI/snapshots,  │
│                  │                            │           │           │               │ then terminate it yourself if no       │
│                  │                            │           │           │               │ longer needed                          │
│ elastic-ip       │ eipalloc-0b0234fd783be868c │ us-east-1 │     $3.65 │ would delete  │ release the Elastic IP                 │
│ ami              │ ami-3879470656c2f1c0c      │ us-east-1 │     $0.75 │ would delete  │ deregister the AMI and delete its      │
│                  │                            │           │           │               │ backing snapshots                      │
│ s3-bucket        │ tmp-upload-test-2023       │ us-east-1 │     $0.00 │ would delete  │ delete the bucket (only if still       │
│                  │                            │           │           │               │ empty)                                 │
│ security-group   │ sg-6b9e12fd094abf490       │ us-east-1 │     $0.00 │ would delete  │ delete the security group              │
└──────────────────┴────────────────────────────┴───────────┴───────────┴───────────────┴────────────────────────────────────────┘
```

With `--yes`, you're shown each resource, why it was flagged and what will happen,
then asked `Proceed? [y/N/q]`. The default answer is **no**. `q`, Ctrl-C or end of
input stops immediately and skips everything left.

### Safety guarantees

These are enforced in `cleaner.py`, not just in the CLI, and covered by tests in
[`tests/test_cleaner.py`](tests/test_cleaner.py) and [`tests/test_cli.py`](tests/test_cli.py).

- **Nothing is modified without `--yes`.** `--yes` and `--dry-run` together is an error.
- **Every resource needs its own confirmation.** There's no "yes to all".
- **`--exclude-tag` always wins**, even after a "yes". Matching is `KEY` (any value)
  or `KEY=VALUE` (value is case-insensitive), and the option can be repeated.
- **The live state is re-checked before each delete.** If a volume was attached,
  an IP associated, an AMI launched, a bucket filled or a NAT gateway routed since
  the scan, the resource is skipped.
- **Volumes are snapshotted before deletion**, and the volume is only deleted
  once that snapshot completes. The snapshot carries the volume's tags plus
  `cloud-janitor:source-volume`. Use `--no-snapshot` to skip this, and
  `--snapshot-timeout` to change the wait (default 30 min).
- **Objects are never deleted.** Buckets are only removed if they are still empty.
- **Stopped EC2 instances and RDS databases are report-only.** Deleting them risks
  data loss, so cloud-janitor suggests what to do but never acts on them.
- Failures don't stop the run. They're reported, and `clean` exits with code 1.

## Authentication

Uses the standard boto3 credential chain (environment variables, `~/.aws`, SSO,
instance or task roles), plus:

```bash
cloud-janitor scan --profile prod
cloud-janitor scan --role-arn arn:aws:iam::123456789012:role/CloudJanitor --external-id abc123
cloud-janitor scan --role-arn ... --mfa-serial arn:aws:iam::111111111111:mfa/me --mfa-token 123456
```

The account ID is shown in the scan summary and in the `clean --yes` banner,
so you always know which account you're working in.

## IAM policies

| File | Use for |
|------|---------|
| [`iam/scan-policy.json`](iam/scan-policy.json) | `scan` and `report`. Only `Describe*`, `Get*` and `List*` actions. |
| [`iam/clean-policy.json`](iam/clean-policy.json) | `clean --yes`. Scan permissions plus the specific delete/release/deregister actions, `ec2:CreateSnapshot` for backups, and `ec2:CreateTags` limited to snapshot creation. |

The clean policy also has an explicit **Deny** on delete actions for resources
tagged `keep=true`, so the IAM layer protects them even if someone forgets
`--exclude-tag`. Change the tag key to match your convention. (S3 `DeleteBucket`
doesn't support resource-tag conditions, so buckets rely on `--exclude-tag` and
the empty-bucket check.)

`tests/test_iam_policies.py` records every AWS API call made during a full mocked
scan and clean, and fails if either policy is missing a permission or if the scan
policy contains anything that isn't read-only.

## Install

```bash
pipx install git+https://github.com/gavindpinto/cloud-janitor.git   # or: pipx install .
```

Requires Python 3.10+.

### Docker

```bash
docker build -t cloud-janitor .
docker run --rm -v ~/.aws:/home/janitor/.aws:ro -e AWS_PROFILE=prod cloud-janitor scan
docker run --rm -v ~/.aws:/home/janitor/.aws:ro -v "$PWD:/out" cloud-janitor report -f html -o /out/waste.html
docker run --rm -it -v ~/.aws:/home/janitor/.aws:ro cloud-janitor clean --yes   # -it for the prompts
```

The image runs as a non-root user. Behind a registry mirror, pass
`--build-arg PYTHON_IMAGE=<mirror>/python:3.12-slim`.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest                     # all AWS calls are mocked with moto; no credentials needed
ruff check src tests && ruff format --check src tests
```

The tests never touch a real account: `tests/conftest.py` sets fake credentials
and every test runs inside `moto.mock_aws()`. Because moto stamps resources with
the current time, age-based tests move the scan's clock forward instead of
back-dating resources.

Layout:

```text
src/cloud_janitor/
  cli.py            Typer commands (scan / report / clean)
  scanner.py        runs detectors across regions in parallel
  detectors/        one module per area; each detector registers itself
  cleaner.py        clean-up actions and safety checks
  pricing.py        price-table loader + cost helpers
  data/prices.json  bundled approximate prices
  report.py         JSON / CSV / HTML
iam/                least-privilege policies
```

To add a detector, write a function that takes a `ScanContext` and yields
`Finding`s, decorate it with `@detector("my-type", "Title")`, and add the type to
`ALL_RESOURCE_TYPES`. If it can be cleaned up, add an `Action` to `cleaner.ACTIONS`
that re-checks the live state before deleting.

## License

MIT
