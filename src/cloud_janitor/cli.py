"""Command-line interface."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Annotated, Optional

import typer
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError, ProfileNotFound
from rich.console import Console
from rich.markup import escape

from . import __version__
from .aws import AuthOptions, ClientFactory, account_id, build_session, enabled_regions
from .cleaner import AbortClean, Cleaner, CleanOptions, CleanResult, Outcome
from .detectors import ScanConfig
from .filters import TagRule
from .models import ALL_RESOURCE_TYPES, Finding, ScanResult
from .pricing import PriceTable
from .render import clean_table, money, print_errors, print_scan
from .report import render as render_report
from .scanner import run_scan

app = typer.Typer(
    name="cloud-janitor",
    help="Find (and optionally clean up) wasted AWS spend. Read-only unless you run `clean --yes`.",
    no_args_is_help=False,
    add_completion=False,
    rich_markup_mode="rich",
)

console = Console()
err_console = Console(stderr=True)


# --- shared options --------------------------------------------------------
RegionOpt = Annotated[
    Optional[list[str]],
    typer.Option("--region", "-r", help="Region to scan (repeatable). Default: all enabled regions."),
]
ProfileOpt = Annotated[Optional[str], typer.Option("--profile", "-p", help="AWS named profile.", envvar="AWS_PROFILE")]
RoleArnOpt = Annotated[Optional[str], typer.Option("--role-arn", help="IAM role to assume before scanning.")]
ExternalIdOpt = Annotated[Optional[str], typer.Option("--external-id", help="External ID for --role-arn.")]
SessionNameOpt = Annotated[str, typer.Option("--role-session-name", help="Session name for --role-arn.")]
MfaSerialOpt = Annotated[Optional[str], typer.Option("--mfa-serial", help="MFA device ARN for --role-arn.")]
MfaTokenOpt = Annotated[Optional[str], typer.Option("--mfa-token", help="MFA code for --role-arn.")]
OnlyOpt = Annotated[
    Optional[list[str]],
    typer.Option("--only", "-t", help=f"Only these resource types (repeatable): {', '.join(ALL_RESOURCE_TYPES)}."),
]
ExcludeTagOpt = Annotated[
    Optional[list[str]],
    typer.Option(
        "--exclude-tag", "-x", help="Skip resources with this tag, KEY or KEY=VALUE (repeatable), e.g. keep=true."
    ),
]
SnapshotAgeOpt = Annotated[int, typer.Option("--snapshot-age-days", min=0, help="Flag snapshots older than this.")]
StoppedDaysOpt = Annotated[int, typer.Option("--stopped-days", min=0, help="Flag instances stopped longer than this.")]
AmiAgeOpt = Annotated[int, typer.Option("--ami-age-days", min=0, help="Flag unused AMIs older than this.")]
LookbackOpt = Annotated[
    int, typer.Option("--lookback-days", min=1, max=63, help="CloudWatch window for idle checks (LB, NAT, RDS, S3).")
]
PricingOpt = Annotated[
    Optional[Path], typer.Option("--pricing-file", exists=True, dir_okay=False, help="JSON overriding bundled prices.")
]
WorkersOpt = Annotated[int, typer.Option("--max-workers", min=1, max=64, help="Parallel API workers.")]


@dataclass
class Common:
    region: list[str] | None
    auth: AuthOptions
    only: list[str] | None
    exclude: list[TagRule]
    config: ScanConfig
    pricing_file: Path | None
    max_workers: int


def _common(
    region: list[str] | None,
    profile: str | None,
    role_arn: str | None,
    external_id: str | None,
    role_session_name: str,
    mfa_serial: str | None,
    mfa_token: str | None,
    only: list[str] | None,
    exclude_tag: list[str] | None,
    snapshot_age_days: int,
    stopped_days: int,
    ami_age_days: int,
    lookback_days: int,
    pricing_file: Path | None,
    max_workers: int,
) -> Common:
    try:
        rules = [TagRule.parse(t) for t in exclude_tag or []]
    except ValueError as exc:
        raise typer.BadParameter(str(exc), param_hint="--exclude-tag") from exc
    if only:
        bad = [t for t in only if t not in ALL_RESOURCE_TYPES]
        if bad:
            raise typer.BadParameter(
                f"unknown type(s) {', '.join(bad)}; valid: {', '.join(ALL_RESOURCE_TYPES)}", param_hint="--only"
            )
    if mfa_serial and not mfa_token:
        raise typer.BadParameter("--mfa-token is required with --mfa-serial", param_hint="--mfa-token")
    return Common(
        region=region,
        auth=AuthOptions(profile, role_arn, external_id, role_session_name, mfa_serial, mfa_token),
        only=only,
        exclude=rules,
        config=ScanConfig(
            snapshot_age_days=snapshot_age_days,
            stopped_days=stopped_days,
            ami_age_days=ami_age_days,
            lookback_days=lookback_days,
        ),
        pricing_file=pricing_file,
        max_workers=max_workers,
    )


def _fail(message: str, code: int = 2) -> typer.Exit:
    err_console.print(f"[bold red]Error:[/bold red] {escape(message)}")
    return typer.Exit(code)


def _scan(common: Common) -> tuple[ClientFactory, ScanResult]:
    try:
        session = build_session(common.auth)
        clients = ClientFactory(session)
        with err_console.status("Discovering regions...") as status:
            regions = sorted(set(common.region)) if common.region else enabled_regions(clients)
            pricing = PriceTable.load(common.pricing_file)

            def progress(detector: str, region: str) -> None:
                status.update(f"Scanning... finished {detector} in {region}")

            status.update(f"Scanning {len(regions)} region(s)...")
            result = run_scan(
                clients,
                regions,
                pricing,
                common.config,
                only=common.only,
                exclude=common.exclude,
                max_workers=common.max_workers,
                on_progress=progress,
            )
            result.account_id = account_id(clients)
        return clients, result
    except ProfileNotFound as exc:
        raise _fail(str(exc)) from exc
    except NoCredentialsError as exc:
        raise _fail("No AWS credentials found. Use --profile, environment variables or an instance role.") from exc
    except ClientError as exc:
        err = exc.response.get("Error", {})
        raise _fail(f"{err.get('Code')}: {err.get('Message')}") from exc
    except BotoCoreError as exc:
        raise _fail(str(exc)) from exc


def _version(value: bool) -> None:
    if value:
        console.print(f"cloud-janitor {__version__}")
        raise typer.Exit()


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    version: Annotated[
        Optional[bool], typer.Option("--version", callback=_version, is_eager=True, help="Show version and exit.")
    ] = None,
) -> None:
    """Find wasted AWS spend. Running with no command performs a read-only `scan`."""
    if ctx.invoked_subcommand is None:
        ctx.invoke(scan)


@app.command()
def scan(
    region: RegionOpt = None,
    profile: ProfileOpt = None,
    role_arn: RoleArnOpt = None,
    external_id: ExternalIdOpt = None,
    role_session_name: SessionNameOpt = "cloud-janitor",
    mfa_serial: MfaSerialOpt = None,
    mfa_token: MfaTokenOpt = None,
    only: OnlyOpt = None,
    exclude_tag: ExcludeTagOpt = None,
    snapshot_age_days: SnapshotAgeOpt = 90,
    stopped_days: StoppedDaysOpt = 30,
    ami_age_days: AmiAgeOpt = 90,
    lookback_days: LookbackOpt = 7,
    pricing_file: PricingOpt = None,
    max_workers: WorkersOpt = 8,
) -> None:
    """[green]Read-only.[/green] List wasted resources and the estimated monthly waste."""
    common = _common(**locals())
    _, result = _scan(common)
    print_scan(console, result)


class ReportFormat(str, Enum):
    html = "html"
    csv = "csv"
    json = "json"


@app.command()
def report(
    format: Annotated[ReportFormat, typer.Option("--format", "-f", help="Report format.")] = ReportFormat.html,
    output: Annotated[
        Optional[Path], typer.Option("--output", "-o", dir_okay=False, help="Write to this file instead of stdout.")
    ] = None,
    region: RegionOpt = None,
    profile: ProfileOpt = None,
    role_arn: RoleArnOpt = None,
    external_id: ExternalIdOpt = None,
    role_session_name: SessionNameOpt = "cloud-janitor",
    mfa_serial: MfaSerialOpt = None,
    mfa_token: MfaTokenOpt = None,
    only: OnlyOpt = None,
    exclude_tag: ExcludeTagOpt = None,
    snapshot_age_days: SnapshotAgeOpt = 90,
    stopped_days: StoppedDaysOpt = 30,
    ami_age_days: AmiAgeOpt = 90,
    lookback_days: LookbackOpt = 7,
    pricing_file: PricingOpt = None,
    max_workers: WorkersOpt = 8,
) -> None:
    """[green]Read-only.[/green] Write a shareable HTML, CSV or JSON report."""
    params = dict(locals())
    params.pop("format")
    params.pop("output")
    common = _common(**params)
    _, result = _scan(common)
    text = render_report(result, format.value)
    if output:
        output.write_text(text, encoding="utf-8")
        err_console.print(
            f"Wrote {format.value.upper()} report to [bold]{escape(str(output))}[/bold]: {len(result.findings)} finding(s), "
            f"est. {money(result.total_monthly_cost)}/month."
        )
    else:
        typer.echo(text, nl=False)
    print_errors(err_console, result)


def _prompt_confirm(finding: Finding, plan: str) -> bool:
    label = f"{finding.resource_type} [bold]{escape(finding.resource_id)}[/bold]"
    if finding.name:
        label += f" ({escape(finding.name)})"
    console.print(
        f"\n{label} in {finding.region} - est. {money(finding.monthly_cost)}/mo\n"
        f"  why: {escape(finding.reason)}\n  plan: {plan}",
        highlight=False,
    )
    try:
        answer = typer.prompt("  Proceed? [y/N/q]", default="n", show_default=False)
    except typer.Abort as exc:  # EOF / Ctrl-C: stop, never assume yes
        raise AbortClean() from exc
    answer = answer.strip().lower()
    if answer in ("q", "quit"):
        raise AbortClean()
    return answer in ("y", "yes")


@app.command()
def clean(
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Show what would be deleted (default behaviour).")] = False,
    yes: Annotated[bool, typer.Option("--yes", help="Actually delete. You'll still confirm each resource.")] = False,
    no_snapshot: Annotated[
        bool, typer.Option("--no-snapshot", help="Do NOT snapshot EBS volumes before deleting them.")
    ] = False,
    snapshot_timeout: Annotated[
        int, typer.Option("--snapshot-timeout", min=1, help="Minutes to wait for a backup snapshot.")
    ] = 30,
    region: RegionOpt = None,
    profile: ProfileOpt = None,
    role_arn: RoleArnOpt = None,
    external_id: ExternalIdOpt = None,
    role_session_name: SessionNameOpt = "cloud-janitor",
    mfa_serial: MfaSerialOpt = None,
    mfa_token: MfaTokenOpt = None,
    only: OnlyOpt = None,
    exclude_tag: ExcludeTagOpt = None,
    snapshot_age_days: SnapshotAgeOpt = 90,
    stopped_days: StoppedDaysOpt = 30,
    ami_age_days: AmiAgeOpt = 90,
    lookback_days: LookbackOpt = 7,
    pricing_file: PricingOpt = None,
    max_workers: WorkersOpt = 8,
) -> None:
    """Delete flagged resources. [bold]Dry run unless --yes[/bold]; each deletion is confirmed."""
    if dry_run and yes:
        raise _fail("--dry-run and --yes are mutually exclusive.")
    params = dict(locals())
    for key in ("dry_run", "yes", "no_snapshot", "snapshot_timeout"):
        params.pop(key)
    common = _common(**params)
    apply = yes  # the ONLY way deletion is enabled

    clients, result = _scan(common)
    print_errors(err_console, result)
    if not result.findings:
        console.print("[green]Nothing to clean.[/green]")
        return

    if apply:
        console.print(
            f"[bold red]DELETE MODE[/bold red] in account [bold]{result.account_id or 'unknown'}[/bold]: "
            "you will be asked to confirm every resource (y = delete, N = skip, q = stop)."
        )
    else:
        console.print(
            "[bold yellow]DRY RUN[/bold yellow]: nothing will be modified. "
            "Re-run with [bold]--yes[/bold] to delete (each resource is confirmed)."
        )

    cleaner = Cleaner(
        clients,
        apply=apply,
        confirm=_prompt_confirm if apply else None,
        exclude=common.exclude,
        options=CleanOptions(
            snapshot_volumes=not no_snapshot,
            snapshot_wait_attempts=max(1, snapshot_timeout * 60 // 15),
        ),
    )
    results: list[CleanResult] = cleaner.run(result.findings)
    console.print()
    console.print(clean_table(results, "Clean-up plan" if not apply else "Clean-up results"))

    def total(outcome: Outcome) -> float:
        return sum(r.finding.monthly_cost for r in results if r.outcome == outcome)

    if apply:
        deleted = [r for r in results if r.outcome == Outcome.DELETED]
        failed = [r for r in results if r.outcome == Outcome.FAILED]
        console.print(
            f"\nDeleted {len(deleted)} resource(s), saving est. [bold green]{money(total(Outcome.DELETED))}[/bold green]/month."
        )
        if failed:
            console.print(f"[bold red]{len(failed)} deletion(s) failed.[/bold red]")
            raise typer.Exit(1)
    else:
        would = [r for r in results if r.outcome == Outcome.WOULD_DELETE]
        console.print(
            f"\nWould delete {len(would)} resource(s), saving est. "
            f"[bold green]{money(total(Outcome.WOULD_DELETE))}[/bold green]/month. Nothing was changed."
        )


if __name__ == "__main__":  # pragma: no cover
    app()
