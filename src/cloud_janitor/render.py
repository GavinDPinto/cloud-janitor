"""Rich console output."""

from __future__ import annotations

from rich.console import Console
from rich.markup import escape
from rich.table import Table
from rich.text import Text

from .cleaner import CleanResult, Outcome
from .models import ScanResult
from .pricing import PRICING_DISCLAIMER
from .report import format_age, format_tags

OUTCOME_STYLE = {
    Outcome.WOULD_DELETE: "yellow",
    Outcome.DELETED: "green",
    Outcome.SKIPPED: "dim",
    Outcome.EXCLUDED: "cyan",
    Outcome.MANUAL: "magenta",
    Outcome.FAILED: "bold red",
}


def money(value: float) -> str:
    return f"${value:,.2f}"


def findings_table(result: ScanResult) -> Table:
    table = Table(title="Wasted resources", show_lines=False, header_style="bold", expand=False)
    table.add_column("Type", no_wrap=True)
    table.add_column("Resource ID", no_wrap=True)
    table.add_column("Region", no_wrap=True)
    table.add_column("Age", justify="right")
    table.add_column("Est. $/mo", justify="right", style="bold")
    table.add_column("Tags", overflow="fold", max_width=30)
    table.add_column("Why flagged", overflow="fold", ratio=1)
    for f in result.findings:
        rid = Text(f.resource_id)
        if f.name:
            rid.append(f"\n{f.name}", style="dim")
        # AWS-sourced strings go in as Text so "[...]" in a tag is never parsed as markup.
        table.add_row(
            f.resource_type,
            rid,
            f.region,
            format_age(f.age_days),
            money(f.monthly_cost),
            Text(format_tags(f.tags)),
            Text(f.reason),
        )
    return table


def summary_table(result: ScanResult) -> Table:
    table = Table(title="Summary", header_style="bold")
    table.add_column("Type")
    table.add_column("Count", justify="right")
    table.add_column("Est. $/mo", justify="right")
    for rtype, (count, cost) in result.cost_by_type().items():
        table.add_row(rtype, str(count), money(cost))
    table.add_section()
    table.add_row(
        Text("TOTAL", style="bold"),
        Text(str(len(result.findings)), style="bold"),
        Text(money(result.total_monthly_cost), style="bold green"),
    )
    return table


def print_errors(console: Console, result: ScanResult) -> None:
    if not result.errors:
        return
    console.print(
        f"[yellow]{len(result.errors)} warning(s) during scan - results may be incomplete "
        "and the total understated:[/yellow]"
    )
    for e in result.errors:
        console.print(
            f"  [yellow]•[/yellow] {escape(f'[{e.region}]')} {e.detector}: {escape(e.message)}", highlight=False
        )


def print_scan(console: Console, result: ScanResult) -> None:
    if result.findings:
        console.print(findings_table(result))
        console.print(summary_table(result))
    else:
        console.print("[green]No wasted resources found.[/green]")
    console.print(
        f"\n[bold]Total estimated monthly waste: [green]{money(result.total_monthly_cost)}[/green][/bold] "
        f"across {len(result.findings)} resource(s) in {len(result.regions)} region(s)"
        + (f" of account {result.account_id}." if result.account_id else ".")
    )
    if result.excluded:
        console.print(f"[cyan]{len(result.excluded)} resource(s) hidden by --exclude-tag.[/cyan]")
    console.print(f"[dim]Note: {PRICING_DISCLAIMER}[/dim]")
    print_errors(console, result)


def clean_table(results: list[CleanResult], title: str) -> Table:
    table = Table(title=title, header_style="bold")
    table.add_column("Type", no_wrap=True)
    table.add_column("Resource ID", no_wrap=True)
    table.add_column("Region", no_wrap=True)
    table.add_column("Est. $/mo", justify="right")
    table.add_column("Status", no_wrap=True)
    table.add_column("Detail", overflow="fold")
    for r in results:
        f = r.finding
        table.add_row(
            f.resource_type,
            Text(f.resource_id),
            f.region,
            money(f.monthly_cost),
            Text(r.outcome.value, style=OUTCOME_STYLE[r.outcome]),
            Text(r.message),
        )
    return table
