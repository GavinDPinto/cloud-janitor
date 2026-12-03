"""Shareable reports: JSON, CSV and a self-contained HTML page."""

from __future__ import annotations

import csv
import io
import json
from html import escape

from . import __version__
from .models import ScanResult
from .pricing import PRICING_DISCLAIMER

FORMATS = ("json", "csv", "html")


def format_age(days: int | None) -> str:
    return "-" if days is None else f"{days}d"


def format_tags(tags: dict[str, str]) -> str:
    return "; ".join(f"{k}={v}" for k, v in sorted(tags.items()))


def to_json(result: ScanResult) -> str:
    doc = {
        "tool": "cloud-janitor",
        "version": __version__,
        "generated_at": result.generated_at.isoformat(),
        "account_id": result.account_id,
        "regions": result.regions,
        "disclaimer": PRICING_DISCLAIMER,
        "summary": {
            "findings": len(result.findings),
            "estimated_monthly_waste_usd": round(result.total_monthly_cost, 2),
            "by_type": {
                rtype: {"count": count, "estimated_monthly_cost_usd": round(cost, 2)}
                for rtype, (count, cost) in result.cost_by_type().items()
            },
            "excluded_by_tag": len(result.excluded),
        },
        "findings": [f.to_dict() for f in result.findings],
        "errors": [{"region": e.region, "detector": e.detector, "message": e.message} for e in result.errors],
    }
    return json.dumps(doc, indent=2, default=str) + "\n"


CSV_COLUMNS = [
    "resource_type",
    "resource_id",
    "name",
    "region",
    "age_days",
    "estimated_monthly_cost_usd",
    "reason",
    "tags",
]


def to_csv(result: ScanResult) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for f in result.findings:
        writer.writerow(
            [
                f.resource_type,
                f.resource_id,
                f.name or "",
                f.region,
                "" if f.age_days is None else f.age_days,
                f"{f.monthly_cost:.2f}",
                f.reason,
                format_tags(f.tags),
            ]
        )
    return buf.getvalue()


_HTML_STYLE = """
:root { --bg:#ffffff; --fg:#1d2330; --muted:#5b6475; --line:#e3e6ec; --card:#f6f7f9; --accent:#0f7b5f; --warn:#9a6700; }
@media (prefers-color-scheme: dark) {
  :root { --bg:#14171c; --fg:#e6e9ef; --muted:#9aa3b2; --line:#2a2f38; --card:#1c2027; --accent:#3ccf9f; --warn:#e3b341; }
}
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--fg); font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif; }
main { max-width:1200px; margin:0 auto; padding:24px 16px 48px; }
h1 { font-size:22px; margin:0 0 4px; }
h2 { font-size:16px; margin:32px 0 8px; }
.meta { color:var(--muted); margin:0 0 20px; }
.cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:12px; }
.card { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:12px 14px; }
.card .label { color:var(--muted); font-size:12px; }
.card .value { font-size:22px; font-weight:600; font-variant-numeric:tabular-nums; }
.total .value { color:var(--accent); }
.note { border-left:3px solid var(--warn); background:var(--card); padding:8px 12px; color:var(--muted); margin:16px 0; }
.scroll { overflow-x:auto; }
table { border-collapse:collapse; width:100%; }
th, td { text-align:left; padding:7px 10px; border-bottom:1px solid var(--line); vertical-align:top; }
th { color:var(--muted); font-weight:600; font-size:12px; text-transform:uppercase; letter-spacing:.03em; }
td.num, th.num { text-align:right; font-variant-numeric:tabular-nums; white-space:nowrap; }
code { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12.5px; }
.tags { color:var(--muted); font-size:12px; }
td.id, td.nw { white-space:nowrap; }
"""


def to_html(result: ScanResult) -> str:
    by_type = result.cost_by_type()
    cards = [
        f'<div class="card total"><div class="label">Est. monthly waste</div>'
        f'<div class="value">${result.total_monthly_cost:,.2f}</div></div>',
        f'<div class="card"><div class="label">Findings</div><div class="value">{len(result.findings)}</div></div>',
        f'<div class="card"><div class="label">Regions scanned</div><div class="value">{len(result.regions)}</div></div>',
    ]
    type_rows = "".join(
        f"<tr><td>{escape(t)}</td><td class='num'>{c}</td><td class='num'>${cost:,.2f}</td></tr>"
        for t, (c, cost) in by_type.items()
    )
    rows = []
    for f in result.findings:
        name = f"<br><span class='tags'>{escape(f.name)}</span>" if f.name else ""
        rows.append(
            "<tr>"
            f"<td class='nw'>{escape(f.resource_type)}</td>"
            f"<td class='id'><code>{escape(f.resource_id)}</code>{name}</td>"
            f"<td class='nw'>{escape(f.region)}</td>"
            f"<td class='num'>{format_age(f.age_days)}</td>"
            f"<td class='num'>${f.monthly_cost:,.2f}</td>"
            f"<td>{escape(f.reason)}</td>"
            f"<td class='tags'>{escape(format_tags(f.tags))}</td>"
            "</tr>"
        )
    errors = ""
    if result.errors:
        items = "".join(
            f"<li><code>{escape(e.region)}</code> {escape(e.detector)}: {escape(e.message)}</li>" for e in result.errors
        )
        errors = f"<h2>Scan warnings</h2><ul>{items}</ul>"
    excluded = (
        f"<p class='meta'>{len(result.excluded)} resource(s) hidden by --exclude-tag.</p>" if result.excluded else ""
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cloud Janitor Report</title>
<style>{_HTML_STYLE}</style>
</head>
<body>
<main>
<h1>cloud-janitor report</h1>
<p class="meta">Generated {escape(result.generated_at.strftime("%Y-%m-%d %H:%M UTC"))} &middot;
account {escape(result.account_id or "unknown")} &middot;
regions: {escape(", ".join(result.regions) or "-")} &middot; v{escape(__version__)}</p>
<div class="cards">{"".join(cards)}</div>
<div class="note">{escape(PRICING_DISCLAIMER)}</div>
<h2>By resource type</h2>
<div class="scroll"><table>
<thead><tr><th>Type</th><th class="num">Count</th><th class="num">Est. $/month</th></tr></thead>
<tbody>{type_rows or '<tr><td colspan="3">No findings.</td></tr>'}</tbody>
</table></div>
<h2>Findings</h2>
<div class="scroll"><table>
<thead><tr><th>Type</th><th>Resource</th><th>Region</th><th class="num">Age</th><th class="num">Est. $/month</th><th>Why flagged</th><th>Tags</th></tr></thead>
<tbody>{"".join(rows) or '<tr><td colspan="7">No wasted resources found.</td></tr>'}</tbody>
</table></div>
{excluded}
{errors}
</main>
</body>
</html>
"""


def render(result: ScanResult, fmt: str) -> str:
    if fmt == "json":
        return to_json(result)
    if fmt == "csv":
        return to_csv(result)
    if fmt == "html":
        return to_html(result)
    raise ValueError(f"Unknown format {fmt!r}; choose one of {', '.join(FORMATS)}")
