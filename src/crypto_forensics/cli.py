"""
Command-line interface.

    crypto-forensics investigate <address> [options]
"""
from __future__ import annotations

import sys
import webbrowser
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from .api_client import BlockchainAPIError, EsploraClient
from .clustering import cluster_by_common_input
from .graph import build_flow_graph
from .patterns import detect_coinjoin_transactions, detect_peel_chains
from .report import generate_report_html
from .risk import assess_risk
from .sanctions import SanctionsScreener

console = Console()


@click.group()
@click.version_option()
def main() -> None:
    """crypto-forensics: Bitcoin transaction forensics & sanctions screening.

    Read-only analysis of public blockchain data. Does not hold funds or
    sign transactions.
    """


@main.command()
@click.argument("address")
@click.option(
    "--depth", default=2, show_default=True, help="How many hops to trace from the seed address."
)
@click.option(
    "--direction",
    type=click.Choice(["forward", "backward", "both"]),
    default="forward",
    show_default=True,
    help="forward = where funds went, backward = where funds came from.",
)
@click.option(
    "--max-fanout",
    default=15,
    show_default=True,
    help="Max addresses to expand per hop (caps explosion at exchange hubs).",
)
@click.option(
    "--sanctions-file",
    type=click.Path(path_type=Path),
    default=None,
    help="Override path to the OFAC digital-currency-address dataset JSON.",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(path_type=Path),
    default=Path("report.html"),
    show_default=True,
    help="Where to write the HTML investigation report.",
)
@click.option("--open-browser", is_flag=True, help="Open the report in a browser when done.")
@click.option("--quiet", is_flag=True, help="Suppress progress output.")
def investigate(
    address: str,
    depth: int,
    direction: str,
    max_fanout: int,
    sanctions_file: Path | None,
    output: Path,
    open_browser: bool,
    quiet: bool,
) -> None:
    """Trace fund flow from ADDRESS, screen for sanctions exposure, detect
    obfuscation patterns, score risk, and write an HTML report."""
    client = EsploraClient()

    try:
        screener = (
            SanctionsScreener.from_file(sanctions_file)
            if sanctions_file
            else SanctionsScreener.from_file()
        )
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        sys.exit(1)

    if not quiet:
        console.print(f"[bold]Tracing[/bold] {address} (depth={depth}, direction={direction})…")

    try:
        graph, stats = build_flow_graph(
            client,
            address,
            depth=depth,
            direction=direction,
            max_addresses_per_hop=max_fanout,
        )
    except BlockchainAPIError as exc:
        console.print(f"[red]Blockchain API error:[/red] {exc}")
        sys.exit(1)

    if not quiet:
        console.print(
            f"  mapped {stats.addresses_visited} addresses, "
            f"{stats.transactions_visited} transactions"
        )
        for err in stats.api_errors:
            console.print(f"  [yellow]warning:[/yellow] {err}")

    # Gather raw transactions touching every mapped address, needed for
    # clustering + CoinJoin detection (both operate on raw tx shape, not
    # just the summarized graph edges).
    raw_txs: list[dict] = []
    seen_txids: set[str] = set()
    for _u, _v, data in graph.edges(data=True):
        txid = data.get("txid")
        if txid and txid not in seen_txids:
            seen_txids.add(txid)
            try:
                raw_txs.append(client.tx(txid))
            except BlockchainAPIError:
                continue

    cluster_result = cluster_by_common_input(raw_txs)
    coinjoin_matches = detect_coinjoin_transactions(raw_txs)
    peel_chains = detect_peel_chains(graph, address) if direction in ("forward", "both") else []

    assessment = assess_risk(
        address,
        graph,
        screener,
        cluster_result=cluster_result,
        coinjoin_matches=coinjoin_matches,
        peel_chains=peel_chains,
    )

    if not quiet:
        _print_summary(assessment)

    html_text = generate_report_html(
        address,
        graph,
        assessment,
        screener,
        cluster_result=cluster_result,
        coinjoin_matches=coinjoin_matches,
        peel_chains=peel_chains,
        trace_depth=depth,
        trace_direction=direction,
    )
    output.write_text(html_text, encoding="utf-8")
    if not quiet:
        console.print(f"\n[green]Report written to[/green] {output}")

    if open_browser:
        webbrowser.open(output.resolve().as_uri())


@main.command()
@click.argument("address")
@click.option(
    "--sanctions-file",
    type=click.Path(path_type=Path),
    default=None,
)
def screen(address: str, sanctions_file: Path | None) -> None:
    """Quick one-shot OFAC sanctions check for a single address (no tracing)."""
    screener = (
        SanctionsScreener.from_file(sanctions_file) if sanctions_file else SanctionsScreener.from_file()
    )
    hit = screener.check(address)
    if hit:
        console.print(f"[red bold]MATCH[/red bold]: {address}")
        console.print(f"  Entity: {hit.entity_name or hit.entity_id}")
        console.print(f"  Programs: {', '.join(hit.programs) or 'n/a'}")
        console.print(f"  List(s): {', '.join(hit.lists) or 'n/a'}")
        sys.exit(2)
    else:
        console.print(f"[green]No match[/green] for {address} in {len(screener)} known SDN addresses.")


def _print_summary(assessment) -> None:
    table = Table(title=f"Risk Assessment — score {assessment.score}/100 ({assessment.level})")
    table.add_column("Points", justify="right")
    table.add_column("Signal")
    table.add_column("Detail")
    for finding in assessment.findings:
        table.add_row(f"+{finding.points}", finding.label, finding.detail)
    if not assessment.findings:
        table.add_row("-", "-", "No risk signals detected.")
    console.print(table)


if __name__ == "__main__":
    main()
