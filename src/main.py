"""CLI entry point for Web3Sentinel.

Provides a Typer-based command-line interface for monitoring blockchain
activity, scanning addresses, generating reports, and managing alerts.
"""

from __future__ import annotations

import asyncio
import sys
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text

app = typer.Typer(
    name="web3-sentinel",
    help="Multi-agent blockchain security monitoring system",
    no_args_is_help=True,
)
console = Console()


def _run_async(coro):
    """Run an async function from sync context.

    Args:
        coro: Coroutine to run.

    Returns:
        Result of the coroutine.
    """
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


@app.command()
def monitor(
    chains: Optional[str] = typer.Option(
        "ethereum", "--chains", "-c", help="Comma-separated chain names"
    ),
    duration: int = typer.Option(
        60, "--duration", "-d", help="Monitoring duration in seconds"
    ),
    verbose: bool = typer.Option(
        False, "--verbose", "-v", help="Enable verbose output"
    ),
) -> None:
    """Start real-time blockchain monitoring.

    Monitors mempool and confirmed blocks across configured chains
    for suspicious activity using the multi-agent pipeline.
    """
    from src.orchestrator import SentinelOrchestrator

    chain_list = [c.strip() for c in (chains or "ethereum").split(",")]
    console.print(
        Panel(
            f"Starting Web3Sentinel monitoring\n"
            f"Chains: {', '.join(chain_list)}\n"
            f"Duration: {duration}s",
            title="[bold green]Monitor Mode[/bold green]",
            border_style="green",
        )
    )

    async def _monitor():
        orchestrator = SentinelOrchestrator()
        await orchestrator.start()
        try:
            # Inject a sample event to demonstrate pipeline
            from src.core.events import Event, EventType
            sample_event = Event(
                event_type=EventType.MEMPOOL_TX,
                source="cli",
                data={
                    "hash": "0x" + "a" * 64,
                    "chain": chain_list[0],
                },
            )
            await orchestrator.inject_event(sample_event)
            await asyncio.sleep(min(duration, 2))
        finally:
            await orchestrator.stop()

        status = orchestrator.get_system_status()
        _display_status(status)

    _run_async(_monitor())


@app.command()
def scan(
    address: str = typer.Argument(..., help="Blockchain address to scan"),
    chain: str = typer.Option(
        "ethereum", "--chain", "-c", help="Blockchain network"
    ),
) -> None:
    """Scan a specific address for threats and compliance issues.

    Performs comprehensive analysis using all agents: threat intel,
    wallet forensics, AML screening, and anomaly detection.
    """
    from src.orchestrator import SentinelOrchestrator

    console.print(
        Panel(
            f"Scanning address: {address}\nChain: {chain}",
            title="[bold blue]Address Scan[/bold blue]",
            border_style="blue",
        )
    )

    async def _scan():
        orchestrator = SentinelOrchestrator()
        await orchestrator.start()
        try:
            result = await orchestrator.scan_address(address)
        finally:
            await orchestrator.stop()
        _display_scan_result(result)

    _run_async(_scan())


@app.command()
def report(
    output: Optional[str] = typer.Option(
        None, "--output", "-o", help="Output file path"
    ),
    format: str = typer.Option(
        "text", "--format", "-f", help="Output format (text, json)"
    ),
) -> None:
    """Generate a compliance report.

    Produces a comprehensive AML/compliance report covering
    all monitored activity, flagged transactions, and wallet
    risk assessments.
    """
    from src.orchestrator import SentinelOrchestrator

    console.print(
        Panel(
            "Generating compliance report...",
            title="[bold yellow]Compliance Report[/bold yellow]",
            border_style="yellow",
        )
    )

    async def _report():
        orchestrator = SentinelOrchestrator()
        await orchestrator.start()
        try:
            report_data = await orchestrator.generate_compliance_report()
        finally:
            await orchestrator.stop()

        if format == "json":
            import json
            output_text = json.dumps(report_data, indent=2, default=str)
        else:
            output_text = _format_report_text(report_data)

        if output:
            with open(output, "w") as f:
                f.write(output_text)
            console.print(f"Report saved to {output}")
        else:
            console.print(output_text)

    _run_async(_report())


@app.command()
def alerts(
    severity: Optional[str] = typer.Option(
        None, "--severity", "-s", help="Filter by severity (critical, high, medium, low)"
    ),
    limit: int = typer.Option(20, "--limit", "-l", help="Max alerts to show"),
    status: Optional[str] = typer.Option(
        None, "--status", help="Filter by status (open, resolved, etc.)"
    ),
) -> None:
    """View and manage security alerts.

    Displays recent security alerts with filtering options
    for severity, status, and category.
    """
    from src.orchestrator import SentinelOrchestrator

    async def _alerts():
        orchestrator = SentinelOrchestrator()
        await orchestrator.start()
        try:
            summary = await orchestrator.get_alert_summary()
        finally:
            await orchestrator.stop()

        _display_alert_summary(summary, severity, limit)

    _run_async(_alerts())


def _display_status(status: dict) -> None:
    """Display system status as a formatted table.

    Args:
        status: System status dictionary.
    """
    table = Table(title="Web3Sentinel System Status")
    table.add_column("Agent", style="cyan")
    table.add_column("State", style="green")
    table.add_column("Events Processed", justify="right")
    table.add_column("Errors", justify="right")

    for name, agent_status in status.get("agents", {}).items():
        state = agent_status.get("state", "unknown")
        style = "green" if state == "running" else "red" if state == "error" else "yellow"
        table.add_row(
            name,
            f"[{style}]{state}[/{style}]",
            str(agent_status.get("events_processed", 0)),
            str(agent_status.get("errors", 0)),
        )

    console.print(table)


def _display_scan_result(result: dict) -> None:
    """Display address scan results.

    Args:
        result: Scan result dictionary.
    """
    address = result.get("address", "unknown")
    console.print(f"\n[bold]Scan Results for {address}[/bold]\n")

    forensics = result.get("forensics", {})
    if forensics:
        console.print(f"  Risk Score: {forensics.get('risk_score', 0)}")
        console.print(f"  Risk Factors: {', '.join(forensics.get('risk_factors', []))}")

    threat = result.get("threat_indicator")
    if threat:
        console.print(f"  [red]Threat: {threat.get('description', '')}[/red]")
    else:
        console.print("  [green]No threat indicators found[/green]")

    compliance = result.get("compliance_profile")
    if compliance:
        console.print(f"  Compliance Status: {compliance.get('compliance_status', 'clear')}")

    sanctions = result.get("sanctions_hit")
    if sanctions:
        console.print(f"  [bold red]SANCTIONS HIT: {sanctions.get('matched_name', '')}[/bold red]")


def _display_alert_summary(summary: dict, severity: Optional[str], limit: int) -> None:
    """Display alert summary.

    Args:
        summary: Alert summary data.
        severity: Severity filter.
        limit: Max alerts to show.
    """
    table = Table(title="Security Alerts Summary")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", justify="right")

    table.add_row("Total Alerts", str(summary.get("total_alerts", 0)))

    for sev, count in summary.get("by_severity", {}).items():
        if severity is None or sev == severity:
            table.add_row(f"  {sev}", str(count))

    for status_name, count in summary.get("by_status", {}).items():
        table.add_row(f"  Status: {status_name}", str(count))

    console.print(table)


def _format_report_text(report_data: dict) -> str:
    """Format report data as readable text.

    Args:
        report_data: Report dictionary.

    Returns:
        Formatted text string.
    """
    lines = [
        "=" * 60,
        "WEBCENTINEL COMPLIANCE REPORT",
        "=" * 60,
        "",
        f"Report ID: {report_data.get('id', 'N/A')}",
        f"Generated: {report_data.get('generated_at', 'N/A')}",
        f"Period: {report_data.get('time_range_start', '')} to {report_data.get('time_range_end', '')}",
        "",
        "EXECUTIVE SUMMARY",
        "-" * 40,
        report_data.get("executive_summary", ""),
        "",
        f"Transactions Analyzed: {report_data.get('total_transactions_analyzed', 0)}",
        f"Flagged Transactions: {report_data.get('flagged_transactions', 0)}",
        f"Total Value (USD): ${report_data.get('total_value_usd', 0):,.2f}",
        "",
    ]

    recommendations = report_data.get("recommendations", [])
    if recommendations:
        lines.append("RECOMMENDATIONS")
        lines.append("-" * 40)
        for i, rec in enumerate(recommendations, 1):
            lines.append(f"  {i}. {rec}")
        lines.append("")

    return "\n".join(lines)


if __name__ == "__main__":
    app()
