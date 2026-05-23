"""CLI interface for MiMo ThreatSentry."""
from __future__ import annotations
import click
import logging
import sys
from pathlib import Path
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box

from .config import ThreatSentryConfig
from .engine import ThreatSentryEngine

console = Console()
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")


@click.group()
@click.option("--config", "-c", default="threatsentry.yaml", help="Config file path")
@click.pass_context
def main(ctx, config):
    """🛡️ MiMo ThreatSentry — AI-Powered Security Log Analysis"""
    ctx.ensure_object(dict)
    ctx.obj["config_path"] = config


@main.command()
@click.option("--interval", "-i", default=60, help="Scan interval in seconds")
@click.option("--cycles", "-n", default=None, type=int, help="Max scan cycles (default: infinite)")
@click.pass_context
def monitor(ctx, interval, cycles):
    """Start continuous security monitoring."""
    cfg = ThreatSentryConfig.from_yaml(ctx.obj["config_path"])
    if not cfg.mimo.api_key:
        console.print("[red]Error: MIMO_API_KEY not set[/red]")
        sys.exit(1)
    engine = ThreatSentryEngine(cfg)
    console.print(Panel("[bold green]MiMo ThreatSentry v1.4.0[/bold green]\nReal-time security monitoring active", border_style="blue"))
    engine.run(interval=interval, max_cycles=cycles)


@main.command()
@click.pass_context
def scan(ctx):
    """Run a single scan and generate report."""
    cfg = ThreatSentryConfig.from_yaml(ctx.obj["config_path"])
    if not cfg.mimo.api_key:
        console.print("[red]Error: MIMO_API_KEY not set[/red]")
        sys.exit(1)
    engine = ThreatSentryEngine(cfg)
    with console.status("[bold blue]Scanning logs..."):
        report = engine.scan_once()

    table = Table(title="Threat Summary", box=box.ROUNDED)
    table.add_column("Severity", style="bold")
    table.add_column("Count", justify="right")
    for sev, count in sorted(report.severity_breakdown.items()):
        style = {"critical": "red", "high": "yellow", "medium": "cyan", "low": "green"}.get(sev, "white")
        table.add_row(sev.upper(), str(count), style=style)
    console.print(table)

    console.print(f"\n[bold]Logs processed:[/bold] {report.total_logs_processed}")
    console.print(f"[bold]Threats found:[/bold] {len(report.threats_detected)}")
    console.print(f"[bold]AI Summary:[/bold] {report.ai_summary[:200]}")
    usage = engine.client.usage.summary()
    console.print(f"[bold]Tokens used:[/bold] {usage['total_tokens']:,}")


@main.command()
@click.option("--port", "-p", default=8080, help="Web dashboard port")
@click.pass_context
def dashboard(ctx, port):
    """Launch the web dashboard."""
    console.print(f"[bold green]Dashboard starting on http://localhost:{port}[/bold green]")
    console.print("[yellow]Feature coming in v1.5.0[/yellow]")


@main.command()
def version():
    """Show version info."""
    console.print(Panel(
        "[bold]MiMo ThreatSentry v1.4.0[/bold]\n"
        "AI-Powered Real-Time Security Log Analysis\n"
        "Powered by Xiaomi MiMo AI\n\n"
        "Components:\n"
        "  • Multi-source log collector (syslog, journald, files, cloud)\n"
        "  • Rule-based pre-filter engine\n"
        "  • MiMo AI threat analyzer\n"
        "  • Campaign correlation engine\n"
        "  • HTML report generator\n"
        "  • Slack/PagerDuty alert dispatcher",
        title="Version", border_style="blue",
    ))


@main.command()
@click.argument("path", default="threatsentry.yaml")
def init(path):
    """Generate a sample config file."""
    sample = """# MiMo ThreatSentry Configuration
mimo:
  api_key: "your-mimo-api-key"
  base_url: "https://api.mimo.xiaomi.com/v1"
  model: "mimo-v2.5-pro"
  max_tokens: 4096
  temperature: 0.1
  requests_per_minute: 120

collectors:
  syslog_enabled: true
  syslog_port: 514
  file_paths:
    - /var/log/auth.log
    - /var/log/syslog
    - /var/log/nginx/access.log
  journal_enabled: true
  cloudtrail_enabled: false

alerts:
  slack_webhook: ""
  pagerduty_key: ""
  severity_threshold: "medium"

scan_interval: 60
batch_size: 100
max_context_logs: 500
output_dir: "./reports"
"""
    Path(path).write_text(sample)
    console.print(f"[green]Config written to {path}[/green]")
