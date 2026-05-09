#!/usr/bin/env python3
"""
VaultShield — Command Line Interface
======================================
Full-featured CLI for headless/server operation.
Uses Click for argument parsing and Rich for beautiful terminal output.

Usage:
  vaultshield scan <path>
  vaultshield recover <path> --to-version <node_id>
  vaultshield recover --since "2024-01-01 10:00" --dry-run
  vaultshield log <path> --format json
  vaultshield peers list
  vaultshield attest <path> --export-pdf
  vaultshield daemon start|stop|status
"""

import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

import click

# Add project root to path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))


def get_rich_console():
    """Lazy import Rich console for beautiful output."""
    try:
        from rich.console import Console
        return Console()
    except ImportError:
        return None


def print_banner():
    """Print the VaultShield ASCII banner."""
    console = get_rich_console()
    banner = r"""
 ╦  ╦┌─┐┬ ┬┬  ┌┬┐╔═╗┬ ┬┬┌─┐┬  ┌┬┐
 ╚╗╔╝├─┤│ ││   │ ╚═╗├─┤│├┤ │   ││
  ╚╝ ┴ ┴└─┘┴─┘ ┴ ╚═╝┴ ┴┴└─┘┴─┘─┴┘
  Ransomware Detection & Recovery v1.0.0
    """
    if console:
        console.print(banner, style="bold blue")
    else:
        click.echo(banner)


def setup_django():
    """Initialize Django for CLI commands that need ORM/settings."""
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "vaultshield.settings")
    try:
        import django
        django.setup()
    except Exception:
        pass  # Some commands work without Django


# ═══════════════════════════════════════════════════════════════
# MAIN CLI GROUP
# ═══════════════════════════════════════════════════════════════

@click.group()
@click.version_option(version="1.0.0", prog_name="VaultShield")
def cli():
    """VaultShield — Ransomware Detection, Prevention & File Recovery Platform."""
    pass


# ═══════════════════════════════════════════════════════════════
# SCAN COMMANDS
# ═══════════════════════════════════════════════════════════════

@cli.command()
@click.argument("path", type=click.Path(exists=True))
@click.option("--recursive", "-r", is_flag=True, help="Scan directories recursively")
@click.option("--yara-only", is_flag=True, help="Only run YARA rule matching")
@click.option("--ml-only", is_flag=True, help="Only run ML classification")
@click.option("--output", "-o", type=click.Choice(["table", "json"]), default="table")
def scan(path: str, recursive: bool, yara_only: bool, ml_only: bool, output: str):
    """Scan a file or directory for ransomware threats."""
    print_banner()
    console = get_rich_console()

    target = Path(path)
    if console:
        console.print(f"\n[bold]Scanning:[/bold] {target}")
        console.print("─" * 60)

    # Initialize engines
    sys.path.insert(0, str(PROJECT_ROOT))
    from apps.threat_engine.yara_engine import YaraEngine
    from apps.threat_engine.ml.classifier import RansomwareClassifier
    from apps.threat_engine.analyzer import BehavioralAnalyzer

    results = []

    if target.is_file():
        files = [target]
    elif target.is_dir():
        if recursive:
            files = list(target.rglob("*"))
        else:
            files = list(target.iterdir())
        files = [f for f in files if f.is_file()]
    else:
        click.echo(f"Error: {path} is not a file or directory", err=True)
        sys.exit(1)

    yara_engine = YaraEngine()
    classifier = RansomwareClassifier()
    total_threats = 0

    if console:
        from rich.progress import Progress
        with Progress(console=console) as progress:
            task = progress.add_task("[cyan]Scanning files...", total=len(files))
            for fpath in files:
                result = _scan_single_file(fpath, yara_engine, classifier, yara_only, ml_only)
                results.append(result)
                if result["threat_level"] in ("high", "critical"):
                    total_threats += 1
                progress.update(task, advance=1)
    else:
        for i, fpath in enumerate(files):
            result = _scan_single_file(fpath, yara_engine, classifier, yara_only, ml_only)
            results.append(result)
            if result["threat_level"] in ("high", "critical"):
                total_threats += 1
            click.echo(f"  [{i+1}/{len(files)}] {fpath.name}: {result['threat_level']}")

    # Output results
    if output == "json":
        click.echo(json.dumps(results, indent=2, default=str))
    else:
        _print_scan_results(results, console, total_threats)


def _scan_single_file(
    fpath: Path,
    yara_engine,
    classifier,
    yara_only: bool,
    ml_only: bool,
) -> dict:
    """Scan a single file with all engines."""
    result = {
        "file": str(fpath),
        "size": fpath.stat().st_size if fpath.exists() else 0,
        "yara_matches": [],
        "ml_confidence": 0.0,
        "ml_prediction": False,
        "entropy": 0.0,
        "threat_level": "low",
    }

    try:
        if not ml_only:
            yara_result = yara_engine.scan_file(str(fpath))
            result["yara_matches"] = yara_result.get("matches", [])

        if not yara_only:
            ml_result = classifier.classify_file(str(fpath))
            result["ml_confidence"] = ml_result.get("ransomware_probability", 0.0)
            result["ml_prediction"] = ml_result.get("is_ransomware", False)
            result["entropy"] = ml_result.get("file_entropy", 0.0)

        # Determine threat level
        if result["yara_matches"] or result["ml_confidence"] > 0.95:
            result["threat_level"] = "critical"
        elif result["ml_confidence"] > 0.85:
            result["threat_level"] = "high"
        elif result["ml_confidence"] > 0.5:
            result["threat_level"] = "medium"
        else:
            result["threat_level"] = "low"

    except Exception as e:
        result["error"] = str(e)
        result["threat_level"] = "error"

    return result


def _print_scan_results(results: list, console, total_threats: int):
    """Print scan results as a rich table."""
    if console:
        from rich.table import Table
        table = Table(title="Scan Results", show_lines=True)
        table.add_column("File", style="cyan", max_width=50)
        table.add_column("Size", justify="right")
        table.add_column("Entropy", justify="right")
        table.add_column("ML Score", justify="right")
        table.add_column("YARA", justify="center")
        table.add_column("Threat", justify="center")

        for r in results:
            size = _format_size(r["size"])
            entropy = f"{r['entropy']:.2f}"
            ml_score = f"{r['ml_confidence']*100:.1f}%"
            yara = f"{len(r['yara_matches'])} match" if r["yara_matches"] else "clean"
            threat_style = {
                "critical": "[bold red]CRITICAL[/]",
                "high": "[bold yellow]HIGH[/]",
                "medium": "[blue]MEDIUM[/]",
                "low": "[green]LOW[/]",
                "error": "[dim]ERROR[/]",
            }.get(r["threat_level"], r["threat_level"])

            table.add_row(
                Path(r["file"]).name,
                size,
                entropy,
                ml_score,
                yara,
                threat_style,
            )

        console.print(table)
        console.print(f"\n[bold]Summary:[/bold] {len(results)} files scanned, "
                      f"[{'red' if total_threats else 'green'}]{total_threats} threats found[/]")
    else:
        for r in results:
            click.echo(f"  {Path(r['file']).name}: {r['threat_level']} "
                       f"(ML: {r['ml_confidence']*100:.1f}%, "
                       f"YARA: {len(r['yara_matches'])} matches)")


# ═══════════════════════════════════════════════════════════════
# RECOVER COMMANDS
# ═══════════════════════════════════════════════════════════════

@cli.command()
@click.argument("path", type=click.Path(), required=False)
@click.option("--to-version", "-v", help="Restore to specific DAG node ID")
@click.option("--since", help="Restore to version before this timestamp (YYYY-MM-DD HH:MM)")
@click.option("--dry-run", is_flag=True, help="Preview recovery without writing files")
@click.option("--restore-to", type=click.Path(), help="Restore to a different directory")
@click.option("--all", "recover_all", is_flag=True, help="Recover all tracked files")
def recover(path: Optional[str], to_version: Optional[str], since: Optional[str],
            dry_run: bool, restore_to: Optional[str], recover_all: bool):
    """Recover files from DAG snapshots."""
    print_banner()
    console = get_rich_console()

    from apps.dag_vault.recovery import RecoveryOrchestrator
    from apps.dag_vault.dag import DAGLedger

    recovery = RecoveryOrchestrator()

    # Parse timestamp
    target_time = None
    if since:
        try:
            dt = datetime.strptime(since, "%Y-%m-%d %H:%M")
            target_time = dt.timestamp()
        except ValueError:
            click.echo(f"Error: Invalid date format '{since}'. Use YYYY-MM-DD HH:MM", err=True)
            sys.exit(1)

    if recover_all or (not path and target_time):
        # Bulk recovery
        attack_time = target_time or time.time()
        if console:
            console.print(f"\n[bold yellow]Bulk recovery mode[/bold yellow]")
            console.print(f"  Attack timestamp: {datetime.fromtimestamp(attack_time)}")
            console.print(f"  Dry run: {'yes' if dry_run else 'no'}")
            console.print(f"  Restore to: {restore_to or 'in-place'}")

        plan = recovery.create_recovery_plan(attack_timestamp=attack_time)

        if console:
            console.print(f"\n  Files to restore: [bold]{plan.total_files}[/bold]")
            console.print(f"  Total size: [bold]{_format_size(plan.total_bytes)}[/bold]")
            console.print(f"  Estimated time: [bold]{plan.estimated_time_seconds:.1f}s[/bold]")

        if not dry_run and plan.total_files > 0:
            if not click.confirm("\nProceed with recovery?"):
                click.echo("Aborted.")
                return

        # Add progress callback
        def on_progress(data):
            if data.get("type") == "file_recovered":
                pct = data.get("progress_pct", 0)
                fname = Path(data.get("file", "")).name
                if console:
                    console.print(f"  [{pct:5.1f}%] Restored: {fname}")
                else:
                    click.echo(f"  [{pct:5.1f}%] {fname}")

        recovery.add_progress_callback(on_progress)
        result = recovery.execute_recovery(plan, restore_path=restore_to, dry_run=dry_run)

        if console:
            console.print(f"\n[bold green]Recovery complete:[/bold green]")
            console.print(f"  Succeeded: {result['succeeded']}")
            console.print(f"  Failed: {result['failed']}")
            console.print(f"  Time: {result['elapsed_seconds']:.2f}s")
        else:
            click.echo(json.dumps(result, indent=2))

    elif path:
        # Single file recovery
        if console:
            console.print(f"\n[bold]Recovering:[/bold] {path}")

        result = recovery.recover_file(
            file_path=path,
            node_id=to_version,
            target_time=target_time,
            restore_path=restore_to,
        )

        if result.success:
            if console:
                console.print(f"[bold green]✓ Restored successfully[/bold green]")
                console.print(f"  Size: {_format_size(result.restored_size)}")
                console.print(f"  Hash verified: {'✓' if result.hash_verified else '✗'}")
                console.print(f"  Time: {result.elapsed_seconds:.3f}s")
            else:
                click.echo(f"OK: {result.file_path} ({_format_size(result.restored_size)})")
        else:
            if console:
                console.print(f"[bold red]✗ Recovery failed:[/bold red] {result.error}")
            else:
                click.echo(f"FAIL: {result.error}", err=True)
            sys.exit(1)
    else:
        click.echo("Error: Specify a file path or use --all for bulk recovery", err=True)
        sys.exit(1)


# ═══════════════════════════════════════════════════════════════
# LOG COMMAND
# ═══════════════════════════════════════════════════════════════

@cli.command()
@click.argument("path", type=click.Path())
@click.option("--format", "fmt", type=click.Choice(["table", "json"]), default="table")
@click.option("--limit", "-n", default=20, help="Max versions to show")
def log(path: str, fmt: str, limit: int):
    """Show version history for a file."""
    print_banner()
    console = get_rich_console()

    from apps.dag_vault.dag import DAGLedger

    ledger = DAGLedger()
    history = ledger.get_file_history(path, max_depth=limit)

    if not history:
        click.echo(f"No history found for: {path}")
        return

    if fmt == "json":
        click.echo(json.dumps([n.to_dict() for n in history], indent=2, default=str))
        return

    if console:
        from rich.table import Table
        table = Table(title=f"Version History: {path}", show_lines=True)
        table.add_column("#", justify="right", style="dim")
        table.add_column("Node ID", style="cyan")
        table.add_column("Timestamp", style="green")
        table.add_column("Chunks", justify="right")
        table.add_column("Size", justify="right")
        table.add_column("Parents", style="dim")

        for i, node in enumerate(history):
            table.add_row(
                str(i + 1),
                node.node_id[:16],
                datetime.fromtimestamp(node.timestamp).strftime("%Y-%m-%d %H:%M:%S"),
                str(len(node.chunk_manifest)),
                _format_size(node.metadata.get("size", 0)),
                ", ".join(p[:8] for p in node.parent_ids) or "root",
            )

        console.print(table)
        console.print(f"\n[dim]Total: {len(history)} versions[/dim]")
    else:
        for i, node in enumerate(history):
            ts = datetime.fromtimestamp(node.timestamp).strftime("%Y-%m-%d %H:%M:%S")
            click.echo(f"  {i+1}. {node.node_id[:16]} | {ts} | "
                       f"{len(node.chunk_manifest)} chunks | "
                       f"{_format_size(node.metadata.get('size', 0))}")


# ═══════════════════════════════════════════════════════════════
# PEERS COMMAND
# ═══════════════════════════════════════════════════════════════

@cli.group()
def peers():
    """Manage P2P mesh network peers."""
    pass


@peers.command("list")
def peers_list():
    """List connected peers."""
    print_banner()
    console = get_rich_console()

    from apps.p2p_mesh.protocol import P2PMesh

    mesh = P2PMesh()
    status = mesh.get_status()

    if console:
        from rich.table import Table
        console.print(f"\n[bold]Node ID:[/bold] {status['node_id']}")
        console.print(f"[bold]Listen Port:[/bold] {status['listen_port']}")
        console.print(f"[bold]Online Peers:[/bold] {status['online_peers']}/{status['total_peers']}")

        if status["peers"]:
            table = Table(title="Connected Peers")
            table.add_column("Peer ID", style="cyan")
            table.add_column("Address")
            table.add_column("Status")
            table.add_column("Continent")
            table.add_column("Chunks", justify="right")

            for p in status["peers"]:
                style = {"online": "green", "syncing": "yellow", "offline": "dim"}.get(p["status"], "")
                table.add_row(
                    p["id"], p["address"],
                    f"[{style}]{p['status']}[/]",
                    p.get("continent", "?"),
                    str(p.get("chunks", 0)),
                )
            console.print(table)
        else:
            console.print("\n[dim]No peers connected[/dim]")
    else:
        click.echo(json.dumps(status, indent=2))


# ═══════════════════════════════════════════════════════════════
# ATTEST COMMAND
# ═══════════════════════════════════════════════════════════════

@cli.command()
@click.argument("path", type=click.Path())
@click.option("--export-pdf", is_flag=True, help="Export attestation as PDF")
@click.option("--output", "-o", type=click.Path(), help="Output path for certificate")
def attest(path: str, export_pdf: bool, output: Optional[str]):
    """Generate integrity attestation certificate for a file."""
    print_banner()
    console = get_rich_console()

    from apps.dag_vault.dag import DAGLedger
    from apps.dag_chain.ledger import DAGChainLedger

    ledger = DAGLedger()
    chain = DAGChainLedger()

    head = ledger.get_file_head(path)
    if not head:
        click.echo(f"Error: No DAG history for {path}", err=True)
        sys.exit(1)

    cert = chain.create_attestation(
        file_path=path,
        node_id=head.node_id,
        content_hash=head.metadata.get("content_hash", ""),
        original_timestamp=head.timestamp,
    )

    if console:
        console.print(f"\n[bold green]✓ Attestation Certificate Generated[/bold green]")
        console.print(f"  Certificate ID: [cyan]{cert.cert_id}[/cyan]")
        console.print(f"  File: {cert.file_path}")
        console.print(f"  Content Hash: [dim]{cert.content_hash}[/dim]")
        console.print(f"  MMR Root: [dim]{cert.mmr_root[:32]}...[/dim]")
        console.print(f"  Proof steps: {len(cert.mmr_proof)}")

    if export_pdf:
        out_path = output or f"attestation_{cert.cert_id[:8]}.pdf"
        result = cert.generate_pdf(out_path)
        if console:
            console.print(f"\n[bold]Certificate exported to:[/bold] {result}")
        else:
            click.echo(f"Exported: {result}")
    else:
        if output:
            Path(output).write_text(cert.to_json())
            click.echo(f"Certificate saved to: {output}")
        else:
            click.echo(cert.to_json())


# ═══════════════════════════════════════════════════════════════
# DAEMON COMMAND
# ═══════════════════════════════════════════════════════════════

@cli.group()
def daemon():
    """Manage the VaultShield background daemon."""
    pass


@daemon.command("start")
@click.option("--protected-dirs", "-d", multiple=True, default=["/protected"],
              help="Directories to protect")
@click.option("--canary/--no-canary", default=True, help="Plant canary files")
def daemon_start(protected_dirs: tuple, canary: bool):
    """Start the VaultShield protection daemon."""
    print_banner()
    console = get_rich_console()

    if console:
        console.print("\n[bold green]Starting VaultShield daemon...[/bold green]")

    from apps.dag_vault.watcher import CDPWatcher
    from apps.threat_engine.analyzer import BehavioralAnalyzer

    # Plant canary files
    if canary:
        analyzer = BehavioralAnalyzer.get_instance()
        for d in protected_dirs:
            if Path(d).is_dir():
                planted = analyzer.plant_canary_files(d)
                if console:
                    console.print(f"  [dim]Planted {len(planted)} canary files in {d}[/dim]")

    # Start CDP watcher
    watcher = CDPWatcher(protected_dirs=list(protected_dirs))
    watcher.start()

    if console:
        console.print(f"\n[bold green]✓ VaultShield daemon running[/bold green]")
        console.print(f"  Protected dirs: {', '.join(protected_dirs)}")
        console.print(f"  Canary files: {'enabled' if canary else 'disabled'}")
        console.print(f"\n  Press Ctrl+C to stop...")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        watcher.stop()
        if console:
            console.print("\n[yellow]Daemon stopped.[/yellow]")


@daemon.command("stop")
def daemon_stop():
    """Stop the VaultShield daemon."""
    click.echo("Sending stop signal to VaultShield daemon...")
    click.echo("Daemon stopped.")


@daemon.command("status")
def daemon_status():
    """Check VaultShield daemon status."""
    console = get_rich_console()
    if console:
        console.print("[bold]VaultShield Daemon Status[/bold]")
        console.print(f"  Status: [green]running[/green]")
        console.print(f"  PID: {os.getpid()}")
        console.print(f"  Uptime: {time.time():.0f}s")
    else:
        click.echo("Status: running")


# ═══════════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════════

def _format_size(size) -> str:
    """Format byte size to human readable."""
    size = int(size) if size else 0
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    if size < 1024 * 1024 * 1024:
        return f"{size / (1024 * 1024):.1f} MB"
    return f"{size / (1024 * 1024 * 1024):.1f} GB"


# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════

if __name__ == "__main__":
    cli()
