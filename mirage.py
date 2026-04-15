#!/usr/bin/env python3
"""
MIRAGE — Deception-First Security Framework
Entry point & CLI
"""

import sys
import os
import logging
import threading

import typer
from rich.console import Console
from rich.panel   import Panel
from rich.table   import Table
from rich.text    import Text
from rich         import box

# ── project path ──────────────────────────────────────────────────────────────
ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

from core.database               import init_db, get_session, DeceptionSession
from modules.deception.engine    import DeceptionEngine
from modules.profiler.attacker   import get_all_profiles, get_recent_events
from modules.report.generator    import save_report

# ── logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    level   = logging.INFO,
    format  = "%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
log     = logging.getLogger("mirage")
console = Console()
app     = typer.Typer(
    name            = "mirage",
    help            = "🪞 MIRAGE – Deception-First Security Framework",
    add_completion  = False,
    rich_markup_mode= "rich",
)

BANNER = r"""
 ███╗   ███╗██╗██████╗  █████╗  ██████╗ ███████╗
 ████╗ ████║██║██╔══██╗██╔══██╗██╔════╝ ██╔════╝
 ██╔████╔██║██║██████╔╝███████║██║  ███╗█████╗  
 ██║╚██╔╝██║██║██╔══██╗██╔══██║██║   ██║██╔══╝  
 ██║ ╚═╝ ██║██║██║  ██║██║  ██║╚██████╔╝███████╗
 ╚═╝     ╚═╝╚═╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚══════╝
   Deception-First Security Framework  v1.0
   Developer: Demiyan Dissanayake  |  Inspired by Phantom
"""

# ── shared engine state ───────────────────────────────────────────────────────
_engine: DeceptionEngine | None = None


def _print_banner():
    console.print(Panel(Text(BANNER, style="bold cyan"), border_style="cyan"))


def _get_or_create_engine(session_id: int) -> DeceptionEngine:
    global _engine
    if _engine is None:
        _engine = DeceptionEngine(session_id=session_id)
    return _engine


# ══════════════════════════════════════════════════════════════════════════════
#  SESSION COMMANDS
# ══════════════════════════════════════════════════════════════════════════════
session_app = typer.Typer(help="Manage deception sessions")
app.add_typer(session_app, name="session")


@session_app.command("new")
def session_new(
    name:   str = typer.Option(..., "--name",   "-n", help="Session name"),
    target: str = typer.Option("",  "--target", "-t", help="Target environment description"),
):
    """Create a new deception session."""
    init_db()
    db = get_session()
    s  = DeceptionSession(name=name, target_env=target)
    db.add(s)
    db.commit()
    console.print(f"[bold green]✔ Session created:[/] [cyan]{name}[/] (ID: {s.id})")
    db.close()


@session_app.command("list")
def session_list():
    """List all deception sessions."""
    db       = get_session()
    sessions = db.query(DeceptionSession).all()
    db.close()

    t = Table(title="📂 Deception Sessions", box=box.ROUNDED, border_style="cyan", header_style="bold cyan")
    t.add_column("ID",      justify="right")
    t.add_column("Name",    style="bold white")
    t.add_column("Target",  style="yellow")
    t.add_column("Status",  style="green")
    t.add_column("Created")
    for s in sessions:
        t.add_row(str(s.id), s.name, s.target_env or "—", s.status, s.created_at.strftime("%Y-%m-%d %H:%M"))
    if not sessions:
        console.print("[dim]No sessions found. Run [bold]mirage session new[/].[/]")
        return
    console.print(t)


# ══════════════════════════════════════════════════════════════════════════════
#  DEPLOY COMMANDS
# ══════════════════════════════════════════════════════════════════════════════
deploy_app = typer.Typer(help="Deploy and manage honeypot services")
app.add_typer(deploy_app, name="deploy")


@deploy_app.command("start")
def deploy_start(
    services:   list[str] = typer.Argument(..., help="Services to deploy: ssh http ftp (space-separated)"),
    session_id: int        = typer.Option(0,    "--session",   "-s", help="Attach to session ID"),
    ssh_port:   int        = typer.Option(2222, "--ssh-port",        help="SSH honeypot port  (default 2222)"),
    http_port:  int        = typer.Option(8080, "--http-port",       help="HTTP honeypot port (default 8080)"),
    ftp_port:   int        = typer.Option(2121, "--ftp-port",        help="FTP honeypot port  (default 2121)"),
):
    """Deploy honeypot services and block until Ctrl+C."""
    _print_banner()
    engine = _get_or_create_engine(session_id)
    ports  = {"ssh": ssh_port, "http": http_port, "ftp": ftp_port}
    engine.deploy(services, ports)

    console.print(Panel(
        f"[bold green]🟢 Deployed:[/] {', '.join(s.upper() for s in services)}\n"
        f"[dim]Session ID: {session_id} | Press Ctrl+C to stop[/]",
        border_style="green",
    ))

    stop = threading.Event()
    try:
        stop.wait()
    except KeyboardInterrupt:
        console.print("\n[yellow]Shutting down honeypots…[/]")
        engine.stop_all()
        console.print("[green]All services stopped.[/]")


@deploy_app.command("status")
def deploy_status():
    """Show running honeypot service status."""
    global _engine
    if _engine is None:
        console.print("[dim]No engine running in this process.[/]")
        return
    status = _engine.status()
    for svc, state in status.items():
        color = "green" if state == "running" else "red"
        console.print(f"  [{color}]●[/] {svc.upper()}: {state}")


# ══════════════════════════════════════════════════════════════════════════════
#  INTELLIGENCE COMMANDS
# ══════════════════════════════════════════════════════════════════════════════
intel_app = typer.Typer(help="View captured attacker intelligence")
app.add_typer(intel_app, name="intel")


@intel_app.command("attackers")
def intel_attackers(limit: int = typer.Option(20, "--limit", "-l")):
    """Show top attacker profiles by risk score."""
    profiles = get_all_profiles()[:limit]
    t = Table(
        title       = "🕵️  Attacker Profiles",
        box         = box.ROUNDED,
        border_style= "red",
        header_style= "bold red",
        show_lines  = True,
    )
    t.add_column("IP",        style="bold white")
    t.add_column("Country",   style="yellow")
    t.add_column("Org",       max_width=30)
    t.add_column("Risk",      justify="center")
    t.add_column("Techniques",style="magenta")
    t.add_column("Hits",      justify="right")

    def _risk_color(s):
        if s >= 75: return "bold red"
        if s >= 50: return "bold orange1"
        if s >= 25: return "bold yellow"
        return "bold green"

    for p in profiles:
        t.add_row(
            p.ip_address,
            p.country,
            p.org[:30],
            Text(f"{p.risk_score:.0f}", style=_risk_color(p.risk_score)),
            (p.techniques or "—").replace(",", ", "),
            str(p.hit_count),
        )
    if not profiles:
        console.print("[dim]No attacker profiles yet.[/]")
        return
    console.print(t)


@intel_app.command("events")
def intel_events(limit: int = typer.Option(50, "--limit", "-l")):
    """Show recent honeypot events."""
    events = get_recent_events(limit)
    t = Table(
        title       = "📡 Honeypot Events",
        box         = box.SIMPLE_HEAVY,
        border_style= "green",
        header_style= "bold green",
    )
    t.add_column("Timestamp",  style="dim")
    t.add_column("IP",         style="bold white")
    t.add_column("Service",    style="cyan")
    t.add_column("Port",       justify="right")
    t.add_column("Technique",  style="magenta")

    for e in events:
        t.add_row(
            e.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            e.attacker_ip,
            e.service.upper(),
            str(e.port),
            e.technique or "—",
        )
    if not events:
        console.print("[dim]No events captured yet.[/]")
        return
    console.print(t)


# ══════════════════════════════════════════════════════════════════════════════
#  REPORT COMMANDS
# ══════════════════════════════════════════════════════════════════════════════
report_app = typer.Typer(help="Generate incident reports")
app.add_typer(report_app, name="report")


@report_app.command("generate")
def report_generate(
    fmt:        str         = typer.Option("markdown", "--format", "-f", help="markdown | json"),
    session_id: int | None  = typer.Option(None, "--session", "-s", help="Filter by session ID"),
):
    """Generate and save an incident report."""
    path = save_report(fmt=fmt, session_id=session_id)
    console.print(f"[bold green]✔ Report saved:[/] {path}")


# ══════════════════════════════════════════════════════════════════════════════
#  DASHBOARD COMMAND
# ══════════════════════════════════════════════════════════════════════════════
@app.command("dashboard")
def dashboard():
    """Launch the live TUI dashboard."""
    from tui.dashboard import launch_dashboard
    try:
        launch_dashboard()
    except KeyboardInterrupt:
        console.print("\n[yellow]Dashboard closed.[/]")


# ══════════════════════════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    init_db()
    app()
