"""
MIRAGE Framework – Live TUI Dashboard
Rich-powered real-time dashboard showing attacker events and profiles.
"""

import time
import sys
import os

from rich.console    import Console
from rich.table      import Table
from rich.panel      import Panel
from rich.layout     import Layout
from rich.live       import Live
from rich.text       import Text
from rich.align      import Align
from rich            import box

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from modules.profiler.attacker import get_all_profiles, get_recent_events

console = Console()

MIRAGE_BANNER = r"""
 ███╗   ███╗██╗██████╗  █████╗  ██████╗ ███████╗
 ████╗ ████║██║██╔══██╗██╔══██╗██╔════╝ ██╔════╝
 ██╔████╔██║██║██████╔╝███████║██║  ███╗█████╗  
 ██║╚██╔╝██║██║██╔══██╗██╔══██║██║   ██║██╔══╝  
 ██║ ╚═╝ ██║██║██║  ██║██║  ██║╚██████╔╝███████╗
 ╚═╝     ╚═╝╚═╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚══════╝
         Deception-First Security Framework
"""


def _risk_color(score: float) -> str:
    if score >= 75: return "bold red"
    if score >= 50: return "bold orange1"
    if score >= 25: return "bold yellow"
    return "bold green"


def build_attacker_table() -> Table:
    profiles = get_all_profiles()
    t = Table(
        title="🕵️  Attacker Profiles",
        box=box.ROUNDED,
        border_style="cyan",
        header_style="bold cyan",
        show_lines=True,
    )
    t.add_column("IP Address",   style="bold white",  min_width=15)
    t.add_column("Country",      style="yellow",       min_width=8)
    t.add_column("Org",          style="dim white",    min_width=18, max_width=28)
    t.add_column("Risk Score",   justify="center",     min_width=12)
    t.add_column("MITRE TTPs",   style="magenta",      min_width=20)
    t.add_column("Hits",         justify="right",      min_width=5)
    t.add_column("Last Seen",    style="dim",          min_width=16)

    for p in profiles[:20]:   # show top 20
        risk_txt = Text(f"{p.risk_score:.0f} / 100", style=_risk_color(p.risk_score))
        ttps     = (p.techniques or "—").replace(",", "\n")
        t.add_row(
            p.ip_address,
            p.country,
            p.org[:28],
            risk_txt,
            ttps,
            str(p.hit_count),
            p.last_seen.strftime("%Y-%m-%d %H:%M"),
        )

    if not profiles:
        t.add_row("—", "—", "—", "—", "—", "—", "Waiting for attackers…")
    return t


def build_event_table() -> Table:
    events = get_recent_events(limit=25)
    t = Table(
        title="📡  Live Event Feed",
        box=box.SIMPLE_HEAVY,
        border_style="green",
        header_style="bold green",
        show_lines=False,
    )
    t.add_column("Time (UTC)",   style="dim",        min_width=18)
    t.add_column("Attacker IP",  style="bold white", min_width=15)
    t.add_column("Service",      style="cyan",       min_width=8)
    t.add_column("Port",         justify="right",    min_width=5)
    t.add_column("MITRE Technique",                  min_width=35)

    SVC_COLORS = {"ssh": "blue", "http": "green", "ftp": "yellow", "smtp": "magenta"}
    for e in events:
        svc_color = SVC_COLORS.get(e.service, "white")
        t.add_row(
            e.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            e.attacker_ip,
            Text(e.service.upper(), style=f"bold {svc_color}"),
            str(e.port),
            e.technique or "—",
        )

    if not events:
        t.add_row("—", "—", "—", "—", "Waiting for events…")
    return t


def launch_dashboard(refresh: int = 3):
    """
    Launch the MIRAGE live dashboard.
    Press Ctrl+C to exit.
    """
    layout = Layout()
    layout.split_column(
        Layout(name="header", size=10),
        Layout(name="body"),
        Layout(name="footer", size=3),
    )
    layout["body"].split_row(
        Layout(name="profiles"),
        Layout(name="events"),
    )

    with Live(layout, refresh_per_second=1, screen=True, console=console) as live:
        while True:
            layout["header"].update(
                Panel(
                    Align.center(Text(MIRAGE_BANNER, style="bold cyan")),
                    border_style="cyan",
                )
            )
            layout["profiles"].update(build_attacker_table())
            layout["events"].update(build_event_table())
            layout["footer"].update(
                Panel(
                    Align.center(
                        Text("Press Ctrl+C to exit  |  Auto-refresh every 3s", style="dim")
                    ),
                    border_style="dim",
                )
            )
            time.sleep(refresh)
