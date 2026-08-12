from __future__ import annotations

import argparse
import getpass
import json
import os
import shutil
import sys
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from . import __version__
from .constants import AUTHORIZATION_PHRASE, DEFAULT_PORT, PALETTE
from .dashboard import run_demo, run_live_collector
from .reporting import correlate, read_alerts, write_report
from .safety import SafetyError, validate_authorization, validate_controller_url, validate_secret
from .scenarios import SCENARIOS, run_scenario
from .storage import EventStore
from .transport import TransportError, post_event
from .show import run_show


def _secret() -> str:
    value = os.environ.get("GLASSBOX_SECRET")
    if value is None:
        value = getpass.getpass("GlassBox shared secret (16+ characters): ")
    validate_secret(value)
    return value


def _default_output() -> Path:
    return Path.cwd() / ".glassbox"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="glassbox",
        description="Visual, lab-restricted purple-team telemetry for Kali Linux and Wazuh.",
    )
    parser.add_argument("--version", action="version", version=f"GlassBox {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    demo = subparsers.add_parser("demo", help="Run the cinematic GlassBox dashboard without msfconsole")
    demo.add_argument("--output", type=Path, default=_default_output() / "demo")
    demo.add_argument("--speed", type=float, default=1.15, help="Cinematic timing multiplier")
    demo.add_argument("--no-animate", action="store_true")

    show = subparsers.add_parser("show", help="Run msfconsole first, then the full cinematic campaign")
    show.add_argument("--output", type=Path, default=_default_output() / "show")
    show.add_argument("--speed", type=float, default=1.15, help="Cinematic timing multiplier")
    show.add_argument("--skip-msf", action="store_true", help="Rehearse with a simulated safe prelude")
    show.add_argument("--require-msf", action="store_true", help="Stop instead of rehearsing if msfconsole is missing")
    show.add_argument("--no-animate", action="store_true")

    collector = subparsers.add_parser("collector", help="Start the signed event collector and dashboard")
    collector.add_argument("--bind", default="0.0.0.0")
    collector.add_argument("--port", type=int, default=DEFAULT_PORT)
    collector.add_argument("--events", type=Path, default=_default_output() / "collector-events.jsonl")

    agent = subparsers.add_parser("agent", help="Run an allowlisted simulation on an owned lab endpoint")
    agent.add_argument("--scenario", choices=sorted(SCENARIOS), default="baseline")
    agent.add_argument("--controller", help="Example: http://192.168.56.10:8765")
    agent.add_argument("--events", type=Path, default=_default_output() / "agent-events.jsonl")
    agent.add_argument("--authorize", required=True, help=f"Must equal {AUTHORIZATION_PHRASE}")
    agent.add_argument("--local-only", action="store_true", help="Write endpoint telemetry without a collector")

    report = subparsers.add_parser("report", help="Compare ground truth with exported Wazuh alerts")
    report.add_argument("--events", type=Path, required=True)
    report.add_argument("--alerts", type=Path, required=True)
    report.add_argument("--output", type=Path, default=_default_output() / "coverage-report.md")
    report.add_argument("--run-id")

    subparsers.add_parser("doctor", help="Check the Kali workstation and project dependencies")
    subparsers.add_parser("scenarios", help="Show every fixed action GlassBox permits")
    return parser


def cmd_doctor() -> int:
    console = Console()
    terminal = shutil.get_terminal_size(fallback=(80, 24))
    module_path = Path.home() / ".msf4/modules/post/multi/gather/glassbox_trace.rb"
    checks = [
        ("Python 3.10+", sys.version_info >= (3, 10), sys.version.split()[0]),
        ("Metasploit console", shutil.which("msfconsole") is not None, shutil.which("msfconsole") or "not found"),
        ("GlassBox MSF module", module_path.exists(), str(module_path)),
        ("Wazuh agent", Path("/var/ossec/bin/wazuh-control").exists(), "/var/ossec/bin/wazuh-control"),
        ("Cinematic terminal", terminal.columns >= 120 and terminal.lines >= 46, f"{terminal.columns}x{terminal.lines}; recommended 140x50"),
        ("Lab event directory", os.access(Path.cwd(), os.W_OK), str(Path.cwd())),
    ]
    table = Table(title="GlassBox // Kali Readiness", border_style=PALETTE["cyan"])
    table.add_column("CHECK")
    table.add_column("STATUS", justify="center")
    table.add_column("DETAIL", style=PALETTE["muted"])
    for name, ok, detail in checks:
        status = f"[{PALETTE['green']}]READY[/]" if ok else f"[{PALETTE['amber']}]OPTIONAL[/]"
        table.add_row(name, status, detail)
    console.print(table)
    console.print("[dim]Metasploit is required only with --require-msf; Wazuh is optional for the self-contained show.[/dim]")
    return 0


def cmd_scenarios() -> int:
    console = Console()
    for name, steps in SCENARIOS.items():
        table = Table(title=name.upper(), border_style=PALETTE["blue"])
        table.add_column("MITRE")
        table.add_column("ACTION")
        table.add_column("FIXED BEHAVIOR")
        for step in steps:
            table.add_row(step.technique_id, step.action, step.description)
        console.print(table)
    console.print(Panel("No scenario accepts a shell command or arbitrary executable path.", border_style=PALETTE["green"]))
    return 0


def cmd_agent(args: argparse.Namespace) -> int:
    validate_authorization(args.authorize)
    secret: str | None = None
    controller: str | None = None
    if not args.local_only:
        if not args.controller:
            raise SafetyError("--controller is required unless --local-only is selected.")
        controller = validate_controller_url(args.controller)
        secret = _secret()

    store = EventStore(args.events)

    def submit(event):
        if controller and secret:
            post_event(controller, secret, event)

    events = run_scenario(args.scenario, store, on_event=submit)
    Console().print(
        f"[bold {PALETTE['green']}]RUN COMPLETE[/]  {len(events)} signed ground-truth events • run {events[0].run_id}"
    )
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    events = EventStore(args.events).read(args.run_id)
    if not events:
        raise ValueError("No matching GlassBox events were found.")
    alerts = read_alerts(args.alerts)
    detections = correlate(events, alerts)
    destination = write_report(args.output, events, detections)
    coverage = sum(item.detected for item in detections) / len(detections) * 100
    Console().print(f"[bold {PALETTE['green']}]REPORT READY[/]  {coverage:.1f}% coverage • {destination}")
    return 0


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "demo":
            run_demo(args.output, max(0.05, args.speed), not args.no_animate)
            code = 0
        elif args.command == "show":
            run_show(
                args.output,
                speed=max(0.05, args.speed),
                skip_msf=args.skip_msf,
                require_msf=args.require_msf,
                animate=not args.no_animate,
            )
            code = 0
        elif args.command == "collector":
            run_live_collector(args.bind, args.port, _secret(), args.events)
            code = 0
        elif args.command == "agent":
            code = cmd_agent(args)
        elif args.command == "report":
            code = cmd_report(args)
        elif args.command == "doctor":
            code = cmd_doctor()
        elif args.command == "scenarios":
            code = cmd_scenarios()
        else:
            parser.error("unknown command")
            return
    except (SafetyError, TransportError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        Console(stderr=True).print(f"[bold {PALETTE['red']}]BLOCKED BY GLASSBOX:[/] {exc}")
        code = 2
    raise SystemExit(code)
