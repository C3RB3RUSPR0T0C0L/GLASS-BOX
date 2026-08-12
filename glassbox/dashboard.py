from __future__ import annotations

import queue
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from rich.align import Align
from rich.console import Console, Group
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.progress_bar import ProgressBar
from rich.table import Table
from rich.text import Text

from .collector import CollectorState, build_server, start_background
from .constants import PALETTE
from .models import Detection, Event
from .reporting import correlate, synthesize_alerts, write_jsonl, write_report
from .safety import SafetyStatus
from .scenarios import SCENARIOS, ScenarioStep, execute_step, new_run_id
from .storage import EventStore


TARGET_ORDER = ("KALI-CTRL", "UBUNTUUSER", "WINDOWS10", "WAZUH-SIEM")
PHASE_ORDER = (
    "PRE-FLIGHT",
    "DISCOVERY",
    "EXECUTION",
    "COLLECTION",
    "COMMAND & CONTROL",
    "NETWORK",
    "ERADICATION",
)


@dataclass
class TerminalLine:
    prompt: str
    text: str
    style: str = "white"


@dataclass
class ShowState:
    run_id: str
    mode: str = "cinematic"
    scenario: str = "cinematic"
    events: list[Event] = field(default_factory=list)
    detections: list[Detection] = field(default_factory=list)
    terminal: list[TerminalLine] = field(default_factory=list)
    current_step: ScenarioStep | None = None
    alert_title: str = "PIPELINE READY"
    alert_message: str = "Waiting for the director cue"
    alert_level: str = "INFO"
    target_status: dict[str, str] = field(
        default_factory=lambda: {name: "STANDBY" for name in TARGET_ORDER}
    )
    correlation_status: dict[str, str] = field(default_factory=dict)
    msf_ready: bool = False


def _color_for_level(level: str) -> str:
    return {
        "INFO": PALETTE["cyan"],
        "LOW": PALETTE["green"],
        "MEDIUM": PALETTE["amber"],
        "HIGH": PALETTE["orange"],
        "CRITICAL": PALETTE["red"],
        "GAP": PALETTE["red"],
    }.get(level, PALETTE["cyan"])


def banner(state: ShowState) -> Panel:
    title = Text("  G L A S S B O X  //  CINEMATIC MISSION CONTROL  ", justify="center")
    title.stylize(f"bold {PALETTE['cyan']}")
    subtitle = Text(
        f"RUN {state.run_id[:8]}  •  SELF-AUDITING PURPLE TEAM  •  MSF {'LINKED' if state.msf_ready else 'STANDBY'}",
        justify="center",
        style=PALETTE["muted"],
    )
    return Panel(Group(title, subtitle), border_style=PALETTE["blue"], padding=(0, 1))


def alert_strip(state: ShowState) -> Panel:
    color = _color_for_level(state.alert_level)
    text = Text(justify="center")
    text.append(f" {state.alert_title} ", style=f"bold reverse {color}")
    text.append(f"  {state.alert_message}", style=f"bold {color}")
    return Panel(text, border_style=color, padding=(0, 0))


def terminal_panel(state: ShowState) -> Panel:
    lines: list[Text] = []
    for item in state.terminal[-10:]:
        line = Text()
        line.append(item.prompt, style=f"bold {PALETTE['green']}")
        line.append(item.text, style=item.style)
        lines.append(line)
    if not lines:
        lines.append(Text("director@glassbox:~$ awaiting show sequence…", style=PALETTE["muted"]))
    title = "[bold]LIVE EXECUTION TERMINAL[/bold] [dim]ALLOWLISTED COMMAND THEATER[/dim]"
    return Panel(Group(*lines), title=title, border_style=PALETTE["green"], padding=(0, 1))


def campaign_panel(state: ShowState) -> Panel:
    completed = Counter(event.phase for event in state.events)
    total = Counter(step.phase for step in SCENARIOS[state.scenario])
    table = Table.grid(expand=True, padding=(0, 1))
    table.add_column(width=19)
    table.add_column(ratio=1)
    table.add_column(justify="right", width=7)
    for phase in PHASE_ORDER:
        if phase not in total:
            continue
        done = completed[phase]
        active = state.current_step is not None and state.current_step.phase == phase
        marker = "▶" if active else ("◆" if done == total[phase] else "◇")
        color = PALETTE["amber"] if active else (PALETTE["green"] if done == total[phase] else PALETTE["muted"])
        table.add_row(
            Text(f"{marker} {phase}", style=f"bold {color}"),
            ProgressBar(total=total[phase], completed=done, width=18, style=PALETTE["panel"], complete_style=color),
            Text(f"{done}/{total[phase]}", style=color),
        )
    if state.current_step:
        current = Text()
        current.append(f"\n{state.current_step.technique_id}  ", style=f"bold {PALETTE['purple']}")
        current.append(state.current_step.description, style="white")
        content = Group(table, current)
    else:
        content = table
    return Panel(content, title="[bold]MULTI-PHASE ATT&CK CAMPAIGN[/bold]", border_style=PALETTE["purple"])


def target_grid(state: ShowState) -> Panel:
    table = Table.grid(expand=True, padding=(0, 1))
    table.add_column(width=15)
    table.add_column(width=14)
    table.add_column(justify="right")
    addresses = {
        "KALI-CTRL": "192.168.56.10",
        "UBUNTUUSER": "192.168.56.20",
        "WINDOWS10": "192.168.56.30",
        "WAZUH-SIEM": "192.168.56.40",
    }
    for target in TARGET_ORDER:
        status = state.target_status.get(target, "STANDBY")
        color = {
            "STANDBY": PALETTE["muted"],
            "PROBING": PALETTE["amber"],
            "VERIFIED": PALETTE["green"],
            "DETECTED": PALETTE["cyan"],
            "GAP": PALETTE["red"],
        }.get(status, PALETTE["muted"])
        table.add_row(Text(f"● {target}", style=f"bold {color}"), addresses[target], Text(status, style=color))
    label = Text("SIMULATED HOST-ONLY TOPOLOGY", justify="center", style=f"bold {PALETTE['amber']}")
    return Panel(Group(label, table), title="[bold]LAB TARGET GRID[/bold]", border_style=PALETTE["blue"])


def correlation_panel(state: ShowState) -> Panel:
    detection_by_id = {item.event_id: item for item in state.detections}
    detected = sum(1 for item in state.detections if item.detected)
    total = len(state.events)
    ratio = detected / total if total else 0
    header = Table.grid(expand=True)
    header.add_column()
    header.add_column(justify="right")
    header.add_row(
        Text(f"{detected}/{total} EVENT MATCHES", style="bold white"),
        Text(f"{ratio * 100:05.1f}%", style=f"bold {PALETTE['green'] if ratio >= .8 else PALETTE['amber']}"),
    )
    header.add_row(ProgressBar(total=100, completed=ratio * 100, width=28, style=PALETTE["panel"], complete_style=PALETTE["green"]), "")

    rows = Table.grid(expand=True, padding=(0, 1))
    rows.add_column(width=11)
    rows.add_column()
    rows.add_column(justify="right", width=12)
    for event in state.events[-7:]:
        detection = detection_by_id.get(event.event_id)
        status = state.correlation_status.get(event.event_id, "QUEUED")
        if detection and detection.detected:
            status, color = "MATCHED", PALETTE["green"]
        elif status == "MISSED":
            color = PALETTE["red"]
        else:
            color = PALETTE["amber"]
        rows.add_row(event.technique_id, event.target, Text(status, style=f"bold {color}"))
    if not state.events:
        rows.add_row("—", "Awaiting event stream", Text("IDLE", style=PALETTE["muted"]))
    return Panel(Group(header, rows), title="[bold]WAZUH CORRELATION WAVE[/bold]", border_style=PALETTE["amber"])


def event_table(state: ShowState, limit: int = 6) -> Panel:
    table = Table(expand=True, box=None, pad_edge=False)
    table.add_column("TIME", style=PALETTE["muted"], width=12)
    table.add_column("TARGET", style=PALETTE["cyan"], width=15)
    table.add_column("PHASE", style=PALETTE["purple"], width=18)
    table.add_column("TECHNIQUE", style="bold white", width=11)
    table.add_column("ACTION", style="white")
    table.add_column("SEVERITY", justify="right", width=9)
    for event in state.events[-limit:]:
        time_value = event.timestamp.split("T")[-1].split("+")[0]
        table.add_row(
            time_value,
            event.target,
            event.phase,
            event.technique_id,
            event.action,
            Text(event.severity, style=_color_for_level(event.severity)),
        )
    if not state.events:
        table.add_row("--:--:--", "—", "PRE-FLIGHT", "—", "Telemetry channels initializing", "INFO")
    return Panel(table, title="[bold]GROUND-TRUTH TELEMETRY BUS[/bold]", border_style=PALETTE["cyan"])


def safety_footer() -> Align:
    status = SafetyStatus(True, True, True)
    text = (
        "INTERLOCKS ONLINE  •  PRIVATE NETWORK ONLY  •  HMAC VERIFIED  •  "
        f"ARBITRARY EXECUTION {'DISABLED' if status.safe else 'BLOCKED'}  •  AUTO-CLEANUP ARMED"
    )
    return Align.center(Text(text, style=PALETTE["muted"]))


def render_show(state: ShowState) -> Layout:
    layout = Layout()
    layout.split_column(
        Layout(name="header", size=4),
        Layout(name="alert", size=3),
        Layout(name="body"),
        Layout(name="events", size=10),
        Layout(name="footer", size=1),
    )
    layout["body"].split_row(Layout(name="left", ratio=2), Layout(name="right", ratio=1))
    layout["left"].split_column(Layout(name="terminal", ratio=3), Layout(name="campaign", ratio=2))
    layout["right"].split_column(Layout(name="targets", size=9), Layout(name="correlation"))
    layout["header"].update(banner(state))
    layout["alert"].update(alert_strip(state))
    layout["terminal"].update(terminal_panel(state))
    layout["campaign"].update(campaign_panel(state))
    layout["targets"].update(target_grid(state))
    layout["correlation"].update(correlation_panel(state))
    layout["events"].update(event_table(state))
    layout["footer"].update(safety_footer())
    return layout


def _append(state: ShowState, prompt: str, text: str, style: str = "white") -> None:
    state.terminal.append(TerminalLine(prompt, text, style))


def _type_command(live: Live, state: ShowState, command: str, speed: float) -> None:
    state.terminal.append(TerminalLine("director@glassbox:~$ ", "", PALETTE["cyan"]))
    chunk = 2 if len(command) < 50 else 3
    for index in range(0, len(command), chunk):
        state.terminal[-1].text = command[: index + chunk]
        live.update(render_show(state))
        time.sleep(max(0.008, min(0.035, speed / 45)))


def _alert_for_event(event: Event, detected: bool) -> tuple[str, str, str]:
    if not detected:
        return "DETECTION GAP", f"{event.technique_id} produced no matching Wazuh alert", "GAP"
    if event.severity == "HIGH":
        return "HIGH-FIDELITY MATCH", f"{event.technique_id} correlated on {event.target}", "HIGH"
    return "CORRELATION MATCH", f"Ground truth linked to Wazuh rule for {event.technique_id}", "LOW"


def run_cinematic_demo(
    output_dir: str | Path,
    speed: float = 1.15,
    animate: bool = True,
    msf_ready: bool = False,
) -> tuple[list[Event], list[Detection], Path]:
    destination = Path(output_dir).expanduser().resolve()
    destination.mkdir(parents=True, exist_ok=True)
    store = EventStore(destination / "events.jsonl")
    state = ShowState(run_id=new_run_id(), msf_ready=msf_ready)
    console = Console()
    steps = SCENARIOS["cinematic"]

    if animate:
        state.alert_title = "DIRECTOR CUE"
        state.alert_message = "Metasploit prelude complete — beginning ATT&CK campaign"
        state.alert_level = "INFO"
        with Live(
            render_show(state),
            console=console,
            refresh_per_second=16,
            screen=console.is_terminal,
        ) as live:
            time.sleep(speed)
            for step in steps:
                state.current_step = step
                state.target_status[step.target] = "PROBING"
                state.alert_title = "POLICY GATE"
                state.alert_message = f"Allowlisted action approved for {step.target}"
                state.alert_level = "LOW"
                _type_command(live, state, step.command, speed)
                _append(state, "[policy] ", "authorization • private scope • reversible action = PASS", PALETTE["green"])
                live.update(render_show(state))
                time.sleep(speed * 0.28)

                event = execute_step(step, state.run_id)
                store.append(event)
                state.events.append(event)
                state.correlation_status[event.event_id] = "QUEUED"
                state.target_status[step.target] = "VERIFIED"
                _append(state, "[result] ", event.detail, PALETTE["cyan"])
                _append(state, "[wazuh] ", f"queued event {event.event_id[:8]} for correlation", PALETTE["amber"])
                state.alert_title = "TELEMETRY INGEST"
                state.alert_message = f"{event.technique_id} entered the Wazuh correlation pipeline"
                state.alert_level = step.severity
                live.update(render_show(state))
                time.sleep(speed * 0.52)

                state.detections = correlate(state.events, synthesize_alerts(state.events))
                detected = next(item.detected for item in state.detections if item.event_id == event.event_id)
                state.correlation_status[event.event_id] = "MATCHED" if detected else "MISSED"
                state.target_status[step.target] = "DETECTED" if detected else "GAP"
                state.alert_title, state.alert_message, state.alert_level = _alert_for_event(event, detected)
                _append(
                    state,
                    "[correlate] ",
                    f"{event.technique_id} -> {'MATCHED' if detected else 'NO MATCH / RULE REVIEW REQUIRED'}",
                    PALETTE["green"] if detected else PALETTE["red"],
                )
                live.update(render_show(state))
                time.sleep(speed * (0.72 if not detected or step.severity == "HIGH" else 0.42))

            state.current_step = None
            state.alert_title = "FINAL CORRELATION SWEEP"
            state.alert_message = "Sealing ground truth, alert export, and coverage report"
            state.alert_level = "INFO"
            _append(state, "[director] ", "campaign complete; generating final evidence package", PALETTE["purple"])
            live.update(render_show(state))
            time.sleep(speed * 1.4)
    else:
        for step in steps:
            event = execute_step(step, state.run_id)
            store.append(event)
            state.events.append(event)
            state.correlation_status[event.event_id] = "QUEUED"
            state.target_status[step.target] = "VERIFIED"
        state.detections = correlate(state.events, synthesize_alerts(state.events))
        for detection in state.detections:
            state.correlation_status[detection.event_id] = "MATCHED" if detection.detected else "MISSED"
        console.print(render_show(state))

    alerts = synthesize_alerts(state.events)
    alerts_path = write_jsonl(destination / "sample-wazuh-alerts.jsonl", alerts)
    state.detections = correlate(state.events, alerts)
    report_path = write_report(destination / "coverage-report.md", state.events, state.detections)
    detected = sum(item.detected for item in state.detections)
    coverage = detected / len(state.events) * 100 if state.events else 0
    techniques = len({event.technique_id for event in state.events})
    summary = Table.grid(padding=(0, 2))
    summary.add_column(style=PALETTE["muted"])
    summary.add_column(style="bold white")
    summary.add_row("CAMPAIGN", "CINEMATIC-18")
    summary.add_row("EVENTS", f"{len(state.events)} ground truth / {detected} correlated")
    summary.add_row("TECHNIQUES", f"{techniques} MITRE ATT&CK techniques")
    summary.add_row("TARGETS", "4 simulated host-only systems")
    summary.add_row("COVERAGE", f"{coverage:.1f}%")
    summary.add_row("REPORT", str(report_path))
    console.print(Panel(summary, title="[bold]GLASSBOX SHOW COMPLETE[/bold]", border_style=PALETTE["green"]))
    console.print(f"[dim]Alert export: {alerts_path}[/dim]")
    return state.events, state.detections, report_path


def run_demo(output_dir: str | Path, speed: float = 1.15, animate: bool = True) -> tuple[list[Event], list[Detection], Path]:
    return run_cinematic_demo(output_dir, speed, animate)


def run_live_collector(bind: str, port: int, secret: str, event_path: str | Path) -> None:
    store = EventStore(event_path)
    collector_state = CollectorState(secret=secret, store=store)
    server = build_server(bind, port, collector_state)
    start_background(server)
    existing = store.read()
    state = ShowState(run_id=existing[-1].run_id if existing else "waiting-for-agent", mode="collector")
    state.events.extend(existing)
    console = Console()
    try:
        with Live(render_show(state), console=console, refresh_per_second=8, screen=console.is_terminal) as live:
            while True:
                try:
                    event = collector_state.events.get(timeout=0.25)
                    state.events.append(event)
                    state.run_id = event.run_id
                    state.current_step = next(
                        (step for step in SCENARIOS["cinematic"] if step.action == event.action),
                        None,
                    )
                    state.target_status[event.target] = "VERIFIED"
                    state.correlation_status[event.event_id] = "QUEUED"
                    _append(state, f"{event.target.lower()}$ ", event.command or event.action, PALETTE["cyan"])
                    state.alert_title = "SIGNED EVENT RECEIVED"
                    state.alert_message = f"{event.technique_id} from {event.target}"
                    state.alert_level = event.severity
                except queue.Empty:
                    pass
                live.update(render_show(state))
    except KeyboardInterrupt:
        server.shutdown()
        server.server_close()
        console.print("\n[bold]Collector stopped cleanly.[/bold]")

