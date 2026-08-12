from __future__ import annotations

import getpass
import json
import os
import platform
import hashlib
import shutil
import socket
import subprocess
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .models import Event
from .storage import EventStore


@dataclass(frozen=True)
class ScenarioStep:
    key: str
    technique_id: str
    action: str
    description: str
    phase: str = "DISCOVERY"
    target: str = "UBUNTUUSER"
    command: str = ""
    severity: str = "INFO"


BASELINE_STEPS = (
    ScenarioStep("system", "T1082", "system_profile", "Collect basic operating-system metadata", command="uname -srmo"),
    ScenarioStep("user", "T1033", "user_context", "Read the current non-secret user context", command="id -un"),
    ScenarioStep("network", "T1016", "network_profile", "Resolve local interface addresses", command="ip addr show [bounded]"),
    ScenarioStep("process", "T1057", "process_inventory", "Enumerate a bounded process sample", command="procfs inventory --limit 40"),
    ScenarioStep("canary", "T1105", "canary_create", "Create a harmless temporary canary file", phase="COLLECTION", command="canary create --scope run", severity="HIGH"),
    ScenarioStep("heartbeat", "T1071.001", "signed_heartbeat", "Emit an authenticated lab heartbeat", phase="COMMAND & CONTROL", target="KALI-CTRL", command="POST /v1/events [HMAC-SHA256]", severity="HIGH"),
    ScenarioStep("cleanup", "T1070.004", "canary_remove", "Delete the temporary canary artifact", phase="ERADICATION", command="canary remove --scope run", severity="MEDIUM"),
)

CINEMATIC_STEPS = (
    ScenarioStep("mesh", "T1016", "lab_mesh_init", "Load the four-node VMware lab topology", phase="PRE-FLIGHT", target="KALI-CTRL", command="glassbox mesh --verify-private", severity="LOW"),
    ScenarioStep("clock", "T1124", "clock_probe", "Establish a UTC correlation clock", phase="PRE-FLIGHT", target="WAZUH-SIEM", command="date --iso-8601=milliseconds", severity="LOW"),
    ScenarioStep("system", "T1082", "system_profile", "Fingerprint the Linux simulation endpoint", target="UBUNTUUSER", command="uname -srmo", severity="LOW"),
    ScenarioStep("windows_profile", "T1082", "windows_profile_fixture", "Replay the Windows endpoint sensor fixture", target="WINDOWS10", command="[SIM] Get-ComputerInfo -Property Windows*", severity="LOW"),
    ScenarioStep("user", "T1033", "user_context", "Read the current non-secret user context", target="UBUNTUUSER", command="id -un", severity="MEDIUM"),
    ScenarioStep("network", "T1016", "network_profile", "Resolve local interface addresses", target="UBUNTUUSER", command="ip addr show [bounded]", severity="MEDIUM"),
    ScenarioStep("process", "T1057", "process_inventory", "Enumerate a bounded Linux process sample", target="UBUNTUUSER", command="procfs inventory --limit 40", severity="MEDIUM"),
    ScenarioStep("windows_process", "T1057", "windows_process_fixture", "Replay a bounded Windows process fixture", target="WINDOWS10", command="[SIM] Get-Process | Select-Object -First 5", severity="MEDIUM"),
    ScenarioStep("files", "T1083", "lab_directory_inventory", "Inspect only the run-scoped lab directory", target="UBUNTUUSER", command="find /tmp/glassbox-lab/<run> -maxdepth 1", severity="MEDIUM"),
    ScenarioStep("software", "T1518", "tool_inventory", "Check a fixed defensive-tool allowlist", target="KALI-CTRL", command="which msfconsole python3 wazuh-control git", severity="MEDIUM"),
    ScenarioStep("python", "T1059.006", "python_marker", "Launch a fixed short-lived Python marker", phase="EXECUTION", target="UBUNTUUSER", command="python3 -c 'print(\"GLASSBOX_EXECUTION_MARKER\")'", severity="HIGH"),
    ScenarioStep("canary", "T1105", "canary_create", "Create a harmless temporary canary file", phase="COLLECTION", target="UBUNTUUSER", command="canary create --scope run", severity="HIGH"),
    ScenarioStep("hash", "T1005", "canary_hash", "Hash only the GlassBox canary", phase="COLLECTION", target="UBUNTUUSER", command="sha256 telemetry-canary.json", severity="HIGH"),
    ScenarioStep("staging", "T1074.001", "manifest_stage", "Stage a run-only telemetry manifest", phase="COLLECTION", target="UBUNTUUSER", command="stage manifest --scope run", severity="HIGH"),
    ScenarioStep("heartbeat", "T1071.001", "signed_heartbeat", "Emit an authenticated lab heartbeat", phase="COMMAND & CONTROL", target="KALI-CTRL", command="POST /v1/events [HMAC-SHA256]", severity="HIGH"),
    ScenarioStep("service_probe", "T1046", "loopback_service_probe", "Check four fixed loopback service ports", phase="NETWORK", target="KALI-CTRL", command="tcp-check 127.0.0.1:{22,80,443,8765}", severity="HIGH"),
    ScenarioStep("cleanup", "T1070.004", "canary_remove", "Delete the temporary canary artifact", phase="ERADICATION", target="UBUNTUUSER", command="canary remove --scope run", severity="MEDIUM"),
    ScenarioStep("stage_cleanup", "T1070.004", "manifest_remove", "Delete the run-only telemetry manifest", phase="ERADICATION", target="UBUNTUUSER", command="stage remove --scope run", severity="MEDIUM"),
)

SCENARIOS = {
    "baseline": BASELINE_STEPS,
    "discovery": BASELINE_STEPS[:4],
    "canary": BASELINE_STEPS[4:],
    "cinematic": CINEMATIC_STEPS,
}


def new_run_id() -> str:
    return str(uuid.uuid4())


def _workspace(run_id: str) -> Path:
    # UUID parsing makes the path component non-user-controlled.
    safe_id = str(uuid.UUID(run_id))
    return Path(tempfile.gettempdir()) / "glassbox-lab" / safe_id


def _addresses() -> list[str]:
    addresses: set[str] = set()
    for item in socket.getaddrinfo(socket.gethostname(), None):
        address = item[4][0].split("%", 1)[0]
        addresses.add(address)
    return sorted(addresses)[:8]


def _process_summary() -> str:
    if platform.system() == "Linux" and Path("/proc").is_dir():
        process_ids = sorted(item for item in Path("/proc").iterdir() if item.name.isdigit())
        names: list[str] = []
        for process in process_ids[:40]:
            try:
                name = (process / "comm").read_text(encoding="utf-8").strip()
                if name:
                    names.append(name)
            except (OSError, UnicodeDecodeError):
                continue
            if len(names) == 5:
                break
        return f"Observed {len(process_ids)} processes; sample: {', '.join(names)}"
    if platform.system() == "Windows":
        completed = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"],
            capture_output=True,
            check=True,
            text=True,
            timeout=5,
        )
        rows = [line for line in completed.stdout.splitlines() if line.strip()]
        return f"Observed {len(rows)} processes through fixed tasklist query"
    completed = subprocess.run(
        ["ps", "-e", "-o", "comm="],
        capture_output=True,
        check=True,
        text=True,
        timeout=5,
    )
    names = [line.strip() for line in completed.stdout.splitlines() if line.strip()]
    return f"Observed {len(names)} processes; sample: {', '.join(names[:5])}"


def execute_step(step: ScenarioStep, run_id: str) -> Event:
    workspace = _workspace(run_id)
    workspace.mkdir(parents=True, exist_ok=True, mode=0o700)

    metadata = {
        "phase": step.phase,
        "target": step.target,
        "command": step.command,
        "severity": step.severity,
    }

    if step.key == "mesh":
        return Event.create(
            run_id,
            step.technique_id,
            step.action,
            "simulated",
            "Loaded 4-node host-only topology fixture; no network probes sent",
            **metadata,
        )

    if step.key == "clock":
        from .models import utc_now

        return Event.create(
            run_id,
            step.technique_id,
            step.action,
            "success",
            f"Correlation clock locked to {utc_now()}",
            **metadata,
        )

    if step.key == "system":
        detail = f"{platform.system()} {platform.release()} / {platform.machine()}"
        return Event.create(run_id, step.technique_id, step.action, "success", detail, **metadata)

    if step.key == "windows_profile":
        return Event.create(
            run_id,
            step.technique_id,
            step.action,
            "simulated",
            "Windows 10 fixture: x64 endpoint, Wazuh sensor channel healthy",
            **metadata,
        )

    if step.key == "user":
        return Event.create(
            run_id,
            step.technique_id,
            step.action,
            "success",
            f"Current lab user: {getpass.getuser()}",
            **metadata,
        )

    if step.key == "network":
        addresses = _addresses()
        return Event.create(
            run_id,
            step.technique_id,
            step.action,
            "success",
            f"Observed {len(addresses)} local address(es): {', '.join(addresses)}",
            **metadata,
        )

    if step.key == "process":
        return Event.create(
            run_id,
            step.technique_id,
            step.action,
            "success",
            _process_summary(),
            **metadata,
        )

    if step.key == "windows_process":
        return Event.create(
            run_id,
            step.technique_id,
            step.action,
            "simulated",
            "Windows fixture sample: System, services.exe, svchost.exe, explorer.exe, WazuhSvc.exe",
            **metadata,
        )

    if step.key == "files":
        entries = sorted(item.name for item in workspace.iterdir())[:12]
        return Event.create(
            run_id,
            step.technique_id,
            step.action,
            "success",
            f"Bounded run directory contains {len(entries)} item(s): {', '.join(entries) or 'empty'}",
            str(workspace),
            **metadata,
        )

    if step.key == "software":
        fixed_tools = ("msfconsole", "python3", "wazuh-control", "git")
        available = [tool for tool in fixed_tools if shutil.which(tool)]
        return Event.create(
            run_id,
            step.technique_id,
            step.action,
            "success",
            f"Fixed tool check: {len(available)}/{len(fixed_tools)} available ({', '.join(available) or 'none'})",
            **metadata,
        )

    if step.key == "python":
        completed = subprocess.run(
            ["python3", "-c", "print('GLASSBOX_EXECUTION_MARKER')"],
            capture_output=True,
            check=True,
            text=True,
            timeout=5,
        )
        return Event.create(
            run_id,
            step.technique_id,
            step.action,
            "success",
            completed.stdout.strip(),
            **metadata,
        )

    if step.key == "canary":
        artifact = workspace / "telemetry-canary.json"
        artifact.write_text(
            json.dumps({"program": "glassbox", "run_id": run_id, "purpose": "detection-test"}),
            encoding="utf-8",
        )
        os.chmod(artifact, 0o600)
        return Event.create(
            run_id,
            step.technique_id,
            step.action,
            "success",
            "Created temporary detection canary",
            str(artifact),
            **metadata,
        )

    if step.key == "hash":
        artifact = workspace / "telemetry-canary.json"
        digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
        return Event.create(
            run_id,
            step.technique_id,
            step.action,
            "success",
            f"Canary SHA-256 {digest[:20]}…",
            str(artifact),
            **metadata,
        )

    if step.key == "staging":
        manifest = workspace / "run-manifest.json"
        manifest.write_text(
            json.dumps({"program": "glassbox", "run_id": run_id, "scope": "temporary-lab-manifest"}),
            encoding="utf-8",
        )
        os.chmod(manifest, 0o600)
        return Event.create(
            run_id,
            step.technique_id,
            step.action,
            "success",
            "Created run-scoped telemetry manifest",
            str(manifest),
            **metadata,
        )

    if step.key == "heartbeat":
        return Event.create(
            run_id,
            step.technique_id,
            step.action,
            "success",
            "Prepared signed private-network heartbeat",
            **metadata,
        )

    if step.key == "service_probe":
        ports = (22, 80, 443, 8765)
        open_ports: list[int] = []
        for port in ports:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.settimeout(0.08)
                if probe.connect_ex(("127.0.0.1", port)) == 0:
                    open_ports.append(port)
        return Event.create(
            run_id,
            step.technique_id,
            step.action,
            "success",
            f"Loopback-only service check: {len(open_ports)}/{len(ports)} open ({open_ports or 'none'})",
            **metadata,
        )

    if step.key == "cleanup":
        artifact = workspace / "telemetry-canary.json"
        existed = artifact.exists()
        artifact.unlink(missing_ok=True)
        try:
            workspace.rmdir()
            workspace.parent.rmdir()
        except OSError:
            pass
        return Event.create(
            run_id,
            step.technique_id,
            step.action,
            "success",
            "Removed canary" if existed else "No canary remained",
            str(artifact),
            **metadata,
        )

    if step.key == "stage_cleanup":
        manifest = workspace / "run-manifest.json"
        existed = manifest.exists()
        manifest.unlink(missing_ok=True)
        try:
            workspace.rmdir()
            workspace.parent.rmdir()
        except OSError:
            pass
        return Event.create(
            run_id,
            step.technique_id,
            step.action,
            "success",
            "Removed run manifest" if existed else "No run manifest remained",
            str(manifest),
            **metadata,
        )

    raise ValueError(f"Unsupported allowlisted step: {step.key}")


def run_scenario(
    name: str,
    store: EventStore,
    run_id: str | None = None,
    on_event: Callable[[Event], None] | None = None,
) -> list[Event]:
    if name not in SCENARIOS:
        raise ValueError(f"Unknown scenario: {name}")
    current_run = run_id or new_run_id()
    events: list[Event] = []
    cleanup_needed: set[str] = set()
    cleanup_completed: set[str] = set()
    try:
        for step in SCENARIOS[name]:
            event = execute_step(step, current_run)
            if step.key == "canary":
                cleanup_needed.add("cleanup")
            if step.key == "staging":
                cleanup_needed.add("stage_cleanup")
            if step.key == "cleanup":
                cleanup_completed.add("cleanup")
            if step.key == "stage_cleanup":
                cleanup_completed.add("stage_cleanup")
            store.append(event)
            events.append(event)
            if on_event:
                on_event(event)
    finally:
        for cleanup_key in cleanup_needed - cleanup_completed:
            cleanup_step = next(
                (step for step in SCENARIOS[name] if step.key == cleanup_key),
                next(step for step in CINEMATIC_STEPS if step.key == cleanup_key),
            )
            cleanup_event = execute_step(cleanup_step, current_run)
            store.append(cleanup_event)
            events.append(cleanup_event)
            if on_event:
                try:
                    on_event(cleanup_event)
                except Exception:
                    pass
    return events
