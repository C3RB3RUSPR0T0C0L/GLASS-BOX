from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

from .models import Detection, Event


RULE_BY_TECHNIQUE = {
    "T1082": "120101",
    "T1033": "120102",
    "T1016": "120103",
    "T1057": "120104",
    "T1105": "120105",
    "T1071.001": "120106",
    "T1070.004": "120107",
    "T1124": "120108",
    "T1083": "120109",
    "T1518": "120110",
    "T1059.006": "120111",
    "T1005": "120112",
    "T1074.001": "120113",
    "T1046": "120114",
}


def _parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _nested(value: dict[str, Any], *paths: str) -> Any:
    for path in paths:
        current: Any = value
        for key in path.split("."):
            if not isinstance(current, dict) or key not in current:
                current = None
                break
            current = current[key]
        if current not in (None, ""):
            return current
    return None


def read_alerts(path: str | Path) -> list[dict[str, Any]]:
    source = Path(path)
    if not source.exists():
        return []
    alerts: list[dict[str, Any]] = []
    with source.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                alerts.append(json.loads(line))
    return alerts


def correlate(events: Iterable[Event], alerts: Iterable[dict[str, Any]]) -> list[Detection]:
    alert_index: dict[str, dict[str, Any]] = {}
    for alert in alerts:
        event_id = _nested(
            alert,
            "data.event_id",
            "data.glassbox.event_id",
            "glassbox.event_id",
            "event_id",
        )
        if event_id:
            alert_index[str(event_id)] = alert

    results: list[Detection] = []
    for event in events:
        alert = alert_index.get(event.event_id)
        if not alert:
            results.append(Detection(event.event_id, event.run_id, event.technique_id, False))
            continue
        alert_time = str(_nested(alert, "timestamp", "@timestamp") or event.timestamp)
        try:
            latency = max(0, int((_parse_time(alert_time) - _parse_time(event.timestamp)).total_seconds() * 1000))
        except ValueError:
            latency = None
        results.append(
            Detection(
                event.event_id,
                event.run_id,
                event.technique_id,
                True,
                latency,
                str(_nested(alert, "rule.id") or ""),
                str(_nested(alert, "rule.description") or ""),
            )
        )
    return results


def synthesize_alerts(events: Iterable[Event]) -> list[dict[str, Any]]:
    """Create deterministic demo alerts. Cleanup is intentionally missed."""
    alerts: list[dict[str, Any]] = []
    for index, event in enumerate(events):
        if event.technique_id == "T1070.004":
            continue
        timestamp = _parse_time(event.timestamp).timestamp() + (0.35 + index * 0.11)
        alerts.append(
            {
                "timestamp": datetime.fromtimestamp(timestamp, tz=_parse_time(event.timestamp).tzinfo).isoformat(),
                "rule": {
                    "id": RULE_BY_TECHNIQUE[event.technique_id],
                    "level": 5 if index < 4 else 8,
                    "description": f"GlassBox lab activity: {event.technique}",
                    "groups": ["glassbox", "purple_team"],
                },
                "data": {
                    "program": "glassbox",
                    "event_id": event.event_id,
                    "run_id": event.run_id,
                    "technique_id": event.technique_id,
                },
            }
        )
    return alerts


def write_jsonl(path: str | Path, values: Iterable[dict[str, Any]]) -> Path:
    destination = Path(path).expanduser().resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("w", encoding="utf-8") as handle:
        for value in values:
            handle.write(json.dumps(value, sort_keys=True) + "\n")
    return destination


def build_markdown(events: list[Event], detections: list[Detection]) -> str:
    detection_by_id = {item.event_id: item for item in detections}
    detected = sum(1 for item in detections if item.detected)
    total = len(events)
    coverage = (detected / total * 100) if total else 0.0
    latencies = [item.latency_ms for item in detections if item.latency_ms is not None]
    average = (sum(latencies) / len(latencies)) if latencies else 0.0
    run_id = events[0].run_id if events else "n/a"

    lines = [
        "# GlassBox Detection Coverage Report",
        "",
        f"- Run ID: `{run_id}`",
        f"- Ground-truth events: **{total}**",
        f"- Detected events: **{detected}**",
        f"- Coverage: **{coverage:.1f}%**",
        f"- Average alert latency: **{average:.0f} ms**",
        "",
        "## Results",
        "",
        "| Phase | Target | Technique | Action | Result | Latency | Wazuh rule |",
        "|---|---|---|---|---:|---:|---|",
    ]
    for event in events:
        detection = detection_by_id.get(event.event_id)
        if detection and detection.detected:
            result = "Detected"
            latency = f"{detection.latency_ms} ms" if detection.latency_ms is not None else "n/a"
            rule = detection.rule_id or "n/a"
        else:
            result = "Missed"
            latency = "—"
            rule = "—"
        lines.append(
            f"| {event.phase} | {event.target} | {event.technique_id} — {event.technique} | `{event.action}` | {result} | {latency} | {rule} |"
        )
    lines.extend(
        [
            "",
            "## Interpretation",
            "",
            "GlassBox records ground truth before correlation. A missed event means no supplied Wazuh alert contained the matching event ID; it does not automatically prove that all related endpoint telemetry was absent.",
            "",
            "## Safety scope",
            "",
            "This run used fixed, reversible simulations. GlassBox does not provide arbitrary remote command execution, credential access, persistence, evasion, or public-internet targeting.",
            "",
        ]
    )
    return "\n".join(lines)


def write_report(path: str | Path, events: list[Event], detections: list[Detection]) -> Path:
    destination = Path(path).expanduser().resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(build_markdown(events, detections), encoding="utf-8")
    return destination
