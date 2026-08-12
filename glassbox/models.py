from __future__ import annotations

import json
import platform
import socket
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

from .constants import PROGRAM, TECHNIQUES


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


@dataclass(frozen=True)
class Event:
    program: str
    timestamp: str
    run_id: str
    event_id: str
    source: str
    platform: str
    technique_id: str
    technique: str
    action: str
    outcome: str
    detail: str
    artifact: str = ""
    ground_truth: bool = True
    phase: str = "DISCOVERY"
    target: str = "LOCAL-ENDPOINT"
    command: str = ""
    severity: str = "INFO"

    @classmethod
    def create(
        cls,
        run_id: str,
        technique_id: str,
        action: str,
        outcome: str,
        detail: str,
        artifact: str = "",
        phase: str = "DISCOVERY",
        target: str = "LOCAL-ENDPOINT",
        command: str = "",
        severity: str = "INFO",
    ) -> "Event":
        return cls(
            program=PROGRAM,
            timestamp=utc_now(),
            run_id=run_id,
            event_id=str(uuid.uuid4()),
            source=socket.gethostname(),
            platform=platform.system().lower(),
            technique_id=technique_id,
            technique=TECHNIQUES[technique_id],
            action=action,
            outcome=outcome,
            detail=detail,
            artifact=artifact,
            phase=phase,
            target=target,
            command=command,
            severity=severity,
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "Event":
        return cls(**{key: value.get(key, "") for key in cls.__dataclass_fields__})


@dataclass(frozen=True)
class Detection:
    event_id: str
    run_id: str
    technique_id: str
    detected: bool
    latency_ms: int | None = None
    rule_id: str = ""
    rule_description: str = ""
