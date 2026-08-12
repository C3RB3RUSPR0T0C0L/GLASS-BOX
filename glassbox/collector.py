from __future__ import annotations

import json
import queue
import threading
import uuid
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .constants import MAX_EVENT_BYTES, PROGRAM, TECHNIQUES
from .models import Event
from .safety import is_lab_address, verify_signature
from .storage import EventStore


@dataclass
class CollectorState:
    secret: str
    store: EventStore
    events: queue.Queue[Event] = field(default_factory=queue.Queue)
    seen_event_ids: set[str] = field(default_factory=set)
    seen_lock: threading.Lock = field(default_factory=threading.Lock)


class GlassBoxHTTPServer(ThreadingHTTPServer):
    state: CollectorState
    daemon_threads = True
    allow_reuse_address = True


class EventHandler(BaseHTTPRequestHandler):
    server: GlassBoxHTTPServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _reply(self, status: int, message: str) -> None:
        payload = json.dumps({"status": message}).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_POST(self) -> None:
        if self.path != "/v1/events":
            self._reply(404, "not-found")
            return
        if not is_lab_address(self.client_address[0]):
            self._reply(403, "non-lab-peer")
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._reply(400, "invalid-length")
            return
        if length < 2 or length > MAX_EVENT_BYTES:
            self._reply(413, "invalid-size")
            return
        payload = self.rfile.read(length)
        signature = self.headers.get("X-GlassBox-Signature", "")
        if not verify_signature(self.server.state.secret, payload, signature):
            self._reply(401, "invalid-signature")
            return
        try:
            value = json.loads(payload.decode("utf-8"))
            if value.get("program") != PROGRAM:
                raise ValueError("invalid program")
            if value.get("technique_id") not in TECHNIQUES:
                raise ValueError("invalid technique")
            uuid.UUID(value.get("run_id", ""))
            uuid.UUID(value.get("event_id", ""))
            event = Event.from_dict(value)
        except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError):
            self._reply(400, "invalid-event")
            return
        with self.server.state.seen_lock:
            if event.event_id in self.server.state.seen_event_ids:
                self._reply(409, "replayed-event")
                return
            self.server.state.seen_event_ids.add(event.event_id)
        self.server.state.store.append(event)
        self.server.state.events.put(event)
        self._reply(202, "accepted")


def build_server(bind: str, port: int, state: CollectorState) -> GlassBoxHTTPServer:
    if len(state.secret) < 16:
        raise ValueError("Collector secret must contain at least 16 characters.")
    if bind not in ("0.0.0.0", "::") and not is_lab_address(bind):
        raise ValueError("Collector bind address must be local or private.")
    server = GlassBoxHTTPServer((bind, port), EventHandler)
    server.state = state
    return server


def start_background(server: GlassBoxHTTPServer) -> threading.Thread:
    thread = threading.Thread(target=server.serve_forever, name="glassbox-collector", daemon=True)
    thread.start()
    return thread
