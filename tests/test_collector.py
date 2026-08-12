import tempfile
import unittest
import uuid
from pathlib import Path

from glassbox.collector import CollectorState, build_server, start_background
from glassbox.models import Event
from glassbox.storage import EventStore
from glassbox.transport import post_event


class CollectorTests(unittest.TestCase):
    def test_signed_loopback_event_round_trip(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = EventStore(Path(temporary) / "collector.jsonl")
            state = CollectorState("student-lab-secret", store)
            server = build_server("127.0.0.1", 0, state)
            thread = start_background(server)
            try:
                event = Event.create(str(uuid.uuid4()), "T1082", "system_profile", "success", "test")
                post_event(f"http://127.0.0.1:{server.server_address[1]}", state.secret, event)
                received = state.events.get(timeout=2)
                self.assertEqual(received.event_id, event.event_id)
                self.assertEqual(store.read()[0].event_id, event.event_id)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()

