import tempfile
import unittest
import uuid
from pathlib import Path

from glassbox.scenarios import run_scenario
from glassbox.storage import EventStore


class ScenarioTests(unittest.TestCase):
    def test_baseline_is_fixed_and_cleans_up(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = EventStore(Path(temporary) / "events.jsonl")
            run_id = str(uuid.uuid4())
            events = run_scenario("baseline", store, run_id=run_id)
            self.assertEqual(len(events), 7)
            self.assertEqual({item.run_id for item in events}, {run_id})
            self.assertEqual(events[-1].action, "canary_remove")
            self.assertFalse(Path(events[-1].artifact).exists())
            self.assertEqual(len(store.read(run_id)), 7)

    def test_unknown_scenario_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(ValueError):
                run_scenario("not-a-scenario", EventStore(Path(temporary) / "events.jsonl"))

    def test_transport_failure_still_removes_canary(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = EventStore(Path(temporary) / "events.jsonl")
            run_id = str(uuid.uuid4())

            def fail_after_canary(event):
                if event.action == "canary_create":
                    raise RuntimeError("simulated collector failure")

            with self.assertRaises(RuntimeError):
                run_scenario("baseline", store, run_id=run_id, on_event=fail_after_canary)
            events = store.read(run_id)
            self.assertEqual(events[-1].action, "canary_remove")
            self.assertFalse(Path(events[-1].artifact).exists())

    def test_cinematic_campaign_is_multi_phase_and_self_cleaning(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = EventStore(Path(temporary) / "cinematic.jsonl")
            run_id = str(uuid.uuid4())
            events = run_scenario("cinematic", store, run_id=run_id)
            self.assertEqual(len(events), 18)
            self.assertGreaterEqual(len({event.phase for event in events}), 7)
            self.assertGreaterEqual(len({event.technique_id for event in events}), 14)
            self.assertEqual({event.target for event in events}, {"KALI-CTRL", "UBUNTUUSER", "WINDOWS10", "WAZUH-SIEM"})
            for event in events:
                if event.action in {"canary_remove", "manifest_remove"}:
                    self.assertFalse(Path(event.artifact).exists())


if __name__ == "__main__":
    unittest.main()
