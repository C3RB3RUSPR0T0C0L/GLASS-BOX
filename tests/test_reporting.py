import unittest
import uuid

from glassbox.models import Event
from glassbox.reporting import build_markdown, correlate, synthesize_alerts


class ReportingTests(unittest.TestCase):
    def test_demo_has_intentional_detection_gap(self):
        run_id = str(uuid.uuid4())
        events = [
            Event.create(run_id, "T1082", "system_profile", "success", "test"),
            Event.create(run_id, "T1070.004", "canary_remove", "success", "test"),
        ]
        detections = correlate(events, synthesize_alerts(events))
        self.assertTrue(detections[0].detected)
        self.assertFalse(detections[1].detected)
        report = build_markdown(events, detections)
        self.assertIn("50.0%", report)
        self.assertIn("Missed", report)


if __name__ == "__main__":
    unittest.main()

