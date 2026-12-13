import unittest

from detection.detection_engine import DetectionEngine


def normalized(source, service, second, event_type="service_interaction"):
    return {
        "timestamp": f"2026-01-01T00:00:{second:02d}+00:00",
        "source_ip": source,
        "destination_ip": "192.168.1.150",
        "service": service,
        "event_type": event_type,
        "simulated": True,
        "incomplete": False,
    }


class DetectionEngineTests(unittest.TestCase):
    def test_connection_and_repeated_connection_detections(self):
        engine = DetectionEngine(repeat_threshold=3)
        self.assertEqual(
            {a["rule_id"] for a in engine.process(normalized("10.0.0.1", "http", 1))[1]},
            {"DET-001"},
        )
        engine.process(normalized("10.0.0.1", "http", 2))
        _, alerts = engine.process(normalized("10.0.0.1", "http", 3))
        self.assertIn("DET-002", {alert["rule_id"] for alert in alerts})

    def test_multiple_services_and_portscan_detections(self):
        engine = DetectionEngine()
        engine.process(normalized("10.0.0.2", "ftp", 1))
        _, alerts = engine.process(normalized("10.0.0.2", "smb", 2))
        self.assertIn("DET-003", {alert["rule_id"] for alert in alerts})
        _, scan_alerts = engine.process(normalized("10.0.0.3", "http", 3, "portscan"))
        self.assertIn("DET-004", {alert["rule_id"] for alert in scan_alerts})

    def test_duplicate_is_not_processed_twice(self):
        engine = DetectionEngine()
        event = normalized("10.0.0.4", "ssh", 5)
        self.assertTrue(engine.process(event)[0])
        is_new, alerts = engine.process(event)
        self.assertFalse(is_new)
        self.assertEqual(alerts, [])

    def test_incomplete_event_does_not_break_processing(self):
        engine = DetectionEngine()
        event = normalized(None, "http", 6)
        event["incomplete"] = True
        is_new, alerts = engine.process(event)
        self.assertTrue(is_new)
        self.assertEqual(alerts[0]["severity"], "low")

