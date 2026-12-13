import unittest
from pathlib import Path

from app import build_dashboard_data, create_app, load_events


class DashboardTests(unittest.TestCase):
    def test_sample_dashboard_metrics_and_event_selection(self):
        sample_path = Path(__file__).parents[1] / "sample-events" / "sample_events.json"
        events = load_events(sample_path)
        data = build_dashboard_data(events)
        self.assertEqual(len(events), 10)
        self.assertEqual(data["total_events"], 9)
        self.assertEqual(data["unique_sources"], 4)
        self.assertEqual(data["scan_count"], 1)

        client = create_app(sample_path).test_client()
        self.assertEqual(client.get("/health").json, {"status": "ok"})
        response = client.get("/?event=0")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"SYNTHETIC", response.data)
        self.assertEqual(client.get("/?event=999").status_code, 404)
