import unittest

from detection.event_normaliser import normalise_event
from detection.event_parser import parse_event, parse_json_lines


class EventParserTests(unittest.TestCase):
    def test_parse_malformed_and_non_object_input(self):
        self.assertTrue(parse_event("{broken")["_parse_error"])
        self.assertTrue(parse_event("[]")["_parse_error"])

    def test_parse_json_lines_preserves_bad_line_and_skips_blank_line(self):
        parsed = parse_json_lines(['{"src_host":"10.0.0.1"}', "", "{broken"])
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[0]["src_host"], "10.0.0.1")
        self.assertTrue(parsed[1]["_parse_error"])

    def test_normaliser_maps_opencanary_fields_and_port(self):
        event = normalise_event({
            "local_time": "2026-01-01T10:00:00Z",
            "src_host": "10.0.0.2",
            "dst_host": "10.0.0.9",
            "dst_port": 22,
            "logtype": 4001,
        })
        self.assertEqual(event["source_ip"], "10.0.0.2")
        self.assertEqual(event["destination_ip"], "10.0.0.9")
        self.assertEqual(event["service"], "ssh")
        self.assertFalse(event["incomplete"])

    def test_missing_source_and_malformed_event_are_explicit(self):
        incomplete = normalise_event({"local_time": "2026-01-01T10:00:00Z"})
        malformed = normalise_event(parse_event("{broken"))
        self.assertTrue(incomplete["incomplete"])
        self.assertIsNone(incomplete["source_ip"])
        self.assertEqual(malformed["event_type"], "malformed")
        self.assertTrue(malformed["parse_error"])

    def test_opencanary_portscan_logtype_is_distinguished(self):
        event = normalise_event({
            "local_time": "2026-01-01T10:00:00Z",
            "src_host": "10.0.0.2",
            "logtype": 9001,
        })
        self.assertEqual(event["event_type"], "portscan")

