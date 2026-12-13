"""Application settings for the CanaryTrap lab."""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
SAMPLE_EVENTS_PATH = BASE_DIR / "sample-events" / "sample_events.json"
EVENTS_PATH = BASE_DIR / "canary_events.jsonl"

REPEAT_THRESHOLD = 3
DETECTION_WINDOW_SECONDS = 300
MULTI_SERVICE_THRESHOLD = 2

