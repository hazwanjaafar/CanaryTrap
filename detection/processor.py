"""Command-line processor for OpenCanary JSON Lines logs."""

import argparse
from pathlib import Path
from typing import Dict, List

from detection.detection_engine import DetectionEngine
from detection.event_normaliser import normalise_event
from detection.event_parser import parse_json_lines
from integrations.wazuh import write_alerts


def process_log(input_path: Path, output_path: Path) -> List[Dict]:
    """Read an OpenCanary JSONL log and append non-duplicate alerts."""
    events = [
        normalise_event(event)
        for event in parse_json_lines(input_path.read_text(encoding="utf-8").splitlines())
    ]
    engine = DetectionEngine()
    alerts = engine.process_many(events)
    write_alerts(alerts, output_path)
    return alerts


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="OpenCanary JSON Lines log file")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("wazuh_alerts.jsonl"),
        help="JSONL alert file (default: ./wazuh_alerts.jsonl)",
    )
    args = parser.parse_args()
    alerts = process_log(args.input, args.output)
    print(f"Processed input; wrote {len(alerts)} detection alerts to {args.output}")


if __name__ == "__main__":
    main()
