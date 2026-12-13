"""CanaryTrap Flask dashboard and local event processing entry point."""

import json
from pathlib import Path
from typing import Any, Dict, List

from flask import Flask, abort, render_template, request

from config import (
    DETECTION_WINDOW_SECONDS,
    MULTI_SERVICE_THRESHOLD,
    REPEAT_THRESHOLD,
    SAMPLE_EVENTS_PATH,
)
from detection.detection_engine import DetectionEngine
from detection.event_normaliser import normalise_event
from detection.event_parser import parse_event, parse_json_lines


def load_events(path: Path = SAMPLE_EVENTS_PATH) -> List[Dict[str, Any]]:
    """Load a JSON array or JSONL source and normalize each event."""
    if not path.exists():
        return []
    content = path.read_text(encoding="utf-8")
    try:
        values = json.loads(content)
        if not isinstance(values, list):
            values = [values]
        parsed = [parse_event(value) for value in values]
    except json.JSONDecodeError:
        parsed = parse_json_lines(content.splitlines())
    return [normalise_event(event) for event in parsed]


def build_dashboard_data(events: List[Dict[str, Any]]):
    """Calculate overview metrics and alerts using the detection engine."""
    engine = DetectionEngine(
        repeat_threshold=REPEAT_THRESHOLD,
        window_seconds=DETECTION_WINDOW_SECONDS,
        multi_service_threshold=MULTI_SERVICE_THRESHOLD,
    )
    alerts = engine.process_many(events)
    valid_events = [event for event in events if event.get("event_type") != "malformed"]
    sources = {event["source_ip"] for event in valid_events if event.get("source_ip")}
    service_counts = {}
    for event in valid_events:
        service = event.get("service", "unknown")
        service_counts[service] = service_counts.get(service, 0) + 1
    repeated_sources = {
        alert["source_ip"]
        for alert in alerts
        if alert["rule_id"] == "DET-002" and alert.get("source_ip")
    }
    repeated = {
        source: sum(1 for event in valid_events if event.get("source_ip") == source)
        for source in repeated_sources
    }
    scan_events = [event for event in valid_events if event.get("event_type") == "portscan"]
    return {
        "events": events,
        "alerts": alerts,
        "total_events": len(valid_events),
        "unique_sources": len(sources),
        "service_counts": sorted(service_counts.items(), key=lambda item: (-item[1], item[0])),
        "repeated": repeated,
        "scan_count": len(scan_events),
    }


def create_app(events_path: Path = SAMPLE_EVENTS_PATH) -> Flask:
    app = Flask(
        __name__,
        template_folder="dashboard/templates",
        static_folder="dashboard/static",
    )

    @app.get("/")
    def dashboard():
        data = build_dashboard_data(load_events(events_path))
        selected = request.args.get("event", type=int)
        selected_event = None
        if selected is not None:
            if selected < 0 or selected >= len(data["events"]):
                abort(404)
            selected_event = data["events"][selected]
        return render_template("index.html", selected_event=selected_event, **data)

    @app.get("/health")
    def health():
        return {"status": "ok"}

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)

