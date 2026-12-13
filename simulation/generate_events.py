"""Generate representative synthetic OpenCanary-like events."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List


def generate_events() -> List[Dict[str, Any]]:
    """Return a deterministic set of events; none are live network telemetry."""
    base = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)

    def event(offset: int, source: str, port: int, event_type: str = "service_interaction"):
        service = {21: "ftp", 22: "ssh", 80: "http", 445: "smb"}.get(port, "unknown")
        return {
            "event_id": f"sim-{offset}-{port}",
            "timestamp": (base + timedelta(seconds=offset)).isoformat(),
            "source_ip": source,
            "destination_ip": "192.168.1.150",
            "destination_port": port,
            "service": service,
            "event_type": event_type,
            "simulated": True,
            "incomplete": False,
            "raw": {
                "local_time": (base + timedelta(seconds=offset)).isoformat(),
                "src_host": source,
                "dst_host": "192.168.1.150",
                "dst_port": port,
                "logtype": event_type,
            },
        }

    return [
        event(0, "192.168.1.25", 22),
        event(10, "192.168.1.30", 80),
        event(20, "192.168.1.30", 80),
        event(30, "192.168.1.30", 80),
        event(40, "192.168.1.40", 21),
        event(45, "192.168.1.40", 445),
        event(50, "192.168.1.40", 80),
        event(60, "192.168.1.55", 445, "portscan"),
        {
            "_parse_error": "synthetic malformed JSON example",
            "_raw": '{"local_time": "not valid JSON"',
            "simulated": True,
        },
        {
            "timestamp": (base + timedelta(seconds=70)).isoformat(),
            "destination_ip": "192.168.1.150",
            "service": "http",
            "event_type": "service_interaction",
            "simulated": True,
            "incomplete": True,
        },
    ]


def write_events(path: Path) -> None:
    """Write generated events as pretty JSON for the dashboard and exercises."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(generate_events(), indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    from config import SAMPLE_EVENTS_PATH

    write_events(SAMPLE_EVENTS_PATH)
    print(f"Wrote synthetic events to {SAMPLE_EVENTS_PATH}")

