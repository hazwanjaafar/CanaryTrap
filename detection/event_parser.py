"""Parse OpenCanary JSON events and JSON Lines input."""

import json
from typing import Any, Dict, Iterable, List, Union


def parse_event(value: Union[str, Dict[str, Any]]) -> Dict[str, Any]:
    """Parse one JSON object, reporting malformed input as a structured result."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError as exc:
            return {"_parse_error": str(exc), "_raw": value}

    if not isinstance(value, dict):
        return {"_parse_error": "Event must be a JSON object", "_raw": value}
    return value


def parse_json_lines(lines: Iterable[str]) -> List[Dict[str, Any]]:
    """Parse JSONL input one line at a time without discarding malformed lines."""
    events = []
    for line_number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        event = parse_event(line)
        event["_line_number"] = line_number
        events.append(event)
    return events

