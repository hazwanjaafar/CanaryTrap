"""Convert varying OpenCanary event shapes to a stable event schema."""

from typing import Any, Dict, Optional


SERVICE_PORTS = {
    21: "ftp",
    22: "ssh",
    80: "http",
    139: "smb",
    445: "smb",
    8080: "http",
}


def _first(event: Dict[str, Any], *names: str) -> Optional[Any]:
    for name in names:
        value = event.get(name)
        if value not in (None, ""):
            return value
    return None


def normalise_event(event: Dict[str, Any]) -> Dict[str, Any]:
    """Return a consistent event with raw input retained for investigation."""
    if event.get("_parse_error"):
        return {
            "event_id": None,
            "timestamp": None,
            "source_ip": None,
            "destination_ip": None,
            "service": "unknown",
            "event_type": "malformed",
            "simulated": bool(event.get("simulated", False)),
            "incomplete": True,
            "parse_error": event["_parse_error"],
            "raw": event.get("_raw"),
        }

    raw_port = _first(event, "dst_port", "destination_port", "port")
    try:
        port = int(raw_port) if raw_port is not None else None
    except (TypeError, ValueError):
        port = None

    event_type_value = _first(event, "event_type", "logtype", "type", "log_type")
    event_type = str(event_type_value or "service_interaction").lower()
    lowered = event_type.replace("-", "_").replace(" ", "_")
    if (
        "portscan" in lowered
        or "port_scan" in lowered
        or "scan" in lowered
        or lowered == "9001"
    ):
        event_type = "portscan"
    else:
        event_type = "service_interaction"

    service_value = _first(event, "service", "service_name", "protocol")
    service = str(service_value).lower() if service_value else SERVICE_PORTS.get(port, "unknown")
    if service in ("tcp", "unknown") and port in SERVICE_PORTS:
        service = SERVICE_PORTS[port]

    source_ip = _first(event, "source_ip", "src_host", "src_ip", "remote_host")
    destination_ip = _first(event, "destination_ip", "dst_host", "dst_ip", "local_host")
    timestamp = _first(event, "timestamp", "local_time", "time", "event_time")
    event_id = _first(event, "event_id", "eventid", "id")

    return {
        "event_id": str(event_id) if event_id is not None else None,
        "timestamp": str(timestamp) if timestamp is not None else None,
        "source_ip": str(source_ip) if source_ip is not None else None,
        "destination_ip": str(destination_ip) if destination_ip is not None else None,
        "destination_port": port,
        "service": service,
        "event_type": event_type,
        "simulated": bool(event.get("simulated", False)),
        "incomplete": not bool(source_ip and timestamp),
        "parse_error": None,
        "raw": event,
    }

