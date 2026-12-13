"""Stateful, local detections for normalized decoy-service events."""

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple


def _timestamp(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    except (TypeError, ValueError):
        return None


class DetectionEngine:
    """Evaluate detection rules and suppress duplicate event inputs."""

    def __init__(
        self,
        repeat_threshold: int = 3,
        window_seconds: int = 300,
        multi_service_threshold: int = 2,
    ):
        self.repeat_threshold = repeat_threshold
        self.window_seconds = window_seconds
        self.multi_service_threshold = multi_service_threshold
        self._fingerprints = set()
        self._history: List[Dict[str, Any]] = []

    @staticmethod
    def fingerprint(event: Dict[str, Any]) -> str:
        """Create a stable fingerprint independent of dictionary key order."""
        encoded = json.dumps(event, sort_keys=True, default=str).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def process(self, event: Dict[str, Any]) -> Tuple[bool, List[Dict[str, Any]]]:
        """Process one normalized event; return (is_new, generated_alerts)."""
        fingerprint = self.fingerprint(event)
        if fingerprint in self._fingerprints:
            return False, []
        self._fingerprints.add(fingerprint)
        self._history.append(event)

        alerts = []
        source_ip = event.get("source_ip")
        service = event.get("service", "unknown")
        if event.get("event_type") == "malformed":
            return True, alerts

        alerts.append(self._alert(
            "DET-001",
            "Connection to decoy service",
            "medium",
            event,
            f"Interaction observed on the decoy {service} service.",
        ))

        parsed_time = _timestamp(event.get("timestamp"))
        if not source_ip or not parsed_time:
            if event.get("incomplete"):
                alerts[-1]["severity"] = "low"
                alerts[-1]["description"] += " Event is missing a source IP or valid timestamp."
            return True, alerts

        recent = []
        for prior in self._history:
            if prior.get("source_ip") != source_ip:
                continue
            prior_time = _timestamp(prior.get("timestamp"))
            if prior_time and abs((parsed_time - prior_time).total_seconds()) <= self.window_seconds:
                recent.append(prior)

        if len(recent) >= self.repeat_threshold:
            alerts.append(self._alert(
                "DET-002",
                "Repeated connections from one source",
                "medium",
                event,
                f"{source_ip} generated {len(recent)} events within "
                f"{self.window_seconds} seconds.",
            ))

        services = {item.get("service") for item in recent if item.get("service") != "unknown"}
        if len(services) >= self.multi_service_threshold:
            alerts.append(self._alert(
                "DET-003",
                "Multiple decoy services accessed",
                "high",
                event,
                f"{source_ip} accessed {len(services)} decoy services: "
                f"{', '.join(sorted(services))}.",
            ))

        if event.get("event_type") == "portscan":
            alerts.append(self._alert(
                "DET-004",
                "OpenCanary portscan activity",
                "high",
                event,
                "OpenCanary reported network scanning activity; confirm independently.",
            ))
        return True, alerts

    @staticmethod
    def _alert(
        rule_id: str,
        title: str,
        severity: str,
        event: Dict[str, Any],
        description: str,
    ) -> Dict[str, Any]:
        return {
            "rule_id": rule_id,
            "title": title,
            "severity": severity,
            "description": description,
            "timestamp": event.get("timestamp"),
            "source_ip": event.get("source_ip"),
            "destination_ip": event.get("destination_ip"),
            "service": event.get("service"),
            "simulated": event.get("simulated", False),
        }

    def process_many(self, events: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Return alerts from a batch while preserving event-order state."""
        alerts = []
        for event in events:
            _, new_alerts = self.process(event)
            alerts.extend(new_alerts)
        return alerts

