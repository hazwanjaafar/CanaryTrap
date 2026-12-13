"""Optional JSONL alert output for collection by a Wazuh agent."""

import json
from pathlib import Path
from typing import Dict, Iterable


def write_alerts(alerts: Iterable[Dict], output_path: Path) -> int:
    """Append alerts as JSON Lines; configure Wazuh to monitor this file."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with output_path.open("a", encoding="utf-8") as output:
        for alert in alerts:
            output.write(json.dumps(alert, sort_keys=True) + "\n")
            count += 1
    return count

