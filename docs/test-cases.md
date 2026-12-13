# Test cases

## Offline unit tests

Run from the project root:

```bash
python -m unittest discover -s tests -v
```

The test suite verifies parsing, OpenCanary aliases and port mapping, malformed/incomplete events, DET-001 through DET-004, and duplicate suppression.

## Synthetic scenarios

`sample-events/sample_events.json` and `python -m simulation.generate_events` include:

| Scenario | Expected behavior |
|---|---|
| Single SSH connection | DET-001 |
| Three HTTP connections from one source | DET-001 and DET-002 on threshold-crossing event |
| FTP, SMB, and HTTP from one source | DET-003 when the second distinct known service appears |
| Explicit portscan event | DET-004, distinct from a service interaction |
| Malformed JSON record | Preserved as `malformed`; no detection alert |
| Missing source IP | DET-001 at low severity; excluded from source correlation |

Load the sample on the dashboard with `python app.py`. The UI labels data synthetic and renders an event detail pane when an event is selected.

## Processor smoke test

Process a generated JSONL sample (never overwrite a real log):

```bash
python - <<'PY'
import json
from simulation.generate_events import generate_events

with open("/tmp/canarytrap-sample.jsonl", "w", encoding="utf-8") as output:
    for event in generate_events():
        output.write(json.dumps(event) + "\n")
PY
python -m detection.processor /tmp/canarytrap-sample.jsonl --output /tmp/canarytrap-alerts.jsonl
```

The synthetic generator includes normalized example records and a representative malformed record. Inspect the alert file and verify `simulated` is true on its alerts. Delete only these specifically created temporary files when finished.

## Optional Wazuh validation

After manually configuring an isolated Wazuh lab, submit a representative alert JSON line to the Wazuh rule test utility and verify the corresponding local rule ID. Then verify agent file monitoring and manager receipt using the Wazuh dashboards/logs. Do not report the SIEM integration as configured until the end-to-end check succeeds.
