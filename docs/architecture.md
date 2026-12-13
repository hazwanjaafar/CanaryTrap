# CanaryTrap architecture

## Components and trust boundaries

```text
Authorized test workstation
          |
          v
Isolated lab network ──> Ubuntu decoy: HR-FILE-SERVER
                            ├─ OpenCanary protocol emulators
                            └─ JSON event log
                                   |
                                   v
                         Python parser / normalizer
                            ├─ DET-001..DET-004
                            ├─ Flask dashboard (local)
                            └─ optional JSONL alert output
                                      |
                                      v
                             Wazuh agent / manager
                                      |
                                      v
                                SOC analyst
```

The illustrative network is `192.168.1.0/24`: test workstation `.25`, Wazuh `.100`, and decoy `.150`. These values are examples, not defaults to deploy blindly. Use an isolated virtual switch or equivalent segmentation; permit only approved lab traffic. The decoy is a sensor and not a real HR file server.

## Event path

OpenCanary emits service/scan observations as structured log records. `event_parser.py` accepts dictionaries, individual JSON strings, or JSON Lines and keeps malformed lines represented as parse errors. `event_normaliser.py` maps common names (`src_host`, `dst_host`, `local_time`, `dst_port`, and related aliases) to a stable schema. The processor runs detection rules and can append alert JSON objects to a JSONL file. A Wazuh agent may independently monitor that file using the provided JSON `localfile` configuration.

Normalized fields:

| Field | Meaning |
|---|---|
| `event_id` | Source event identifier, if present |
| `timestamp` | Source timestamp as text; interpreted as ISO 8601 for correlation |
| `source_ip`, `destination_ip` | Source and decoy addresses when available |
| `destination_port`, `service` | Destination listener and inferred/explicit service |
| `event_type` | `service_interaction`, `portscan`, or `malformed` |
| `simulated` | Whether the event is explicitly marked synthetic |
| `incomplete` | Whether source IP or timestamp is unavailable |
| `raw` | Original record retained for review |

## Operational boundaries

The dashboard binds to `127.0.0.1:5000` and uses a bundled synthetic data set. The processor is a command-line batch job; it does not tail logs or persist duplicate state between runs. Wazuh is optional and is not connected until the operator configures and validates it. No automatic blocking or source attribution is performed.

## Security considerations

- Keep the decoy in a dedicated isolated segment; do not bridge it to production or the internet.
- Use only fake data and nonfunctional credentials.
- Restrict log permissions and retention because source IPs may be sensitive operational data.
- Treat addresses as unverified indicators and corroborate with approved network telemetry.
- Do not run scans outside the explicitly authorized lab target and window.
