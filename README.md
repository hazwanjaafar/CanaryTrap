# CanaryTrap

CanaryTrap is a small, beginner-friendly deception detection lab. It demonstrates how a decoy HR file server can surface internal reconnaissance and service interactions, how Python can normalize and correlate those events, and how alerts can optionally be collected by Wazuh.

[Project repository](https://github.com/hazwanjaafar/CanaryTrap)

![CanaryTrap project overview](assets/canarytrap-project-overview.png)

> **Safety and data note:** This is an educational example for an isolated, explicitly authorized lab. Never put real HR data, real credentials, production services, or exposed public-facing services on the decoy. Source addresses are unverified indicators, not proof of a user's identity or intent. CanaryTrap does not block or otherwise respond to source addresses.

## Learning objectives

- Deploy an isolated OpenCanary sensor with HTTP, SSH, FTP, and optionally SMB emulation.
- Distinguish a decoy service interaction from a portscan event.
- Parse JSON Lines telemetry, preserve malformed records, and normalize common event fields.
- Apply four small, explainable detection rules and suppress duplicate event inputs.
- Review events in a local Flask dashboard and optionally forward alerts to Wazuh.
- Practice a repeatable, evidence-led SOC investigation.

## Architecture

Example-only addresses (change these to match an isolated lab):

| Component | Example address / name | Purpose |
|---|---|---|
| Internal lab | `192.168.1.0/24` | Private, segmented practice network |
| Test workstation | `192.168.1.25` | Authorized test activity only |
| Wazuh | `192.168.1.100` | Optional manager / SIEM |
| Decoy server | `192.168.1.150`, `HR-FILE-SERVER` | Ubuntu Server running OpenCanary |
| Python processor and dashboard | Local host or decoy host | Normalize, detect, and display events |
| SOC analyst | — | Validate, investigate, and document alerts |

Flow: **Test workstation → Decoy server → OpenCanary → Python processor → optional Wazuh → SOC analyst**. See [docs/architecture.md](docs/architecture.md).

## Technology

- Python 3.9+
- Flask 3.x for the local dashboard
- JSON / JSON Lines for event and alert data
- OpenCanary and Wazuh are optional external lab components
- `unittest`-compatible tests (pytest is convenient but not required)

## Install and run the local demo

From the project directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`. The dashboard binds to loopback only. Its bundled sample is synthetic, marked as such, and requires no OpenCanary, Wazuh, or internet access. To regenerate it:

```bash
python -m simulation.generate_events
```

To process an OpenCanary JSON Lines file and append derived detection alerts:

```bash
python -m detection.processor /path/to/opencanary.log --output ./wazuh_alerts.jsonl
```

Input must be one JSON event per line. Malformed lines are retained as parse-error records and do not produce service alerts. The processor uses in-memory duplicate suppression for a single run; repeated scheduled runs will re-evaluate the file. For a live tail or durable cross-run checkpointing, add a state store before operational use. The dashboard reads `sample-events/sample_events.json` by default; it does not claim to be connected to OpenCanary or Wazuh.

## Deploy OpenCanary (optional)

See the step-by-step [lab deployment guide](docs/lab-deployment.md). In summary:

1. Build an isolated virtual network and assign the decoy a reserved lab address.
2. Install OpenCanary in a Python virtual environment on Ubuntu Server.
3. Configure only the emulated services required for the lesson, with JSON logging.
4. Enable portscan detection only if supported by the installed version and lab network design.
5. Restrict access to the isolated test workstation and management systems.
6. Validate that the JSON log contains the expected fields before passing it to the processor.

OpenCanary versions differ in available modules and configuration keys. Start from the configuration emitted by the installed version (`opencanaryd --copyconfig`) and consult its documentation. SMB support is version/configuration dependent and may require additional software or network setup; do not assume it is available. Do not copy a sample configuration into a production host.

## Detection rules

| ID | Purpose | Default severity |
|---|---|---|
| DET-001 | Any interaction with a decoy service | Medium; low if key context is missing |
| DET-002 | Same source produces at least 3 events in 5 minutes | Medium |
| DET-003 | Same source reaches at least 2 decoy services in 5 minutes | High |
| DET-004 | OpenCanary reports portscan activity | High |

These are educational starting points, not universally calibrated SOC severities. Full fields, logic, false positives, and investigation steps are in [docs/detection-rules.md](docs/detection-rules.md).

## Optional Wazuh integration

CanaryTrap can append derived alert objects as JSON Lines. To use Wazuh:

1. Run the processor with an output path readable by a Wazuh agent, for example `/var/log/canarytrap/alerts.jsonl`.
2. Add the `localfile` JSON block from `wazuh/agent-config.xml` to the decoy's Wazuh agent `ossec.conf`.
3. Install `wazuh/rules/canary_rules.xml` on the Wazuh manager in its local rules directory.
4. Validate the rules with the Wazuh rules test utility, restart/reload the manager as appropriate, and confirm events reach the manager.
5. Run the processor on synthetic or authorized lab records and verify alert IDs in Wazuh.

The integration is **not configured or connected by default**. JSONL output and example configuration alone do not prove ingestion. Follow [docs/lab-deployment.md](docs/lab-deployment.md) and [docs/test-cases.md](docs/test-cases.md) to verify it. Never add credentials or secrets to this repository.

## Tests

```bash
python -m unittest discover -s tests -v
```

Tests cover JSON/JSONL parsing, OpenCanary field aliases, missing fields, malformed records, each detection, and duplicate handling.

## Project layout

```text
app.py                       Flask dashboard
config.py                    Local paths and detection thresholds
assets/                      Project overview graphic
detection/                   Parser, normalizer, rules, CLI processor
integrations/wazuh.py        Optional alert JSONL writer
simulation/                  Synthetic event generation
sample-events/               Bundled offline demonstration data
dashboard/                   Flask template and local CSS
wazuh/                       Example agent config and manager rules
docs/                        Architecture, rules, playbook, deployment, tests
tests/                       Focused unit tests
```

## Troubleshooting

- **Flask import fails:** activate the virtual environment and install `requirements.txt`.
- **Dashboard shows zero events:** check that `sample-events/sample_events.json` exists and is valid JSON.
- **Processor reports no alerts:** confirm input is JSON Lines, not a JSON array, and that each non-malformed event has a service/port or recognized fields.
- **DET-004 does not fire:** OpenCanary portscan module output is version-dependent; normalize its actual log type in `detection/event_normaliser.py` after validating a sanitized event sample.
- **Wazuh shows no alert:** check agent file permissions/path, agent connectivity, manager rule syntax, and the Wazuh agent/manager logs; test one alert with the Wazuh rules utility.
- **SMB module unavailable:** use a supported OpenCanary version/configuration or leave SMB disabled. Do not install a real file-sharing service as a substitute on the decoy.

## Limitations

- Thresholds and service-port mapping are illustrative and should be calibrated to the lab.
- Duplicate suppression is in-memory and scoped to one processor run; no durable cursor/state database is included.
- No live tailing, blocking, enrichment, authentication, user management, TLS termination, or production hardening is included.
- Sample timestamps and addresses are synthetic. Detection and dashboard output are not evidence of real network activity.
- OpenCanary event IDs, fields, portscan support, and SMB support vary by release and configuration.
- Wazuh examples require manual installation and validation; no connection is made automatically.

## Future improvements

Add durable processing checkpoints, configurable thresholds via environment variables, schema/version-aware OpenCanary adapters, dashboard filters and exports, and an integration test in a disposable isolated Wazuh lab.

More detail: [architecture](docs/architecture.md), [detection rules](docs/detection-rules.md), [investigation playbook](docs/investigation-playbook.md), [deployment](docs/lab-deployment.md), and [test cases](docs/test-cases.md).
