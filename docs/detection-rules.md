# Detection rule reference

Rules operate on normalized events. Default correlation settings are three events and two distinct services within 300 seconds. A missing or unparseable timestamp prevents correlation; the single-event DET-001 remains visible with reduced severity when context is incomplete.

## DET-001 — Connection to decoy service

- **Objective:** Detect any interaction with an emulated decoy service.
- **Required fields:** A parsed event; service or destination port improves context. Source and timestamp are strongly recommended but not required to record the interaction.
- **Logic:** Emit an alert for each new, non-malformed normalized event. Duplicate normalized input is suppressed within the current engine run.
- **Severity:** Medium; reduced to low when source or timestamp is unavailable.
- **Possible false positives:** Authorized validation, inventory tools, health checks, security scanning, or a mistakenly configured internal client.
- **Investigation:** Validate event time and service; correlate source with DHCP/VPN/endpoint records; check change windows and approved test plans; review adjacent events; preserve the raw record. Do not infer identity or intent from an IP address alone.

## DET-002 — Repeated connections from the same source

- **Objective:** Identify repeated interaction that may indicate probing or scripted access.
- **Required fields:** Source IP and parseable timestamp.
- **Logic:** Alert once each new event brings the same source's event count within the configured ±300-second event-time window to at least 3. This is a simple educational threshold and may emit multiple alerts after threshold crossing.
- **Severity:** Medium.
- **Possible false positives:** Authorized testing, retrying clients, repeated browser requests, or monitoring misconfiguration.
- **Investigation:** Determine whether the events are distinct and time-consistent; identify the source asset through authoritative asset/network logs; inspect services and adjacent network telemetry; confirm authorization with the system owner.

## DET-003 — Multiple decoy services accessed by one source

- **Objective:** Highlight a source touching several decoy service types, which may represent service discovery.
- **Required fields:** Source IP, parseable timestamp, and service for each event.
- **Logic:** Within the same 300-second window, count distinct known service names for the source; alert at two or more.
- **Severity:** High for the lab's decoy context; tune to local triage policy.
- **Possible false positives:** Authorized broad validation or a scanner explicitly approved for the lab.
- **Investigation:** Review event order, ports, and timing; verify source ownership and approved activity; correlate with firewall/flow and endpoint telemetry; check whether the source contacted other assets. A multi-service alert is not proof of compromise.

## DET-004 — OpenCanary portscan activity

- **Objective:** Make explicit OpenCanary-reported scan observations distinguishable from ordinary service interactions.
- **Required fields:** A parsed event whose normalized event type is `portscan`; source is useful for triage.
- **Logic:** Emit an alert when OpenCanary identifies a portscan event (the normalizer recognizes textual scan labels and the example log type `9001`).
- **Severity:** High.
- **Possible false positives:** Authorized Nmap or vulnerability-management checks, depending on OpenCanary's module behavior and configuration.
- **Investigation:** Confirm the sensor version and event schema; validate that the module emitted a scan event rather than a single connection; check test authorization and timing; corroborate with network flow or firewall records. Do not confuse multiple service interactions with a scan alert.

## Tuning notes

Thresholds are in `config.py` for the dashboard. The processor currently instantiates defaults in `detection/processor.py`; update both deliberately if tuning. Timestamp correlation uses ISO 8601 parsing and absolute time distance; records without valid times are excluded from windows. This reference is intentionally simple; production use needs durable state, documented time boundaries, tuning, and review.
