# SOC investigation playbook

Use this workflow for CanaryTrap alerts. Follow local incident handling procedures and authorization rules; this playbook does not assign intent based on an IP address.

## 1. Validate the observation

1. Record the alert ID, timestamp, source/destination, service, detection rule, and simulated/live provenance.
2. Open the selected event and inspect normalized fields and retained raw input.
3. Confirm sensor health, host time, OpenCanary version, and whether the record is complete.
4. If the record is synthetic, malformed, or missing key context, do not report it as live activity.

## 2. Establish authorization and asset context

1. Check lab schedules, change tickets, vulnerability-management windows, and approved test sources.
2. Resolve the source address using authoritative DHCP, VPN, network access, and asset inventory records for the event time.
3. Treat NAT, shared workstations, and address reuse as attribution limitations.
4. Contact the source system owner through established processes when appropriate.

## 3. Correlate and scope

1. Review nearby OpenCanary events and identify the service sequence and frequency.
2. Correlate with approved firewall/NetFlow, DNS, endpoint, and Wazuh telemetry.
3. Distinguish a single service interaction, repeated interaction, multi-service discovery, and an explicit OpenCanary scan report.
4. Determine whether other hosts or services were contacted; this demo only models the decoy event stream.

## 4. Respond and document

1. Escalate according to local severity and incident criteria.
2. Preserve relevant logs and timestamps using approved retention procedures.
3. Do not automatically block or retaliate against the source; any containment requires human review and authorization.
4. Document evidence, uncertainties, false-positive assessment, owner contact, disposition, and follow-up.
5. Tune lab thresholds only after documenting the expected benign activity.

## Rule-oriented guidance

- **DET-001:** Confirm that the decoy interaction is expected and identify which emulated service responded.
- **DET-002:** Validate distinct events and time window; repeated attempts alone do not establish maliciousness.
- **DET-003:** Review service diversity and event sequence; corroborate with independent network telemetry.
- **DET-004:** Confirm the OpenCanary scan event/module output and compare with authorized scan schedules.

If Wazuh is not explicitly configured and verified, investigate from the local processor/dashboard only; do not imply SIEM receipt.
