
# Scenario 05 — Token Harvesting | Wazuh Detection Report

## 1. Project Information

- Project: Purple Team Lab
- Scenario: 05 — Authentication / Weak Session IDs
- Blue Team Analyst: Renan Souza
- Validation Date: December 20, 2026
- Environment: Controlled DVWA Lab
- SIEM: Wazuh
- Status: Initial Detection Validated

## 2. Detection Objective

The objective of this scenario is to detect potential session
token harvesting by identifying repeated HTTP requests to
the DVWA Weak Session IDs endpoint.

The detection focuses on suspicious request frequency
originating from the same source IP address.

## 3. Detection Engineering

Two custom Wazuh rules were developed:

| Rule ID | Severity | Description |
|---|---|---|
| 100400 | Level 3 | Weak session ID endpoint access |
| 100401 | Level 10 | Potential session token harvesting |

### Rule 100400 — Base Detection

Identifies requests targeting the following endpoint:

`/dvwa/vulnerabilities/weak_id/`

### Rule 100401 — Correlation Detection

Correlates repeated endpoint access events from the same
source IP address.

- Frequency: 11 events
- Timeframe: 30 seconds
- Severity: Level 10
- Correlation: Same source IP

Detection rules: [wazuh_rules.xml](wazuh_rules.xml)

## 4. Testing Methodology

The detection was evaluated using sanitized Apache access
logs in a controlled laboratory environment.

The validation process included:

1. Custom Wazuh rule configuration.
2. Rule validation using Wazuh Logtest.
3. Replay of sanitized HTTP access logs.
4. Alert ingestion and indexing.
5. Investigation using Wazuh Threat Hunting.
6. Verification of correlated security alerts.

## 5. Test Results

| Parameter | Observed Result |
|---|---|
| Source IP | 192.0.2.10 |
| HTTP Method | POST |
| Total Events | 12 |
| Rule 100400 Alerts | 11 |
| Rule 100401 Alerts | 1 |
| Correlated Alert Severity | Level 10 |
| Decoder | web-accesslog |
| Detection Result | Successful |

The correlation rule generated a high-severity alert
during the controlled test.

## 6. MITRE ATT&CK Mapping

| Technique ID | Technique |
|---|---|
| T1539 | Steal Web Session Cookie |
| T1550.004 | Web Session Cookie |

These techniques provide context for the simulated
scenario. The implemented detection identifies suspicious
behavior associated with potential token harvesting.

It does not independently confirm successful session
cookie theft or session hijacking.

## 7. Evidence

Three sanitized screenshots were published to document
the controlled Wazuh detection validation.

| Evidence | Description |
|---|---|
| [01 - Token Harvesting Alert](evidence/01-token-harvesting-alert.webp) | Rule 100401, Level 10 alert |
| [02 - Alert Details](evidence/02-alert-details.webp) | Apache access log and event details |
| [03 - Event Correlation](evidence/03-event-correlation.webp) | 12 indexed alerts in Wazuh Threat Hunting |

### Evidence Summary

The controlled replay generated:

- 11 alerts from rule 100400 (Level 3).
- 1 correlated alert from rule 100401 (Level 10).
- 12 indexed alerts in total.

The evidence confirms successful detection of suspicious
repeated requests to the DVWA Weak Session IDs endpoint.

The screenshots do not demonstrate successful session
hijacking or provide visual evidence of Wazuh Logtest.

Session reuse detection remains a future objective.

## 8. Detection Limitations

- Legitimate repeated requests may generate false positives.
- Distributed or low-frequency activity may evade detection.
- Standard access logs do not confirm session token theft.
- Session reuse detection requires additional telemetry.
- Raw authentication cookies should not be collected.

## 9. Next Steps

- Validate detection against Red Team laboratory activity.
- Evaluate false positives and threshold boundaries.
- Improve correlation and detection coverage.
- Investigate session reuse detection.
- Correlate network and application security telemetry.

## 10. Conclusion

The initial detection objective was successfully validated
through controlled log replay.

The custom Wazuh rules demonstrated the ability to identify
repeated access to the vulnerable endpoint and generate
a correlated security alert.

Further validation is required to establish detection
effectiveness against live laboratory activity and
additional authentication attack scenarios.

---

Developed by Renan Souza

Blue Team | Detection Engineering | Purple Team Lab
