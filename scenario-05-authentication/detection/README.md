# Scenario 05 — Authentication / Weak Session IDs: Detection (Wazuh)

**Owner: Renan ([ti-renan-security](https://github.com/ti-renan-security)) — Blue Team.**
Build the Wazuh rules from the Red Team's sanitized logs (added under `../attack/`). Two signals to correlate from the Apache access log (plus session/cookie telemetry where available).

## 1. Token harvesting
Signature: a burst of requests to the weak session-id endpoint from one source IP in a short window.
- Rule idea: more than ~10 requests to `/vulnerabilities/weak_id/` from the same srcip within 30s.
- Often paired with a scripting user-agent (`curl`, `python-requests`, `wget`).

## 2. Session reuse / hijack
Signature: the **same session token used from two different source IPs**, or a session token that was never issued to that client.
- Needs the `dvwaSession` / `PHPSESSID` cookie logged (add it to the Apache `LogFormat`, or ingest app logs).
- Rule idea: alert when one session id appears with two distinct srcip values, or when a session id is presented that the app did not issue.
- Supporting signal: an authenticated request arriving straight after a harvesting burst, with no prior successful login for that session.

## Hardening note (for the write-up)
Real fix is server-side: use the framework's CSPRNG-backed session ids, rotate the id on login, and bind the session to additional context. DVWA's low level exists to demonstrate the weakness.

Sanitized sample logs will be added by the Red Team under `../attack/` (IPs anonymized).


---

## Blue Team Implementation and Validation

**Analyst:** Renan Souza (@ti-renan-security)  
**Validation date:** December 20, 2026  
**Platform:** Wazuh SIEM  
**Environment:** Controlled DVWA Lab

### Implementation Status

| Detection Objective | Status |
|---|---|
| Token Harvesting | Validated through controlled log replay |
| Session Reuse / Hijack | Pending additional telemetry |

### Implemented Detection Rules

| Rule ID | Level | Description |
|---|---|---|
| 100400 | 3 | Weak session ID endpoint accessed |
| 100401 | 10 | Possible session token harvesting |

The correlation rule monitors repeated requests from
the same source IP within a 30-second window,
with a configured frequency of 11 events.

### Validation Results

- Total indexed alerts: 12
- Base detection alerts: 11
- Correlated Level 10 alerts: 1
- Sanitized source IP: 192.0.2.10
- HTTP method: POST
- Decoder: web-accesslog

The controlled test successfully generated a
high-severity correlation alert.

### MITRE ATT&CK Context

- T1539 - Steal Web Session Cookie
- T1550.004 - Web Session Cookie

These techniques provide context for the scenario.
The current detection identifies suspicious behavior,
not confirmed cookie theft or session hijacking.

### Technical Documentation

- [Wazuh Detection Rules](wazuh_rules.xml)
- [Technical Test Report](TEST_REPORT.md)
- [Evidence Directory](evidence/README.md)

### Detection Evidence

#### Evidence 01 - High-Severity Alert

![Token Harvesting Alert](evidence/01-token-harvesting-alert.webp)

#### Evidence 02 - Detailed Event Analysis

![Alert Details](evidence/02-alert-details.webp)

#### Evidence 03 - Event Correlation

![Event Correlation](evidence/03-event-correlation.webp)

### Next Steps

- Validate against the Red Team's sanitized logs.
- Evaluate false positives and threshold boundaries.
- Develop session reuse detection.
- Implement privacy-preserving session telemetry.
- Avoid collecting raw authentication cookies.
- Expand network and endpoint event correlation.

---

**Blue Team Contributor:** Renan Souza  
Detection Engineering | Threat Hunting | Purple Team

