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
