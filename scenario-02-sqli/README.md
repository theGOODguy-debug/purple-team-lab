# Scenario 02 — SQL Injection (assignment)

**Status: open assignment.** Brief for both teams.

- **Red Team:** AbuGoukh (Kali) — runs the attack and supplies the sanitized logs
- **Blue Team:** fai — Splunk / Sentinel
- **MITRE ATT&CK:** `T1190` (Exploit Public-Facing Application)
- **Target:** DVWA on Ubuntu (training target only)

## The weakness
DVWA's **SQL Injection** module builds SQL queries from unsanitized user input, so crafted input can change the query and read data it shouldn't.

## 🔴 Red Team task (AbuGoukh)
1. Use the DVWA SQLi module and confirm injection with a basic test (e.g. `1' OR '1'='1`).
2. Extract data with `UNION SELECT` payloads (database/user, then table/column data); optionally automate with `sqlmap` against your own target.
3. Note which payloads returned data.
4. **Capture & sanitize logs** — pull the Apache `access.log` lines showing the injected query parameters, replace your real source IP with `ATTACKER_IP`, and commit them under `attack/`.

## 🔵 Blue Team task (fai — Splunk / Sentinel)
Build and tune detections from the Red Team's sanitized logs:
- Match SQLi signatures in query parameters: `UNION SELECT`, `' OR '1'='1`, `information_schema`, `--`, `/*`, URL-encoded variants.
- Flag scanner user-agents (`sqlmap`) and a burst of 200s with injection patterns from one source IP.
- Implement as a search/analytic rule in Splunk or Sentinel.

## Workflow
Red runs the attack and commits sanitized logs → Blue writes the rules → Red re-runs so Blue can confirm the alert fires and tune it → map to MITRE `T1190` and document.

See `Scenario-2-RedTeam-Playbook.pdf` and `Scenario-2-SQLi-Detection.pdf` for the existing write-ups. All IPs are placeholders — training targets only.
