# Scenario 03 — Cross-Site Scripting (XSS) (assignment)

**Status: open assignment.** Brief for both teams.

- **Red Team:** AbuGoukh (Kali) — runs the attack and supplies the sanitized logs
- **Blue Team:** ctkqiang — Wazuh + Suricata
- **MITRE ATT&CK:** `T1059.007` (Command and Scripting Interpreter: JavaScript)
- **Target:** DVWA on Ubuntu (training target only)

## The weakness
DVWA's **XSS** modules (reflected and stored) echo user input back into the page without proper encoding, so injected JavaScript runs in the victim's browser.

## 🔴 Red Team task (AbuGoukh)
1. Test the reflected XSS module with a simple payload (e.g. `<script>alert(1)</script>`).
2. Test the stored XSS module so the payload persists and fires for other viewers.
3. Try an event-handler variant that survives naive filtering (e.g. `<img src=x onerror=alert(1)>`).
4. **Capture & sanitize logs** — pull the Apache `access.log` / request lines carrying the injected payloads, replace your real source IP with `ATTACKER_IP`, and commit them under `attack/`.

## 🔵 Blue Team task (ctkqiang — Wazuh + Suricata)
Build and tune detections from the Red Team's sanitized logs:
- Match XSS signatures in request parameters: `<script`, `onerror=`, `onload=`, `javascript:`, URL/HTML-encoded variants — URL-decode first.
- A Suricata rule on the HTTP request body/URI complements a Wazuh decoder/rule on the access log.
- Watch for stored payloads: the injection request plus later responses that serve it back.

## Workflow
Red runs the attack and commits sanitized logs → Blue writes the rules → Red re-runs so Blue can confirm the alert fires and tune it → map to MITRE `T1059.007` and document.

See `Scenario-3-XSS-Detection.pdf` for the existing detection write-up. All IPs are placeholders — training targets only.
