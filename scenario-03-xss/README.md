# Scenario 03 — Cross-Site Scripting (XSS) (assignment)

**Status:** Wazuh detections and attack coverage implemented ahead of the sanitized logs.

- **Red Team:** AbuGoukh (Kali) — runs the attack and supplies the sanitized logs
- **Purple Team:** ctkqiang — Wazuh (SIEM) + AWS Athena (SQL analysis, not a SIEM)
- **MITRE ATT&CK:** `T1059.007` (Command and Scripting Interpreter: JavaScript)
- **Target:** DVWA on Ubuntu (training target only)

## The weakness
DVWA's **XSS** modules (reflected and stored) echo user input back into the page without proper encoding, so injected JavaScript runs in the victim's browser.

## 🔴 Red Team task (AbuGoukh)
1. Test the reflected XSS module with a simple payload (e.g. `<script>alert(1)</script>`).
2. Test the stored XSS module so the payload persists and fires for other viewers.
3. Try an event-handler variant that survives naive filtering (e.g. `<img src=x onerror=alert(1)>`).
4. **Capture & sanitize logs** — pull the Apache `access.log` / request lines carrying the injected payloads, replace your real source IP with `ATTACKER_IP`, and commit them under `attack/`.

## 🟣 Purple Team task (ctkqiang — Wazuh)
Wazuh is the primary detection and response tool for this scenario. Build and tune Wazuh detections ahead of the Red Team's sanitized logs:
- Match XSS signatures in request parameters and URLs: `<script`, `onerror=`, `onload=`, `javascript:`, `document.cookie`, `alert/prompt/confirm`, URL-encoded, double-encoded, and HTML-entity variants.
- Cover reflected, DOM, header (User-Agent/Referer), stored-endpoint, and successful (HTTP 200) XSS cases, plus ARTEX/Norma User-Agent markers (`artex-enrich/`, `norma/`) and same-source burst activity.
- Watch for stored payloads: access logs do not include POST bodies, so Wazuh rule `100250` flags POST submissions to the stored XSS endpoint and child rule `100251` flags ARTEX/Norma submissions. URL payload rules still catch payloads present in the URL.
- Incident response: Wazuh active response (`custom-xss-ir.py`) records XSS incidents in `/var/ossec/logs/xss-ir.jsonl`, and the native Wazuh Slack integration notifies the IR channel (set the `<hook_url>` in `simulation/wazuh/config/wazuh_cluster/wazuh_manager.conf`).
- Matching Athena SQL queries for offline `alb_logs` analysis live in `detection/`; AWS Athena is a serverless SQL query service over S3, not a SIEM, and is used here only for offline log analysis. Full setup, rules, and run steps are in [`docs/cross_site_scripting.md`](../docs/cross_site_scripting.md); backtest results are in [`TEST_REPORT.md`](TEST_REPORT.md).

![Scenario 03 XSS alerts in Wazuh Discover](../docs/images/poc_xss_wazuh.png)

## Workflow
Red runs the attack and commits sanitized logs → Purple writes the rules → Red re-runs so Purple can confirm the alert fires and tune it → map to MITRE `T1059.007` and document.

See `Scenario-3-XSS-Detection.pdf` for the existing detection write-up. All IPs are placeholders — training targets only.
