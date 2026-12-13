# Scenario 01 — Login Brute Force (assignment)

**Status: open assignment.** Brief for both teams.

- **Red Team:** AbuGoukh (Kali) — runs the attack and supplies the sanitized logs
- **Blue Team:** akrmrdnnn — Wazuh + Snort
- **MITRE ATT&CK:** `T1110` (Brute Force)
- **Target:** DVWA on Ubuntu (training target only)

## The weakness
DVWA's **Brute Force** login has no rate limiting or account lockout, so an attacker can try many username/password combinations until one works.

## 🔴 Red Team task (AbuGoukh)
1. Pick the DVWA Brute Force module and a target username (e.g. `admin`).
2. Run an automated password guess with a wordlist — e.g. Hydra, or Burp Intruder — against the login endpoint.
3. Confirm a successful login once the right password is found.
4. **Capture & sanitize logs** — pull the Apache `access.log` lines (the burst of login POSTs + the final success) the attack produced, replace your real source IP with `ATTACKER_IP`, and commit them under `attack/`.

## 🔵 Blue Team task (akrmrdnnn — Wazuh + Snort)
Build and tune detections from the Red Team's sanitized logs:
- **Threshold rule:** many failed logins / rapid POSTs to the login endpoint from one source IP in a short window (e.g. > 20 in 60s).
- Flag a success that immediately follows a failed-login burst from the same IP.
- A Snort/IDS signature for repeated login attempts is a good complement to the Wazuh rule.

## Workflow
Red runs the attack and commits sanitized logs → Blue writes the rules → Red re-runs so Blue can confirm the alert fires and tune it → map to MITRE `T1110` and document.

See `Scenario-1-BruteForce-Detection.pdf` for the existing detection write-up. All IPs are placeholders — training targets only.
