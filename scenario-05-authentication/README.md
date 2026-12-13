# Scenario 05 — Authentication: Weak Session IDs (assignment)

**Status: open assignment — not yet solved.** This is the brief for both teams.

- **Red Team:** AbuGoukh (Kali) — runs the attack and supplies the sanitized logs
- **Blue Team:** Renan ([ti-renan-security](https://github.com/ti-renan-security)) — builds the Wazuh detections
- **Target:** DVWA on Ubuntu (training target only)

## The weakness
DVWA's **Weak Session IDs** module issues session tokens that are **predictable** (a simple incrementing counter at the low security level, and other weak patterns higher up). This is an authentication weakness distinct from Scenario 01's login brute force: instead of guessing a password, the attacker **predicts a valid session token and replays it to ride an authenticated session** (session prediction / hijack). No passwords are guessed.

## 🔴 Red Team task (AbuGoukh)
1. **Harvest tokens** — repeatedly ask the app to generate a new session id and record each `dvwaSession` value returned in `Set-Cookie`.
2. **Confirm predictability** — show the harvested values follow an obvious pattern (e.g. `1, 2, 3, …`), so the next valid value can be guessed.
3. **Predict & replay** — craft a request carrying the forged `dvwaSession` cookie to reach an authenticated page without any password, impersonating a legitimate user.
4. **Capture & sanitize logs** — pull the Apache `access.log` lines the attack produced, replace your real source IP with `ATTACKER_IP` (and the victim's with `VICTIM_IP`), and commit them under `attack/` for the Blue Team.

See `attack/run-attack.sh` for the methodology (set `TARGET_IP`; placeholders only, run only against your own isolated DVWA).

## 🔵 Blue Team task (Renan)
Build and tune **Wazuh** detections for this scenario from the Red Team's sanitized logs. See `detection/README.md` for the signals to cover and starting ideas.

## Workflow
Red runs the attack and commits the sanitized logs → Renan writes the Wazuh rules → Red re-runs so Renan can confirm the alerts fire and tune them → map to MITRE ATT&CK and document together.

All IPs and tokens are placeholders. Training targets only — no real infrastructure details.
