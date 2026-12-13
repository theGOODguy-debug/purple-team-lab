# Scenario 05 — Authentication: Weak Session IDs

- **Red Team:** AbuGoukh (Kali — curl + a short predict/replay script)
- **Blue Team:** *open* (Wazuh)
- **Target:** DVWA on Ubuntu (training target only)

## Technique
DVWA's **Weak Session IDs** module issues session tokens that are **predictable** (a simple incrementing counter at the low security level, and other weak patterns at higher levels). This is an authentication weakness distinct from Scenario 01's login brute force: instead of guessing a password, the attacker **predicts a valid session token and replays it to ride an authenticated session** (session prediction / hijack).

Steps:

1. **Harvest tokens** — repeatedly ask the app to generate a new session id and record each `dvwaSession` value returned in `Set-Cookie`.
2. **Confirm predictability** — show the harvested values follow an obvious pattern (e.g. `1, 2, 3, …`), so the next valid value can be guessed.
3. **Predict & replay** — craft a request carrying the forged `dvwaSession` cookie to reach an authenticated page without any password, impersonating a legitimate user.

> This is session-token prediction, **not** credential brute force (Scenario 01). No passwords are guessed.

## Reproduce
See `attack/run-attack.sh` (set `TARGET_IP` to your target). It produces the access-log patterns shown in `attack/sample-access-sanitized.log`. Methodology/scaffolding only — run it against your own isolated DVWA target.

## Detection
See `detection/README.md` for the Wazuh guidance.

All IPs and tokens are placeholders. Training targets only — no real infrastructure details.
