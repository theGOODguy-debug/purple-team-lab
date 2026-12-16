# Attack — Red Team notes & logs

- `run-attack.sh` — the methodology guide (authenticate + set low → token harvest → confirm predictability → predict & replay). Placeholders only; set `TARGET_IP` and run only against your own isolated DVWA.
- **Sanitized logs:** `sample-access-sanitized.log` — Apache `access.log` excerpt from a real run. Two harvesting bursts (repeated POSTs to `/dvwa/vulnerabilities/weak_id/` from one source, `curl` user-agent) followed by one forged-token replay. Real source IP shown as `ATTACKER_IP`. No real IPs, hostnames, or credentials.

> Note for the Blue Team: the default Apache `access.log` does not record the `dvwaSession` cookie value, so the "same token from two IPs" signal needs the cookie added to the Apache `LogFormat` (or app-log ingestion) on a follow-up run. See `../detection/README.md`.
