# Scenario 07 — SSRF: Detection (Wazuh)

**Owner: open — Blue Team.**
Build the detections from the Red Team's sanitized logs (added under `../attack/`). Catch the attack from two vantage points and correlate them.

## 1. Request in (web access log)
Signature: a `page=` / `url=` / `dest=` / `uri=` / `host=` parameter whose value points at an internal or metadata target.
- Loopback: `127.0.0.1`, `localhost`, `[::1]`, `0.0.0.0`, `127.1`
- RFC1918: `10.x`, `192.168.x`, `172.16–31.x`
- Link-local / metadata: `169.254.169.254`, `metadata.google.internal`
- Obfuscated: decimal IPs (`2130706433`, `2852039166`), octal/hex, `@`-in-authority
- Rule ideas: alert on any internal/loopback target (medium), alert **high** on the metadata IP (credential-theft risk), and correlate ~8+ distinct internal targets from one srcip in 60s as **SSRF scanning**.
- Often paired with a scripting user-agent (`curl`, `python-requests`, `wget`).

## 2. Request out (server behavior) — the stronger signal
Signature: the **web-service process itself** opens an outbound connection to `169.254.169.254` or an internal range it never normally contacts. Hard to evade with URL obfuscation.
- Host firewall / auditd (`connect` syscall) / Sysmon-for-Linux on the DVWA host, filtered to the web user (`www-data`).
- Egress firewall: explicit **deny + log** for `169.254.169.254/32` and unneeded internal ranges — a hit is high-fidelity SSRF.
- `auditd` starter: `-a always,exit -F arch=b64 -S connect -F auid!=0 -F key=ssrf_egress`

## Starter rules
`wazuh_rules.xml` ships four starter rules (access-log side):
| Rule ID | Level | Fires on |
|---------|-------|----------|
| 100700 | 6 | `page=`/`url=` targeting loopback / RFC1918 |
| 100701 | 13 | `page=`/`url=` targeting cloud metadata (`169.254.169.254` / `metadata.google.internal`) |
| 100702 | 8 | obfuscated internal address (decimal / hex / `@`-authority) |
| 100703 | 12 | correlation: 8+ internal-target fetches from one srcip in 60s (SSRF scanning) |

Validate against the sanitized sample:
```bash
cat ../attack/sample-access-sanitized.log | /var/ossec/bin/wazuh-logtest
```
Expect 100701 (level 13) on the `169.254.169.254` lines, 100700 on the RFC1918/loopback lines, 100702 on the decimal-IP lines, and 100703 once enough internal-target lines from `ATTACKER_IP` fall inside the window.

> Tuning: if the app legitimately fetches URLs, allow-list the expected destination hosts first and keep the high-severity alert scoped to internal/metadata targets. Confirm `<field name="url">` matches your decoder output with `wazuh-logtest` — on some setups the `page=` value is in the full request line rather than a decoded `url` field.

## Notes from the real capture (2026-12-25)
Observed on a live local DVWA — fold these into tuning:
- **Status code is not a usable signal.** Every `fi` SSRF request returned
  **HTTP 200** (the app renders the page; the failed server-side `include()` is
  a PHP *warning*). Do **not** gate on 4xx/5xx — key on the `page=` value and on
  request-out telemetry.
- **Payloads are URL-encoded** in the access log (`?page=http%3A%2F%2F...`). The
  target IP literals survive encoding (`127.0.0.1`, `169.254.169.254`,
  `2130706433`), so rules `100700`/`100701`/`100702` still match; but `[::1]`
  appears as `%5B%3A%3A1%5D`, so match it encoded (or URL-decode in the decoder).
- **Request-out was the real proof** (`error.log`): `include(...): Connection
  refused` / `Connection timed out` / `getaddrinfo ... failed`, and the attacker
  canary logged the inbound `GET /ssrf-canary`. Ship the egress/`error.log`
  detection alongside the access-log rules — it is what actually confirmed SSRF.
- The server's own SSRF loopback fetch shows up as a separate access-log line
  with User-Agent `"-"` (here `GET /` → self-fetch). Useful corroboration.

## Hardening note (for the write-up)
Real fix is server-side: deny by default + allow-list fetch destinations by host **and** resolved IP (re-validate each redirect hop), block link-local/RFC1918 at the HTTP client and egress firewall, normalize URLs before validating, disable unneeded schemes, and enforce IMDSv2 with least-privilege instance roles.

Sanitized sample logs are under `../attack/` (IPs anonymized). All IPs and tokens are placeholders. Training targets only.
