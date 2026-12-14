# Scenario 04 — Broken Access Control

- **Red Team:** AbuGoukh (Kali — curl + gobuster)
- **Blue Team:** Dhevasri, Meeerow (Wazuh detections)
- **Target:** DVWA on Ubuntu (training target only)

## Techniques
Two Broken Access Control patterns that are practical on DVWA:

1. **Path traversal / File Inclusion** — `../` sequences in the `page` parameter to reach files outside the web root (e.g. `/etc/passwd`).
2. **Forced browsing (directory enumeration)** — guessing hidden paths/files with a wordlist scanner.

> This replaces an earlier idea of numeric-ID (IDOR) enumeration, which is not the practical pattern on this DVWA setup.

## Reproduce
See `attack/run-attack.sh` (set `TARGET_IP` to your target). It produces the access-log patterns shown in `attack/sample-access-sanitized.log`.

## Detection
See `detection/README.md` for the Wazuh guidance.

All IPs are placeholders. Training targets only — no real infrastructure details.
