# Scenario 04 — Broken Access Control: Detection (Wazuh)

Two patterns to detect from the Apache access log.

## 1. Path traversal / File Inclusion
Signature: request URI or query parameter contains `../`, `..%2f`, `etc/passwd`, or `php://filter`.
- URL-decode first (traversal is often `..%2f`).
- Rule idea: match a `page=` parameter containing `../` or `/etc/passwd`.

## 2. Forced browsing (directory enumeration)
Signature: a burst of 404s from one source IP in a short window, often with a scanner user-agent.
- Threshold rule: e.g. more than 50 `404` from the same srcip within 60s.
- Also flag known scanner user-agents: `gobuster`, `dirb`, `ffuf`, `nikto`, `wfuzz`.

See `../attack/sample-access-sanitized.log` for sample log lines (attacker IP anonymized).
