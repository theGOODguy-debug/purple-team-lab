
# Scenario 05 — Detection Evidence

## Overview

This directory contains supporting evidence for the
Wazuh detection engineering and validation process
conducted on December 20, 2026.

## Evidence Index

| Evidence | Description |
|---|---|
| [01](01-token-harvesting-alert.webp) | Rule 100401 - Level 10 alert |
| [02](02-alert-details.webp) | Detailed event and Apache access log |
| [03](03-event-correlation.webp) | Threat Hunting - 12 indexed alerts |

## Environment

- Platform: Wazuh
- Application: DVWA
- Scenario: Authentication / Weak Session IDs
- Blue Team Analyst: Renan Souza

## References

- [Detection Rules](../wazuh_rules.xml)
- [Technical Test Report](../TEST_REPORT.md)

All evidence must be sanitized before publication.
