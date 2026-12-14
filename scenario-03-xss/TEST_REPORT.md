# Scenario 03 — XSS Detection Test Report

- **Date:** 2026-12-15 (local); test run logs in UTC 2026-12-14 16:29–16:32
- **Branch:** `ctkqiang/scenario-03-xss-wazuh-suricata`
- **Environment:** macOS arm64, Colima 4 CPU / 8 GiB / 50 GiB (VZ + virtiofs), Wazuh 4.14.8 single-node (manager, indexer, dashboard), DVWA (`vulnerables/web-dvwa:latest`, linux/amd64 emulation)
- **Result:** Wazuh rule matrix 40/40, live `make attack` 31/31 alerts, live `make attack ARGS=--artex` 31/31 alerts, baseline requests 0 alerts, active response 62/62 incidents recorded, Athena SQL parse 6/6 and regex simulation 38/38

## 1. Environment checks

```bash
cd scenario-03-xss/simulation
make run
make status
```

- All four containers Up: manager, indexer, dashboard (`:443`), DVWA (`:8080`)
- `wazuh-analysisd -t` returned 0
- Rules mounted under `/var/ossec/etc/rules/`: `xss_detection_wazuh.xml`, `xss_dom_wazuh.xml`, `xss_header_wazuh.xml`, `xss_encoded_wazuh.xml`, `xss_success_wazuh.xml`, `xss_stored_wazuh.xml`
- Active response script mounted and executable: `/var/ossec/active-response/bin/custom-xss-ir.py`
- Wazuh Slack integration enabled (`wazuh-integratord: Enabling integration for: 'slack'`)

## 2. Wazuh rule matrix (wazuh-logtest)

40 synthetic Apache combined and ALB access log entries were sent through `/var/ossec/bin/wazuh-logtest`.

| Rule | Cases tested | Expected | Result |
|---|---|---|---|
| `100200` | XSS URL, Apache + ALB, HTTP 302 | alert 100200 | PASS |
| `100201` | Base XSS + `artex-enrich/` / `norma/` UA, non-200 | alert 100201 | PASS |
| `100202` | Same-IP burst (live attack below) | alert 100202 | PASS |
| `100210` | DOM sinks (`document.write`, `innerHTML`, `location.hash`, `eval(atob(...))`) | alert 100210 | PASS |
| `100211` | DOM sink + ARTEX/Norma UA (Apache/ALB) | alert 100211 | PASS |
| `100220` | Payload in User-Agent and Referer, Apache + ALB | alert 100220 | PASS |
| `100221` | Header payload + ARTEX/Norma UA | alert 100221 | PASS |
| `100230` | HTML entity, numeric entity, `String.fromCharCode`, `decodeURIComponent`, `eval(atob(...))` | alert 100230 | PASS |
| `100231` | Encoded payload + ARTEX/Norma UA | alert 100231 | PASS |
| `100240` | Base XSS returning HTTP 200, Apache + ALB | alert 100240 | PASS |
| `100241` | Base XSS returning HTTP 200 + ARTEX/Norma UA | alert 100241 | PASS |
| `100250` | `POST /vulnerabilities/xss_s/`, Apache + ALB | alert 100250 | PASS |
| `100251` | Stored POST + ARTEX/Norma UA | alert 100251 | PASS |
| none | 5 baseline queries, benign UA, GET stored path, 200 non-XSS | no custom alert | PASS |

Summary: **40/40 passed**.

### Fixes found by backtesting

1. `100250` was shadowed by built-in rule `31108` ("Ignored URLs (simple queries)") for `/vulnerabilities/xss_s/`.
   - Fix: `<if_sid>31100,31108</if_sid>` in `xss_stored_wazuh.xml`.
   - Retest: Apache POST, ALB POST, and ARTEX stored POST all alerted with `100250`/`100251`.
2. `100201` (ARTEX child of `100200`) shadowed `100240`/`100241` for HTTP 200 responses, so `100241` was unreachable.
   - Fix: added `<id type="pcre2">^(?!200$)\d{3}$</id>` to `100201` in `xss_detection_wazuh.xml`.
   - Retest: HTTP 200 + ARTEX alerted `100241`; HTTP 302 + ARTEX alerted `100201`; HTTP 200 without ARTEX alerted `100240`.

## 3. Live attack tests

### `make attack`

- Sent 31 XSS requests + 5 baseline requests; all returned HTTP 302 (DVWA redirects unauthenticated requests to `login.php`).
- Wazuh produced **31 custom alerts**, one per XSS request:
  - `100200`: 14
  - `100202`: 1 (burst)
  - `100210`: 3 (DOM sinks)
  - `100220`: 6 (User-Agent + Referer)
  - `100230`: 6 (encoded/obfuscated)
  - `100250`: 1 (stored endpoint POST)
- Baseline requests produced **0** custom alerts.
- Active response wrote **31** JSON lines to `/var/ossec/logs/xss-ir.jsonl`.

### `make attack ARGS=--artex`

- Sent 31 XSS requests with `artex-enrich/` or `norma/` User-Agent + 5 baseline requests.
- Wazuh produced **31 custom alerts**:
  - `100201`: 13
  - `100202`: 2 (burst)
  - `100211`: 3
  - `100221`: 6
  - `100231`: 6
  - `100251`: 1
- Baseline requests produced **0** custom alerts.
- Active response total: **62** JSON lines in `/var/ossec/logs/xss-ir.jsonl`, **62** entries in `/var/ossec/logs/active-responses.log`.

### Indexer and integrations

- Wazuh indexer `wazuh-alerts-*` query returned **62** custom alerts across both runs; all fired rule IDs were present, including `100251`.
- Native Slack integration was enabled and invoked for matching alerts (`/var/ossec/logs/integrations.log` shows Slack calls). The configured `hook_url` is still the repository placeholder `https://hooks.slack.com/services/REPLACE/ME/TOKEN`, so real Slack delivery was not tested.

## 4. Athena SQL backtest

- All 6 SQL files under `scenario-03-xss/detection/` parsed successfully with `sqlglot` (`athena` dialect).
- Regex simulation against synthetic ALB fields (double URL-decode + lowercase, matching query logic): **38/38 passed** across base, DOM, encoded, header, success and stored queries.
- Positive/negative checks included baseline queries returning no match and stored query path matching `/vulnerabilities/xss_s/`.
- `xss_success_athena.sql` requires `elb_status_code = 200`; `xss_stored_athena.sql` requires POST submissions (`HAVING count_if(request_verb = 'POST') > 0`).
- These queries were **not executed in AWS Athena** against a live `alb_logs` table (no AWS environment configured). Athena is not a SIEM; results here cover syntax and regex logic only.

## 5. Limitations

- Live DVWA requests are unauthenticated and return HTTP 302, so rules `100240`/`100241` (HTTP 200 success) were verified with synthetic `wazuh-logtest` entries, not through a logged-in DVWA session.
- Stored XSS POST bodies are not present in Apache/ALB access logs; rule `100250` detects the stored endpoint POST and `100251` adds the ARTEX/Norma marker.
- Real Slack webhook delivery requires replacing the placeholder `<hook_url>` in `wazuh_manager.conf`.

## 6. Cleanup

The temporary Colima VM, containers, images, volumes and disks created for these tests were removed after validation using `make clean` plus `limactl disk delete --force colima`. No repository files were removed by cleanup.
