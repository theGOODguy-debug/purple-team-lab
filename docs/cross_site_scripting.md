# Scenario 03 — Cross-Site Scripting (XSS)

- **Owner:** ctkqiang (Purple Team)
- **MITRE ATT&CK:** `T1059.007` — Command and Scripting Interpreter: JavaScript
- **Tools:** Wazuh 4.14.8 (SIEM/detection and response: XML rules, active response, Slack IR integration) and AWS Athena (serverless SQL over S3, **not a SIEM**) for offline ALB-log analysis
- **Target:** DVWA (Damn Vulnerable Web Application) exposed at `http://localhost:8080`
- **Status:** Wazuh detections, ARTEX coverage, active response, and Slack IR integration are implemented ahead of the Red Team's sanitized logs; base lab flow was tested end-to-end before cleanup (rules 100210–100251 added afterward, validated statically)

---

## 1. Architecture

```text
scenario-03-xss/attack/xss_simple_pentest.rb
        │  HTTP GET /vulnerabilities/xss_r/?name=<payload>
        ▼
DVWA container (http://localhost:8080)
        │  Apache access log
        ▼
shared Docker volume dvwa_logs:/var/log/apache2
        │  mounted read-only as /dvwa-logs in the Wazuh manager
        ▼
Wazuh manager 4.14.8
  - logcollector: <log_format>apache</log_format> /dvwa-logs/access.log
  - decoder: web-accesslog (DVWA) + alb-accesslog (ALB logs)
  - custom rules: 100200-100251 (base, ARTEX, burst, DOM, header, encoded, HTTP 200, stored)
        ▼
Wazuh indexer 4.14.8  →  wazuh-alerts-*  →  Wazuh Dashboard Discover (https://localhost:443)
        │
        ├── active response custom-xss-ir.py  →  /var/ossec/logs/xss-ir.jsonl
        └── native Slack integration          →  Slack IR channel (replace hook_url placeholder)

AWS ALB access logs (alb_logs in Athena)  →  scenario-03-xss/detection/*_athena.sql (optional offline SQL)
```

**Wazuh-only scope:** no Suricata or other NIDS is used in this scenario. Wazuh handles log decoding, detection rules, active response, and Slack notification. AWS Athena is **not a SIEM** and does not run Wazuh rules; it is a serverless SQL query service over S3 used here only for offline analysis of ALB logs exported to S3.

Everything runs locally on Apple Silicon (arm64) with **Colima** (no Docker Desktop):

- Colima VM: `--cpu 4 --memory 8 --disk 50 --arch aarch64 --vm-type vz --mount-type virtiofs`
- Wazuh images: `wazuh/wazuh-manager:4.14.8`, `wazuh/wazuh-indexer:4.14.8`, `wazuh/wazuh-dashboard:4.14.8` (`linux/arm64`)
- DVWA image: `vulnerables/web-dvwa:latest` (`linux/amd64`, runs through Colima's x86_64 emulation)

---

## 2. Repository layout

| Path | Purpose |
|---|---|
| `scenario-03-xss/simulation/docker-compose.wazuh.yml` | Wazuh manager/indexer/dashboard + DVWA + one-shot cert helpers |
| `scenario-03-xss/simulation/Makefile` | `run`, `attack`, `status`, `shell`, `logs`, `stop`, `clean` |
| `scenario-03-xss/simulation/wazuh/config/` | Official Wazuh 4.14.8 single-node environment config (DVWA `localfile`, active response, Slack integration) |
| `scenario-03-xss/simulation/wazuh/active-response/bin/custom-xss-ir.py` | Active response script: writes XSS incidents to `/var/ossec/logs/xss-ir.jsonl` |
| `scenario-03-xss/attack/xss_simple_pentest.rb` | Ruby payload sender covering base, DOM, encoded, header User-Agent/Referer, and stored endpoint POST cases |
| `scenario-03-xss/detection/xss_detection_wazuh.xml` | Wazuh rules `100200`, `100201`, `100202` |
| `scenario-03-xss/detection/alb_accesslog_decoder.xml` | Decoder for raw AWS ALB access logs (`srcip`, `id`, `protocol`, `url`, `user_agent`) |
| `scenario-03-xss/detection/xss_detection_athena.sql` | Athena SQL query over `alb_logs` for offline analysis (7-day aggregation; not a SIEM) |
| `scenario-03-xss/detection/xss_detection_wazuh_simple.xml` | Earlier simple XML draft (kept for reference, **not mounted**) |
| `scenario-03-xss/detection/xss_dom_{athena.sql,wazuh.xml}` | DOM XSS sink detection (rules `100210`, `100211`) |
| `scenario-03-xss/detection/xss_header_{athena.sql,wazuh.xml}` | Header XSS in User-Agent/Referer (rules `100220`, `100221`) |
| `scenario-03-xss/detection/xss_encoded_{athena.sql,wazuh.xml}` | HTML-entity/obfuscated XSS (rules `100230`, `100231`) |
| `scenario-03-xss/detection/xss_success_{athena.sql,wazuh.xml}` | XSS returning HTTP 200 (rules `100240`, `100241`) |
| `scenario-03-xss/detection/xss_stored_{athena.sql,wazuh.xml}` | Stored XSS endpoint POST detection (rules `100250`, `100251`) |
| `scenario-03-xss/TEST_REPORT.md` | Backtest results for Wazuh rules, attack script, active response, and Athena SQL |
| `docs/images/poc_xss_wazuh.png` | PoC screenshot of alerts in Wazuh Discover |

The XML rule, ALB decoder, and manager config are mounted into the manager container:

```yaml
# docker-compose.wazuh.yml (wazuh.manager)
- ../detection/alb_accesslog_decoder.xml:/var/ossec/etc/decoders/alb_accesslog_decoder.xml:ro
- ../detection/xss_detection_wazuh.xml:/var/ossec/etc/rules/xss_detection_wazuh.xml:ro
- dvwa_logs:/dvwa-logs:ro
```

```xml
<!-- wazuh_manager.conf -->
<localfile>
  <log_format>apache</log_format>
  <location>/dvwa-logs/access.log</location>
</localfile>
```

---

## 3. How to run

All commands are run from `scenario-03-xss/simulation/`.

### 3.1 Start the lab

```bash
cd scenario-03-xss/simulation
make run
```

`make run`:

1. Starts Colima with `--cpu 4 --memory 8 --disk 50 --arch aarch64 --vm-type vz --mount-type virtiofs`.
2. Generates TLS certificates on the first run (using the official Wazuh certs helper; needs network access to `packages.wazuh.com`).
3. Starts the stack with `docker compose -f docker-compose.wazuh.yml up -d`.

Check that all services are up:

```bash
make status
```

Expected containers:

- `scenario-03-xss-wazuh.manager-1`
- `scenario-03-xss-wazuh.indexer-1`
- `scenario-03-xss-wazuh.dashboard-1` → port `443`
- `scenario-03-xss-dvwa-1` → port `8080`

> If Colima is already running with different resources, `colima start` ignores the resource flags. Run `make clean` (confirm with `YES`) and then `make run` to recreate the VM with 4 CPU / 8 GiB.

### 3.2 Open the services

- **Wazuh Dashboard:** https://localhost:443 — `admin` / `SecretPassword`
- **DVWA:** http://localhost:8080 — default DVWA login is `admin` / `password` (not required for the detection health check)

### 3.3 Run the attack script

```bash
make attack
```

This runs:

```bash
ruby ../attack/xss_simple_pentest.rb \
  --target "http://localhost:8080/vulnerabilities/xss_r/?name="
```

The script sends **31 XSS requests + 5 benign baseline requests**:

- URL payload groups (base rules `100200`/`100201`):
  - `<script>`, `<svg>`, `<img>`, `<iframe>`, `<body>` tags
  - `javascript:` scheme
  - event-handler attributes (`onmouseover=`, `onfocus=`, `onerror=`)
  - `document.cookie` access
  - `alert()` / `prompt()` / `confirm()` calls
- DOM sinks (rules `100210`/`100211`): `document.write`, `innerHTML`, `location.hash`, `eval(atob(...))`
- Encoded/obfuscated payloads (rules `100230`/`100231`): HTML entities, numeric entities, `String.fromCharCode`, `eval(atob(...))`, `decodeURIComponent`
- Header payloads (rules `100220`/`100221`): 3 in `User-Agent`, 3 in `Referer`
- Stored endpoint (rules `100250`/`100251`): 1 `POST /vulnerabilities/xss_s/`
- **5 benign baseline requests** (`hello world`, `price < 100 and rating > 4`, `contact@example.com`, `on sale this week`, `script kiddie book review`)

Useful variants:

```bash
# Test ARTEX/Norma child rules across all XSS cases
make attack ARGS=--artex

# Send only the 5 baseline (benign) requests to check false positives
make attack ARGS=--baseline-only

# Override the target endpoint
make attack DVWA_TARGET='http://localhost:8080/vulnerabilities/xss_r/?name='
```

Direct invocation without Make:

```bash
ruby scenario-03-xss/attack/xss_simple_pentest.rb \
  --target 'http://localhost:8080/vulnerabilities/xss_r/?name=' \
  --artex
```

> DVWA redirects unauthenticated requests to `login.php` (`HTTP 302`), so the script reports `status=302`. Apache still records the full request URL with the encoded payload, which is what Wazuh detects. A `302` response does not prevent the detection from firing.

### 3.4 Verify in Wazuh Discover

1. Open https://localhost:443 and log in as `admin` / `SecretPassword`.
2. Open **Discover** and select the index pattern/data view `wazuh-alerts-*`.
   - If it does not exist: **Dashboards Management → Index patterns → Create index pattern**, pattern `wazuh-alerts-*`, time field `@timestamp`.
3. Set the time range to cover the attack (e.g. **Last 15 minutes** / **Last 1 hour**).
4. Search:

```text
rule.id: 100200 or rule.id: 100201 or rule.id: 100202
```

Or filter by group / MITRE:

```text
rule.groups: xss_attempt
rule.mitre.id: "T1059.007"
```

5. Add columns from the field list: `rule.id`, `rule.level`, `rule.description`, `data.srcip`, `data.id`, `data.url`, `full_log`, `@timestamp`.
6. Expand a row to inspect the matched URL payload, HTTP status, `full_log`, and MITRE mapping.

![Wazuh Discover XSS alerts](images/poc_xss_wazuh.png)

### 3.5 Stop or remove the lab

```bash
# Stop containers, keep volumes/data
make stop

# Delete containers + volumes + Colima VM (asks for YES confirmation)
make clean
```

> `make clean` deletes the entire Colima VM and all its containers/images. Type `YES` to confirm.

Other Make targets:

| Target | What it does |
|---|---|
| `make run` | Start Colima with required flags + `docker compose up -d` |
| `make attack [ARGS=...]` | Run `scenario-03-xss/attack/xss_simple_pentest.rb` against DVWA |
| `make status` | `colima status`, `docker compose ps`, `wazuh-analysisd -t` |
| `make shell` | Shell into the Wazuh manager container |
| `make logs` | Follow Wazuh manager logs (`--tail 50`) |
| `make stop` | `docker compose down` (keeps data) |
| `make clean` | `docker compose down -v`, `colima stop`, `colima delete` after `YES` |

---

## 4. Detection rules

### 4.1 Wazuh XML — `scenario-03-xss/detection/xss_detection_wazuh.xml`

| Rule | Level | Trigger | SQL equivalent in `xss_detection_athena.sql` |
|---|---|---|---|
| `100200` | 10 | URL matches XSS pattern (after `<if_sid>31100</if_sid>` web-log grouping). Covers raw, single-URL-encoded, and double-URL-encoded forms via PCRE2 `<url>` regex. | `WHERE regexp_like(url, '<\s*/?\s*(script\|svg\|img\|iframe\|body)\|javascript:\|...')` |
| `100201` | 12 | Child of `100200`; full log matches `(?i)(artex-enrich/\|norma/)` | `bool_or(regexp_like(user_agent, 'artex-enrich/\|norma/'))` |
| `100202` | 13 | `frequency="8" timeframe="60"` on `if_matched_group xss_attempt` + `same_source_ip` | Proxy for `GROUP BY client_ip` burst / automated activity |

All three map to MITRE `T1059.007` (JavaScript).

Pattern branches in rule `100200`:

- `<\s*/?\s*(script|svg|img|iframe|body)` — tags (raw, `%3C`, `%253C`, encoded slashes/spaces)
- `javascript:` — scheme (raw, `%3A`, `%253A`)
- `[\s/"']on[a-z]{3,}\s*=` — event handlers (`onload=`, `onerror=`, `onmouseover=`, …)
- `document.cookie`
- `(alert|prompt|confirm)\s*[(`]`

Note: Wazuh rules are event-based. The 7-day aggregation fields in Athena (`hits`, `unique_payloads`, `status_200`, `first_seen`, `last_seen`) are not replicated one-to-one; Wazuh provides per-event detection plus the same-IP burst rule.

### 4.2 ALB decoder — `scenario-03-xss/detection/alb_accesslog_decoder.xml`

Wazuh's built-in `web-accesslog` decoder handles Apache/Nginx logs but not raw AWS ALB access log lines. This custom PCRE2 decoder matches ALB entries and extracts:

- `srcip` ← `client:port`
- `id` ← `elb_status_code`
- `protocol` ← HTTP method (`GET`, `POST`, …)
- `url` ← request URL
- `user_agent` ← User-Agent string

It is marked `<type>web-log</type>` so ALB events also pass through rule `31100`.

### 4.3 AWS Athena SQL (offline analysis, not a SIEM) — `scenario-03-xss/detection/xss_detection_athena.sql`

AWS Athena is a serverless SQL query service over S3, not a SIEM and not part of the Wazuh detection path. Run this query inside **AWS Athena** against your ALB logs table `alb_logs` (do not run it in Wazuh). It:

- double URL-decodes `request_url` and lowercases it
- filters the last 7 days
- applies the XSS regex
- aggregates per `client_ip`: `hits`, `unique_payloads`, `artex_marker`, `status_200`, `first_seen`, `last_seen`, and a sample payload
- sorts by `artex_marker` then `unique_payloads`

### 4.4 Additional XSS scenario rules

| Scenario | Wazuh rules | Wazuh XML | Athena SQL |
|---|---|---|---|
| DOM XSS sinks in URL (`innerHTML`, `document.write`, `eval`, `srcdoc`, `location.hash`, …) | `100210`, ARTEX `100211` | `scenario-03-xss/detection/xss_dom_wazuh.xml` | `scenario-03-xss/detection/xss_dom_athena.sql` |
| XSS payload in User-Agent or Referer headers | `100220`, ARTEX `100221` | `scenario-03-xss/detection/xss_header_wazuh.xml` | `scenario-03-xss/detection/xss_header_athena.sql` |
| HTML-entity / obfuscated XSS (`&lt;script`, `&#x3c;`, `String.fromCharCode`, `eval(atob(...))`, …) | `100230`, ARTEX `100231` | `scenario-03-xss/detection/xss_encoded_wazuh.xml` | `scenario-03-xss/detection/xss_encoded_athena.sql` |
| XSS attempt that returned HTTP 200 | `100240`, ARTEX `100241` | `scenario-03-xss/detection/xss_success_wazuh.xml` | `scenario-03-xss/detection/xss_success_athena.sql` |
| POST to stored XSS endpoint (`/vulnerabilities/xss_s/`) | `100250`, ARTEX `100251` | `scenario-03-xss/detection/xss_stored_wazuh.xml` | `scenario-03-xss/detection/xss_stored_athena.sql` |

All rules are mounted read-only into the manager and join the `xss_attempt` group so rule `100202` still covers same-source bursts. `100240` and `100250` are `if_sid`/web-log rules as appropriate.

Stored XSS note: Apache and ALB access logs do not record POST bodies. Rule `100250` flags POST submissions to the DVWA stored XSS endpoint, `100251` flags them with an ARTEX/Norma User-Agent, and the URL rules still cover payloads present in the URL or query string. For full request-body or response-body inspection, ship a WAF/body-aware log source to Wazuh.

### 4.5 ARTEX/Norma detection across all cases

| Base rule | ARTEX/Norma child | Level | Wazuh XML |
|---|---|---|---|
| `100200` base XSS | `100201` | 12 | `xss_detection_wazuh.xml` |
| `100210` DOM XSS | `100211` | 13 | `xss_dom_wazuh.xml` |
| `100220` header XSS | `100221` | 13 | `xss_header_wazuh.xml` |
| `100230` encoded/obfuscated | `100231` | 13 | `xss_encoded_wazuh.xml` |
| `100240` HTTP 200 XSS | `100241` | 14 | `xss_success_wazuh.xml` |
| `100250` stored endpoint POST | `100251` | 13 | `xss_stored_wazuh.xml` |

Every ARTEX child matches `(?i)(?:artex-enrich/|norma/)` on the full log and adds the `artex` group. Rule `100201` excludes HTTP 200 (`<id type="pcre2">^(?!200$)\d{3}$</id>`) so successful ARTEX XSS alerts fire `100241` instead of being shadowed, and `100250` listens to both `31100` and `31108` parents so simple stored-endpoint POST URLs are not ignored.

---

## 5. Active response and Slack IR

### 5.1 Active response — `custom-xss-ir.py`

`scenario-03-xss/simulation/wazuh/config/wazuh_cluster/wazuh_manager.conf` defines the command and active response:

```xml
<command>
  <name>xss-ir</name>
  <executable>custom-xss-ir.py</executable>
  <timeout_allowed>no</timeout_allowed>
</command>

<active-response>
  <disabled>no</disabled>
  <command>xss-ir</command>
  <location>local</location>
  <rules_id>100200,100201,100202,100210,100211,100220,100221,100230,100231,100240,100241,100250,100251</rules_id>
</active-response>
```

The script is mounted read-only into `/var/ossec/active-response/bin/custom-xss-ir.py`. On matching XSS alerts it:

- appends a JSON line to `/var/ossec/logs/xss-ir.jsonl` with rule ID, level, description, `srcip`, HTTP status, URL, User-Agent, and `full_log`
- writes an entry to `/var/ossec/logs/active-responses.log`

It is a stateless incident-response logger. It intentionally does not run `firewall-drop` because in the Docker lab the source IP is the Docker gateway (`172.18.0.1`), so blocking it would break lab connectivity instead of the attacker.

### 5.2 Native Wazuh Slack integration

`wazuh_manager.conf` also enables Wazuh's built-in Slack integration for the XSS rule IDs:

```xml
<integration>
  <name>slack</name>
  <hook_url>https://hooks.slack.com/services/REPLACE/ME/TOKEN</hook_url>
  <rule_id>100200,100201,100202,100210,100211,100220,100221,100230,100231,100240,100241,100250,100251</rule_id>
  <alert_format>json</alert_format>
</integration>
```

To enable real Slack notifications:

1. Create a Slack incoming webhook and replace the placeholder `hook_url` in `scenario-03-xss/simulation/wazuh/config/wazuh_cluster/wazuh_manager.conf`.
2. Restart the manager:

```bash
cd scenario-03-xss/simulation
docker compose -f docker-compose.wazuh.yml restart wazuh.manager
```

3. Trigger `make attack` or `make attack ARGS=--artex`; matching alerts are posted to the Slack IR channel and written to `/var/ossec/logs/xss-ir.jsonl`.

No real webhook is committed to the repository.

---

## 6. Test results

Run on **2026-12-14** with `make attack` from `scenario-03-xss/simulation/`:

- The initial script sent 15 XSS requests + 5 baseline requests; all returned `HTTP 302` (DVWA redirect to login).
- Wazuh alerts added for the 15 XSS requests: **14 × rule `100200`** + **1 × rule `100202`** (the burst rule took precedence on one event).
- Baseline requests produced **0** custom alerts.
- `make attack ARGS=--artex` produced **rule `100201`** alerts.
- Alerts were confirmed in the indexer (`wazuh-alerts-*`) and in the Wazuh manager's `alerts.json`.
- The attack script was later expanded to cover DOM, encoded, header, and stored endpoint cases (31 XSS requests total); that expanded flow was not run live after the Colima environment was deleted. The script itself was verified locally against a test HTTP server: 35 GET + 1 POST, header payloads and stored POST captured, 0 request errors.

`wazuh-analysisd -t` passes, and `make status` shows all four containers running.

### Backtest results (2026-12-15)

The full stack was rebuilt and tested again; see [`scenario-03-xss/TEST_REPORT.md`](../scenario-03-xss/TEST_REPORT.md) for details.

- Wazuh rule matrix: **40/40** `wazuh-logtest` cases passed across rules `100200`–`100251`, including ARTEX/Norma and negative baseline cases.
- `make attack`: 31 XSS requests produced **31 custom alerts** (one per request); 5 baseline requests produced **0** custom alerts.
- `make attack ARGS=--artex`: 31 XSS requests produced **31 custom alerts** across ARTEX child rules; baseline **0**.
- Active response: **62** incidents recorded in `/var/ossec/logs/xss-ir.jsonl` across both runs.
- Indexer: **62** custom alerts queryable in `wazuh-alerts-*`.
- Athena SQL: 6/6 parsed with `sqlglot`; regex simulation **38/38** passed (not run against live AWS Athena).
- Bugs found and fixed during backtesting: stored rule `100250` was shadowed by `31108`; ARTEX success rule `100241` was shadowed by `100201`. Both fixes are in the rule files and covered by retests.
- Slack integration was enabled and invoked, but real Slack delivery was not tested because `hook_url` is still the placeholder.

---

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| `Bind for 0.0.0.0:514 failed: port is already allocated` | Another Wazuh project/container is holding ports 514/1514/1515/55000. Remove it (e.g. `docker compose -f <old-compose> down`) or run `make clean` and `make run`. |
| Banner `ERR_CONNECTION_REFUSED` on https://localhost:443 | Wazuh is not running yet. Run `make run`, then `make status`; wait until dashboard is Up. |
| First `make run` fails generating certs | Ensure internet access to `packages.wazuh.com`; the Makefile retries generating certs when `root-ca-manager.pem` is missing. |
| No alerts in Discover | Ensure the attack ran after the stack was up, set the time range to include it, select the `wazuh-alerts-*` data view, and check `make attack` output. |
| `wazuh-logtest` shows rule `31105` instead of `100200` | Confirm `scenario-03-xss/detection/xss_detection_wazuh.xml` is the mounted version (rule `100200` must include `<if_sid>31100</if_sid>`). Recreate manager with `docker compose -f docker-compose.wazuh.yml up -d`. |
| Ruby script reports `ERROR` for every request | Ensure `require 'cgi'` is present at the top of `scenario-03-xss/attack/xss_simple_pentest.rb`. |
| Slack messages do not arrive | Replace the placeholder `hook_url` in `wazuh_manager.conf`, restart the manager, and check `/var/ossec/logs/integrations.log`. |
| `/var/ossec/logs/xss-ir.jsonl` missing | Confirm the active response script is mounted and executable, then restart the manager and re-run `make attack`. |
| `make clean` asks for confirmation | Type `YES` (uppercase) to proceed; anything else aborts without deleting anything. |
