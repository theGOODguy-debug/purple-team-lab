# Scenario 03 — Cross-Site Scripting (XSS)

- **Owner:** ctkqiang (Blue Team)
- **MITRE ATT&CK:** `T1059.007` — Command and Scripting Interpreter: JavaScript
- **Tools:** Wazuh 4.14.8 (XML rules + local lab ingestion) and AWS Athena (SQL detections)
- **Target:** DVWA (Damn Vulnerable Web Application) exposed at `http://localhost:8080`
- **Status:** Tested end-to-end — DVWA Apache logs are ingested by Wazuh and alerts fire in Discover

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
  - custom rules: 100200 / 100201 / 100202
        ▼
Wazuh indexer 4.14.8  →  wazuh-alerts-*  →  Wazuh Dashboard Discover (https://localhost:443)

AWS ALB access logs (alb_logs in Athena)  →  scenario-03-xss/detection/xss_detection_athena.sql (Athena SQL)
```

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
| `scenario-03-xss/simulation/wazuh/config/` | Official Wazuh 4.14.8 single-node environment config (including DVWA `localfile`) |
| `scenario-03-xss/attack/xss_simple_pentest.rb` | Ruby payload sender / detection health check |
| `scenario-03-xss/detection/xss_detection_wazuh.xml` | Wazuh rules `100200`, `100201`, `100202` |
| `scenario-03-xss/detection/alb_accesslog_decoder.xml` | Decoder for raw AWS ALB access logs |
| `scenario-03-xss/detection/xss_detection_athena.sql` | Athena SQL detection over `alb_logs` (7-day aggregation) |
| `scenario-03-xss/detection/xss_detection_wazuh_simple.xml` | Earlier simple XML draft (kept for reference, **not mounted**) |
| `scenario-03-xss/detection/xss_dom_{athena.sql,wazuh.xml}` | DOM XSS sink detection (rule `100210`) |
| `scenario-03-xss/detection/xss_header_{athena.sql,wazuh.xml}` | Header XSS in User-Agent/Referer (rule `100220`) |
| `scenario-03-xss/detection/xss_encoded_{athena.sql,wazuh.xml}` | HTML-entity/obfuscated XSS (rule `100230`) |
| `scenario-03-xss/detection/xss_success_{athena.sql,wazuh.xml}` | XSS returning HTTP 200 (rule `100240`) |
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

The script sends:

- **15 XSS requests** across 5 payload groups:
  - `<script>`, `<svg>`, `<img>`, `<iframe>`, `<body>` tags
  - `javascript:` scheme
  - event-handler attributes (`onmouseover=`, `onfocus=`, `onerror=`)
  - `document.cookie` access
  - `alert()` / `prompt()` / `confirm()` calls
- **5 benign baseline requests** (`hello world`, `price < 100 and rating > 4`, `contact@example.com`, `on sale this week`, `script kiddie book review`)

Useful variants:

```bash
# Test rule 100201 (ARTEX/Norma User-Agent marker)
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
- `url` ← request URL
- `user_agent` ← User-Agent string

It is marked `<type>web-log</type>` so ALB events also pass through rule `31100`.

### 4.3 AWS Athena SQL — `scenario-03-xss/detection/xss_detection_athena.sql`

Run this query inside **AWS Athena** against your ALB logs table `alb_logs` (do not run it in Wazuh). It:

- double URL-decodes `request_url` and lowercases it
- filters the last 7 days
- applies the XSS regex
- aggregates per `client_ip`: `hits`, `unique_payloads`, `artex_marker`, `status_200`, `first_seen`, `last_seen`, and a sample payload
- sorts by `artex_marker` then `unique_payloads`

### 4.4 Additional XSS scenario rules

| Scenario | Wazuh rule | Wazuh XML | Athena SQL |
|---|---|---|---|
| DOM XSS sinks in URL (`innerHTML`, `document.write`, `eval`, `srcdoc`, `location.hash`, …) | `100210` | `scenario-03-xss/detection/xss_dom_wazuh.xml` | `scenario-03-xss/detection/xss_dom_athena.sql` |
| XSS payload in User-Agent or Referer headers | `100220` | `scenario-03-xss/detection/xss_header_wazuh.xml` | `scenario-03-xss/detection/xss_header_athena.sql` |
| HTML-entity / obfuscated XSS (`&lt;script`, `&#x3c;`, `String.fromCharCode`, `eval(atob(...))`, …) | `100230` | `scenario-03-xss/detection/xss_encoded_wazuh.xml` | `scenario-03-xss/detection/xss_encoded_athena.sql` |
| XSS attempt that returned HTTP 200 | `100240` | `scenario-03-xss/detection/xss_success_wazuh.xml` | `scenario-03-xss/detection/xss_success_athena.sql` |

All four Wazuh rules are mounted read-only into the manager and join the `xss_attempt` group; `100240` is a child of `100200`. The Athena queries use the same `alb_logs` table and 7-day window as the base query.

---

## 5. Test results

Run on **2026-12-14** with `make attack` from `scenario-03-xss/simulation/`:

- Sent **15 XSS-pattern requests** + **5 baseline requests**; all returned `HTTP 302` (DVWA redirect to login).
- Wazuh alerts added for the 15 XSS requests: **14 × rule `100200`** + **1 × rule `100202`** (the burst rule took precedence on one event).
- Baseline requests produced **0** custom alerts.
- `make attack ARGS=--artex` produced **rule `100201`** alerts.
- Alerts were confirmed in the indexer (`wazuh-alerts-*`) and in the Wazuh manager's `alerts.json`.

`wazuh-analysisd -t` passes, and `make status` shows all four containers running.

---

## 6. Troubleshooting

| Symptom | Fix |
|---|---|
| `Bind for 0.0.0.0:514 failed: port is already allocated` | Another Wazuh project/container is holding ports 514/1514/1515/55000. Remove it (e.g. `docker compose -f <old-compose> down`) or run `make clean` and `make run`. |
| Banner `ERR_CONNECTION_REFUSED` on https://localhost:443 | Wazuh is not running yet. Run `make run`, then `make status`; wait until dashboard is Up. |
| First `make run` fails generating certs | Ensure internet access to `packages.wazuh.com`; the Makefile retries generating certs when `root-ca-manager.pem` is missing. |
| No alerts in Discover | Ensure the attack ran after the stack was up, set the time range to include it, select the `wazuh-alerts-*` data view, and check `make attack` output. |
| `wazuh-logtest` shows rule `31105` instead of `100200` | Confirm `scenario-03-xss/detection/xss_detection_wazuh.xml` is the mounted version (rule `100200` must include `<if_sid>31100</if_sid>`). Recreate manager with `docker compose -f docker-compose.wazuh.yml up -d`. |
| Ruby script reports `ERROR` for every request | Ensure `require 'cgi'` is present at the top of `scenario-03-xss/attack/xss_simple_pentest.rb`. |
| `make clean` asks for confirmation | Type `YES` (uppercase) to proceed; anything else aborts without deleting anything. |
