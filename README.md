# 🔴🔵 Purple Team Lab

A hands-on Purple Team collaboration: **Red Team attacks → Blue Team detects → we document and map everything to MITRE ATT&CK.**

Each web attack gets a matching, tested detection — built in an isolated lab and shared openly as portfolio-grade work. Detections are **tool-agnostic**: each Blue Team member uses the SIEM they're strongest in, so the same attack ends up detected across multiple tools.

---

## 👥 Team

| Role | Member | Tool | Owns |
|------|--------|------|------|
| 🔴 Red Team | [AbuGoukh](https://github.com/theGOODguy-debug) | Kali / Burp | All attacks + ATT&CK mapping |
| 🔵 Blue Team | akrmrdnnn | Wazuh + Snort | Scenario 1 |
| 🔵 Blue Team | [fai](https://github.com/hausswdoubles) | Splunk / Sentinel | Scenario 2 |
| 🔵 Blue Team | [ctkqiang](https://github.com/ctkqiang) | Wazuh + AWS Athena (SQL) | Scenario 3 |

*More Blue Team partners joining — scenarios 4–7 open.*

---

## 🏗️ Lab Architecture

```
┌─────────────────┐     isolated host-only network      ┌──────────────────────┐
│   Kali Linux    │  ──────────────────────────────►   │  Ubuntu Server (VM)  │
│   (Attacker)    │          192.168.56.0/24            │  DVWA target + agent │
│  Burp / tools   │  ◄──────────────────────────────   │   logs → each SIEM   │
└─────────────────┘                                     └──────────────────────┘
```

- **Attacker:** Kali Linux (Red Team)
- **Target:** Ubuntu Server running DVWA (Apache + MariaDB + PHP)
- **Detection:** each Blue Team member ingests the target's logs into their own SIEM
- **Network:** isolated host-only; logs reach remote partners over an encrypted VPN (Tailscale)

### Scenario 3 detection workflow — Wazuh + AWS Athena (SQL)

- **Wazuh (temporary local stack):** manager, indexer, and dashboard run locally in Colima via `simulation/scenario-03-xss/docker-compose.wazuh.yml` for testing XSS telemetry. Wazuh native detections stay XML rules; Wazuh does not execute SQL.
- **AWS Athena (SQL):** logs are exported to S3 and queried with SQL in Athena. SQL detection queries live in `detection_rules/xss_detection_athena.sql` and are run in Athena, not inside Wazuh.
- **Wazuh (XML):** equivalent Wazuh rules live in `detection_rules/xss_detection_wazuh.xml`, with the ALB access-log decoder in `detection_rules/alb_accesslog_decoder.xml`. Both are mounted read-only into the manager container.
- **Local test target:** DVWA runs at `http://localhost:8080`; its Apache access log is shared with the Wazuh manager. Run `make attack` from `simulation/scenario-03-xss/` to send the XSS payloads from `emulation/xss_simple_pentest.rb` (add `ARGS=--artex` to test rule 100201).
- **Local lifecycle (run from `simulation/scenario-03-xss/`):** `make run` starts the stack, `make status` checks it, `make stop` stops it while keeping data, and `make clean` deletes everything after `YES` confirmation.
- **Documentation:** [docs/cross_site_scripting.md](docs/cross_site_scripting.md) — architecture, how to run the lab and attack script, Wazuh Discover queries, detection rules, test results, and troubleshooting.

---

## 🗺️ Scenario Roadmap

Each scenario: Red executes the attack, the owner builds & tunes the detection in their tool, then we document it together.

| # | Scenario | MITRE ATT&CK | Owner | Tool | Status |
|---|----------|--------------|-------|------|--------|
| 1 | Login Brute Force | `T1110` | akrmrdnnn | Wazuh + Snort | 🟢 Active |
| 2 | SQL Injection | `T1190` | fai | Splunk / Sentinel | 🟢 Active |
| 3 | Cross-Site Scripting (XSS) | `T1059.007` | ctkqiang | Wazuh + AWS Athena (SQL) | 🟢 Active |
| 4 | Broken Access Control / IDOR | `T1068` | *open* | — | ⚪ Planned |
| 5 | Authentication Bypass | `T1078` | *open* | — | ⚪ Planned |
| 6 | CSRF | *no clean mapping* | *open* | — | ⚪ Planned |
| 7 | SSRF | `T1190` + internal | *open* | — | ⚪ Planned |

---

## 🔄 Workflow (per scenario)

1. **Attack** — Red Team runs the exploit against DVWA and records the steps + logs.
2. **Detect** — the scenario owner writes a detection rule in their SIEM.
3. **Test** — Red re-runs the attack; owner confirms the alert fires and tunes it.
4. **Map** — tie the detection to its MITRE ATT&CK technique.
5. **Document** — commit the attack notes, the rule, and the result.

---

## 📁 Repo Structure

```
purple-team-lab/
├── scenario-01-bruteforce/     # akrmrdnnn — Wazuh + Snort
│   ├── attack/                 # Red Team notes & logs
│   └── detection/              # rules + results
├── scenario-02-sqli/           # fai — Splunk / Sentinel
├── simulation/scenario-03-xss/ # ctkqiang — Wazuh + AWS Athena (SQL)
├── docs/                       # setup guides, MITRE mappings
│   └── cross_site_scripting.md # Scenario 3 XSS lab + detection guide
└── README.md
```

---

## 📏 Ground Rules

- **Isolated only** — all testing stays inside the host-only lab network. No real targets, ever.
- **Your tool, your call** — each member uses the SIEM they prefer; detections map to the same ATT&CK techniques.
- **Document as we go** — every scenario gets its attack notes + detection rule committed.
- **Shared credit** — joint project; every member is credited in the write-ups.
- **Clean reset** — target VM has a clean snapshot we restore between scenarios.
