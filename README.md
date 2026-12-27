# 🔴🔵 Purple Team Lab

A hands-on Purple Team collaboration: **Red Team attacks → Blue and Purple Teams detect → we document and map everything to MITRE ATT&CK.**

Each web attack gets a matching, tested detection — built in an isolated lab and shared openly as portfolio-grade work. Detections are **tool-agnostic**: each Blue or Purple Team member uses the security tooling they're strongest in, so the same attack ends up detected across multiple tools.

---

## 👥 Team

| Role | Member | Tool | Owns |
|------|--------|------|------|
| 🔴 Red Team | [AbuGoukh](https://github.com/theGOODguy-debug) | Kali / Burp | All attacks + ATT&CK mapping |
| 🔵 Blue Team | akrmrdnnn | Wazuh + Snort | Scenario 1 — Brute Force |
| 🔵 Blue Team | [fai](https://github.com/hausswdoubles) | Splunk / Sentinel | Scenario 2 — SQL Injection |
| 🟣 Purple Team | [ctkqiang](https://github.com/ctkqiang) | Wazuh (SIEM) + Athena (SQL analysis) | Scenario 3 — XSS |
| 🔵 Blue Team | [Dhevasri](https://github.com/Dheva02), [Meeerow](https://github.com/Meeerow) | Wazuh | Scenario 4 — Broken Access Control |
| 🔵 Blue Team | [Renan](https://github.com/ti-renan-security) | Wazuh | Scenario 5 — Authentication (Weak Session IDs) |
| 🔵 Blue Team | [Neye](https://github.com/neye96) | Wazuh | Scenario 7 — SSRF |

*More Blue and Purple Team partners joining — scenario 6 open.*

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
- **Detection:** each Blue or Purple Team member ingests the target's logs into their own detection tooling
- **Network:** isolated host-only; logs reach remote partners over an encrypted VPN (Tailscale)

---

## 🗺️ Scenario Roadmap

Each scenario: Red executes the attack, the owner builds & tunes the detection in their tool, then we document it together.

| # | Scenario | MITRE ATT&CK | Owner | Tool | Status |
|---|----------|--------------|-------|------|--------|
| 1 | Login Brute Force | `T1110` | akrmrdnnn | Wazuh + Snort | 🟢 Active |
| 2 | SQL Injection | `T1190` | fai | Splunk / Sentinel | 🟢 Active |
| 3 | Cross-Site Scripting (XSS) | `T1059.007` | ctkqiang | Wazuh (SIEM) + Athena (SQL analysis) | 🟢 Active |
| 4 | Broken Access Control (path traversal + forced browsing) | `T1190` + `T1595.003` | Dhevasri, Meeerow | Wazuh | 🟢 Active |
| 5 | Authentication — Weak Session IDs (session prediction / hijack) | `T1539` + `T1550.004` | Renan | Wazuh | 🟢 Active |
| 6 | CSRF | *no clean mapping* | *open* | — | ⚪ Planned |
| 7 | SSRF | `T1190` + internal | Neye | Wazuh | ⚪ Planned |

---

## 🔄 Workflow (per scenario)

1. **Attack** — Red Team runs the exploit against DVWA and records the steps + logs.
2. **Detect** — the scenario owner writes a detection rule in their tool.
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
├── scenario-03-xss/            # ctkqiang (Purple Team) — Wazuh (SIEM) + Athena (SQL analysis)
├── scenario-04-broken-access-control/  # Dhevasri + Meeerow — Wazuh
├── scenario-05-authentication/ # Renan — Wazuh
├── docs/                       # setup guides, MITRE mappings
└── README.md
```

---

## 📏 Ground Rules

- **Isolated only** — all testing stays inside the host-only lab network. No real targets, ever.
- **Your tool, your call** — each member uses the security tooling they prefer; detections map to the same ATT&CK techniques.
- **Document as we go** — every scenario gets its attack notes + detection rule committed.
- **Shared credit** — joint project; every member is credited in the write-ups.
- **Clean reset** — target VM has a clean snapshot we restore between scenarios.
