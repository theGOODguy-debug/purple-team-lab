# 🔴🔵 Purple Team Lab

A hands-on Purple Team collaboration: **Red Team attacks → Blue Team detects → we document and map everything to MITRE ATT&CK.**

The goal is a repeatable workflow where every web attack has a matching, tested detection — built in an isolated lab and shared openly as portfolio-grade work for both sides.

---

## 👥 Team

| Role | Member | Focus |
|------|--------|-------|
| 🔴 Red Team | [AbuGoukh](https://github.com/theGOODguy-debug) | Attack execution, exploitation, MITRE ATT&CK mapping |
| 🔵 Blue Team | *TBD — recruiting* | Detection engineering, Wazuh/SIEM rules, tuning |

---

## 🏗️ Lab Architecture

```
┌─────────────────┐        isolated host-only network        ┌──────────────────────┐
│   Kali Linux    │  ───────────────────────────────────►   │  Ubuntu Server (VM)  │
│   (Attacker)    │            192.168.56.0/24               │  DVWA target + Wazuh │
│  Burp / tools   │  ◄───────────────────────────────────   │  agent (logs → SIEM) │
└─────────────────┘                                          └──────────────────────┘
```

- **Attacker:** Kali Linux (Red Team)
- **Target:** Ubuntu Server running DVWA (Damn Vulnerable Web Application)
- **Detection:** Wazuh agent on the target shipping logs to the Wazuh manager (Blue Team)
- **Network:** Fully isolated — no exposure to the public internet

---

## 🗺️ Scenario Roadmap

We work through these **one scenario at a time**: Red executes the attack, Blue builds and tunes the detection, then we document the result together.

| # | Scenario | MITRE ATT&CK | Status |
|---|----------|--------------|--------|
| 1 | Login Brute Force | `T1110` – Brute Force | 🟢 Active |
| 2 | SQL Injection | `T1190` – Exploit Public-Facing Application | ⚪ Planned |
| 3 | Cross-Site Scripting (XSS) | `T1059.007` – JavaScript | ⚪ Planned |
| 4 | Broken Access Control / IDOR | `T1068` – Exploitation for Privilege Escalation | ⚪ Planned |
| 5 | Authentication Bypass | `T1078` – Valid Accounts | ⚪ Planned |
| 6 | CSRF | *(no clean ATT&CK mapping — discussion point)* | ⚪ Planned |
| 7 | SSRF | `T1190` + internal movement | ⚪ Planned |

> We start with scenarios 1–3 (clearest to detect) to build the workflow, then move to the harder ones once the process is solid.

---

## 🔄 Workflow (per scenario)

1. **Attack** — Red Team runs the exploit against DVWA and records the steps.
2. **Detect** — Blue Team writes a Wazuh detection rule for the attack's signature.
3. **Test** — Red re-runs the attack; Blue confirms the alert fires (and tunes for false positives).
4. **Map** — Tie the detection to its MITRE ATT&CK technique.
5. **Document** — Save the attack notes, the rule, and the result in the repo.

---

## 📁 Repo Structure

```
purple-team-lab/
├── runs/        # attack logs & evidence, per scenario
├── rules/       # Wazuh detection rules (local_rules.xml, etc.)
├── docs/        # setup guides, write-ups, MITRE mappings
└── README.md
```

---

## 📏 Ground Rules

- **Isolated only** — all testing stays inside the host-only lab network. No real targets, ever.
- **Document as we go** — every scenario gets its attack notes + detection rule committed.
- **Share credit** — it's a joint project; both sides are credited in write-ups.
- **Reset clean** — target VM has a clean snapshot we restore between scenarios.
