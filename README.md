# Purple Team Lab — Web Login Brute Force: Attack & Detection

A collaborative Purple Team project pairing offensive and defensive security. The
red side runs real attacks against a deliberately vulnerable web app in an isolated
lab; the blue side detects and investigates them in Wazuh. Each scenario ends with a
joint write-up covering the attack, the logs it produced, the detection rules, and
what was caught versus missed.

## Team

| Role | Member | Focus |
| --- | --- | --- |
| Red Team | Islam Abugoukh (AbuGoukh) | Attack execution (Burp Suite), attack timeline |
| Blue Team | Renan Souza | Log collection, Wazuh detection rules, investigation |

## Lab architecture

- **Attacker:** Kali Linux + Burp Suite
- **Target:** Ubuntu Server VM running DVWA on Apache + MariaDB + PHP
- **Network:** isolated host-only network (`192.168.56.0/24`), no internet exposure
- **Detection:** Wazuh (manager + agent), SIEM/XDR monitoring and custom rules

```
[ Kali / Burp ]  --attacks-->  [ Ubuntu + DVWA ]  --logs-->  [ Wazuh Manager ]
      red side                    isolated target              blue side
```

## Scenarios

| # | Scenario | MITRE ATT&CK | Status |
| --- | --- | --- | --- |
| 1 | Web login brute force | T1110 (T1110.001) | In progress |
| 2 | SQL injection | T1190 | Planned |
| 3 | Cross-Site Scripting (XSS) | T1059.007 | Planned |

## Methodology

1. **Setup** — identical target in each lab; confirm logs reach Wazuh.
2. **Attack** — run the scenario in stages, recording the exact timestamp of each stage.
3. **Detection** — write custom Wazuh rules per stage and investigate the incident.
4. **Validation** — replay the attack to confirm the rules fire.
5. **Documentation** — publish a joint write-up mapped to MITRE ATT&CK.

## Repository structure

```
purple-team-lab/
├── README.md          # this file
├── runs/              # per-attack logs and timeline (runs/YYYY-MM-DD/)
├── rules/             # Wazuh custom decoders and detection rules
└── docs/              # scenario write-ups
```

## Ground rules

- Attacks target only our own lab systems, never real or third-party systems.
- Targets stay on an isolated network, never exposed to the internet.
- No remote access between machines; configs and logs are shared through this repo.
- All shared scripts and configs are reviewed before they run.

## Disclaimer

This project is for education and skills development in a controlled, isolated
environment. DVWA is intentionally vulnerable and must never be deployed on a public
or internet-facing server.
