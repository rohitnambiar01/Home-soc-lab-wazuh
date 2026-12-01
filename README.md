# Home SOC Lab - Wazuh + VirtualBox

A hands-on home SOC lab built to practice detection, triage, and incident
response for SOC L1-level security analysis.

## Lab Setup
- **SIEM:** Wazuh (manager, indexer, dashboard) on Amazon Linux 2023
- **Attacker:** Kali Linux (Nmap, Metasploit, NetExec)
- **Target:** Windows 11 with Sysmon + Wazuh agent
- **Network:** Isolated VirtualBox Host-only network
![Network diagram](docs/network-diagram.png)
## What's in this repo
- `/incident-reports` - Full write-ups of each simulated attack and its detection
- `/screenshots` - Supporting evidence from Kali and Wazuh
- `/detection-rules` - Custom Wazuh rules written during the project
- `/docs` - Network diagram and architecture notes

## Scenarios completed
1. Nmap reconnaissance scan (filtered ports, no detection - documented gap)
2. SMB remote authentication / brute-force-style attack (detected by Wazuh,
   MITRE T1078.002 / T1550.002)

## Skills demonstrated
SIEM configuration, Sysmon deployment, log analysis, MITRE ATT&CK mapping,
alert triage (including false positive identification), incident
documentation.
