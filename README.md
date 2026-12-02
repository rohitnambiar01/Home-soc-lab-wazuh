# Home SOC Lab - Wazuh + VirtualBox

A hands-on home SOC lab built to practice detection, triage, and incident
response for SOC L1-level security analysis.

![Network diagram](docs/network-diagram.png)

## Lab Setup
- **SIEM:** Wazuh (manager, indexer, dashboard) on Amazon Linux 2023
- **Attacker:** Kali Linux (Nmap, Metasploit, NetExec)
- **Target:** Windows 11 with Sysmon + Wazuh agent
- **Network:** Isolated VirtualBox Host-only network (192.168.56.0/24)

## What's in this repo
- `/incident-reports` - Full write-ups of each simulated attack and its detection
- `/screenshots` - Supporting evidence from Kali and Wazuh
- `/detection-rules` - Custom Wazuh rules written during the project
- `/docs` - Network diagram and architecture notes

## Scenarios completed
1. Nmap reconnaissance scan (all ports filtered, no detection generated -
   documented as a host-based monitoring gap)
2. [SMB remote authentication / brute-force-style attack](incident-reports/01-smb-remote-authentication.md)
   - Detected by Wazuh, mapped to MITRE T1078.002 / T1550.002
3. [Metasploit psexec exploitation and Meterpreter session](incident-reports/02-metasploit-psexec-meterpreter.md)
   - Bypassed three layered Windows security controls (standard-user check,
     UAC remote restriction, Defender/Tamper Protection) to obtain a
     Meterpreter session; detected by Wazuh via Windows service-creation
     telemetry, mapped to MITRE T1543.003

## Skills demonstrated
- SIEM configuration and administration (Wazuh manager, indexer, dashboard,
  agent deployment)
- Sysmon deployment and configuration
- Log analysis across multiple sources (Sysmon, Windows Security/System
  event logs)
- MITRE ATT&CK mapping
- Alert triage, including correct identification of multiple false positives
- Investigation of Windows privilege/security controls (UAC, Defender,
  Tamper Protection)
- Incident documentation and reporting

## Lessons learned
- Several Sysmon-based alerts in the attack window turned out to be unrelated
  background activity (a scheduled task, a Defender update, and a benign
  PowerShell artifact), reinforcing the importance of verifying context
  before classifying an alert as malicious.
- Sysmon's default network-connection logging (Event ID 3) was not enabled
  in this lab's configuration, which removed a key detection signal and is
  being addressed in a later phase.
- The clearest detection of the Metasploit attack came from the Windows
  System event log (Service Control Manager, Event 7045) rather than
  Sysmon, highlighting the value of monitoring multiple log sources.

## Next steps
- Custom Wazuh detection rules for the patterns found in this project
- Atomic Red Team test coverage mapped to MITRE ATT&CK
- Sysmon network connection logging
