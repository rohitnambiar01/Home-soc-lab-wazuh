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
4. [Detection engineering: custom Wazuh rules](incident-reports/03-detection-engineering-custom-rules.md)
   - Wrote and validated two custom rules against live attack reproduction:
     obfuscated/encoded PowerShell execution (T1027) and service creation
     with a randomly-generated name (T1543.003). A third rule, targeting
     outbound C2 connections on port 4444, was thoroughly investigated but
     left unresolved and documented as an open finding.
5. [Atomic Red Team — Expanded MITRE ATT&CK Technique Coverage](incident-reports/04-atomic-red-team-technique-coverage.md)
   - Simulated scheduled-task persistence (T1053.005) and LSASS credential
     dumping (T1003.001); wrote a new custom detection rule for the former
     and documented an OS-level security control (LSASS Protected Process
     Light) blocking the latter before it reached the SIEM.

## Skills demonstrated
- SIEM configuration and administration (Wazuh manager, indexer, dashboard,
  agent deployment)
- Sysmon deployment and configuration
- Log analysis across multiple sources (Sysmon, Windows Security/System
  event logs)
- MITRE ATT&CK mapping
- Alert triage, including correct identification of multiple false positives
- Investigation of Windows privilege/security controls (UAC, Defender,
  Tamper Protection, LSASS Protected Process Light)
- Custom Wazuh rule writing (XML), including rule-dependency chains and
  syntax validation
- MITRE ATT&CK technique simulation using Atomic Red Team
- Distinguishing generic/low-confidence detections from technique-specific,
  high-confidence custom rules
- Incident documentation and reporting

## Lessons learned
- Several Sysmon-based alerts in an attack window can turn out to be
  unrelated background activity (a scheduled task, a Defender update, a
  benign PowerShell artifact), reinforcing the importance of verifying
  context before classifying an alert as malicious.
- Raw telemetry existing on an endpoint does not automatically mean a SIEM
  will alert on it; Sysmon correctly logged network connection events, but
  Wazuh's default ruleset had no rule to surface them, and even a custom
  rule written for this did not fire after extensive troubleshooting,
  which is documented as an open gap.
- The clearest detection of the Metasploit attack came from the Windows
  System event log (Service Control Manager, Event 7045) rather than
  Sysmon, highlighting the value of monitoring multiple log sources.
- XML errors in Wazuh's custom rule files can fail silently: the manager
  starts normally with no visible error while quietly dropping the
  malformed file's rules. Validating with `xmllint --noout` after any
  manual edit catches this immediately.
- Not every blocked attack produces a SIEM alert - some are stopped by the
  OS itself before any loggable event occurs (e.g. LSASS Protected Process
  Light silently refusing a credential-dump attempt), and recognizing that
  distinction matters as much as writing detection rules.
- Native Windows audit events (e.g. scheduled task creation, Event ID 4698)
  aren't enabled by default outside a domain environment, so SIEM
  visibility depends on underlying audit policy configuration, not just
  rule-writing.

## Next steps
- Investigate the unresolved port-4444 detection gap further, or add
  Windows Firewall logging as an alternative source for outbound
  connection visibility
- Package the project for final presentation (polished README, LinkedIn
  write-up)
