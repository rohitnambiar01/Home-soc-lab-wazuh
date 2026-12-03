# Incident Report 2: Metasploit psexec Exploitation and Meterpreter Session

## Summary
Using credentials obtained in the Phase 2 brute-force test (`hydratest` /
`Password123`), Metasploit's `exploit/windows/smb/psexec` module was used to
gain remote code execution on the Windows 11 target via SMB. The attempt was
initially blocked by three separate Windows security controls in sequence
(standard user privilege check, UAC remote restriction, and Windows Defender
real-time protection with Tamper Protection). After deliberately disabling
each control to complete the lab exercise, a Meterpreter session was
successfully established. Wazuh detected the resulting malicious Windows
service creation and correctly mapped it to MITRE ATT&CK T1543.003.

## Timeline
- **Attempt 1:** `psexec` run with `hydratest` as a standard user ->
  `STATUS_ACCESS_DENIED`. Confirmed via `net user hydratest` that the account
  had no administrative privileges.
- **Privilege escalation (test):** `hydratest` added to the local
  Administrators group.
- **Attempt 2:** `psexec` re-run -> still `STATUS_ACCESS_DENIED`. Root cause:
  Windows UAC Remote Restrictions block even local admin accounts from
  remote administrative actions by default.
- **Mitigation (test):** `LocalAccountTokenFilterPolicy` registry value set
  to `1` to disable UAC remote restriction.
- **Attempt 3:** `psexec` authenticated and executed the payload, but no
  session was returned. Root cause: Windows Defender real-time protection
  silently terminated the payload.
- **Mitigation (test):** Attempted `Set-MpPreference
  -DisableRealtimeMonitoring $true`; blocked by Defender Tamper Protection.
  Tamper Protection disabled manually via Windows Security GUI (cannot be
  disabled via PowerShell by design).
- **Attempt 4 (success):** `psexec` authenticated, uploaded, and executed the
  payload. Meterpreter session 1 opened (`192.168.56.102:4444 ->
  192.168.56.104:49678`).
- Basic post-exploitation recon performed inside the session (`getuid`,
  `sysinfo`, `ps`, `pwd`).
- Wazuh alert generated: **New Windows Service Created** (rule 61138),
  corresponding to the psexec payload execution.

## Evidence
- **Kali:** Metasploit console output showing each failed attempt and the
  final successful session (screenshot saved)
- **Kali:** Meterpreter session output (`getuid`, `sysinfo`, `ps`) (screenshot
  saved)
- **Wazuh:** Rule 61138 alert, Windows System log / Service Control Manager,
  Event ID 7045 (screenshot saved)
  - Service Name: `mOuFKqewnGbTIkrL` (randomly generated, consistent with
    Metasploit's service-naming pattern)
  - Service Account: `LocalSystem`
  - Service Type: user mode service, demand start
  - Payload: obfuscated, Base64-encoded, Gzip-compressed PowerShell command,
    executed in memory with a hidden window (fileless execution technique)
    ![Service creation alert](../screenshots/wazuh-service-creation.png)

## MITRE ATT&CK Mapping
- **T1543.003** - Create or Modify System Process: Windows Service (primary
  detection, confirmed)
- **T1105** - Ingress Tool Transfer (related, seen in earlier false-positive
  investigation)
- **T1078.002** - Valid Accounts: Domain Accounts (credentials reused from
  Phase 2)
- **Tactics:** Persistence, Privilege Escalation, Execution

## Severity
Wazuh rule level: **5 (Low-Medium)** for the service-creation alert, though
the underlying activity (privileged remote code execution via a fileless,
obfuscated payload) represents a high-impact compromise. This gap between
rule severity and actual impact is itself a noteworthy finding.

## Analyst Notes
- **Three independent Windows security controls correctly blocked the
  initial attack attempts**, in order: standard-user privilege check, UAC
  remote administrative restriction, and Defender real-time protection
  (with Tamper Protection preventing it from being disabled via PowerShell).
  Each had to be deliberately weakened for the lab exercise to proceed,
  demonstrating effective defense-in-depth on a default Windows 11
  installation.
- **Sysmon process-creation events (Event ID 1/11) in the attack window were
  largely inconclusive.** Several alerts initially suspected to be
  attack-related were confirmed, after investigation, to be unrelated
  background activity:
  - A recurring HP scheduled task (`hpatchmonTask.cmd`), launched via Task
    Scheduler as SYSTEM
  - Windows Defender's own platform update process (`MpCmdRun.exe`)
  - PowerShell's built-in `__PSScriptPolicyTest_` artifact, created on every
    PowerShell session start
- **Sysmon network connection logging (Event ID 3) was confirmed active on
  the endpoint** (verified locally via `Get-WinEvent`), but these events did
  not appear in Wazuh's alert search. Root cause: Wazuh's default ruleset has
  no generic rule that converts a plain network connection event into a
  visible alert; only connections matching a specific rule (known-bad IPs,
  flagged ports, etc.) are surfaced. This means the C2 callback to Kali on
  port 4444 was captured by Sysmon but remained invisible in the dashboard
  until a custom rule was written for it (see Phase 4).
- **The confirmed detection came from the Windows System event log (Service
  Control Manager, Event ID 7045), not from Sysmon.** This highlights the
  value of monitoring multiple log sources rather than relying on a single
  telemetry stream for lateral movement detection.

## Recommendation
- Write a custom Wazuh rule to alert on outbound connections to uncommon
  high ports (e.g., 4444, a common Metasploit default), since Sysmon already
  captures this telemetry but Wazuh's default ruleset does not surface it.
- Tune or add rules to flag newly created services with randomly-generated
  names or services whose `ImagePath` contains obfuscated/encoded PowerShell
  commands, since this is a well-known lateral movement signature.
- Increase the severity of rule 61138 (or add a correlation rule) when a
  newly created service's command line contains Base64-encoded or
  compressed content, given the high potential impact.
- In a production environment, never disable UAC remote restrictions,
  Defender real-time protection, or Tamper Protection; these controls
  functioned correctly and should remain enabled.
- Continue enforcing least-privilege account practices; this attack only
  succeeded after the test account was deliberately elevated to local
  Administrator.
