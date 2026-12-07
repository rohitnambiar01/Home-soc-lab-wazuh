# Incident Report 04: Atomic Red Team — Expanded MITRE ATT&CK Technique Coverage

## Objective

After building out detection coverage around a brute-force attack (T1078.002) and a Metasploit-based exploitation/lateral-movement chain (T1543.003), this phase broadens technique coverage using [Atomic Red Team](https://github.com/redcanaryco/invoke-atomicredteam), a framework for simulating specific, individually-scoped MITRE ATT&CK techniques. Two techniques were tested on the Windows 11 target:

- **T1053.005** — Scheduled Task/Job: Scheduled Task (Persistence)
- **T1003.001** — OS Credential Dumping: LSASS Memory (Credential Access)

## Environment

- **Target:** Windows 11 Home, Wazuh agent + Sysmon (SwiftOnSecurity config) installed
- **Tooling:** Atomic Red Team PowerShell module (`invoke-atomicredteam`), run locally on the target
- **SIEM:** Wazuh manager, same lab environment as previous scenarios

## Scenario 1: T1053.005 — Scheduled Task Persistence

### Attack Simulation

Ran Atomic Test #2 ("Scheduled task Local"), which uses the built-in `schtasks.exe` utility to create a scheduled task that would relaunch `cmd.exe`:

```
SCHTASKS /Create /SC ONCE /TN spawn /TR C:\windows\system32\cmd.exe /ST 20:10
```

The test executed successfully (`SUCCESS: The scheduled task "spawn" has successfully been created.`).

### Initial Detection (Generic)

Sysmon logged the full process ancestry (PowerShell → cmd.exe → schtasks.exe) with the complete command line. Wazuh fired two generic rules on this chain:

| Rule ID | Level | Description |
|---|---|---|
| 92004 | 4 | Powershell process spawned Windows command shell instance |
| 92032 | 3 | Suspicious Windows cmd shell execution |

These rules detected *that something unusual ran*, but neither is specific to scheduled-task creation — the same alerts would fire for many unrelated PowerShell→cmd chains. Neither is tagged to T1053.005.

A check for Windows' own native scheduled-task audit event (Event ID 4698) returned zero results — this type of auditing isn't enabled by default on a non-domain Windows 11 Home machine, so that signal was never available to Wazuh in the first place, independent of any rule.

### Gap Identified and Closed

Wrote a custom rule to catch the specific technique signature — `schtasks.exe` being invoked with the `/Create` flag:

```xml
<rule id="100105" level="12">
  <if_group>sysmon_event1</if_group>
  <field name="win.eventdata.image" type="pcre2">(?i)schtasks\.exe$</field>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)/create</field>
  <description>Scheduled task created via schtasks.exe (possible persistence)</description>
  <mitre>
    <id>T1053.005</id>
  </mitre>
</rule>
```

After validating the XML (`xmllint --noout`) and restarting `wazuh-manager`, the task was re-created and the custom rule fired immediately, correctly capturing the full `schtasks.exe` command line and the `win11-target` agent:

![Rule 100105 alert](../screenshots/schtask-alerts.png)

### Result

| | Before | After |
|---|---|---|
| Detection | Generic shell-execution alerts only | Specific, MITRE-tagged T1053.005 alert |
| Confidence | Low — same alert for many benign chains | High — matches the exact technique behavior |
| Alert level | 3–4 | 12 |

## Scenario 2: T1003.001 — LSASS Memory Dumping

### Attack Simulation

Ran Atomic Test #2 ("Dump LSASS.exe Memory using comsvcs.dll") — a living-off-the-land technique that abuses a legitimate Windows DLL via `rundll32.exe` to dump LSASS process memory (the process that holds credentials in memory) to disk, without dropping any external tool like Mimikatz:

```
rundll32.exe C:\windows\System32\comsvcs.dll, MiniDump (Get-Process lsass).id $env:TEMP\lsass-comsvcs.dmp full
```

![Atomic test details](../screenshots/t1003001-showdetails.png)

The command requires Administrator privileges (`ElevationRequired: True`), confirmed via an elevated PowerShell session.

### Finding: Blocked Before Reaching the SIEM

The command executed with exit code 0 and no visible error, but the expected dump file was never created. Windows Defender real-time protection was confirmed **disabled** at the time (a holdover from earlier Metasploit testing), ruling it out as the cause.

Investigation traced the real cause to a Windows security control:

```powershell
Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RunAsPPL"
# RunAsPPL : 2
```

**LSASS Protected Process Light (PPL)** was enabled at level 2, meaning only Microsoft-signed, trusted code can attach to the LSASS process — even an elevated Administrator session cannot read its memory with a standard tool. The dump attempt was refused by the OS before any memory was actually accessed.

### Why This Matters

This is a meaningful negative result, not a failed test. No file was created and no anomalous memory access occurred, so there was nothing for Sysmon or Wazuh to see — the attack was stopped at the OS/kernel level, before it ever reached the point where a SIEM detection could apply. It demonstrates defense-in-depth: a well-known credential-dumping technique failed independent of antivirus or SIEM coverage, purely because of a modern Windows hardening feature.

## Lessons Learned

- Generic process-chain detections (PowerShell spawning cmd, etc.) catch a wide range of suspicious activity but don't identify *which* technique is in play — purpose-built rules tied to specific commands and MITRE IDs give analysts much higher-confidence, actionable alerts.
- Native Windows audit events (like Event ID 4698 for scheduled tasks) are not guaranteed to be enabled by default — a SIEM is only as good as the logs it receives, so audit policy configuration matters as much as SIEM rule-writing.
- Not every blocked attack shows up as a SIEM detection. Some attacks are stopped by OS-level security controls (like LSASS PPL) before they generate any log event at all — understanding *why* something isn't detected is as important as writing the rule that detects it.

## MITRE ATT&CK Techniques Covered

| Technique | Tactic | Outcome |
|---|---|---|
| T1053.005 | Persistence | Detected (custom rule after initial gap) |
| T1003.001 | Credential Access | Blocked at OS level (LSASS PPL) before SIEM visibility |
