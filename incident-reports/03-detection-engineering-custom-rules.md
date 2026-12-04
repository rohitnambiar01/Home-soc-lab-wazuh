# Incident Report 3: Detection Engineering - Custom Wazuh Rules

## Summary
Building on findings from Phase 3, three custom Wazuh detection rules were
developed to close specific gaps identified during the Metasploit psexec
investigation: a lack of alerting on outbound C2 connections, generic
service-creation alerts lacking specificity, and no detection for obfuscated
PowerShell execution. Two of the three rules were successfully implemented,
tested against live attack traffic, and confirmed firing correctly. The
third rule, targeting outbound connections to port 4444, could not be made
to fire despite extensive troubleshooting, and is documented here as an
unresolved finding.

## Rules Developed

### Rule 100103 - Obfuscated/encoded PowerShell execution detection
```xml
<rule id="100103" level="13">
  <if_group>sysmon_event1</if_group>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)(-enc |FromBase64String|-w hidden|-noni )</field>
  <description>Suspicious obfuscated/encoded PowerShell execution detected</description>
  <mitre>
    <id>T1027</id>
  </mitre>
</rule>
```
**Rationale:** The Phase 3 Meterpreter payload used a heavily obfuscated,
Base64-encoded, Gzip-compressed PowerShell command with a hidden window,
a well-known pattern for fileless malware delivery. No existing Wazuh rule
specifically flagged this combination of indicators.

**Test:** Executed `powershell.exe -enc <base64>` on the Windows 11 target.
**Result:** Confirmed firing (rule level 13), correctly captured the full
command line and matched MITRE T1027 (Obfuscated Files or Information).
![Rule 100103 firing](../screenshots/rule-100103-expanded.png)

### Rule 100104 - Service created with randomly-generated name
```xml
<rule id="100104" level="12">
  <if_sid>61138</if_sid>
  <field name="win.eventdata.serviceName" type="pcre2">^[A-Za-z]{10,20}$</field>
  <description>New service created with randomly-generated name, possible psexec/lateral movement</description>
  <mitre>
    <id>T1543.003</id>
  </mitre>
</rule>
```
**Rationale:** Wazuh's built-in rule 61138 ("New Windows Service Created")
fires on every service creation regardless of how suspicious it looks,
generating a generic, low-signal alert (level 5). The Phase 3 attack created
a service with a meaningless, randomly-generated name
(`mOuFKqewnGbTIkrL`), a pattern legitimate software essentially never
produces. This rule narrows the existing detection to specifically flag
that pattern, at a meaningfully higher severity.

**Test:** Re-ran the Metasploit `psexec` module against the Windows 11
target.
**Result:** Confirmed firing (rule level 12), correctly captured the random
service name (`WJkSldrKKyYzMyDe`) and the obfuscated PowerShell payload in
the service's image path. Matched MITRE T1543.003 (Create or Modify System
Process: Windows Service).
![Rule 100104 firing](../screenshots/rule-100104-expanded.png)

### Rule 100100 - Outbound connection to port 4444 (unresolved)
```xml
<rule id="100100" level="12">
  <if_sid>61600</if_sid>
  <field name="win.system.eventID">^3$</field>
  <field name="win.eventdata.destinationPort">^4444$</field>
  <description>Outbound connection to port 4444 (common Metasploit/C2 default port)</description>
</rule>
```
**Rationale:** Phase 3 found that Sysmon correctly logs outbound network
connections (Event ID 3) locally on the endpoint, including the Meterpreter
callback to Kali on port 4444, but no alert for this ever appeared in
Wazuh. This rule was intended to close that specific gap.

**Result:** Did not fire, despite multiple real connection attempts
(verified reaching Kali via `nc`, and verified in Sysmon's local event log
via `Get-WinEvent`).

## Troubleshooting Performed
- Confirmed the raw event reaches the Wazuh manager in the correct format,
  by enabling full log archiving (`logall`/`logall_json`) and inspecting
  `archives.json` directly. The event was present, correctly structured,
  decoded as `windows_eventchannel`, with all expected fields
  (`eventID: 3`, `destinationPort: 4444`, `severityValue: INFORMATION`).
- Confirmed the rule file was syntactically valid (`xmllint --noout`) after
  discovering and fixing an actual XML error (two sibling `<group>` blocks
  in one file, which is invalid XML and caused the parser to silently
  truncate the file after the first group).
- Confirmed file ownership and permissions matched Wazuh's other
  successfully-loaded rule files (`wazuh:wazuh`, mode `0660`).
- Confirmed via direct log inspection (`alerts.json`) that Wazuh's own
  built-in Event ID 3 rules (92101-92110), which depend on the same
  `sysmon_event3` rule chain, also never fire in this environment,
  indicating the issue is not specific to the custom rule but to Event
  ID 3 classification more broadly in this Wazuh instance.
- Traced the rule dependency chain back to its root (rules 60004 -> 61600
  -> 61605) without conclusively identifying why classification fails for
  this specific event type, while working correctly for Event ID 1
  (process creation) and Event ID 11 (file creation).

## Severity
- Rule 100103: level 13 (high)
- Rule 100104: level 12 (high)
- Rule 100100: not applicable (rule does not fire)

## Analyst Notes
- Two of three planned detection rules were successfully developed and
  validated against live attack reproduction, demonstrating the full
  rule-writing workflow: identifying a gap, writing a rule, validating
  syntax, deploying, and confirming detection against a real attack.
- The unresolved rule (100100) represents a genuine, documented detection
  gap rather than an abandoned task. Significant effort went into root
  cause analysis before concluding that further investigation was out of
  scope for this project. This mirrors real SOC work, where not every
  detection gap can be closed immediately, and clear documentation of an
  open issue is itself a valuable deliverable.
- A secondary, incidental finding: the rule file editing process surfaced
  a real XML validation issue (two sibling root-level groups in one file)
  that had gone unnoticed and would have silently broken any further rules
  added to that file, not just this one. Fixing it corrected the
  underlying file structure for all future rule additions.

## Recommendation
- If revisited, investigate Wazuh version-specific behavior or known
  issues around Sysmon Event ID 3 classification, potentially on a clean
  Wazuh installation to rule out environment-specific configuration drift.
- As a workaround, consider forwarding firewall or network-flow logs
  (e.g., Windows Firewall logging with `netsh advfirewall set
  allprofiles logging`) as an alternative source for outbound connection
  visibility, independent of the Sysmon Event ID 3 pipeline.
- Periodically validate custom rule files with `xmllint --noout` after any
  manual edit, since XML errors in this ruleset fail silently (the
  manager starts normally, with no obvious error, while quietly dropping
  the malformed file's rules).
