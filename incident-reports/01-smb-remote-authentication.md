# Incident Report 1: SMB Remote Authentication (Brute-Force Style)

## Summary
A simulated brute-force/credential-testing attack was performed from a Kali Linux
attacker machine against a Windows 11 target over SMB (port 445), using a weak,
intentionally created test account. Wazuh successfully detected and alerted on
the resulting remote authentication activity.

## Timeline
- Nmap scan (`nmap -Pn -sV`) performed against target: all 1000 common ports
  filtered, no services found.
- File sharing (SMB) enabled on target and test account `hydratest` created with
  a weak password.
- Nmap re-scan confirmed port 445 (SMB) open.
- Hydra brute-force attempt failed with "invalid reply from target" (tool
  limitation with modern SMB2/3).
- Verified service and credentials manually using `smbclient` (success).
- Switched to NetExec; multiple connection timeouts, followed by successful
  authentication using `hydratest / Password123`.
- Wazuh generated multiple "Successful Remote Logon Detected" alerts (rule
  92652) corresponding to each successful authentication.

## Evidence
![NetExec successful authentication](../screenshots/netexec-success.png)

![Wazuh rule 92652 alerts](../screenshots/wazuh-rule-92652-alerts.png)

- Source IP: `192.168.56.102` (Kali)
- Target: `win11-target` (`192.168.56.104`)
- Account used: `hydratest`
- Logon Type: `3` (Network logon)

## MITRE ATT&CK Mapping
- **T1078.002** - Valid Accounts: Domain Accounts (strong match - valid
  credentials used for remote authentication)
- **T1550.002** - Use Alternate Authentication Material: Pass the Hash
  (partial match; a plaintext password was used, not a stolen hash, but the
  rule's NTLM-based detection logic maps to this technique by pattern)
- **Tactics:** Lateral Movement, Initial Access

## Severity
Wazuh rule level: **6 (Medium)**

## Analyst Notes
- Hydra's SMB module returned "invalid reply from target" against this host,
  a known limitation with modern SMB2/3; confirmed credentials and service
  were valid using `smbclient`, then completed the test with NetExec.
- A related rule (92657) labeled one event as a "possible RDP connection,"
  which was inaccurate since the activity was SMB-based. Flagged as a minor
  rule-labeling inconsistency worth noting during triage.
- A deliberately weak, guessable password was used for lab purposes only.

## Recommendation
- Enforce a strong password policy and account lockout after repeated failed
  logon attempts.
- Monitor and alert on repeated NTLM network authentications from
  unrecognized source IPs.
- Disable SMBv1 and enforce SMB signing in production environments.
- Review and tune rule mappings (e.g., 92657) where the description doesn't
  match the observed protocol.
