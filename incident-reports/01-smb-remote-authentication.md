#### **# Incident Report 1: SMB Remote Authentication (Brute-Force Style)**



\## Summary

A simulated brute-force/credential-testing attack was performed from a Kali Linux

attacker machine against a Windows 11 target over SMB (port 445), using a weak,

intentionally created test account. Wazuh successfully detected and alerted on

the resulting remote authentication activity.



\## Timeline

\- Nmap scan (`nmap -Pn -sV`) performed against target: all 1000 common ports

&#x20; filtered, no services found.

\- File sharing (SMB) enabled on target and test account `hydratest` created with

&#x20; a weak password.

\- Nmap re-scan confirmed port 445 (SMB) open.

\- Hydra brute-force attempt failed with "invalid reply from target" (tool

&#x20; limitation with modern SMB2/3).

\- Verified service and credentials manually using `smbclient` (success).

\- Switched to NetExec; multiple connection timeouts, followed by successful

&#x20; authentication using `hydratest / Password123`.

\- Wazuh generated multiple "Successful Remote Logon Detected" alerts (rule

&#x20; 92652) corresponding to each successful authentication.



\## Evidence

\- \*\*Kali:\*\* NetExec output showing `\[+] rocky\\hydratest:Password123`

&#x20; (screenshot saved)

\- \*\*Wazuh:\*\* Rule 92652 alert list, multiple successful NTLM logon events

&#x20; (screenshot saved)

\- Source IP: `192.168.56.102` (Kali)

\- Target: `win11-target` (`192.168.56.104`)

\- Account used: `hydratest`

\- Logon Type: `3` (Network logon)



\## MITRE ATT\&CK Mapping

\- \*\*T1078.002\*\* - Valid Accounts: Domain Accounts (strong match - valid

&#x20; credentials used for remote authentication)

\- \*\*T1550.002\*\* - Use Alternate Authentication Material: Pass the Hash

&#x20; (partial match; a plaintext password was used, not a stolen hash, but the

&#x20; rule's NTLM-based detection logic maps to this technique by pattern)

\- \*\*Tactics:\*\* Lateral Movement, Initial Access



\## Severity

Wazuh rule level: \*\*6 (Medium)\*\*



\## Analyst Notes

\- Hydra's SMB module returned "invalid reply from target" against this host,

&#x20; a known limitation with modern SMB2/3; confirmed credentials and service

&#x20; were valid using `smbclient`, then completed the test with NetExec.

\- A related rule (92657) labeled one event as a "possible RDP connection,"

&#x20; which was inaccurate since the activity was SMB-based. Flagged as a minor

&#x20; rule-labeling inconsistency worth noting during triage.

\- A deliberately weak, guessable password was used for lab purposes only.



\## Recommendation

\- Enforce a strong password policy and account lockout after repeated failed

&#x20; logon attempts.

\- Monitor and alert on repeated NTLM network authentications from

&#x20; unrecognized source IPs.

\- Disable SMBv1 and enforce SMB signing in production environments.

\- Review and tune rule mappings (e.g., 92657) where the description doesn't

&#x20; match the observed protocol.

