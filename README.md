# detection-lab
Sigma rules I wrote and tested against real attack telemetry from an isolated Windows 11 VM (Sysmon + Atomic Red Team).

## Rules
### encoded_powershell.yml (T1059.001)
- Catches: PowerShell launched with an encoded command, including the short -e form.
- Tested with: Atomic test T1059.001-17. Logs and run output are in tests/T1059.001-17/.
- Result: the starter rule (matching -enc only) missed the event. The tuned rule catches it.
- Known false positives: admin scripts and deployment tools that use -e legitimately.
- Limits: only matches powershell.exe (not pwsh.exe), and can't see inside the encoded string.