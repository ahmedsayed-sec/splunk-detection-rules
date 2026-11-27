# splunk-detection-rules

A small, documented set of Splunk (SPL) detection searches for common attacker behaviour, each mapped to MITRE ATT&CK. Written from a SOC analyst point of view: every rule says what it looks for, what data it needs, what usually triggers false positives, and how to triage a hit.

These are starting points, not drop-in production content. Index names, sourcetypes and thresholds must be adapted to your environment and tuned against your own baseline. I wrote and reviewed them as study and lab material; none of them claim a measured detection rate.

## Rules

| ID | Detection | ATT&CK | Data source |
|----|-----------|--------|-------------|
| 01 | [Brute force / password spraying](detections/01-brute-force-and-spraying.md) | T1110.001, T1110.003 | Windows Security 4625/4624 |
| 02 | [Privilege escalation: user added to privileged group](detections/02-privileged-group-change.md) | T1098, T1078 | Windows Security 4728/4732/4756 |
| 03 | [Suspicious PowerShell](detections/03-suspicious-powershell.md) | T1059.001, T1027 | PowerShell 4104 / Sysmon 1 |
| 04 | [Lateral movement: remote service and admin share use](detections/04-lateral-movement.md) | T1021.002, T1569.002 | Windows 4624 type 3, 7045, 5140 |
| 05 | [Credential dumping indicators (LSASS access)](detections/05-lsass-access.md) | T1003.001 | Sysmon 10 |
| 06 | [Persistence: new service and scheduled task](detections/06-persistence-service-task.md) | T1543.003, T1053.005 | Windows 7045, 4698 |
| 07 | [Log clearing and audit tampering](detections/07-log-clearing.md) | T1070.001 | Windows 1102, 104 |
| 08 | [Web shell indicators on web servers](detections/08-webshell.md) | T1505.003 | IIS/Apache access logs, Sysmon 1 |

## Assumptions

- Windows event logs are indexed as `index=wineventlog` with the Splunk Add-on for Microsoft Windows field names (`EventCode`, `Account_Name`, `src_ip`, `Logon_Type`).
- Sysmon is indexed as `index=sysmon` with the Splunk Add-on for Sysmon.
- Web logs are indexed as `index=web`, sourcetype `access_combined` or `iis`.

Change the `index=` and `sourcetype=` values to match your deployment.

## How to use

1. Run the search over a sample window in a test index first and check the result volume.
2. Adjust the threshold macros noted in each file.
3. Save as an alert with the schedule and throttle suggested in the file.
4. Walk a test event through the triage notes before enabling notifications.

## Testing ideas

Atomic Red Team and Sigma test events can generate matching telemetry for most of these in a lab. See each rule file for the technique ID to look up.

## License

MIT. Use at your own risk, and tune before you trust.
