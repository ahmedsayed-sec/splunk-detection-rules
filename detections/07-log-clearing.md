# 07 - Log clearing and audit tampering

**ATT&CK:** T1070.001 (Clear Windows Event Logs), T1562.002 (Disable Windows Event Logging)
**Data:** Security 1102 (audit log cleared), System 104 (log cleared), Security 4719 (audit policy changed)

## What it detects

An event log being cleared or audit policy being weakened. Legitimate reasons are rare, so every hit deserves a look.

## SPL

```spl
index=wineventlog (EventCode=1102 OR EventCode=104 OR EventCode=4719) earliest=-15m
| eval action=case(EventCode=1102,"Security log cleared",EventCode=104,"Log cleared: ".Channel,EventCode=4719,"Audit policy changed")
| table _time host action Subject_Account_Name Client_Address
```

## SPL: wevtutil and PowerShell variants

```spl
index=sysmon EventCode=1 earliest=-15m
| where match(CommandLine,"(?i)(wevtutil\s+(cl|clear-log)|clear-eventlog|remove-eventlog|auditpol.*(/clear|/remove|/set.*disable))")
| table _time host User Image CommandLine ParentImage
```

## Tuning

Almost none needed. If a lab or golden-image build clears logs on purpose, exclude those hosts by name.

## False positives

Image preparation, rare admin cleanup.

## Triage

1. Treat as likely cover-up. What happened on this host in the 24 hours before the clear? Forwarded logs in Splunk survive the local clear.
2. Identify the account and source of the clearing command.
3. Escalate immediately if the host is a server or domain controller.

**Suggested alert:** real time, no throttle, high severity.
