# 04 - Lateral movement with remote services and admin shares

**ATT&CK:** T1021.002 (SMB/Windows Admin Shares), T1569.002 (Service Execution), T1021.006 (WinRM)
**Data:** Windows Security 4624 (logon type 3), 5140 (share access), System 7045 (new service)

## What it detects

One account authenticating over the network to many hosts in a short window, access to `ADMIN$` / `C$` shares, and remote service installation (PsExec-style).

## SPL: one account, many hosts

```spl
index=wineventlog EventCode=4624 Logon_Type=3 earliest=-30m
| where NOT match(Account_Name,"(?i)(\$$|^anonymous logon$)")
| stats dc(host) AS hosts values(host) AS targets by Account_Name src_ip
| where hosts >= 5
| sort - hosts
```

## SPL: admin share access

```spl
index=wineventlog EventCode=5140 earliest=-30m
| where match(Share_Name,"(?i)^\\\\\*\\(ADMIN\$|C\$|IPC\$)$") AND Share_Name!="\\\\*\\IPC$"
| stats count values(Share_Name) AS shares dc(host) AS hosts by Account_Name Source_Address
| where hosts >= 3
```

## SPL: PsExec-style service

```spl
index=wineventlog EventCode=7045 earliest=-30m
| where match(Service_File_Name,"(?i)(\\\\\\\\|\\\\admin\$|psexe|%comspec%|cmd\.exe /c)")
| table _time host Service_Name Service_File_Name Service_Account
```

## Tuning

- Exclude vulnerability scanners, patching servers and backup servers by `src_ip`.
- Admin jump hosts legitimately touch many machines. Put them in a lookup.

## False positives

IT operations, software distribution, backup agents.

## Triage

1. Is the source host a known admin workstation or jump host?
2. Look at what ran on the targets after the logon (Sysmon 1, 7045).
3. Trace back: how did the source account and host get compromised? Look for earlier detections (01, 03, 05).
4. Contain the source host first, then reset the account.

**Suggested alert:** every 15 minutes, throttle by `Account_Name` for 2 hours.
