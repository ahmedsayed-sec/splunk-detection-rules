# 05 - Credential dumping: LSASS access

**ATT&CK:** T1003.001 (LSASS Memory)
**Data:** Sysmon EventCode 10 (ProcessAccess), configured to log access to `lsass.exe`

## What it detects

A non-system process opening a handle to `lsass.exe` with read-memory rights, the pattern used by Mimikatz, ProcDump and comsvcs.dll MiniDump.

## SPL

```spl
index=sysmon EventCode=10 TargetImage="*\\lsass.exe" earliest=-15m
| where NOT match(SourceImage,"(?i)(\\\\windows\\\\system32\\\\|\\\\program files\\\\windows defender\\\\|\\\\program files\\\\crowdstrike|\\\\sentinelone\\\\)")
| where match(GrantedAccess,"(0x1010|0x1410|0x1438|0x143a|0x1fffff|0x1f3fff)")
| table _time host SourceImage SourceUser GrantedAccess CallTrace
```

## SPL: command-line variants

```spl
index=sysmon EventCode=1 earliest=-15m
| where match(CommandLine,"(?i)(procdump.*lsass|comsvcs\.dll.*minidump|sekurlsa|rundll32.*comsvcs)")
| table _time host User Image CommandLine ParentImage
```

## Tuning

- Replace the allowlisted paths with the EDR and AV paths from your estate. Check `CallTrace` for unusual DLLs (for example `UNKNOWN`).
- Make sure your Sysmon config logs EventCode 10 for `lsass.exe`. Many default configs do not.

## False positives

Security products, some backup and monitoring agents.

## Triage

1. Which process touched LSASS and where does it live on disk? Temp or user profile paths are high risk.
2. Is there a dump file (`.dmp`) created nearby in time (Sysmon 11)?
3. Treat all accounts logged on to the host as exposed. Reset the credentials of privileged users who had sessions there.
4. Isolate the host.

**Suggested alert:** real time, no throttle, high severity.
