# 06 - Persistence: new service and scheduled task

**ATT&CK:** T1543.003 (Windows Service), T1053.005 (Scheduled Task)
**Data:** System 7045 (service installed), Security 4698 (scheduled task created), Sysmon 1

## What it detects

New services or scheduled tasks that run from user-writable paths, use script interpreters, or have random names.

## SPL: new service from an odd path

```spl
index=wineventlog EventCode=7045 earliest=-30m
| where match(Service_File_Name,"(?i)(\\\\users\\\\|\\\\temp\\\\|\\\\programdata\\\\|\\\\appdata\\\\|powershell|cmd\.exe|mshta|rundll32|wscript|cscript)")
| table _time host Service_Name Service_File_Name Service_Account
```

## SPL: scheduled task created with a script interpreter

```spl
index=wineventlog EventCode=4698 earliest=-30m
| rex field=Task_Content "<Command>(?<task_cmd>[^<]+)</Command>"
| rex field=Task_Content "<Arguments>(?<task_args>[^<]+)</Arguments>"
| where match(task_cmd . " " . task_args,"(?i)(powershell|cmd\.exe|mshta|wscript|cscript|rundll32|\\\\temp\\\\|\\\\appdata\\\\)")
| table _time host Task_Name Subject_Account_Name task_cmd task_args
```

## Tuning

- Installers legitimately create services from `\ProgramData` or `\Temp` during setup. Correlate with a software deployment window.
- Allowlist known update tasks.

## False positives

Software installs and updaters. Check the signer of the binary.

## Triage

1. Hash the binary and check it against threat intel.
2. Who created it (`Subject_Account_Name`) and what was the parent process?
3. Disable the service or task, collect the binary for analysis, and search the estate for the same name or hash.

**Suggested alert:** every 15 minutes, throttle by `host` for 1 hour.
