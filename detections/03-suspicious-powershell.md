# 03 - Suspicious PowerShell

**ATT&CK:** T1059.001 (PowerShell), T1027 (Obfuscated Files), T1105 (Ingress Tool Transfer)
**Data:** PowerShell Operational 4104 (script block logging), or Sysmon EventCode 1 (process creation)

## What it detects

PowerShell launched with encoded commands, download cradles, hidden windows or execution policy bypass.

## SPL: Sysmon process creation

```spl
index=sysmon EventCode=1 (Image="*\\powershell.exe" OR Image="*\\pwsh.exe") earliest=-15m
| eval cmd=lower(CommandLine)
| eval enc=if(match(cmd,"-(e|ec|enc|encodedcommand)\s+[a-z0-9+/=]{20,}"),1,0)
| eval cradle=if(match(cmd,"(downloadstring|downloadfile|invoke-webrequest|iwr |net\.webclient|start-bitstransfer|invoke-expression|iex )"),1,0)
| eval hidden=if(match(cmd,"(-w(indowstyle)?\s+hidden|-nop|-noni|-ep\s+bypass|-executionpolicy\s+bypass)"),1,0)
| eval score=enc+cradle+hidden
| where score>=2
| table _time host User ParentImage CommandLine score
```

## SPL: script block logging

```spl
index=wineventlog source="XmlWinEventLog:Microsoft-Windows-PowerShell/Operational" EventCode=4104 earliest=-15m
| where match(ScriptBlockText,"(?i)(frombase64string|downloadstring|invoke-mimikatz|amsiutils|reflection\.assembly)")
| table _time host ScriptBlockText
```

## Tuning

- Management tools (SCCM, Intune, RMM agents) use `-ep bypass` and `-nop`. Add their parent process to an allowlist.
- Require two or more indicators (score) to cut noise.

## False positives

Admin scripts, software deployment, and some installers.

## Triage

1. Check the parent process. Office, browser, `wmiprvse.exe` or `mshta.exe` as parent is high risk.
2. Decode the Base64 payload (`[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String("..."))`) in a safe environment.
3. Pull any URLs or IPs from the decoded text and check them against threat intel.
4. Isolate the host if a download cradle fetched an external payload.

**Suggested alert:** every 5 minutes, throttle by `host` for 30 minutes.
