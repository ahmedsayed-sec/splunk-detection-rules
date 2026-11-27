# 08 - Web shell indicators

**ATT&CK:** T1505.003 (Web Shell), T1190 (Exploit Public-Facing Application)
**Data:** Web server access logs, Sysmon EventCode 1 with parent `w3wp.exe`, `httpd`, `nginx` or `tomcat`

## What it detects

Web servers spawning shells, and web requests to files that look like web shells (new script files, odd parameters, POST-only access, a single client IP hitting one file).

## SPL: web server spawning a shell (Windows/IIS)

```spl
index=sysmon EventCode=1 earliest=-15m
| where match(ParentImage,"(?i)(w3wp\.exe|httpd\.exe|tomcat\d*\.exe|nginx\.exe)")
| where match(Image,"(?i)(cmd\.exe|powershell\.exe|pwsh\.exe|whoami\.exe|net1?\.exe|certutil\.exe|bitsadmin\.exe)")
| table _time host ParentImage Image CommandLine User
```

## SPL: suspicious requests in access logs

```spl
index=web sourcetype=access_combined earliest=-1h
| where match(uri_path,"(?i)\.(aspx|asp|php|jsp|jspx)$")
| where match(uri_query,"(?i)(cmd=|exec=|command=|shell=|passthru|base64_decode|eval\()") OR match(useragent,"(?i)(python-requests|curl|sqlmap)")
| stats count dc(clientip) AS clients values(status) AS statuses by uri_path
| sort - count
```

## SPL: rarely requested script, POST-only

```spl
index=web sourcetype=access_combined method=POST earliest=-24h
| stats count dc(clientip) AS clients min(_time) AS first_seen by uri_path
| where count>=20 AND clients<=2
| join type=left uri_path [ search index=web earliest=-30d latest=-1d | stats count AS prior by uri_path ]
| where isnull(prior)
```

## Tuning

Application admin pages and API endpoints will match. Baseline the URI list for 30 days and exclude known paths.

## False positives

Admin consoles, health checks, security scanners.

## Triage

1. Check whether the file exists on disk and when it was created. A new script file in a web root outside a release window is the key sign.
2. Review all requests to that URI and the client IPs. Look at what commands ran afterwards (Sysmon 1).
3. Preserve the file and logs before cleanup, then remove the shell and patch the entry point (often an unpatched application or file upload bug).

**Suggested alert:** every 15 minutes, high severity for the process-spawn search.
