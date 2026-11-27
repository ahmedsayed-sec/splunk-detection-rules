# 01 - Brute force and password spraying

**ATT&CK:** T1110.001 (Password Guessing), T1110.003 (Password Spraying)
**Data:** Windows Security log, EventCode 4625 (failed logon), 4624 (success)

## What it detects

Many failed logons from one source against one account (brute force), or against many accounts (spraying), followed optionally by a success from the same source.

## SPL: brute force by source

```spl
index=wineventlog EventCode=4625 earliest=-15m
| stats count AS failures dc(Account_Name) AS accounts values(Account_Name) AS targeted by src_ip
| where failures >= 10 AND accounts <= 2
| sort - failures
```

## SPL: password spraying (few attempts, many accounts)

```spl
index=wineventlog EventCode=4625 earliest=-1h
| bin _time span=10m
| stats count AS failures dc(Account_Name) AS accounts by src_ip _time
| where accounts >= 8 AND failures/accounts <= 3
| sort - accounts
```

## SPL: success after failures (likely compromise)

```spl
index=wineventlog (EventCode=4625 OR EventCode=4624) earliest=-1h
| eval outcome=if(EventCode=4624,"success","failure")
| stats count(eval(outcome="failure")) AS failures count(eval(outcome="success")) AS successes latest(_time) AS last_seen by src_ip Account_Name
| where failures >= 5 AND successes >= 1
```

## Tuning

- Exclude known vulnerability scanners and monitoring hosts with a lookup of `src_ip`.
- Lockout policy affects the numbers. If lockout is 5 attempts, a brute force threshold of 10 per source across accounts still catches sprays.
- Service accounts with an expired password create steady 4625 noise. Alert on those separately.

## False positives

Users with a stale saved password on a phone, mapped drives or mail clients. A single `src_ip` with only one account and a steady rate is usually this.

## Triage

1. Is the `src_ip` internal or external? Check whether it is in the VPN pool.
2. Which accounts were targeted? Privileged or service accounts raise priority.
3. Was there a 4624 success from the same source afterwards? If yes, treat as compromise: disable the account, reset the credentials, review sessions.
4. Block or rate-limit the source and record it as an IOC.

**Suggested alert:** every 10 minutes, throttle by `src_ip` for 1 hour.
