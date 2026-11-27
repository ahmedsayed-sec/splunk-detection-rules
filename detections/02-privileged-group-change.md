# 02 - User added to a privileged group

**ATT&CK:** T1098 (Account Manipulation), T1078 (Valid Accounts)
**Data:** Windows Security, EventCode 4728 (global group), 4732 (local group), 4756 (universal group)

## What it detects

An account added to Domain Admins, Administrators, Enterprise Admins, Schema Admins or similar. Attackers do this right after gaining access to keep it.

## SPL

```spl
index=wineventlog (EventCode=4728 OR EventCode=4732 OR EventCode=4756) earliest=-15m
| eval group=coalesce(Group_Name, TargetUserName)
| where match(group, "(?i)^(domain admins|enterprise admins|schema admins|administrators|account operators|backup operators|server operators)$")
| table _time host EventCode group Member_Name Subject_Account_Name
```

## Tuning

- Build a lookup of change-window times and approved admins. Join on `Subject_Account_Name` to drop approved changes.
- Add your own sensitive groups (for example, a group that grants VPN or PAM access).

## False positives

Planned admin onboarding, and migration scripts. Always confirm with a change ticket.

## Triage

1. Who made the change (`Subject_Account_Name`) and from which host?
2. Does a change ticket exist? If not, treat as unauthorized.
3. Check the new member for logons right after the change (4624) and for use of the new rights.
4. Remove the membership, reset both accounts, and open an incident.

**Suggested alert:** real time or every 5 minutes, no throttle (these events are rare).
