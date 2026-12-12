# Investigation Playbook — Rule 100213 (Admin Group Removal)

**Alert**: Windows: User removed from local Administrators group (Security EventID 4733)
**Rule ID**: 100213
**Level**: 10
**MITRE**: T1098 — Account Manipulation

## Initial Triage (Tier 1 SOC Analyst)

### Step 1: Validate Alert Context

- [ ] Check `data.targetUserName` — which user was removed from Administrators?
- [ ] Check `data.subjectUserName` — which account performed the removal?
- [ ] Check `data.targetSid` — confirms S-1-5-32-544 (Built-in Administrators)
- [ ] Review timestamp — does this align with scheduled maintenance or change tickets?

### Step 2: Gather Evidence

```powershell
# On the Windows agent, check Security log
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    ID = 4733
} | Select-Object TimeCreated, Id, Message
```

### Step 3: Assess Impact

- **Authorized admin performing planned removal**: Low risk, close alert.
- **Removal by unexpected account**: **ESCALATE** — potential unauthorized privilege modification.
- **Removal followed by account deletion**: **ESCALATE IMMEDIATELY** — potential cover-up activity.

### Step 4: Containment (if needed)

- Verify the removed account still has appropriate access.
- Review group membership changes in the past 24 hours.
- Confirm the action matches an approved change ticket.

## Escalation Criteria

Escalate to Tier 2 if ANY of the following:

- Removal performed by non-admin or unexpected account
- No corresponding change ticket or approval
- Removal followed by suspicious account activity
- Multiple admin removals in short timeframe

## Example Incident Note

```
**Alert**: User removed from local Administrators (Rule 100213)
**Time**: 2026-12-12 14:45:00 EST
**Affected Host**: WIN-WS-001
**Target User**: jdoe
**Subject User**: admin-svc
**Group**: Built-in Administrators (S-1-5-32-544)
**Assessment**: Medium risk — unauthorized admin group modification
**Action Taken**: Verified change ticket, confirmed authorized
**Escalation**: No
```