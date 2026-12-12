# T1098 - Account Manipulation: Local Admin Group Removal (Rule 100213)

**ATT&CK Technique**: [T1098 - Account Manipulation](https://attack.mitre.org/techniques/T1098/)
**Severity**: Medium (Level 10)
**Detection Method**: Windows Security EventID 4733 — member removed from security-enabled local group
**Wazuh Rule ID**: 100213

## Description

Detects when a user account is removed from the local Administrators group (SID S-1-5-32-544) via Windows Security EventID 4733. This can indicate privilege reduction of legitimate accounts or malicious activity where an attacker removes accounts to cover tracks.

## Rule Logic

### Wazuh Rule XML

See `rule.xml` for the full rule definition.

| Component | Value | Explanation |
|-----------|-------|-------------|
| `channel` | `Security` | Windows Security event log |
| `eventID` | `4733` | Member removed from security-enabled local group |
| `targetSid` | `S-1-5-32-544` | Local Administrators group SID |
| `level` | `10` | High severity |
| `mitre` | `T1098` | Account Manipulation |

## Data Sources

### Primary Log Source

- **Channel**: `Microsoft-Windows-Security-Auditing`
- **Event ID**: 4733
- **Agent Configuration** (`/var/ossec/etc/ossec.conf`):
  ```xml
  <localfile>
    <location>Microsoft-Windows-Security-Auditing</location>
    <log_format>eventchannel</log_format>
  </localfile>
  ```

## Testing Methodology

### Validate Rule Syntax (on Wazuh Manager)

```bash
sudo /var/ossec/bin/wazuh-analysisd -t
```

### Test with wazuh-logtest

See `tests/test-events.json` for sample raw Security events. Run:

```bash
cat tests/test-events.json | sudo /var/ossec/bin/wazuh-logtest
```

Expected: Rule 100213 should fire at level 10 when EventID 4733 targets S-1-5-32-544.

## Investigation Playbook

See `playbook.md` for tiered triage and escalation procedures.

## References

- [MITRE ATT&CK T1098](https://attack.mitre.org/techniques/T1098/)
- [Windows Event ID 4733](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4733)

---
**Author**: Doney Biju John