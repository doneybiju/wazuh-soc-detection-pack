# T1218.005 - Signed Binary Proxy Execution: Mshta

**ATT&CK Technique**: [T1218.005 - Signed Binary Proxy Execution: Mshta](https://attack.mitre.org/techniques/T1218/005/)
**Severity**: High (Level 10)
**Detection Method**: Sysmon EventID 1 (Process Create) matching `mshta.exe` image name
**Wazuh Rule ID**: 100001

## Description

Detects execution of `mshta.exe` (Microsoft HTML Application Host), a legitimate Windows binary that can be abused to execute malicious code via `.hta` files or remote JavaScript/VBScript. This is a common LOLBins technique used for initial access, execution, and defense evasion.

## Rule Logic

### Wazuh Rule XML

See `rule.xml` for the full rule definition.

| Component | Value | Explanation |
|-----------|-------|-------------|
| `providerName` | `Microsoft-Windows-Sysmon` | Sysmon event channel |
| `eventID` | `1` | Process Create event |
| `Image` | `(?i)mshta\.exe` | Case-insensitive match on mshta.exe |
| `level` | `10` | High severity |
| `mitre` | `T1218.005` | Signed Binary Proxy Execution: Mshta |

## Data Sources

### Primary Log Source

- **Channel**: `Microsoft-Windows-Sysmon/Operational`
- **Event ID**: 1 (Process Create)
- **Agent Configuration** (`/var/ossec/etc/ossec.conf`):
  ```xml
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  ```

## Testing Methodology

### Validate Rule Syntax (on Wazuh Manager)

```bash
sudo /var/ossec/bin/wazuh-analysisd -t
```

### Test with wazuh-logtest

See `tests/test-events.json` for sample raw Sysmon events. Run:

```bash
cat tests/test-events.json | sudo /var/ossec/bin/wazuh-logtest
```

Expected: Rule 100001 should fire at level 10 when `mshta.exe` is detected in the Image field.

## Investigation Playbook

See `playbook.md` for tiered triage and escalation procedures.

## References

- [MITRE ATT&CK T1218.005](https://attack.mitre.org/techniques/T1218/005/)
- [Microsoft Sysmon Event ID 1](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

---
**Author**: Doney Biju John