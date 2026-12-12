# T1071 - Application Layer Protocol: Network Connection Detection (Rule 100220)

**ATT&CK Technique**: [T1071 - Application Layer Protocol](https://attack.mitre.org/techniques/T1071/)
**Severity**: Low (Level 3)
**Detection Method**: Sysmon EventID 3 — Network connection detected
**Wazuh Rule ID**: 100220

## Description

Detects all network connections initiated or accepted by processes on Windows endpoints via Sysmon EventID 3. This provides visibility into potential command-and-control (C2) callbacks, lateral movement over SMB/RDP/WinRM, and data exfiltration. This rule is intentionally low-severity (Level 3) as it fires on all connections — tuning should focus on correlation with suspicious processes or destinations.

**Note**: Rule 100220 currently has no MITRE mapping in the live manager's `local_rules.xml`. This detection pack assigns **T1071** (Application Layer Protocol / Command and Control) as the primary mapping, consistent with standard Sysmon EventID 3 telemetry usage.

## Rule Logic

### Wazuh Rule XML

See `rule.xml` for the full rule definition.

| Component | Value | Explanation |
|-----------|-------|-------------|
| `decoded_as` | `windows_eventchannel` | Windows event channel decoder |
| `providerName` | `Microsoft-Windows-Sysmon` | Sysmon event channel |
| `eventID` | `3` | Network connection detected |
| `level` | `3` | Low severity (high volume, requires tuning) |
| `mitre` | `T1071` | Application Layer Protocol (Command and Control) |

## Data Sources

### Primary Log Source

- **Channel**: `Microsoft-Windows-Sysmon/Operational`
- **Event ID**: 3 (Network Connect)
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

Expected: Rule 100220 should fire at level 3 when Sysmon EventID 3 is detected.

## Investigation Playbook

See `playbook.md` for tiered triage and escalation procedures.

## Tuning Recommendations

Rule 100220 fires on ALL network connections — expect high volume. Recommended tuning:

- Exclude known-good processes (browser, OS services, Windows Update)
- Alert only on connections to external IPs from non-browser processes
- Correlate with Rule 100001 (mshta) or other process-creation rules for high-fidelity alerts

## References

- [MITRE ATT&CK T1071](https://attack.mitre.org/techniques/T1071/)
- [Sysmon Event ID 3](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-3-network-connection)

---
**Author**: Doney Biju John