# Test Fixtures for Rule 100220 (Sysmon Network Connection, T1071)

## Files

- `test-events.json` — Pretty-printed JSON array of sample events with `expected_rule_id` and `expected_level`.
- `test-events.ndjson` — Same events, one single-line JSON object per line (NDJSON format).

## How to Use with wazuh-logtest

`wazuh-logtest` reads **raw log lines from stdin**, not structured JSON. The JSON/NDJSON fixtures are reference representations of the decoded event fields that Rule 100220 matches on:

| Field | Value |
|-------|-------|
| Provider Name | `Microsoft-Windows-Sysmon` |
| Event ID | `3` (Network Connect) |

### Option 1: Pipe raw Sysmon EventID 3 log lines

```bash
cat /path/to/raw-sysmon-event3.log | sudo /var/ossec/bin/wazuh-logtest
```

Expected output: Rule 100220 fires at level 3 when Sysmon EventID 3 is detected.

## Expected Results

| Test Case | Expected Rule | Expected Level |
|-----------|--------------|----------------|
| Sysmon EventID 3, outbound TCP | 100220 | 3 |

## Tuning Note

Rule 100220 fires on ALL network connections (high volume, low severity). See `../README.md` for tuning recommendations.
