# Global Test Fixtures — Windows Account Management Rules

## Files

- `windows-account-events.json` — Pretty-printed JSON array of 4 sample events (EventIDs 4720, 4722, 4732, 4733) with `expected_rule_id` and `expected_level`.
- `windows-account-events.ndjson` — Same events, one single-line JSON object per line (NDJSON format).

## How to Use with wazuh-logtest

`wazuh-logtest` reads **raw log lines from stdin**, not structured JSON. These fixtures are reference representations of the decoded event fields:

| Event ID | Rule ID | Level | Field Match |
|----------|---------|-------|-------------|
| 4720 | 100210 | 10 | `win.system.eventID` = 4720 |
| 4722 | 100212 | 8 | `win.system.eventID` = 4722 |
| 4732 | 100211 | 12 | `win.system.eventID` = 4732 + targetSid S-1-5-32-544 |
| 4733 | 100213 | 10 | `win.system.eventID` = 4733 + targetSid S-1-5-32-544 |

### Option 1: Pipe raw Windows Security log lines

```bash
cat /path/to/raw-security-events.log | sudo /var/ossec/bin/wazuh-logtest
```

### Option 2: Debug mode

```bash
sudo /var/ossec/bin/wazuh-logtest -d
```

## Expected Results

| Test Case | Expected Rule | Expected Level |
|-----------|--------------|----------------|
| EventID 4720 (account created) | 100210 | 10 |
| EventID 4722 (account enabled) | 100212 | 8 |
| EventID 4732 (added to Administrators) | 100211 | 12 |
| EventID 4733 (removed from Administrators) | 100213 | 10 |
